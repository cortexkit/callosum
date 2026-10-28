use super::*;

fn test_registry(label: &str) -> (PathBuf, Arc<Shared>, RendezvousRuntime) {
    let (root, shared) = catalog_test_shared(label, vec![]);
    let registry = RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    );
    (root, shared, registry)
}

fn finish(root: PathBuf, shared: Arc<Shared>) {
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

/// A peer entry with a control queue nothing drains, so a test decides when
/// controls are consumed.
fn idle_peer(registry: &RendezvousRuntime, origin: PeerOrigin) -> (PublicKey, PeerRuntime) {
    let peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
    let key = peer.public_key;
    let mut runtime = registry.add_peer_runtime(peer, origin);
    while runtime.control_rx.try_recv().is_ok() {}
    (key, runtime)
}

fn fill_control_queue(registry: &RendezvousRuntime, key: PublicKey) {
    let control = registry.peers.lock().unwrap()[&key].control.clone();
    while control.tx.try_send(PeerControl::CandidatesRefreshed).is_ok() {}
}

/// One past `u64::MAX`: a valid decimal string that does not fit the field.
fn overflowing_generation_row(peer: PublicKey, sticky: bool) -> RegistryRow {
    let mut row = snapshot_registry_row(peer);
    row.supersession_generation = Some(DecimalString::new("18446744073709551616").unwrap());
    row.enrollment_id = "enrollment-test".into();
    row.reenrolled_after_tombstone = sticky;
    row
}

/// A plain (non-sticky) row whose supersession generation cannot be read must
/// not fail the whole snapshot. A failed snapshot is reported as not durable,
/// the control session reconnects, and the server replays the same snapshot,
/// so one bad row would keep every peer unreconciled indefinitely.
#[tokio::test]
async fn unreadable_generation_on_a_plain_row_does_not_fail_the_snapshot() {
    let (root, shared, registry) = test_registry("snapshot-unreadable-generation");
    let good = DeviceKeypair::generate().unwrap().public();
    let bad = DeviceKeypair::generate().unwrap().public();

    assert!(
        registry
            .apply_registry_snapshot(
                &[
                    snapshot_registry_row(good),
                    overflowing_generation_row(bad, false)
                ],
                1,
            )
            .await,
        "a plain row with an unreadable supersession generation failed the whole snapshot"
    );
    {
        let rows = registry.registry_rows.lock().unwrap();
        assert!(rows.contains_key(&good));
        assert!(
            rows.contains_key(&bad),
            "the row stays in the snapshot without its supersession data"
        );
    }
    assert!(shared.store.rdv_supersession_for(bad).unwrap().is_none());

    // A sticky re-enrollment row cannot be applied without its generation,
    // so it still fails the snapshot as a whole.
    assert!(
        !registry
            .apply_registry_snapshot(
                &[
                    snapshot_registry_row(good),
                    overflowing_generation_row(bad, true)
                ],
                2,
            )
            .await
    );
    drop(registry);
    finish(root, shared);
}

/// The candidate wake for a peer that already has a runtime must not wait for
/// room in that peer's control queue: the rendezvous control handler awaits
/// this inline, so one busy peer would stall registry handling for all peers.
#[tokio::test]
async fn registry_row_wake_does_not_wait_for_a_full_control_queue() {
    let (root, shared, registry) = test_registry("row-wake-full-queue");
    let (key, runtime) = idle_peer(&registry, PeerOrigin::StaticProfile);
    fill_control_queue(&registry, key);

    timeout(
        Duration::from_secs(30),
        registry.notify_registry_row(&snapshot_registry_row(key)),
    )
    .await
    .expect("a registry row waited for room in a full peer control queue");
    assert!(registry.registry_rows.lock().unwrap().contains_key(&key));
    assert!(registry.peer_lifecycle.try_lock().is_ok());

    drop((runtime, registry));
    finish(root, shared);
}

/// A snapshot withdrawal still waits for queue room, because the peer must see
/// it, but it must not hold the peer-lifecycle lock while it waits: profile
/// reloads and registry rows for every other peer take that lock.
#[tokio::test]
async fn snapshot_withdrawal_waits_for_queue_room_without_the_lifecycle_lock() {
    let (root, shared, registry) = test_registry("snapshot-withdraw-full-queue");
    let (key, mut runtime) = idle_peer(&registry, PeerOrigin::RendezvousDiscovered);
    fill_control_queue(&registry, key);

    let snapshot = tokio::spawn({
        let registry = registry.clone();
        async move { registry.apply_registry_snapshot(&[], 1).await }
    });
    // The entry is marked withdrawing once the snapshot has committed; from
    // then on the snapshot is parked on the full queue until a control is read.
    let released = timeout(Duration::from_secs(30), async {
        loop {
            let withdrawing = registry.peers.lock().unwrap()[&key].withdrawing;
            if withdrawing && registry.peer_lifecycle.try_lock().is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        released.is_ok(),
        "snapshot held the peer-lifecycle lock while waiting to deliver a withdrawal"
    );
    assert!(!snapshot.is_finished());

    timeout(Duration::from_secs(30), async {
        while let Some(command) = runtime.control_rx.recv().await {
            if matches!(command, PeerControl::SnapshotWithdrawn) {
                return;
            }
        }
        panic!("control queue closed before the withdrawal arrived");
    })
    .await
    .expect("withdrawal was not delivered once the queue had room");
    assert!(snapshot.await.unwrap());

    drop((runtime, registry));
    finish(root, shared);
}

/// A key left marked withdrawing with nothing to retire it (a profile reload
/// that gave up on the peer) must not stall the rendezvous control handler:
/// its row is applied after a bounded wait, and the next key's row follows.
#[tokio::test(start_paused = true)]
async fn a_key_stuck_withdrawing_does_not_stall_the_next_registry_row() {
    let (root, shared, registry) = test_registry("stuck-withdrawing-row");
    let (stuck, mut stuck_runtime) = idle_peer(&registry, PeerOrigin::RendezvousDiscovered);
    let (other, mut other_runtime) = idle_peer(&registry, PeerOrigin::StaticProfile);
    registry
        .peers
        .lock()
        .unwrap()
        .get_mut(&stuck)
        .unwrap()
        .withdrawing = true;

    let started = tokio::time::Instant::now();
    timeout(PROFILE_WITHDRAW_ACK_TIMEOUT * 3, async {
        registry
            .notify_registry_row(&snapshot_registry_row(stuck))
            .await;
        registry
            .notify_registry_row(&snapshot_registry_row(other))
            .await;
    })
    .await
    .expect("a key stuck withdrawing stalled the registry rows behind it");
    assert!(
        started.elapsed() >= PROFILE_WITHDRAW_ACK_TIMEOUT,
        "a row for a withdrawing key must first wait for its retirement"
    );
    {
        let rows = registry.registry_rows.lock().unwrap();
        assert!(rows.contains_key(&stuck));
        assert!(rows.contains_key(&other));
    }
    assert!(matches!(
        stuck_runtime.control_rx.try_recv(),
        Ok(PeerControl::CandidatesRefreshed)
    ));
    assert!(matches!(
        other_runtime.control_rx.try_recv(),
        Ok(PeerControl::CandidatesRefreshed)
    ));

    drop((stuck_runtime, other_runtime, registry));
    finish(root, shared);
}
