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
    while control
        .tx
        .try_send(PeerControl::CandidatesRefreshed)
        .is_ok()
    {}
}

#[tokio::test]
async fn metadata_only_registry_row_does_not_restart_the_peer_dial_plan() {
    let (root, shared, registry) = test_registry("same-registry-endpoints");
    let (key, mut runtime) = idle_peer(&registry, PeerOrigin::StaticProfile);
    let mut row = snapshot_registry_row(key);
    row.candidates.push(Candidate {
        kind: CandidateKind::Public,
        provenance: CandidateProvenance::SelfReported,
        addr: Some("8.8.8.9:7841".into()),
        generation: 1.into(),
        observed_at_ms: 10.into(),
        expires_at_ms: 100_000.into(),
    });
    registry.notify_registry_row(&row).await;
    assert!(matches!(
        runtime.control_rx.try_recv(),
        Ok(PeerControl::CandidatesRefreshed)
    ));

    row.name = "renamed peer".into();
    row.last_seen_ms = 20.into();
    registry.notify_registry_row(&row).await;
    let restarted = std::iter::from_fn(|| runtime.control_rx.try_recv().ok())
        .any(|command| matches!(command, PeerControl::CandidatesRefreshed));

    row.candidates[0].addr = Some("8.8.8.10:7841".into());
    registry.notify_registry_row(&row).await;
    assert!(matches!(
        runtime.control_rx.try_recv(),
        Ok(PeerControl::CandidatesRefreshed)
    ));
    drop((runtime, registry));
    finish(root, shared);
    assert!(!restarted, "metadata-only registry row reset the dial plan");
}

#[tokio::test]
async fn first_changed_row_after_bulk_snapshot_wakes_the_peer() {
    let (root, shared, registry) = test_registry("bulk-snapshot-candidate-wake");
    let (key, mut runtime) = idle_peer(&registry, PeerOrigin::StaticProfile);
    let mut row = snapshot_registry_row(key);
    row.candidates.push(Candidate {
        kind: CandidateKind::Public,
        provenance: CandidateProvenance::SelfReported,
        addr: Some("8.8.8.9:7841".into()),
        generation: 1.into(),
        observed_at_ms: 10.into(),
        expires_at_ms: 100_000.into(),
    });
    registry.notify_registry_row(&row).await;
    assert!(matches!(
        runtime.control_rx.try_recv(),
        Ok(PeerControl::CandidatesRefreshed)
    ));

    row.candidates[0].addr = Some("8.8.8.10:7841".into());
    row.candidates[0].generation = 2.into();
    assert!(registry.apply_registry_snapshot(&[row.clone()], 2).await);
    registry.notify_registry_row(&row).await;
    assert!(
        matches!(
            runtime.control_rx.try_recv(),
            Ok(PeerControl::CandidatesRefreshed)
        ),
        "committing the snapshot must not hide a changed endpoint from its peer"
    );
    drop((runtime, registry));
    finish(root, shared);
}

/// The service sends a supersession generation with every row. Only one that
/// lifts a refusal may tell the dialer so, because that drops a running dial.
#[tokio::test]
async fn only_a_row_that_clears_a_tombstone_tells_the_dialer_so() {
    let (root, shared, registry) = test_registry("tombstone-cleared-command");
    let (key, mut runtime) = idle_peer(&registry, PeerOrigin::StaticProfile);
    let mut row = snapshot_registry_row(key);
    row.enrollment_id = "enrollment-test".into();
    row.supersession_generation = Some(2.into());
    for (seq, tombstoned) in [(1, false), (2, true), (3, false)] {
        if tombstoned {
            runtime.admission.publish_tombstone();
        }
        registry.apply_registry_row(&row, seq).await.unwrap();
        assert!(!runtime.admission.is_tombstoned());
        let told = std::iter::from_fn(|| runtime.control_rx.try_recv().ok())
            .any(|command| matches!(command, PeerControl::TombstoneCleared));
        assert_eq!(told, tombstoned, "row {seq}");
    }
    drop((runtime, registry));
    finish(root, shared);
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

/// A snapshot withdrawal must reach the peer, but must not wait for room in
/// its control queue: the rendezvous control session awaits the snapshot
/// inline, so one busy peer would stall control traffic for every peer. It
/// must not hold the peer-lifecycle lock either: profile reloads and registry
/// rows for every other peer take that lock.
#[tokio::test]
async fn snapshot_withdrawal_is_delivered_without_waiting_for_queue_room() {
    let (root, shared, registry) = test_registry("snapshot-withdraw-full-queue");
    let (key, mut runtime) = idle_peer(&registry, PeerOrigin::RendezvousDiscovered);
    fill_control_queue(&registry, key);

    let applied = timeout(
        Duration::from_secs(30),
        registry.apply_registry_snapshot(&[], 1),
    )
    .await
    .expect("a snapshot withdrawal waited for room in a full peer control queue");
    assert!(applied);
    assert!(registry.peers.lock().unwrap()[&key].withdrawing);
    assert!(registry.peer_lifecycle.try_lock().is_ok());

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

    drop((runtime, registry));
    finish(root, shared);
}

/// A relay grant for a peer whose control queue is full must not wait for
/// room either. The grant is dropped and its attempt recorded as failed, so
/// the diagnostics show why no pipe was redeemed.
#[tokio::test]
async fn relay_grant_does_not_wait_for_a_full_control_queue() {
    let (root, shared, registry) = test_registry("relay-grant-full-queue");
    let (key, runtime) = idle_peer(&registry, PeerOrigin::StaticProfile);
    fill_control_queue(&registry, key);

    timeout(
        Duration::from_secs(30),
        registry.apply_relay_grant(dormant_relay_ticket(key)),
    )
    .await
    .expect("a relay grant waited for room in a full peer control queue");
    let attempts = shared.store.rdv_relay_attempts().unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(
        attempts[0].failure_class.as_deref(),
        Some("peer control queue full")
    );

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

fn drain_control(runtime: &mut PeerRuntime) -> Vec<PeerControl> {
    std::iter::from_fn(|| runtime.control_rx.try_recv().ok()).collect()
}

/// A device list replaces all known rows before any dialer hears of them, so
/// the dialer's own last row decides whether the peer has just come online.
#[tokio::test]
async fn only_a_known_offline_peer_comes_online() {
    let (root, shared, registry) = test_registry("came-online-transitions");
    let (key, mut runtime) = idle_peer(&registry, PeerOrigin::RendezvousDiscovered);
    let mut row = snapshot_registry_row(key);
    row.candidates = vec![Candidate {
        kind: CandidateKind::Public,
        provenance: CandidateProvenance::SelfReported,
        addr: Some("8.8.8.9:7841".into()),
        generation: 1.into(),
        observed_at_ms: 10.into(),
        expires_at_ms: 100_000.into(),
    }];
    let came_online = |commands: Vec<PeerControl>| {
        commands
            .iter()
            .filter(|command| matches!(command, PeerControl::CameOnline))
            .count()
    };

    let mut seq = 0;
    for (online, expected) in [(true, 0), (true, 0), (false, 0), (false, 0), (true, 1)] {
        row.online = online;
        seq += 1;
        assert!(registry.apply_registry_snapshot(&[row.clone()], seq).await);
        registry.notify_registry_row(&row).await;
        assert_eq!(
            came_online(drain_control(&mut runtime)),
            expected,
            "row {seq}"
        );
    }

    // Without any address that may be dialed there is nothing to wake for.
    for online in [false, true] {
        row.online = online;
        row.candidates.clear();
        registry.notify_registry_row(&row).await;
    }
    assert_eq!(came_online(drain_control(&mut runtime)), 0);
    drop((runtime, registry));
    finish(root, shared);
}

/// The address of a configured peer isn't in its row.
#[tokio::test]
async fn a_configured_peer_without_listed_addresses_is_woken_too() {
    let (root, shared, registry) = test_registry("came-online-configured");
    let (key, mut runtime) = idle_peer(&registry, PeerOrigin::StaticProfile);
    let mut row = snapshot_registry_row(key);
    row.online = false;
    registry.notify_registry_row(&row).await;
    drain_control(&mut runtime);
    row.online = true;
    registry.notify_registry_row(&row).await;
    assert!(matches!(
        drain_control(&mut runtime)[..],
        [PeerControl::CameOnline]
    ));
    drop((runtime, registry));
    finish(root, shared);
}

#[tokio::test]
async fn an_open_session_is_left_alone_when_its_peer_comes_online() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, events, _dispatch, _link) = harness.peer_session(None, None);
    let peer = Arc::clone(&session.peer);
    let shared = Arc::clone(&session.shared);
    let task = harness.spawn_production_session(session, events);
    let (control_tx, control_rx) = mpsc::channel(4);
    let registry = snapshot_runtime_for_test(
        Arc::clone(&shared),
        &peer,
        Arc::clone(&harness.admission),
        control_tx,
    );
    let (mut manager, mut active) = snapshot_manager_for_test(
        PeerRuntime {
            shared,
            peer: Arc::clone(&peer),
            origin: PeerOrigin::StaticProfile,
            admission: Arc::clone(&harness.admission),
            mutating_lane: Arc::clone(&harness.lane),
            accepted_rx: mpsc::channel(1).1,
            control_rx,
        },
        harness.handle.clone(),
        harness.negotiated.clone(),
        task,
    );
    let mut row = snapshot_registry_row(peer.public_key);
    for online in [false, true] {
        row.online = online;
        registry.notify_registry_row(&row).await;
    }
    let commands = drain_control(&mut manager.runtime);
    assert!(matches!(commands.last(), Some(PeerControl::CameOnline)));
    for command in commands {
        manager.apply_control(command, &mut active, &mut None).await;
    }
    let session = active.as_ref().expect("the session stays");
    assert!(!session.handle.is_closed() && !session.task.is_finished());
    assert!(!manager.came_online, "nothing waits for the peer");
    drop(active.take().unwrap().task);
    harness.cleanup();
}
