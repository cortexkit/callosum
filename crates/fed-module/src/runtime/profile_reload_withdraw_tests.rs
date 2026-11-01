use super::*;

fn withdrawal_fixture(label: &str) -> (PathBuf, Arc<RendezvousRuntime>, PeerRuntime) {
    let (root, shared) = catalog_test_shared(label, Vec::new());
    let (_, _, runtime) = build_runtimes_with_control(shared);
    let peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
    runtime
        .shared
        .store
        .roster_commit(peer.public_key, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    let peer = runtime.add_peer_runtime(peer, PeerOrigin::StaticProfile);
    (root, runtime, peer)
}

fn fill_controls(runtime: &RendezvousRuntime, key: PublicKey) {
    let control = runtime.peers.lock().unwrap()[&key].control.clone();
    for _ in 0..control.tx.max_capacity() {
        control
            .tx
            .try_send(PeerControl::CandidatesRefreshed)
            .unwrap();
    }
    assert_eq!(control.tx.capacity(), 0);
}

#[tokio::test(start_paused = true)]
async fn failed_withdrawal_leaves_unprocessed_peers_available() {
    let (root, runtime, mut configured) = withdrawal_fixture("withdraw-unprocessed");
    let mut discovered = runtime.add_peer_runtime(
        peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public()),
        PeerOrigin::RendezvousDiscovered,
    );
    let mut candidate = runtime.shared.profile.clone();
    candidate.peers.push(clone_profile_peer(&discovered.peer));
    // Either map order must fail its first withdrawal: one peer is being
    // removed and the other promoted, and neither manager accepts controls.
    configured.control_rx.close();
    discovered.control_rx.close();

    let (failed, restart) = runtime
        .reconcile_profile_peers(&candidate)
        .await
        .expect_err("a closed control channel must fail the reload");
    assert!(!restart);
    assert_eq!(failed.len(), 1);
    let peers = runtime.peers.lock().unwrap();
    assert_eq!(peers.len(), 2);
    for (key, entry) in peers.iter() {
        assert_eq!(
            entry.withdrawing,
            failed.contains(&key.fingerprint()),
            "unprocessed peer must not be marked withdrawing"
        );
        assert!(!entry.retired.is_cancelled());
    }
    drop(peers);
    assert_eq!(runtime.peer_count(), 1);
    runtime.shared.shutdown.cancel();
    drop((configured, discovered, runtime));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(start_paused = true)]
async fn failed_withdrawal_restores_accept_sender() {
    for failure in ["send-closed", "ack-dropped", "ack-timeout"] {
        let (root, runtime, mut peer) = withdrawal_fixture(failure);
        let key = peer.peer.public_key;
        let accepted = runtime.router.inner.senders.lock().unwrap()[&key].clone();
        if failure == "send-closed" {
            peer.control_rx.close();
        }
        let reload = runtime.reconcile_profile_peers(&runtime.shared.profile);
        let result = if failure == "ack-dropped" {
            let (result, ()) = tokio::join!(reload, async {
                let Some(PeerControl::ProfileWithdrawn(done)) = peer.control_rx.recv().await else {
                    panic!("expected a profile withdrawal");
                };
                drop(done);
            });
            result
        } else {
            reload.await
        };
        assert_eq!(result, Err((vec![key.fingerprint()], false)), "{failure}");
        let senders = runtime.router.inner.senders.lock().unwrap();
        assert!(
            senders.get(&key).is_some_and(|tx| tx.same_channel(&accepted)),
            "failed withdrawal must restore the accept sender: {failure}"
        );
        assert!(!peer.accepted_rx.is_closed(), "{failure}");
        drop(senders);
        // A queued withdrawal may be processed after its acknowledgement times
        // out; keep the peer marked as withdrawing so its task can retire it.
        assert!(runtime.peers.lock().unwrap()[&key].withdrawing);
        runtime.shared.shutdown.cancel();
        drop((peer, runtime));
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn full_control_queue_is_bounded_by_withdrawal_deadline() {
    let (root, runtime, peer) = withdrawal_fixture("withdraw-full-queue");
    let key = peer.peer.public_key;
    fill_controls(&runtime, key);
    let started = tokio::time::Instant::now();
    let result = timeout(
        PROFILE_WITHDRAW_ACK_TIMEOUT + Duration::from_secs(1),
        runtime.reconcile_profile_peers(&runtime.shared.profile),
    )
    .await
    .expect("withdraw control enqueue must share the acknowledgement deadline");
    assert_eq!(result, Err((vec![key.fingerprint()], false)));
    assert_eq!(started.elapsed(), PROFILE_WITHDRAW_ACK_TIMEOUT);
    assert!(runtime.peer_lifecycle.try_lock().is_ok());
    runtime.shared.shutdown.cancel();
    drop((peer, runtime));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(start_paused = true)]
async fn control_enqueue_time_counts_toward_ack_deadline() {
    let (root, runtime, mut peer) = withdrawal_fixture("withdraw-shared-deadline");
    let key = peer.peer.public_key;
    fill_controls(&runtime, key);
    let started = tokio::time::Instant::now();
    let (result, ()) = tokio::join!(
        runtime.reconcile_profile_peers(&runtime.shared.profile),
        async {
            tokio::time::sleep(Duration::from_secs(20)).await;
            // Free one slot for the withdrawal, but leave its ack pending.
            assert!(matches!(
                peer.control_rx.recv().await,
                Some(PeerControl::CandidatesRefreshed)
            ));
        }
    );
    assert_eq!(result, Err((vec![key.fingerprint()], false)));
    assert_eq!(
        started.elapsed(),
        PROFILE_WITHDRAW_ACK_TIMEOUT,
        "control enqueue must not grant a fresh acknowledgement budget"
    );
    runtime.shared.shutdown.cancel();
    drop((peer, runtime));
    std::fs::remove_dir_all(root).unwrap();
}
