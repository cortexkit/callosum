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

/// Answer the next withdrawal, as the task of a device does once its session has
/// ended. Commands from before it, such as those of the device's creation, don't
/// matter.
async fn acknowledge_withdrawal(peer: &mut PeerRuntime) {
    while let Some(command) = peer.control_rx.recv().await {
        if let PeerControl::ProfileWithdrawn(done) = command {
            done.send(()).unwrap();
            return;
        }
    }
    panic!("expected a profile withdrawal");
}

/// One pass meets a device that leaves and doesn't answer, one that was found in
/// the account and has just been paired, and one that is new. Only the first is
/// left over.
#[tokio::test]
async fn a_device_that_does_not_answer_does_not_hold_up_the_others() {
    let (root, runtime, mut leaving) = withdrawal_fixture("withdraw-others");
    let mut discovered = runtime.add_peer_runtime(
        peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public()),
        PeerOrigin::RendezvousDiscovered,
    );
    let new = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
    let mut candidate = runtime.shared.profile.clone();
    candidate.peers.push(clone_profile_peer(&discovered.peer));
    candidate.peers.push(clone_profile_peer(&new));
    leaving.control_rx.close();

    let (result, ()) = tokio::join!(
        runtime.reconcile_profile_peers(&candidate),
        acknowledge_withdrawal(&mut discovered),
    );
    let left = leaving.peer.public_key;
    assert_eq!(result, Err((vec![left.fingerprint()], false)));
    {
        let peers = runtime.peers.lock().unwrap();
        assert_eq!(peers.len(), 3);
        assert!(peers[&left].withdrawing);
        for key in [discovered.peer.public_key, new.public_key] {
            assert_eq!(peers[&key].origin, PeerOrigin::StaticProfile);
            assert!(!peers[&key].withdrawing);
        }
        assert!(!Arc::ptr_eq(
            &peers[&discovered.peer.public_key].admission,
            &discovered.admission
        ));
    }
    runtime.shared.shutdown.cancel();
    runtime.await_peer_shutdown(Duration::from_secs(30)).await;
    drop((leaving, discovered, runtime));
    std::fs::remove_dir_all(root).unwrap();
}

/// The person takes a permission away from a phone while the task of an unpaired
/// computer doesn't answer. The phone's change counts before that answer comes.
#[tokio::test]
async fn a_narrowed_permission_counts_while_an_unpaired_computer_is_still_busy() {
    let (root, runtime, mut computer) = withdrawal_fixture("withdraw-narrowing");
    let mut phone = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
    phone.name = "phone".into();
    phone.expose = vec![
        exposure_entry("remote", "read"),
        exposure_entry("remote", "write"),
    ];
    let phone = runtime.add_peer_runtime(phone, PeerOrigin::StaticProfile);
    let mut narrowed = clone_profile_peer(&phone.peer);
    narrowed.expose = vec![exposure_entry("remote", "read")];
    let mut candidate = runtime.shared.profile.clone();
    candidate.peers.push(narrowed);

    let applier = Arc::clone(&runtime);
    let apply = tokio::task::spawn_blocking(move || applier.apply(&candidate));
    // The computer's task has the command now and could take ten minutes.
    let Some(PeerControl::ProfileWithdrawn(done)) =
        timeout(Duration::from_secs(20), computer.control_rx.recv())
            .await
            .expect("the unpaired computer wasn't told to end")
    else {
        panic!("expected a profile withdrawal");
    };
    assert_eq!(
        phone.admission.authority_snapshot().static_expose.as_ref(),
        &[exposure_entry("remote", "read")]
    );
    assert!(!apply.is_finished());
    done.send(()).unwrap();
    assert_eq!(apply.await.unwrap(), Ok(()));
    runtime.shared.shutdown.cancel();
    drop((computer, phone, runtime));
    std::fs::remove_dir_all(root).unwrap();
}

/// The unpairing reaches a computer's task twice: as a change of its trust, which
/// waits until its running calls end, and as the withdrawal by the policy. The
/// second must not wait behind the first.
#[tokio::test]
async fn a_withdrawal_ends_the_wait_for_running_calls_of_an_unpaired_computer() {
    let (root, runtime, computer) = withdrawal_fixture("withdraw-during-drain");
    let key = computer.peer.public_key;
    let admission = Arc::clone(&computer.admission);
    admission.lock_state().inbound_dispatches = 1;
    let control = runtime.peers.lock().unwrap()[&key].control.clone();
    control.try_send(PeerControl::RosterChanged(RosterEntry::local(
        LocalTrust::Revoked,
        2,
    )));
    runtime.spawn_peer_runtime(computer);
    timeout(
        Duration::from_secs(30),
        admission.drain_wait_entered.notified(),
    )
    .await
    .expect("the revoked computer did not wait for its running call");
    assert_eq!(
        runtime
            .reconcile_profile_peers(&runtime.shared.profile)
            .await,
        Ok(())
    );
    assert!(!runtime.peers.lock().unwrap().contains_key(&key));
    runtime.shared.shutdown.cancel();
    runtime.await_peer_shutdown(Duration::from_secs(30)).await;
    drop((admission, control, runtime));
    std::fs::remove_dir_all(root).unwrap();
}

/// A device was unpaired and paired again before its old task had ended. The old
/// runtime is replaced, because it ends as soon as its task reads the command.
#[tokio::test]
async fn a_device_paired_again_during_its_withdrawal_gets_a_new_runtime() {
    let (root, runtime, mut device) = withdrawal_fixture("withdraw-paired-again");
    let key = device.peer.public_key;
    let (unpaired, ()) = tokio::join!(
        runtime.reconcile_profile_peers(&runtime.shared.profile),
        async {
            // Dropping the command leaves it without an answer.
            assert!(matches!(
                device.control_rx.recv().await,
                Some(PeerControl::ProfileWithdrawn(_))
            ));
        }
    );
    assert_eq!(unpaired, Err((vec![key.fingerprint()], false)));

    let mut paired_again = runtime.shared.profile.clone();
    paired_again.peers.push(clone_profile_peer(&device.peer));
    assert!(runtime.profile_peers_changed(&paired_again));
    let (result, ()) = tokio::join!(
        runtime.reconcile_profile_peers(&paired_again),
        acknowledge_withdrawal(&mut device),
    );
    assert_eq!(result, Ok(()));
    {
        let peers = runtime.peers.lock().unwrap();
        assert!(!peers[&key].withdrawing);
        assert!(!Arc::ptr_eq(&peers[&key].admission, &device.admission));
    }
    runtime.shared.shutdown.cancel();
    runtime.await_peer_shutdown(Duration::from_secs(30)).await;
    drop((device, runtime));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(start_paused = true)]
async fn devices_that_do_not_answer_share_one_wait() {
    let (root, runtime, first) = withdrawal_fixture("withdraw-shared-wait");
    let second = runtime.add_peer_runtime(
        peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public()),
        PeerOrigin::StaticProfile,
    );
    let started = tokio::time::Instant::now();
    let (unfinished, restart) = runtime
        .reconcile_profile_peers(&runtime.shared.profile)
        .await
        .expect_err("nobody answered");
    assert_eq!(started.elapsed(), PROFILE_WITHDRAW_ACK_TIMEOUT);
    assert!(!restart);
    assert_eq!(
        unfinished.into_iter().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            first.peer.public_key.fingerprint(),
            second.peer.public_key.fingerprint(),
        ])
    );
    runtime.shared.shutdown.cancel();
    drop((first, second, runtime));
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
            senders
                .get(&key)
                .is_some_and(|tx| tx.same_channel(&accepted)),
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

/// A task that has had its 30 s in one pass isn't given them again by the next
/// ones, and isn't told again: its queue has room for other commands. The answer to
/// the first command still counts when it comes.
#[tokio::test(start_paused = true)]
async fn a_silent_device_is_told_once_and_waited_for_only_briefly_after_that() {
    let (root, runtime, mut peer) = withdrawal_fixture("withdraw-told-once");
    let key = peer.peer.public_key;
    while peer.control_rx.try_recv().is_ok() {}
    let control = runtime.peers.lock().unwrap()[&key].control.clone();
    let queued = || control.tx.max_capacity() - control.tx.capacity();
    let unfinished = Err((vec![key.fingerprint()], false));

    let started = tokio::time::Instant::now();
    let pass = || runtime.reconcile_profile_peers(&runtime.shared.profile);
    assert_eq!(pass().await, unfinished);
    assert_eq!(started.elapsed(), PROFILE_WITHDRAW_ACK_TIMEOUT);
    for _ in 0..3 {
        let started = tokio::time::Instant::now();
        assert_eq!(pass().await, unfinished);
        assert_eq!(started.elapsed(), PROFILE_WITHDRAW_AGAIN_TIMEOUT);
        assert_eq!(queued(), 1, "told once");
    }

    acknowledge_withdrawal(&mut peer).await;
    assert_eq!(pass().await, Ok(()));
    assert!(!runtime.peers.lock().unwrap().contains_key(&key));
    runtime.shared.shutdown.cancel();
    drop((control, peer, runtime));
    std::fs::remove_dir_all(root).unwrap();
}

/// The person changes something else while a device that leaves is waited for. The
/// wait ends, so that the next pass can apply that change.
#[tokio::test(start_paused = true)]
async fn another_change_of_the_policy_ends_the_wait_for_a_silent_device() {
    let (root, runtime, mut peer) = withdrawal_fixture("withdraw-policy-change");
    let key = peer.peer.public_key;
    let started = tokio::time::Instant::now();
    let (result, ()) = tokio::join!(
        runtime.reconcile_profile_peers(&runtime.shared.profile),
        async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            runtime.management_signals().notify_device_configuration();
        }
    );
    assert_eq!(result, Err((vec![key.fingerprint()], false)));
    assert_eq!(started.elapsed(), Duration::from_secs(5));
    // The device was told all the same, and the next pass finds its answer.
    acknowledge_withdrawal(&mut peer).await;
    assert_eq!(
        runtime
            .reconcile_profile_peers(&runtime.shared.profile)
            .await,
        Ok(())
    );
    runtime.shared.shutdown.cancel();
    drop((peer, runtime));
    std::fs::remove_dir_all(root).unwrap();
}

/// A device was paired again while its old task was still busy, and the pass didn't
/// wait for that task any longer. Its new runtime starts when the old one has ended,
/// not at the next look at the policy, which is an hour away here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_device_starts_as_soon_as_its_old_task_has_ended() {
    let (root, runtime, device) = withdrawal_fixture("withdraw-ended-later");
    let key = device.peer.public_key;
    let old = Arc::clone(&device.admission);
    let (release, busy) = std::sync::mpsc::channel::<()>();
    *runtime.before_peer_run.lock().unwrap() = Some(Box::new(move || {
        let _ = busy.recv();
    }));
    runtime.spawn_peer_runtime(device);
    let store = Arc::clone(&runtime.shared.store);
    let revision = store.device_configuration_revision().unwrap();
    let watcher = runtime.watch_device_configuration(revision, Duration::from_secs(3600));
    let withdrawing = || {
        let peers = runtime.peers.lock().unwrap();
        peers.get(&key).map(|entry| entry.withdrawing)
    };

    // The policy doesn't name the device, so any change of it tells the task to end.
    store
        .edit_device_configuration(|state| {
            state.groups.insert(
                "other".into(),
                crate::store::PermissionGroup {
                    expose: Vec::new(),
                    share_operations: Vec::new(),
                },
            );
            Ok(())
        })
        .unwrap();
    timeout(Duration::from_secs(30), async {
        while withdrawing() != Some(true) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the device wasn't told to end");
    store
        .edit_device_configuration(|state| {
            state.devices.push(crate::store::PairedDevice {
                public_key: key,
                name: "Desk".into(),
                address: None,
                bind_session: "desk-session".into(),
                permission_group: None,
            });
            Ok(())
        })
        .unwrap();
    // Until the watcher sleeps: no pass ends for longer than one waits.
    let passes = || {
        let health = crate::lock_poison::lock(&runtime.shared.health.stored_policy);
        let deferred = health.report.as_ref().is_some_and(|report| {
            report.status == crate::runtime::device_configuration::StoredPolicyStatus::Deferred
        });
        deferred.then_some(health.reloads)
    };
    timeout(Duration::from_secs(30), async {
        loop {
            let before = passes();
            tokio::time::sleep(PROFILE_WITHDRAW_AGAIN_TIMEOUT * 2).await;
            if before.is_some() && passes() == before {
                break;
            }
        }
    })
    .await
    .expect("the watcher didn't give up on the busy task");
    assert_eq!(withdrawing(), Some(true));

    drop(release);
    timeout(Duration::from_secs(30), async {
        while withdrawing() != Some(false) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the replacement didn't start when the old task had ended");
    assert!(!Arc::ptr_eq(
        &runtime.peers.lock().unwrap()[&key].admission,
        &old
    ));
    runtime.shared.shutdown.cancel();
    watcher.await.unwrap();
    runtime.await_peer_shutdown(Duration::from_secs(30)).await;
    drop((old, store, runtime));
    std::fs::remove_dir_all(root).unwrap();
}
