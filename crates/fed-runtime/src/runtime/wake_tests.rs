// What becomes of an open session when this computer wakes up, and who else
// hears of it. That a wake also ends a dialer's pause is tested beside the other
// events that do.

use super::*;

/// The peer promises to say something every minute, so the computer waits three
/// minutes for it. Only the turned clock shows that they have passed, as after a
/// sleep: the timers of the session still have almost all of that time to go.
#[tokio::test]
async fn a_wake_replaces_a_session_only_if_its_peer_was_silent_for_too_long() {
    let clock = crate::runtime::wake::TurnedClock::new();
    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        peer_key,
        accepted_tx: _accepted_tx,
        control_tx,
    } = dormant_relay_test_manager("wake-silent-session");
    let peer = peer_key.public();
    shared
        .store
        .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    manager.runtime.peer = Arc::new(Peer {
        address: Some(listener.local_addr().unwrap().to_string()),
        ..(*manager.runtime.peer).clone()
    });
    let turns = tokio::spawn(manager.run());

    let dialed = || timeout(Duration::from_secs(30), listener.accept());
    let (mut stream, _) = dialed().await.expect("the peer wasn't dialed").unwrap();
    let mut noise = respond(&mut stream, Arc::new(peer_key), &[shared.keypair.public()])
        .await
        .unwrap();
    let ours = params("peer", INC_B, &[], 60_000);
    fed_core::session::exchange_hello(&mut stream, &mut noise, &ours)
        .await
        .unwrap();
    timeout(Duration::from_secs(30), async {
        while shared.health.peer_snapshot(peer)["tunnel"] != "established" {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the session didn't open");
    let (_stop, mut stale, _hold) = shared.leaf_bridges.stop_signals(peer);

    clock.sleep(180);
    control_tx.send(PeerControl::Woke).await.unwrap();
    assert!(
        timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "a short sleep cost the session"
    );
    assert!(!stale.has_changed().unwrap());
    clock.sleep(1);
    control_tx.send(PeerControl::Woke).await.unwrap();
    let _again = dialed()
        .await
        .expect("the dead session is still there")
        .unwrap();
    // The leaf bridges beside it hear for how long nothing may come.
    timeout(Duration::from_secs(30), stale.changed())
        .await
        .expect("nobody told the bridges")
        .unwrap();
    assert_eq!(*stale.borrow_and_update(), Duration::from_secs(180));

    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), turns)
        .await
        .unwrap()
        .unwrap();
    std::fs::remove_dir_all(root).ok();
}

/// Only that the signal arrives. That a request or window whose time is over then ends
/// is tested in `presence_tests.rs` and `cpair_runtime_tests.rs`.
#[tokio::test]
async fn a_wake_makes_open_requests_and_pairing_windows_look_at_the_clock() {
    let RelayManagerFixture { root, shared, .. } = dormant_relay_test_manager("wake-looks");
    let (_peers, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let presence = shared.dispatch.presence().expect("the presence service");
    let looks = [
        presence.clock_looks.subscribe(),
        runtime.router.inner.cpair.clock_looks.subscribe(),
    ];
    let (wakes, receiver) = watch::channel(Duration::ZERO);
    let checks = runtime.spawn_wake_checks(receiver);
    wakes.send_replace(Duration::from_secs(3_600));
    for mut look in looks {
        timeout(Duration::from_secs(30), look.changed())
            .await
            .expect("nobody was told to look at the clock")
            .unwrap();
    }
    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), checks)
        .await
        .unwrap()
        .unwrap();
    std::fs::remove_dir_all(root).ok();
}
