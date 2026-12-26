// What becomes of an open session when this computer wakes up. That a wake also
// ends a dialer's pause is tested beside the other events that do.

use super::*;
use fed_core::time::SleepClock;

/// A clock that the test sets, in seconds.
struct SetClock(AtomicU64);

impl SleepClock for SetClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

/// The peer promises to say something every minute, so the computer waits three
/// minutes for it. Only the set clock shows that they have passed, as after a
/// sleep: the timers of the session still have almost all of that time to go.
#[tokio::test]
async fn a_wake_replaces_a_session_only_if_its_peer_was_silent_for_too_long() {
    let clock = Arc::new(SetClock(AtomicU64::new(0)));
    crate::runtime::wake::TEST_CLOCK.set(Some(clock.clone()));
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

    clock.0.store(180, Ordering::SeqCst);
    control_tx.send(PeerControl::Woke).await.unwrap();
    assert!(
        timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "a short sleep cost the session"
    );
    clock.0.store(181, Ordering::SeqCst);
    control_tx.send(PeerControl::Woke).await.unwrap();
    let _again = dialed()
        .await
        .expect("the dead session is still there")
        .unwrap();

    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), turns)
        .await
        .unwrap()
        .unwrap();
    crate::runtime::wake::TEST_CLOCK.set(None);
    std::fs::remove_dir_all(root).ok();
}
