// Liveness of the connection manager's dial waits.
//
// The manager waits in three places where the event that should end the wait
// must not be ignored: the parked loop of `next_connection` (no dialable candidate yet),
// the failed-dial backoff in `sleep_after_failed_dial`, and the session drain in
// `close_active_for_roster`. Each test drives the real `ConnectionManager`
// method and fails if the wait ignores the event that should end it.

use super::*;

#[tokio::test]
async fn ordinary_sweep_skips_the_relay_only_while_signed_out() {
    let (root, mut shared) = catalog_test_shared("offline-relay-sweep", Vec::new());
    let peer = loop {
        let key = DeviceKeypair::generate().unwrap().public();
        if lower_pubkey_initiates(shared.keypair.public(), key) {
            break Arc::new(peer_for_tombstone_test(key));
        }
    };
    let (control, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    Arc::get_mut(&mut shared).unwrap().relay_control = Some(control);
    shared.health.set_rendezvous(RendezvousHealth::NotEnrolled);
    let entry = RosterEntry::local(LocalTrust::Verified, 1);
    shared
        .store
        .roster_commit(peer.public_key, entry.clone())
        .unwrap();
    let admission = PeerAdmission::seed_verified_fixture(PeerAdmission::new_for_peer(
        peer.public_key,
        Arc::clone(&shared.health),
        peer.name.clone(),
        DEFAULT_MAX_BODY_BYTES,
    ));
    admission.publish_roster_entry(entry);
    let (_accepted_tx, accepted_rx) = mpsc::channel(1);
    let (_control_tx, control_rx) = mpsc::channel(1);
    let mut manager = ConnectionManager::new(PeerRuntime {
        shared: Arc::clone(&shared),
        peer,
        origin: PeerOrigin::StaticProfile,
        admission,
        mutating_lane: Arc::new(Mutex::new(())),
        accepted_rx,
        control_rx,
    });
    let candidates = CandidateSet {
        direct: vec![DirectCandidate {
            source: CandidateSource::PersistedDiscovery,
            kind: DirectCandidateKind::Rendezvous(CandidateKind::Relay),
            provenance: None,
            addr: None,
        }],
    };
    tokio::select! {
        biased;
        _ = relay_requests.recv() => panic!("a signed-out ordinary dial asked for a relay grant"),
        outcome = timeout(Duration::from_secs(30), manager.next_connection(&candidates)) => {
            assert!(matches!(outcome.unwrap(), DialAttempt::Backoff));
        }
    }
    // A service that can't be reached right now may be back within the wait
    // for the grant, as after a short loss of the network.
    for signed_in in [RendezvousHealth::Unreachable, RendezvousHealth::Connected] {
        shared.health.set_rendezvous(signed_in);
        tokio::select! {
            biased;
            request = timeout(Duration::from_secs(30), relay_requests.recv()) => assert!(request.unwrap().is_some()),
            _ = manager.next_connection(&candidates) => panic!("{signed_in:?}: the sweep did not ask for a grant"),
        }
    }
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn later_direct_candidate_starts_before_slow_noise_leg_closes() {
    let fixture = dormant_relay_test_manager("staggered-direct-dial");
    let stalled = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let ready = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let candidates =
        [stalled.local_addr().unwrap(), ready.local_addr().unwrap()].map(|addr| DirectCandidate {
            source: CandidateSource::StaticProfile,
            kind: DirectCandidateKind::StaticProfile,
            provenance: None,
            addr: Some(addr.to_string()),
        });
    let local = Arc::clone(&fixture.shared.keypair);
    let local_key = local.public();
    let peer = Arc::new(fixture.peer_key);
    let peer_key = peer.public();
    let store = Arc::clone(&fixture.shared.store);
    let admission = Arc::clone(&fixture.manager.runtime.admission);
    let dial = tokio::spawn(async move {
        ConnectionManager::dial_candidates_with(
            local,
            store,
            peer_key,
            "staggered-direct-peer".into(),
            &candidates,
            (None, CancellationToken::new()),
            admission,
        )
        .await
    });
    let (mut first, _) = timeout(Duration::from_secs(30), stalled.accept())
        .await
        .expect("first candidate was not contacted")
        .unwrap();
    let _ = fed_core::transport::read_handshake_record::<96>(&mut first)
        .await
        .unwrap();
    // Keep the first responder parked before it sends its Noise response. The
    // second responder cannot win until the test answers its handshake below.
    let (mut second, _) = timeout(Duration::from_secs(30), ready.accept())
        .await
        .expect("second candidate was not contacted")
        .unwrap();
    let mut byte = [0];
    let first_was_open = first
        .try_read(&mut byte)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock);
    let _noise = respond(&mut second, peer, &[local_key]).await.unwrap();
    let winner = dial.await.unwrap().expect("second candidate must win");
    assert!(
        matches!(winner.remote_endpoint, RemoteEndpoint::Outbound(addr) if addr == ready.local_addr().unwrap())
    );
    assert_eq!(
        timeout(Duration::from_secs(30), first.read(&mut byte))
            .await
            .expect("losing leg was left open")
            .unwrap(),
        0
    );
    fixture.shared.shutdown.cancel();
    std::fs::remove_dir_all(fixture.root).ok();
    assert!(
        first_was_open,
        "the second candidate was not contacted until the stalled first candidate closed"
    );
}

fn static_candidate(listener: &TcpListener) -> DirectCandidate {
    DirectCandidate {
        source: CandidateSource::StaticProfile,
        kind: DirectCandidateKind::StaticProfile,
        provenance: None,
        addr: Some(listener.local_addr().unwrap().to_string()),
    }
}

fn start_sweep(
    fixture: &RelayManagerFixture,
    candidates: Vec<DirectCandidate>,
    control: Option<crate::rdv_relay::RelayControlHandle>,
) -> tokio::task::JoinHandle<Option<RawConnection>> {
    let local = Arc::clone(&fixture.shared.keypair);
    let store = Arc::clone(&fixture.shared.store);
    let admission = Arc::clone(&fixture.manager.runtime.admission);
    let peer_key = fixture.peer_key.public();
    tokio::spawn(async move {
        ConnectionManager::dial_candidates_with(
            local,
            store,
            peer_key,
            "failing-direct-peer".into(),
            &candidates,
            (control, CancellationToken::new()),
            admission,
        )
        .await
    })
}

/// The relay waits for a direct attempt that is under way, not for one that has
/// already failed.
#[tokio::test]
async fn the_relay_waits_only_while_a_direct_attempt_is_running() {
    let fixture = dormant_relay_test_manager("no-head-start-after-failure");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let relay = DirectCandidate {
        source: CandidateSource::PersistedDiscovery,
        kind: DirectCandidateKind::Rendezvous(CandidateKind::Relay),
        provenance: None,
        addr: None,
    };
    let candidates = vec![static_candidate(&listener), relay];

    // The listener's backlog takes the connection, and nobody answers there.
    let (control, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let running = start_sweep(&fixture, candidates.clone(), Some(control));
    let (stalled, _) = timeout(Duration::from_secs(30), listener.accept())
        .await
        .expect("the direct address was not contacted")
        .unwrap();
    assert!(
        timeout(Duration::from_millis(500), relay_requests.recv())
            .await
            .is_err(),
        "the relay started although a direct attempt was running"
    );
    running.abort();
    assert!(running.await.is_err());
    drop(stalled);

    // Once the only direct attempt has failed, the relay starts before its delay is
    // over. One round of a few is enough, because a busy computer can take longer
    // than the delay for an attempt; if the relay waited, no round could do it.
    let mut started_early = false;
    for _ in 0..5 {
        let (control, mut relay_requests) = crate::rdv_relay::relay_control_channel();
        let started = Instant::now();
        let failing = start_sweep(&fixture, candidates.clone(), Some(control));
        drop(listener.accept().await.unwrap());
        let request = timeout(Duration::from_secs(30), relay_requests.recv())
            .await
            .expect("the relay never started");
        assert!(request.is_some());
        started_early = started.elapsed() < crate::runtime::dial::DIRECT_DIAL_HEAD_START;
        failing.abort();
        let _ = failing.await;
        if started_early {
            break;
        }
    }
    assert!(
        started_early,
        "the relay waited although the direct address had failed"
    );
    fixture.shared.shutdown.cancel();
    std::fs::remove_dir_all(fixture.root).ok();
}

/// The same for the next address: its delay is a head start for an attempt that is
/// under way.
#[tokio::test]
async fn the_next_address_does_not_wait_after_one_that_has_failed() {
    let fixture = dormant_relay_test_manager("no-stagger-after-failure");
    let first = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let second = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let candidates = vec![static_candidate(&first), static_candidate(&second)];
    // As above: a busy computer can take longer than the delay for one attempt.
    let mut started_early = false;
    for _ in 0..20 {
        let started = Instant::now();
        let failing = start_sweep(&fixture, candidates.clone(), None);
        drop(first.accept().await.unwrap());
        let next = timeout(Duration::from_secs(30), second.accept())
            .await
            .expect("the next address was never contacted")
            .unwrap();
        started_early = started.elapsed() < crate::runtime::dial::DIRECT_DIAL_STAGGER;
        drop(next);
        assert!(failing.await.unwrap().is_none());
        if started_early {
            break;
        }
    }
    assert!(
        started_early,
        "the next address waited although the first one had failed"
    );
    fixture.shared.shutdown.cancel();
    std::fs::remove_dir_all(fixture.root).ok();
}

#[tokio::test]
async fn failed_outbound_hello_tries_later_direct_candidate_before_backoff() {
    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        peer_key,
        accepted_tx: _accepted_tx,
        control_tx: _control_tx,
    } = dormant_relay_test_manager("fallback-after-hello");
    shared
        .store
        .roster_commit(
            peer_key.public(),
            RosterEntry::local(LocalTrust::Verified, 1),
        )
        .unwrap();
    let bad = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let good = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addresses = [bad.local_addr().unwrap(), good.local_addr().unwrap()];
    let candidates = CandidateSet {
        direct: addresses
            .into_iter()
            .map(|addr| DirectCandidate {
                source: CandidateSource::StaticProfile,
                kind: DirectCandidateKind::StaticProfile,
                provenance: None,
                addr: Some(addr.to_string()),
            })
            .collect(),
    };
    let peer = Arc::new(peer_key);
    let local = shared.keypair.public();
    let bad_peer = peer.clone();
    let close_at_hello = tokio::spawn(async move {
        let (mut stream, _) = bad.accept().await.unwrap();
        let _noise = respond(&mut stream, bad_peer, &[local]).await.unwrap();
        // Keep listening so a manager that retries this address dials it again.
        drop(stream);
        bad
    });
    let first = timeout(
        Duration::from_secs(30),
        manager.next_connection(&candidates),
    )
    .await
    .expect("first Noise leg stalled")
    .connected()
    .expect("first Noise leg failed");
    assert!(
        matches!(first.remote_endpoint, RemoteEndpoint::Outbound(addr) if addr == addresses[0])
    );
    let _bad = close_at_hello.await.unwrap();
    manager.start_preparation(first);
    let after_hello = timeout(
        Duration::from_secs(30),
        manager.next_connection(&candidates),
    )
    .await
    .expect("failed hello did not release its preparation");
    assert!(
        matches!(after_hello, DialAttempt::Retry),
        "backoff must not begin while another eligible candidate remains"
    );
    let later_noise = tokio::spawn(async move {
        // The stagger timer may have opened a socket before the first leg won
        // Noise. Skip its closed socket if it is still in the listener backlog.
        for _ in 0..2 {
            let (mut stream, _) = good.accept().await.unwrap();
            if respond(&mut stream, peer.clone(), &[local]).await.is_ok() {
                return;
            }
        }
        panic!("later candidate did not complete Noise");
    });
    let later = timeout(
        Duration::from_secs(30),
        manager.next_connection(&candidates),
    )
    .await
    .expect("later Noise leg stalled")
    .connected()
    .expect("later Noise leg failed");
    assert!(
        matches!(later.remote_endpoint, RemoteEndpoint::Outbound(addr) if addr == addresses[1])
    );
    later_noise.await.unwrap();
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

/// Commands that change what may be dialled, or that make a dial worthwhile now.
/// A relay grant is the one command the dial waits handle in place, and the
/// relay preemption tests already cover that it does not end them.
fn candidate_changing_controls() -> [(&'static str, PeerControl); 5] {
    [
        ("CameOnline", PeerControl::CameOnline),
        ("Woke", PeerControl::Woke),
        ("CandidatesRefreshed", PeerControl::CandidatesRefreshed),
        ("LiveCandidates", PeerControl::LiveCandidates(Vec::new())),
        ("TombstoneCleared", PeerControl::TombstoneCleared),
    ]
}

/// A peer with no dialable candidate parks in `next_connection`. When a
/// candidate update arrives, the loop must return to `run`, which re-reads the
/// candidates; otherwise a LAN or public address delivered later is never
/// dialled unless the other side happens to dial in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parked_dial_loop_returns_to_run_on_candidate_controls() {
    for (label, command) in candidate_changing_controls() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            accepted_tx: _accepted_tx,
            control_tx,
            ..
        } = dormant_relay_test_manager("parked-dial-wake");
        let mut dial =
            tokio::spawn(async move { manager.next_connection(&CandidateSet::default()).await });
        assert!(
            timeout(Duration::from_millis(100), &mut dial)
                .await
                .is_err(),
            "{label}: an empty candidate set must park the dial loop"
        );

        control_tx.send(command).await.unwrap();
        let woke = timeout(Duration::from_secs(30), &mut dial).await;
        if woke.is_err() {
            dial.abort();
        }
        let attempt = woke
            .unwrap_or_else(|_| panic!("{label} did not wake the parked dial loop"))
            .unwrap();
        assert!(
            matches!(attempt, DialAttempt::Retry),
            "{label} must return Retry so run re-reads the candidates"
        );

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
}

/// Candidate updates reset `backoff`, but the wait already in progress used the
/// old value. It must end at once so the fresh candidates are dialled now, not
/// after as much as 72 seconds with jitter; a live offer can expire in that
/// time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_dial_backoff_ends_on_candidate_controls() {
    for (label, command) in candidate_changing_controls() {
        let RelayManagerFixture {
            root,
            shared,
            mut manager,
            accepted_tx: _accepted_tx,
            control_tx,
            ..
        } = dormant_relay_test_manager("failed-dial-backoff-wake");
        // With jitter this waits 24 to 36 seconds.
        manager.backoff = Duration::from_secs(30);
        let mut wait = tokio::spawn(async move {
            let raw = manager.sleep_after_failed_dial().await.connected();
            (manager, raw.is_none())
        });
        assert!(
            timeout(Duration::from_millis(100), &mut wait)
                .await
                .is_err(),
            "{label}: the backoff wait must still be running"
        );

        control_tx.send(command).await.unwrap();
        let ended = timeout(Duration::from_secs(30), &mut wait).await;
        if ended.is_err() {
            wait.abort();
        }
        let (manager, no_connection) = ended
            .unwrap_or_else(|_| panic!("{label} did not end the failed-dial backoff"))
            .unwrap();
        assert!(
            no_connection,
            "{label}: no connection was offered during the wait"
        );
        assert_eq!(
            manager.backoff, DIAL_BACKOFF_INITIAL,
            "{label} must leave the reset backoff for the next dial"
        );

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
}

/// A roster or membership close waits for the session to drain for up to the
/// peer's `ledger_dispatch_max_ms` plus a one-second settle budget (ten minutes
/// and one second by default) and processes no peer-control message meanwhile.
/// Shutdown must end that wait so the run loop can close the session for
/// shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_interrupts_roster_drain_wait() {
    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        accepted_tx: _accepted_tx,
        control_tx: _control_tx,
        ..
    } = dormant_relay_test_manager("roster-drain-shutdown");
    assert!(
        manager.peer().ledger_dispatch_max_ms >= 60_000,
        "the drain budget must outlast this test's timeouts"
    );
    // An admitted serving dispatch that has not settled keeps the drain open.
    manager
        .link
        .admission
        .state
        .lock()
        .unwrap()
        .inbound_dispatches = 1;
    let admission = Arc::clone(&manager.link.admission);
    let mut close = tokio::spawn(async move {
        let mut active = None;
        let mut dormant = None;
        manager
            .close_active_for_roster(&mut active, &mut dormant)
            .await;
    });
    timeout(
        Duration::from_secs(30),
        admission.drain_wait_entered.notified(),
    )
    .await
    .expect("the roster close did not begin its drain wait");
    assert!(
        timeout(Duration::from_millis(100), &mut close)
            .await
            .is_err(),
        "an unsettled dispatch must keep the roster drain waiting"
    );

    shared.shutdown.cancel();
    let ended = timeout(Duration::from_secs(30), &mut close).await;
    if ended.is_err() {
        close.abort();
    }
    ended
        .expect("shutdown did not interrupt the roster drain wait")
        .unwrap();
    assert!(
        !admission.drain_quiescent(),
        "shutdown must not settle or cancel the admitted dispatch"
    );

    std::fs::remove_dir_all(root).ok();
}

/// An inbound hello can still be running when an outbound dial fails fast.
/// When it finishes during the failed-dial backoff, the session must be
/// handed to `run` at once: the peer already treats it as established, and
/// the backoff (up to 72 seconds) can last longer than the peer waits before
/// it drops a silent session as stale.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_dial_backoff_ends_when_an_inbound_hello_finishes() {
    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        peer_key,
        accepted_tx: _accepted_tx,
        control_tx: _control_tx,
    } = dormant_relay_test_manager("failed-dial-backoff-hello");
    shared
        .store
        .roster_commit(
            peer_key.public(),
            RosterEntry::local(LocalTrust::Verified, 1),
        )
        .unwrap();
    let (inbound, peer_task) = relay_target_raw_connection(&manager, peer_key).await;
    manager.start_preparation(inbound);
    // With jitter this waits 48 to 72 seconds, past the hang guard below.
    manager.backoff = DIAL_BACKOFF_CAP;
    let woke = timeout(Duration::from_secs(30), manager.sleep_after_failed_dial())
        .await
        .expect("a finished inbound hello waited out the failed-dial backoff");
    assert!(
        matches!(woke, DialAttempt::Prepared(_)),
        "the finished hello must be handed back for activation"
    );
    drop(woke);
    peer_task.abort();
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

/// An outbound leg that completes Noise but fails its hello is a failed dial.
/// While it runs, the dial plan is empty, so the manager parks in
/// `next_connection`; when the hello fails, it must back off instead of
/// redialling at once, or a peer that refuses every hello is redialled in a
/// tight loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_outbound_hello_backs_off_before_the_next_dial() {
    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        peer_key,
        accepted_tx: _accepted_tx,
        control_tx: _control_tx,
    } = dormant_relay_test_manager("failed-outbound-hello");
    shared
        .store
        .roster_commit(
            peer_key.public(),
            RosterEntry::local(LocalTrust::Verified, 1),
        )
        .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer_public = peer_key.public();
    let local_key = Arc::clone(&manager.runtime.shared.keypair);
    let local_public = local_key.public();
    // The peer completes Noise and then closes without answering the hello.
    let peer_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _noise = respond(&mut stream, Arc::new(peer_key), &[local_public])
            .await
            .unwrap();
    });
    let mut stream = TcpStream::connect(address).await.unwrap();
    let noise = initiate(&mut stream, local_key, peer_public).await.unwrap();
    peer_task.await.unwrap();
    manager.start_preparation(RawConnection {
        hub_attempt: TEST_HUB_ATTEMPT,
        stream: Box::new(stream),
        noise,
        local_attempt_id: None,
        source: CandidateSource::StaticProfile,
        carrier: CarrierKind::Tcp,
        remote_endpoint: RemoteEndpoint::Unknown,
    });
    let attempt = timeout(
        Duration::from_secs(30),
        manager.next_connection(&CandidateSet::default()),
    )
    .await
    .expect("the failed outbound hello did not end the dial wait");
    assert!(
        matches!(attempt, DialAttempt::Backoff),
        "a failed outbound hello must be paced by the dial backoff"
    );
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

fn hello_logging_fixture(label: &str) -> RelayManagerFixture {
    let mut fixture = dormant_relay_test_manager(label);
    let peer_public = fixture.peer_key.public();
    let peer_name = format!("crossing-hello-{}", peer_public.fingerprint());
    fixture.manager.runtime.peer = Arc::new(Peer {
        name: peer_name,
        ..(*fixture.manager.runtime.peer).clone()
    });
    fixture
        .shared
        .store
        .roster_commit(peer_public, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    fixture
}

async fn hello_logging_raw_connection(
    shared: &Shared,
    remote_key: &Arc<DeviceKeypair>,
) -> (RawConnection, tokio::io::DuplexStream, NoiseSession) {
    let peer_public = remote_key.public();
    let pinned = [shared.keypair.public()];
    let hub_attempt = shared.store.hub_hello_attempt(peer_public).unwrap();
    let (mut local, mut remote) = tokio::io::duplex(64 * 1024);
    let (local_noise, remote_noise) = timeout(Duration::from_secs(30), async {
        tokio::join!(
            initiate(&mut local, shared.keypair.clone(), peer_public),
            respond(&mut remote, remote_key.clone(), &pinned),
        )
    })
    .await
    .expect("Noise must finish before testing hello");
    let raw = RawConnection {
        hub_attempt,
        stream: Box::new(local),
        noise: local_noise.unwrap(),
        local_attempt_id: None,
        source: CandidateSource::StaticProfile,
        carrier: CarrierKind::Tcp,
        remote_endpoint: RemoteEndpoint::Unknown,
    };
    (raw, remote, remote_noise.unwrap())
}

#[tokio::test]
async fn hello_announces_presence_features_for_phone_and_app() {
    use fed_core::session::{
        FEATURE_PRESENCE_MARKS_V1, FEATURE_PRESENCE_RESULT_V1, FEATURE_PRESENCE_REVIEW_V1,
        FEATURE_PRESENCE_WORDS_V1,
    };

    let fixture = hello_logging_fixture("presence-review-hello");
    let remote_key = Arc::new(fixture.peer_key);
    let remote_hello = params("review-device", INC_B, &[FEATURE_MGMT_V1], 1_000);

    for (class, offers_presence_watch) in [
        (Some(DeviceClass::Phone), true),
        (Some(DeviceClass::App), true),
        (Some(DeviceClass::Computer), false),
        (Some(DeviceClass::Sim), false),
        (None, false),
    ] {
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = class;
        assert!(fixture
            .manager
            .runtime
            .admission
            .publish_roster_entry(entry));

        let (raw, mut remote, mut noise) =
            hello_logging_raw_connection(&fixture.shared, &remote_key).await;
        let (prepared, hello) = timeout(Duration::from_secs(30), async {
            tokio::join!(
                fixture.manager.prepare_session(raw),
                exchange_hello(&mut remote, &mut noise, &remote_hello),
            )
        })
        .await
        .expect("the hello exchange must finish");
        assert!(prepared.is_some(), "ordinary session for {class:?}");
        let offered = hello.unwrap().peer_offered_features;
        assert!(!offered
            .iter()
            .any(|feature| feature == "permission-recovery-v1"));
        for (wanted, enabled) in [
            (
                FEATURE_PRESENCE_REVIEW_V1,
                crate::presence::REVIEWS_ADVERTISED,
            ),
            (
                FEATURE_PRESENCE_MARKS_V1,
                crate::presence::REVIEWS_ADVERTISED,
            ),
            (
                FEATURE_PRESENCE_WORDS_V1,
                crate::presence::PRESENCE_WORDS_SERVED,
            ),
            (
                FEATURE_PRESENCE_RESULT_V1,
                crate::presence::PRESENCE_RESULTS_SERVED,
            ),
        ] {
            assert_eq!(
                offered.iter().any(|feature| feature == wanted),
                enabled && offers_presence_watch,
                "{wanted} announcement for {class:?}",
            );
        }
    }

    fixture.shared.shutdown.cancel();
    std::fs::remove_dir_all(fixture.root).ok();
}

async fn failed_hello_log(
    manager: &ConnectionManager,
    raw: RawConnection,
) -> crate::rdv_control::test_log::TestLogRecord {
    let mark = crate::rdv_control::install_test_logger();
    assert!(
        timeout(Duration::from_secs(30), manager.prepare_session(raw))
            .await
            .expect("hello must return after a failure")
            .is_none()
    );
    let records: Vec<_> = crate::rdv_control::test_records_since(mark)
        .into_iter()
        .filter(|record| record.message.contains(&manager.peer().name))
        .collect();
    let [record]: [_; 1] = records.try_into().expect("one hello failure log");
    assert_eq!(record.target, "runtime");
    record
}

#[tokio::test]
async fn hello_failure_logging_distinguishes_crossing_connections() {
    let RelayManagerFixture {
        root,
        shared,
        manager,
        peer_key,
        accepted_tx: _accepted_tx,
        control_tx: _control_tx,
    } = hello_logging_fixture("crossing-hello-log");
    let peer_name = &manager.peer().name;
    let remote_key = Arc::new(peer_key);
    let raw_connection = || hello_logging_raw_connection(&shared, &remote_key);
    let failed_hello_log = |raw| failed_hello_log(&manager, raw);

    let (raw, remote, _) = raw_connection().await;
    drop(remote);
    let lone = failed_hello_log(raw).await;
    assert_eq!(lone.level, tracing::Level::WARN);
    assert!(lone.message.starts_with("hello with a peer failed "));
    assert!(lone.message.contains("transport during hello:"));

    let (raw, mut incumbent_remote, mut incumbent_noise) = raw_connection().await;
    let remote_hello = params("hello-incumbent", INC_B, &[], 1_000);
    let (prepared, remote_hello_result) = timeout(Duration::from_secs(30), async {
        tokio::join!(
            manager.prepare_session(raw),
            exchange_hello(&mut incumbent_remote, &mut incumbent_noise, &remote_hello),
        )
    })
    .await
    .expect("the incumbent hello did not finish");
    remote_hello_result.unwrap();
    let prepared = prepared.expect("the incumbent hello must succeed");
    // Activation binds the driver's handle before publishing it on the peer link.
    let (incumbent_driver, handle, _events) = SessionDriver::new(
        prepared.stream,
        prepared.noise,
        prepared.negotiated.clone(),
        prepared.ours,
    );
    manager
        .runtime
        .admission
        .bind_session(handle, &prepared.negotiated, false)
        .expect("bind the incumbent for the same peer");
    drop(prepared.settled_hello_log);

    let (raw, remote, _) = raw_connection().await;
    drop(remote);
    let crossing = failed_hello_log(raw).await;
    assert_eq!(crossing.level, tracing::Level::INFO, "{}", crossing.message);
    assert_eq!(
        crossing.message,
        format!(
            "crossing connection with a peer closed during hello; another connection is in use peer_id={} name={peer_name}",
            manager.peer().public_key.fingerprint()
        )
    );

    let (raw, mut remote, mut noise) = raw_connection().await;
    let not_hello = encode_frame(br#"{"type":"bye","code":"test_done"}"#, &[]).unwrap();
    timeout(
        Duration::from_secs(30),
        noise.send_all(&mut remote, &not_hello),
    )
    .await
    .expect("the peer's non-hello frame must be sent")
    .unwrap();
    let protocol = failed_hello_log(raw).await;
    assert_eq!(protocol.level, tracing::Level::WARN);
    assert!(protocol.message.starts_with("hello with a peer failed "));
    assert!(protocol.message.contains("hello protocol violation:"));

    drop(incumbent_driver);
    let (raw, remote, _) = raw_connection().await;
    drop(remote);
    let closed = failed_hello_log(raw).await;
    assert_eq!(closed.level, tracing::Level::WARN);
    assert!(closed.message.starts_with("hello with a peer failed "));
    assert!(closed.message.contains("transport during hello:"));

    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn hello_failure_logging_recognizes_a_settled_uninstalled_connection() {
    let RelayManagerFixture {
        root,
        shared,
        manager,
        peer_key,
        accepted_tx: _accepted_tx,
        control_tx: _control_tx,
    } = hello_logging_fixture("settled-uninstalled-hello-log");
    let peer_name = &manager.peer().name;
    let (winner, remote_task) = timeout(
        Duration::from_secs(30),
        relay_target_raw_connection(&manager, peer_key.clone()),
    )
    .await
    .expect("Noise must finish on the winning connection");
    let mark = crate::rdv_control::install_test_logger();
    let winner = timeout(Duration::from_secs(30), manager.prepare_session(winner))
        .await
        .expect("the winner's preparation must return")
        .expect("the winner's hello must settle");
    assert!(crate::rdv_control::test_records_since(mark)
        .into_iter()
        .any(|record| {
            record.target == "runtime"
                && record.level == tracing::Level::INFO
                && record.message.starts_with("the hello with a peer settled ")
                && record.message.contains(peer_name.as_str())
        }));
    assert!(manager
        .runtime
        .admission
        .state
        .lock()
        .unwrap()
        .session
        .is_none());

    let remote_key = Arc::new(peer_key);
    let (loser, loser_remote, _) = hello_logging_raw_connection(&shared, &remote_key).await;
    drop(loser_remote);
    let crossing = failed_hello_log(&manager, loser).await;
    assert_eq!(crossing.level, tracing::Level::INFO, "{}", crossing.message);
    assert_eq!(
        crossing.message,
        format!(
            "crossing connection with a peer closed during hello; another connection is in use peer_id={} name={peer_name}",
            manager.peer().public_key.fingerprint()
        )
    );

    drop(winner);
    let (raw, remote, _) = hello_logging_raw_connection(&shared, &remote_key).await;
    drop(remote);
    let lone = failed_hello_log(&manager, raw).await;
    assert_eq!(lone.level, tracing::Level::WARN);
    assert!(lone.message.starts_with("hello with a peer failed "));
    assert!(lone.message.contains("transport during hello:"));

    remote_task.abort();
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

/// A dormant peer keeps its dial when it comes online or this computer wakes up.
/// If that dial fails, the next one starts at once, and so it does when the peer
/// comes online in the pause between two dials.
#[tokio::test(start_paused = true)]
async fn dormant_peer_that_comes_online_is_dialed_again_at_once() {
    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        accepted_tx: _accepted_tx,
        control_tx,
        ..
    } = dormant_relay_test_manager("dormant-came-online");
    // The faked dial never touches this address.
    manager.runtime.peer = Arc::new(Peer {
        address: Some("127.0.0.1:1".to_string()),
        ..(*manager.runtime.peer).clone()
    });
    let (attempts_tx, mut attempts) = mpsc::unbounded_channel();
    manager.set_dormant_dial_attempts(attempts_tx);
    let mut dormant = dormant_relay_state(&manager, Instant::now() + Duration::from_secs(600));
    let turns = tokio::spawn(async move {
        while let DormantTransition::Remain(next) = manager.run_dormant_turn(dormant).await {
            dormant = next;
        }
    });

    let mut dial = attempts.recv().await.unwrap();
    let mut start = tokio::time::Instant::now();
    for command in [PeerControl::CameOnline, PeerControl::Woke] {
        for _ in 0..4 {
            dial.send(None).ok().unwrap();
            dial = attempts.recv().await.unwrap();
        }
        control_tx.send(command).await.unwrap();
        sleep(Duration::from_millis(100)).await;
        assert!(!dial.is_closed(), "the running dial was dropped");
        start = tokio::time::Instant::now();
        dial.send(None).ok().unwrap();
        dial = attempts.recv().await.unwrap();
        assert!(start.elapsed() < Duration::from_millis(100));
    }

    for _ in 0..4 {
        start = tokio::time::Instant::now();
        dial.send(None).ok().unwrap();
        dial = attempts.recv().await.unwrap();
    }
    assert!(
        start.elapsed() > Duration::from_secs(6),
        "the pause has grown"
    );
    dial.send(None).ok().unwrap();
    sleep(Duration::from_secs(1)).await;
    start = tokio::time::Instant::now();
    control_tx.send(PeerControl::CameOnline).await.unwrap();
    let _dial = attempts.recv().await.unwrap();
    assert!(start.elapsed() < Duration::from_millis(100));

    shared.shutdown.cancel();
    turns.await.unwrap();
    std::fs::remove_dir_all(root).ok();
}

/// The pause after a session that came to nothing also holds while the link is
/// kept for a reconnect, and a waiting call doesn't end it.
#[tokio::test(start_paused = true)]
async fn a_dormant_peer_is_not_dialed_at_once_after_a_failed_activation() {
    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        accepted_tx: _accepted_tx,
        control_tx: _control_tx,
        ..
    } = dormant_relay_test_manager("dormant-activation-pause");
    // The faked dial never touches this address.
    manager.runtime.peer = Arc::new(Peer {
        address: Some("127.0.0.1:1".to_string()),
        ..(*manager.runtime.peer).clone()
    });
    let (attempts_tx, mut attempts) = mpsc::unbounded_channel();
    manager.set_dormant_dial_attempts(attempts_tx);
    let mut dormant = dormant_relay_state(&manager, Instant::now() + Duration::from_secs(600));
    let demand = Arc::clone(&dormant.demand_gate);
    manager.pause_before_next_dial();
    let started = tokio::time::Instant::now();
    let turns = tokio::spawn(async move {
        while let DormantTransition::Remain(next) = manager.run_dormant_turn(dormant).await {
            dormant = next;
        }
    });
    demand.demand.notify_one();
    let _dial = attempts.recv().await.unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(800),
        "dialed again after {:?}",
        started.elapsed()
    );
    shared.shutdown.cancel();
    turns.await.unwrap();
    std::fs::remove_dir_all(root).ok();
}

/// A connection that is lost before its session opens is a failed dial like any
/// other: the next dial waits, and a waiting call ends that. Both pauses are longer
/// here than the test waits, so only the call can end them in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_call_ends_the_pause_after_a_connection_lost_in_activation() {
    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        peer_key,
        accepted_tx: _accepted_tx,
        control_tx: _control_tx,
    } = dormant_relay_test_manager("connection-lost-in-activation");
    shared
        .store
        .roster_commit(
            peer_key.public(),
            RosterEntry::local(LocalTrust::Verified, 1),
        )
        .unwrap();
    let (raw, peer_task) = relay_target_raw_connection(&manager, peer_key).await;
    let prepared = timeout(Duration::from_secs(30), manager.prepare_session(raw))
        .await
        .unwrap()
        .expect("the hello must succeed");
    let (driver, handle, _events) = SessionDriver::new(
        prepared.stream,
        prepared.noise,
        prepared.negotiated,
        prepared.ours,
    );
    drop(driver);
    let lost = tokio::spawn(async {
        CloseReason::Transport {
            what: "the network is gone".into(),
        }
    });
    manager
        .finish_failed_activation(lost, &handle, RECOVERY_INCOMPLETE_BYE, "test")
        .await;

    // The faked dial never touches this address.
    manager.runtime.peer = Arc::new(Peer {
        address: Some("127.0.0.1:1".to_string()),
        ..(*manager.runtime.peer).clone()
    });
    manager.backoff = DIAL_BACKOFF_CAP;
    *manager.refused_backoff.lock().unwrap() = DIAL_BACKOFF_CAP;
    let (attempts_tx, mut attempts) = mpsc::unbounded_channel();
    manager.set_dormant_dial_attempts(attempts_tx);
    let mut dormant = dormant_relay_state(&manager, Instant::now() + Duration::from_secs(600));
    let demand = Arc::clone(&dormant.demand_gate);
    let turns = tokio::spawn(async move {
        while let DormantTransition::Remain(next) = manager.run_dormant_turn(dormant).await {
            dormant = next;
        }
    });
    assert!(
        timeout(Duration::from_millis(200), attempts.recv())
            .await
            .is_err(),
        "dialled again without a pause"
    );
    demand.demand.notify_one();
    let _dial = timeout(Duration::from_secs(30), attempts.recv())
        .await
        .expect("the waiting call didn't end the pause")
        .unwrap();
    peer_task.abort();
    shared.shutdown.cancel();
    turns.await.unwrap();
    std::fs::remove_dir_all(root).ok();
}

/// The pause after a refused session grows only until a session has worked, however
/// that one ends: here because a second connection takes its place.
#[tokio::test]
async fn a_session_that_worked_shortens_the_pause_after_the_next_refusal() {
    let RelayManagerFixture {
        root,
        shared,
        manager,
        accepted_tx: _accepted_tx,
        control_tx: _control_tx,
        ..
    } = dormant_relay_test_manager("refusal-pause-reset");
    let pause = || *manager.refused_backoff.lock().unwrap();
    *manager.refused_backoff.lock().unwrap() = DIAL_BACKOFF_CAP;
    let refused = CloseReason::PeerBye {
        code: MACHINE_UNPROVEN_BYE.into(),
    };
    manager
        .after_session_close(&refused, CarrierKind::Tcp)
        .await;
    assert_eq!(pause(), DIAL_BACKOFF_CAP, "a refused session didn't work");
    let replaced = CloseReason::LocalBye {
        code: DUPLICATE_SESSION_BYE.into(),
    };
    manager
        .after_session_close(&replaced, CarrierKind::Tcp)
        .await;
    assert_eq!(pause(), DIAL_BACKOFF_INITIAL);
    shared.shutdown.cancel();
    drop((manager, shared));
    std::fs::remove_dir_all(root).ok();
}

/// A computer that never learns its own machine id gets the same goodbye on
/// every session. The session was open on this side each time, so the manager
/// must still pause, and longer each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_refuses_every_session_for_the_machine_id_is_dialled_with_growing_pauses() {
    dials_with_growing_pauses("machine-unproven-pause", Some(MACHINE_UNPROVEN_BYE)).await;
}

/// The same when the peer can't settle its open changes on any session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_whose_recovery_never_completes_is_dialled_with_growing_pauses() {
    dials_with_growing_pauses("peer-recovery-pause", Some(RECOVERY_INCOMPLETE_BYE)).await;
}

/// And when this side can't: every hello succeeds, and no session opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_never_opens_here_is_dialled_with_growing_pauses() {
    dials_with_growing_pauses("own-recovery-pause", None).await;
}

/// Dial a peer whose sessions all come to nothing after the hello: it ends them
/// with `goodbye`, or, without one, this side has an open change that it can't
/// settle with a peer that keeps no record of changes.
async fn dials_with_growing_pauses(label: &str, goodbye: Option<&str>) {
    let RelayManagerFixture {
        root,
        shared,
        mut manager,
        peer_key,
        accepted_tx: _accepted_tx,
        control_tx: _control_tx,
    } = dormant_relay_test_manager(label);
    shared
        .store
        .roster_commit(
            peer_key.public(),
            RosterEntry::local(LocalTrust::Verified, 1),
        )
        .unwrap();
    if goodbye.is_none() {
        shared
            .store
            .send_log_intent(
                &peer_key.public().fingerprint(),
                "peer-incarnation",
                "peer-ledger-epoch",
                &EffectRef {
                    incarnation: shared.store.effect_incarnation().to_string(),
                    seq: 1,
                },
                "remote",
                "mutate",
            )
            .unwrap();
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let mut peer = (*manager.runtime.peer).clone();
    peer.address = Some(listener.local_addr().unwrap().to_string());
    manager.runtime.peer = Arc::new(peer);
    let local = shared.keypair.public();
    let turns = tokio::spawn(manager.run());

    let peer_key = Arc::new(peer_key);
    let mut dialled = Vec::new();
    for _ in 0..3 {
        let (mut stream, _) = timeout(Duration::from_secs(30), listener.accept())
            .await
            .expect("the peer wasn't dialled again")
            .unwrap();
        dialled.push(Instant::now());
        let mut noise = respond(&mut stream, peer_key.clone(), &[local])
            .await
            .unwrap();
        let ours = HelloParams {
            max_subscriptions: 16,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_in_flight: 16,
            keepalive_interval_ms: 60_000,
            incarnation: uuid::Uuid::new_v4().to_string(),
            ledger_epoch: uuid::Uuid::new_v4().to_string(),
            device_name: "peer".into(),
            features: Vec::new(),
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        };
        fed_core::session::exchange_hello(&mut stream, &mut noise, &ours)
            .await
            .unwrap();
        if let Some(goodbye) = goodbye {
            fed_core::session::send_bye_bounded(&mut stream, &mut noise, goodbye, "")
                .await
                .unwrap();
        }
        // The other side closes once it has read the goodbye.
        let mut rest = Vec::new();
        let _ = timeout(Duration::from_secs(30), stream.read_to_end(&mut rest)).await;
    }
    // One and two seconds, each up to a fifth shorter.
    for (pause, at_least) in dialled.windows(2).zip([800, 1_600]) {
        let pause = pause[1] - pause[0];
        assert!(pause >= Duration::from_millis(at_least), "{pause:?}");
    }
    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), turns)
        .await
        .unwrap()
        .unwrap();
    std::fs::remove_dir_all(root).ok();
}
