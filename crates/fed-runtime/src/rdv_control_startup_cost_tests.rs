// Included into `rdv_control::tests` as the `startup_cost` submodule.
//
// Work the control client repeats on a timer or per frame, and work that sits
// between process start and the first published candidate set: where it runs,
// how often, and what it waits for.
use super::*;

fn write_session_token(shared: &Shared, token: &str) {
    let mut credential = shared.secrets().unwrap().credential().unwrap();
    credential.device_token = token.to_string();
    shared
        .secrets()
        .unwrap()
        .replace_for_test(credential)
        .unwrap();
}

/// Credential loads for `path` recorded after the first `skip` entries.
fn credential_loads_since(path: &std::path::Path, skip: usize) -> Vec<std::thread::ThreadId> {
    credential_load_threads(path)
        .into_iter()
        .skip(skip)
        .collect()
}

// The test runs on a current-thread runtime, so the test thread is the one
// async worker. A load recorded on it would have stalled every other task.
#[tokio::test]
async fn session_start_loads_the_credential_off_the_async_worker() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (root, shared, runtime) =
        test_runtime_with_control("credential-load-thread", listener.local_addr().unwrap());
    let key = AccountSigningKeyPair::from_seed("account-test", [31; 32]);
    let config = control_test_config(&root, &shared, &key, listener.local_addr().unwrap());
    // A token that fails to decode ends the session right after the load,
    // before any network traffic.
    write_session_token(&shared, "not-a-token");
    let before = credential_load_threads(&root.join("device-token.json")).len();
    let (_relay, mut relay_requests) = crate::rdv_relay::relay_control_channel();
    let (_sender, mut updates) = watch::channel(CandidateSet::empty());

    let result = run_control_session(
        Arc::clone(&shared),
        Arc::clone(&runtime),
        &config,
        &mut relay_requests,
        &mut updates,
    )
    .await;

    assert!(result.is_err(), "an undecodable token must end the session");
    let loads = credential_loads_since(&root.join("device-token.json"), before);
    assert_eq!(loads.len(), 1, "session start loads the credential once");
    let async_worker = std::thread::current().id();
    let on_worker = loads
        .iter()
        .filter(|thread| **thread == async_worker)
        .count();
    assert_eq!(
        on_worker, 0,
        "session start loaded the credential on the async worker {on_worker} time(s)"
    );
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn expired_credential_wait_uses_memory_and_observes_shutdown() {
    use crate::rdv_renew::tests::Harness;
    let harness = Harness::new(-1);
    // Recovery observes the daemon-owned token even when its backend is gone.
    // A retryable refusal must still leave shutdown responsive.
    for _ in 0..4 {
        harness.http.push(Ok(crate::rdv_renew::tests::reply(
            503,
            serde_json::json!({"code": "account_check_unavailable"}),
        )));
    }
    std::fs::remove_file(&harness.path).unwrap();
    assert_eq!(
        harness.secrets.token().unwrap(),
        harness.original.device_token
    );
    let before = credential_load_threads(&harness.path).len();
    // Cancelled up front: a cached-token check cannot block shutdown on disk.
    let shutdown = tokio_util::sync::CancellationToken::new();
    shutdown.cancel();

    let resumed =
        resume_after_credential_expired(&harness.renewal, &harness.secrets, &shutdown).await;

    assert!(!resumed, "shutdown ends the wait without resuming");
    let loads = credential_loads_since(&harness.path, before);
    let async_worker = std::thread::current().id();
    let on_worker = loads
        .iter()
        .filter(|thread| **thread == async_worker)
        .count();
    assert_eq!(
        on_worker, 0,
        "the credential wait loaded the credential on the async worker {on_worker} time(s)"
    );
}

#[tokio::test]
async fn qr_binding_is_hashed_once_per_control_session() {
    let (root, shared, runtime) = test_runtime("qr-binding-once");
    let account_key = AccountSigningKeyPair::from_seed("qr-binding-once", [32; 32]);
    let stranger = DeviceKeypair::generate().unwrap().public();
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    let before = QR_BINDING_COMPUTATIONS.with(std::cell::Cell::get);

    // Offers from an unknown peer are dropped after authentication, so each
    // frame exercises only the per-frame work.
    for _ in 0..3 {
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(connect_offer(stranger, Vec::new())).unwrap(),
        )
        .await
        .unwrap();
    }

    let computed = QR_BINDING_COMPUTATIONS.with(std::cell::Cell::get) - before;
    assert_eq!(
        computed, 1,
        "three signed frames in one session hashed the QR binding {computed} time(s)"
    );
    assert!(state.qr_binding.is_some());
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

fn pending_offer_candidates() -> Vec<Candidate> {
    vec![registry_candidate(
        CandidateKind::Public,
        Some("203.0.113.9:7841"),
        3,
    )]
}

/// A peer (verified, or pending with an open pairing window) whose control
/// channel is full, with one offer's candidates waiting in `state` for a free
/// slot.
async fn session_with_full_peer_channel(
    tag: &str,
    verified: bool,
) -> (
    PathBuf,
    Arc<Shared>,
    Arc<RendezvousRuntime>,
    Vec<crate::runtime::PeerRuntime>,
    PublicKey,
    SessionState,
    RecordingSink,
) {
    let peer = DeviceKeypair::generate().unwrap().public();
    let (root, shared, old_runtime) = test_runtime_with_peer(tag, Some((peer, verified)));
    drop(old_runtime);
    if !verified {
        // The roster row must exist in the store, as the CLI leaves it while a
        // pairing is pending; otherwise every authority re-read would withdraw
        // the peer instead of consulting its pairing window.
        shared
            .store
            .roster_commit(
                peer,
                RosterEntry::local(crate::roster::LocalTrust::Pending, 0),
            )
            .unwrap();
        rdv_cli_upsert_pairing_window(
            &root.join("store.db"),
            peer,
            unix_now_ms().saturating_add(60_000),
        )
        .unwrap();
    }
    let (peers, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    // Fill the channel without ever awaiting a full one: other control
    // messages may already hold slots.
    for _ in 0..64 {
        if !runtime.live_candidates_send_ready(peer) {
            break;
        }
        runtime.apply_live_candidates(peer, vec![]).await;
    }
    assert!(
        !runtime.live_candidates_send_ready(peer),
        "the peer's control channel must be full"
    );
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_payload(
        &runtime,
        &shared,
        &mut state,
        &mut sink,
        connect_offer(peer, pending_offer_candidates()),
    )
    .await;
    assert!(
        state.pending_candidates.contains_key(&peer),
        "a full channel must leave the offer's candidates pending"
    );
    assert!(sink.sent.is_empty());
    (root, shared, runtime, peers, peer, state, sink)
}

#[tokio::test]
async fn retry_tick_reads_no_authority_while_the_peer_channel_stays_full() {
    let (root, shared, runtime, mut peers, peer, mut state, mut sink) =
        session_with_full_peer_channel("pending-full-no-reads", true).await;
    let reads_before = shared.store.roster_read_counts();

    for _ in 0..3 {
        retry_pending_candidates(&mut sink, &shared, &runtime, &mut state)
            .await
            .unwrap();
    }

    let reads_after = shared.store.roster_read_counts();
    let point_reads = reads_after.1 - reads_before.1;
    assert_eq!(
        point_reads, 0,
        "three ticks against a full channel made {point_reads} roster read(s)"
    );
    assert_eq!(reads_after.0, reads_before.0, "no full-roster scan either");
    assert!(state.pending_candidates.contains_key(&peer));
    assert!(sink.sent.is_empty());
    assert!(
        peers[0]
            .drain_live_candidates_for_test()
            .iter()
            .all(Vec::is_empty),
        "only the filler sets were delivered"
    );
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn retry_tick_rechecks_authority_and_delivers_once_the_channel_frees() {
    let (root, shared, runtime, mut peers, peer, mut state, mut sink) =
        session_with_full_peer_channel("pending-freed-delivers", true).await;
    assert!(!peers[0].drain_live_candidates_for_test().is_empty());
    let reads_before = shared.store.roster_read_counts();

    retry_pending_candidates(&mut sink, &shared, &runtime, &mut state)
        .await
        .unwrap();

    assert_eq!(
        shared.store.roster_read_counts().1 - reads_before.1,
        1,
        "a deliverable handoff re-reads the sender's roster row first"
    );
    assert_eq!(
        peers[0].drain_live_candidates_for_test(),
        vec![pending_offer_candidates()]
    );
    assert!(!state.pending_candidates.contains_key(&peer));
    assert!(matches!(
        parse_client_message(&message_bytes(sink.sent.pop().unwrap()).unwrap()).unwrap(),
        ClientMessage::ConnectAccept(_)
    ));
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn authenticated_session_retries_pending_candidates_without_a_new_update() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let barrier_peer = DeviceKeypair::generate().unwrap().public();
    let key = AccountSigningKeyPair::from_seed("account-test", [33; 32]);
    let (root, shared, old_runtime) =
        test_runtime_with_peer("session-pending-retry", Some((peer, true)));
    drop(old_runtime);
    let (mut peers, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let mut fillers = 0;
    for _ in 0..64 {
        if !runtime.live_candidates_send_ready(peer) {
            break;
        }
        runtime.apply_live_candidates(peer, vec![]).await;
        fillers += 1;
    }
    assert!(!runtime.live_candidates_send_ready(peer));
    let candidates = pending_offer_candidates();
    // An offer rather than an accept: an accept is applied only when it
    // answers a request this session sent, and a replayed frame cannot know
    // that request's random nonce. Both park the same pending candidates.
    let SignedPayload::ConnectOffer(mut offer) = connect_offer(peer, candidates.clone()) else {
        unreachable!("connect_offer builds an offer")
    };
    offer.server_seq = DecimalString::from(2_u64);
    let signed_text = |payload: SignedPayload| {
        Message::Text(
            serde_json::to_string(&ServerMessage::Signed(
                SignedEnvelope::sign(payload, &key)
                    .unwrap()
                    .to_raw()
                    .unwrap(),
            ))
            .unwrap()
            .into(),
        )
    };
    let frames = vec![
        // The session's barrier snapshot comes first.
        signed_text(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1_u64),
            devices: vec![registry_row(peer, Vec::new())],
        })),
        signed_text(SignedPayload::ConnectOffer(offer)),
        Message::Text(
            serde_json::to_string(&signed_tombstone_at_seq(&key, barrier_peer, 3))
                .unwrap()
                .into(),
        ),
    ];
    let task = tokio::spawn({
        let shared = Arc::clone(&shared);
        let runtime = Arc::clone(&runtime);
        async move {
            let mut socket = ScriptedControlSocket::replay(frames);
            socket.close_when_drained = false;
            run_liveness_session(&mut socket, &shared, &runtime, &key).await
        }
    });

    // The later tombstone proves the session handled the candidate frame while
    // the peer channel was still full, before any receiver slots are freed.
    timeout(Duration::from_secs(30), async {
        while !shared.store.rdv_is_tombstoned(barrier_peer).unwrap() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the session must process the candidate frame despite the full peer channel");
    assert_eq!(
        peers[0].drain_live_candidates_for_test(),
        vec![vec![]; fillers],
        "only filler sets arrive while the peer channel is full"
    );

    // The scripted socket stays open but supplies no more frames. Only the
    // session's retry tick can hand off the pending candidates now.
    let delivered = timeout(Duration::from_secs(30), async {
        loop {
            let delivered = peers[0].drain_live_candidates_for_test();
            if !delivered.is_empty() {
                break delivered;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    shared.shutdown.cancel();
    timeout(Duration::from_secs(30), task)
        .await
        .expect("the authenticated session must stop on shutdown")
        .unwrap()
        .unwrap();
    std::fs::remove_dir_all(root).ok();

    assert_eq!(
        delivered.expect("the session retry tick must deliver candidates without a new update"),
        vec![candidates]
    );
}

#[tokio::test]
async fn retry_tick_never_delivers_after_the_pairing_window_closes() {
    let (root, shared, runtime, mut peers, peer, mut state, mut sink) = timeout(
        Duration::from_secs(10),
        session_with_full_peer_channel("pending-window-closed", false),
    )
    .await
    .expect("setup must not wait on a full channel");
    // A tick while the channel is still full skips the peer, then the window
    // closes, then the channel frees.
    timeout(
        Duration::from_secs(10),
        retry_pending_candidates(&mut sink, &shared, &runtime, &mut state),
    )
    .await
    .expect("a tick against a full channel must not wait")
    .unwrap();
    assert!(state.pending_candidates.contains_key(&peer));
    shared
        .store
        .rdv_delete_pairing_window(&peer.to_hex())
        .unwrap();
    assert!(!peers[0].drain_live_candidates_for_test().is_empty());

    timeout(
        Duration::from_secs(10),
        retry_pending_candidates(&mut sink, &shared, &runtime, &mut state),
    )
    .await
    .expect("a tick after the window closed must not wait")
    .unwrap();

    assert!(
        peers[0].drain_live_candidates_for_test().is_empty(),
        "candidates must not reach a peer whose pairing window closed"
    );
    assert!(!state.pending_candidates.contains_key(&peer));
    assert!(
        sink.sent.is_empty(),
        "no connect_accept after the window closed"
    );
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

/// An IGD whose discovery never answers, so a mapping refresh runs until the
/// controller's own refresh timeout.
pub(super) struct SilentIgd;

#[async_trait::async_trait]
impl IgdPortMapper for SilentIgd {
    type Gateway = ();

    async fn discover(&mut self) -> Result<(), crate::wan_mapping::DiscoveryError> {
        std::future::pending().await
    }
    fn current_gateway(&self) -> Option<&Self::Gateway> {
        None
    }
    async fn map_tcp(
        &mut self,
        _requested_external_port: u16,
        _internal_addr: SocketAddr,
        _policy: crate::wan_mapping::RenewalPolicy,
    ) -> Result<crate::wan_mapping::MapOutcome, crate::wan_mapping::MapError> {
        Err("no IGD".to_string().into())
    }
    async fn release_own_tcp(
        &mut self,
        _gateway: &(),
        _external_port: u16,
        _internal_addr: SocketAddr,
        _unread: crate::wan_mapping::UnreadEntry,
    ) -> bool {
        false
    }
    async fn remove_stale_tcp(&mut self, _kept_external_port: u16, _internal_addr: SocketAddr) {}
    async fn external_ip(&mut self) -> Result<IpAddr, String> {
        Err("no IGD".to_string())
    }
    async fn owns_tcp(
        &mut self,
        _external_port: u16,
        _internal_addr: SocketAddr,
    ) -> Result<bool, String> {
        Err("no IGD".to_string())
    }
    async fn bound_interface(&mut self) -> Result<BoundInterface, String> {
        Err("no IGD".to_string())
    }
}

pub(super) struct NoEcho;

#[async_trait::async_trait]
impl ObservedAddressEcho for NoEcho {
    async fn observe(&self, _bind: &BoundInterface) -> Result<IpAddr, String> {
        Err("no echo".to_string())
    }
}

#[async_trait::async_trait]
impl ReachabilityProbe for NoEcho {
    async fn probe(
        &self,
        _bind: &BoundInterface,
        _port: u16,
        _nonce: [u8; crate::reachability::PROBE_NONCE_BYTES],
    ) -> Result<crate::wan_mapping::ProbeDiagnostic, String> {
        Err("no probe".to_string())
    }
}

pub(super) struct NoMemory;

#[async_trait::async_trait]
impl ReachabilityMemory for NoMemory {
    async fn verdict(
        &self,
        _fingerprint: &[u8; 32],
    ) -> Result<Option<crate::store::WanReachabilityVerdictRow>, String> {
        Ok(None)
    }
    async fn record(&self, _row: &crate::store::WanReachabilityVerdictRow) -> Result<(), String> {
        Ok(())
    }
}

pub(super) fn silent_mapping() -> PortMappingController<SilentIgd, NoEcho, NoMemory> {
    PortMappingController::new(
        SilentIgd,
        NoEcho,
        NoMemory,
        crate::reachability::ProbeWatch::default(),
        7841,
        Instant::now(),
    )
}

// Time is paused and auto-advances while every task waits, so the elapsed
// times below are the virtual delays the advertiser would impose: the silent
// IGD holds the refresh for its full timeout.
#[tokio::test(start_paused = true)]
async fn first_advertisement_is_published_before_the_mapping_refresh() {
    let (root, shared, _runtime) = test_runtime("advertise-before-mapping");
    let keypair = DeviceKeypair::generate().unwrap();
    let lan = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));
    let mut publication = CandidatePublicationState::default();
    let mut mdns = RecordingMdnsPublisher::default();
    let (updates, receiver) = watch::channel(CandidateSet::empty());
    let mut failures = 0;
    let mut mapping = silent_mapping();
    let (published, published_signal) = tokio::sync::oneshot::channel();
    let started = Instant::now();

    let (refresh_took, (published_after, seen)) = tokio::join!(
        async {
            publish_candidates_around_mapping_refresh(
                &shared,
                &mut publication,
                false,
                keypair.public(),
                &mut mdns,
                &updates,
                &mut failures,
                Some(&mut mapping),
                || true,
                Ok(lan.clone()),
                Some(published),
            )
            .await;
            started.elapsed()
        },
        async {
            let _ = published_signal.await;
            (started.elapsed(), receiver.borrow().clone())
        },
    );

    assert!(
        refresh_took >= Duration::from_secs(10),
        "the silent IGD must hold the refresh (took {refresh_took:?})"
    );
    assert!(
        published_after < Duration::from_secs(1),
        "the first advertisement waited {published_after:?} for a refresh that took {refresh_took:?}"
    );
    assert_eq!(seen, lan, "the LAN set is published when the signal fires");
    assert_eq!(publication.last_published, Some(lan));
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn lan_change_beside_a_mapping_still_settles_for_one_interval() {
    let (root, shared, _runtime) = test_runtime("advertise-settles-with-mapping");
    let keypair = DeviceKeypair::generate().unwrap();
    let old = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));
    let new = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.45"])]));
    let mut publication = CandidatePublicationState {
        last_published: Some(old.clone()),
        ..CandidatePublicationState::default()
    };
    let mut mdns = RecordingMdnsPublisher::default();
    let (updates, mut receiver) = watch::channel(old.clone());
    receiver.borrow_and_update();
    let mut failures = 0;
    let mut mapping = silent_mapping();

    publish_candidates_around_mapping_refresh(
        &shared,
        &mut publication,
        false,
        keypair.public(),
        &mut mdns,
        &updates,
        &mut failures,
        Some(&mut mapping),
        || true,
        Ok(new.clone()),
        None,
    )
    .await;

    assert!(
        !receiver.has_changed().unwrap(),
        "one sighting of a changed set must not publish, mapping or not"
    );
    assert_eq!(publication.last_published, Some(old));
    assert_eq!(publication.pending, Some(new));
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn advertiser_teardown_outlasts_the_mapping_delete_it_waits_for() {
    // The advertiser's own mapping delete may take a full SOAP timeout; an
    // outer budget no longer than that aborts a router answering near its end.
    assert!(
        ADVERTISER_SHUTDOWN_TIMEOUT >= crate::wan_mapping::SOAP_TIMEOUT + Duration::from_secs(1),
        "advertiser teardown budget {ADVERTISER_SHUTDOWN_TIMEOUT:?} leaves no margin over the {:?} mapping delete",
        crate::wan_mapping::SOAP_TIMEOUT
    );
}

#[test]
fn wan_gateway_match_does_not_enumerate_interfaces_again() {
    let source = include_str!("rdv_control/candidates.rs");
    let gateway_match = source
        .split_once("fn bound_interface_for_gateway(")
        .and_then(|(_, tail)| tail.split_once("\n}\n"))
        .map(|(body, _)| body)
        .expect("gateway interface matching function");
    assert!(
        !gateway_match.contains("enumerate_interface_table("),
        "the WAN gateway match must consume the advertiser's interface snapshot"
    );
}

#[test]
fn wan_gateway_match_uses_the_gateway_subnet_from_the_supplied_snapshot() {
    let mut interfaces = fake_interface_table(
        "vpn",
        &[("vpn", &["10.7.0.2"]), ("wifi", &["192.168.3.42"])],
    );
    for (interface, address) in interfaces
        .interfaces
        .iter_mut()
        .zip([Ipv4Addr::new(10, 7, 0, 2), Ipv4Addr::new(192, 168, 3, 42)])
    {
        interface.ipv4_subnets.push(Ipv4Subnet {
            address,
            netmask: Ipv4Addr::new(255, 255, 255, 0),
        });
    }
    let gateway = "192.168.3.1".parse().unwrap();
    let matched = bound_interface_for_gateway(&interfaces, gateway).unwrap();
    assert_eq!(matched.name, "wifi");
    assert_eq!(matched.gateway_ip, gateway);
    assert!(bound_interface_for_gateway(&interfaces, "172.30.0.1".parse().unwrap()).is_err());
}
