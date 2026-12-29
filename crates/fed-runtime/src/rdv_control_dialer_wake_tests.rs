// What the signed device lists, changes and tombstones of the account service do
// to a computer that waits after failed relay attempts, or that is dialing, and
// what its own waking up does. The clock is paused, so the pauses are exact.

use super::*;

/// Runs the real dialer of one configured peer that has nothing but a relay
/// address, and plays the account service for it.
struct Waiting {
    root: PathBuf,
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    account_key: AccountSigningKeyPair,
    state: SessionState,
    seq: u64,
    peer: PublicKey,
    requests: RelayControlReceiver,
}

impl Waiting {
    async fn new(tag: &str, online: bool) -> Self {
        let (root, base, _) = test_runtime(tag);
        // A computer opens a relay only to a peer whose public key sorts after
        // its own.
        let peer = loop {
            let key = DeviceKeypair::generate().unwrap().public();
            if lower_pubkey_initiates(base.keypair.public(), key) {
                break key;
            }
        };
        base.store.roster_commit(peer, verified()).unwrap();
        let (mut waiting, peers) = Self::prepare(root, &base, peer);
        // The first row can be read from disk before its offline notice reaches
        // the dialer. Start it with the list already delivered so every request
        // in the offline interval really was made after the notice.
        waiting.list(online).await;
        for peer in peers {
            waiting.runtime.spawn_peer_runtime(peer);
        }
        sleep(Duration::from_millis(1)).await;
        waiting
    }

    /// Start a computer with the keys and the store of `before`.
    fn prepare(root: PathBuf, before: &Shared, peer: PublicKey) -> (Self, Vec<crate::runtime::PeerRuntime>) {
        let (relay, requests) = crate::rdv_relay::relay_control_channel();
        let profile = serde_json::json!({
            "device_key_path": "/tmp/fed-rdv-control.key",
            "peers": [{
                "name": "peer",
                "public_key_hex": peer.to_hex(),
                "bind_identity": {"project_root": "/tmp", "session": "dialer-wake"},
            }],
        });
        let profile = Profile::parse(&profile.to_string(), before.keypair.public()).unwrap();
        let shared = Arc::new(Shared {
            relay_control: Some(relay),
            ..Shared::for_test(
                Arc::clone(&before.keypair),
                profile,
                Arc::clone(&before.store),
                &root,
            )
        });
        // Signed in; without that, the dialer leaves the relay out.
        shared.health.set_rendezvous(RendezvousHealth::Connected);
        let (peers, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        (Self {
            root,
            shared,
            runtime,
            account_key: AccountSigningKeyPair::from_seed("account-key-test", [12; 32]),
            state: SessionState::new(),
            seq: 0,
            peer,
            requests,
        }, peers)
    }

    fn restart(self) -> Self {
        self.shared.shutdown.cancel();
        let (waiting, peers) = Self::prepare(self.root, &self.shared, self.peer);
        for peer in peers {
            waiting.runtime.spawn_peer_runtime(peer);
        }
        waiting
    }

    async fn deliver(&mut self, payload: impl FnOnce(DecimalString) -> SignedPayload) {
        self.try_deliver(payload).await.unwrap();
    }

    async fn try_deliver(
        &mut self,
        payload: impl FnOnce(DecimalString) -> SignedPayload,
    ) -> Result<(), ControlError> {
        self.seq += 1;
        deliver_signed_value(
            &self.runtime,
            &self.shared,
            &self.account_key,
            &mut self.state,
            &mut RecordingSink::default(),
            serde_json::to_value(payload(self.seq.into())).unwrap(),
        )
        .await
    }

    fn row(&self, online: bool) -> RegistryRow {
        RegistryRow {
            online,
            ..registry_row(
                self.peer,
                vec![registry_candidate(CandidateKind::Relay, None, 1)],
            )
        }
    }

    async fn list(&mut self, online: bool) {
        self.list_row(self.row(online)).await;
    }

    async fn list_row(&mut self, row: RegistryRow) {
        let devices = vec![row];
        self.deliver(|server_seq| {
            SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq,
                devices,
            })
        })
        .await;
    }

    async fn change(&mut self, change: RegistryChange, online: bool) {
        let device = self.row(online);
        self.deliver(|server_seq| {
            SignedPayload::RegistryDelta(RegistryDelta {
                server_seq,
                device,
                change,
            })
        })
        .await;
    }

    /// The service sends the removal of the enrollment that had this number.
    async fn remove(&mut self, enrollment: &str, number: u64) -> Result<(), ControlError> {
        let peer = self.peer;
        self.try_deliver(|server_seq| {
            SignedPayload::Tombstone(Tombstone {
                server_seq,
                x25519_pubkey_hex: peer.to_hex(),
                enrollment_id: enrollment.into(),
                generation: number.into(),
                supersession_generation: Some(number.into()),
                issued_at_ms: number.into(),
            })
        })
        .await
    }

    /// The person pairs the peer again, as any pairing does it: the stored row
    /// keeps the enrollment that it was reset for.
    async fn pair_again(&self) {
        let mut entry = self.shared.store.roster_entry(self.peer).unwrap().unwrap();
        entry.provenance = Provenance::Local(crate::roster::LocalTrust::Verified);
        self.shared.store.roster_commit(self.peer, entry).unwrap();
        self.runtime
            .refresh_roster_entry_from_store(self.peer)
            .await;
    }

    /// The next time the dialer asks for a relay, and how long that took.
    async fn asks(&mut self) -> (RelayOpenRequest, Duration) {
        let start = Instant::now();
        loop {
            let request = tokio::time::timeout(Duration::from_secs(120), self.requests.recv())
                .await
                .expect("the dialer asks for a relay")
                .unwrap();
            assert_eq!(request.peer, self.peer);
            if !request.response.is_closed() {
                return (request, start.elapsed());
            }
        }
    }

    fn refuse(request: RelayOpenRequest) {
        Self::refuse_with(request, "target_offline", None);
    }

    /// This computer has asked for too many relays.
    fn limit(request: RelayOpenRequest, retry_after_ms: u64) {
        Self::refuse_with(request, "rate_limited", Some(retry_after_ms));
    }

    fn refuse_with(request: RelayOpenRequest, code: &str, retry_after_ms: Option<u64>) {
        let refusal = RelayControlError::Refused {
            code: code.into(),
            message: "refused".into(),
            retry_after_ms,
        };
        assert!(request.response.send(Err(refusal)).is_ok());
    }

    /// Fail five times in a row, and stop one second into the pause after that.
    /// The pauses are about 1, 2, 4, 8 and 16 seconds long, so it lasts for at
    /// least 11 more.
    async fn long_pause(&mut self) {
        let mut waits = Vec::new();
        while waits.len() < 5 || waits[waits.len() - 1] < Duration::from_secs(6) {
            let (request, waited) = self.asks().await;
            Self::refuse(request);
            waits.push(waited);
        }
        self.asks_nothing(Duration::from_secs(1)).await;
    }

    /// The peer is off. The paused clock can jump while the news is stored, so the dialer may
    /// have asked once more before it heard of it. That request doesn't count.
    async fn goes_offline(&mut self) {
        self.change(RegistryChange::Offline, false).await;
        let soon = Duration::from_millis(50);
        while let Ok(request) = tokio::time::timeout(soon, self.requests.recv()).await {
            let request = request.unwrap();
            if !request.response.is_closed() {
                Self::refuse(request);
            }
        }
    }

    async fn asks_nothing(&mut self, time: Duration) {
        assert!(
            tokio::time::timeout(time, self.requests.recv())
                .await
                .is_err(),
            "the dialer asked for a relay too early"
        );
    }

    /// The dialer asks now, and if that fails, again after the shortest pause.
    async fn starts_over(&mut self, why: &str) {
        let (request, waited) = self.asks().await;
        assert!(waited < Duration::from_millis(100), "{why}: {waited:?}");
        Self::refuse(request);
        let (request, waited) = self.asks().await;
        assert!(
            (Duration::from_millis(750)..Duration::from_millis(1300)).contains(&waited),
            "{why}: {waited:?}"
        );
        Self::refuse(request);
    }

    fn tunnel(&self) -> String {
        self.shared.health.snapshot()["peers"]["peer"]["tunnel"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// How long it takes until the dialer has taken the peer for removed, or no
    /// longer does.
    async fn removed(&self, removed: bool) -> Duration {
        let start = Instant::now();
        while (self.tunnel() == "closed:tombstoned") != removed {
            assert!(
                start.elapsed() < Duration::from_secs(120),
                "{}",
                self.tunnel()
            );
            sleep(Duration::from_millis(10)).await;
        }
        start.elapsed()
    }

    fn end(self) {
        self.shared.shutdown.cancel();
        std::fs::remove_dir_all(self.root).ok();
    }
}

fn verified() -> crate::roster::RosterEntry {
    crate::roster::RosterEntry::local(crate::roster::LocalTrust::Verified, 1)
}

#[tokio::test(start_paused = true)]
async fn a_row_of_a_peer_without_a_tombstone_does_not_interrupt_its_dial() {
    let mut waiting = Waiting::new("row-during-dial", true).await;
    let (request, _) = waiting.asks().await;
    assert!(waiting.row(true).supersession_generation.is_some());
    waiting.change(RegistryChange::Updated, true).await;
    waiting.list(true).await;
    waiting.asks_nothing(Duration::from_secs(1)).await;
    assert!(
        !request.response.is_closed(),
        "the running dial was dropped"
    );
    waiting.end();
}

/// A removed peer that joined again may be dialed once it is paired again. The
/// dialer looks at a removed peer only every 30 seconds, so the row that lifts
/// the removal must wake it.
#[tokio::test(start_paused = true)]
async fn a_row_that_clears_a_tombstone_wakes_the_dialer() {
    for restarted in [false, true] {
        let mut waiting = Waiting::new("row-clears-tombstone", true).await;
        let (request, _) = waiting.asks().await;
        Waiting::refuse(request);
        waiting.seq += 1;
        let tombstone = signed_tombstone_at_seq(&waiting.account_key, waiting.peer, waiting.seq);
        deliver_server_message(
            &waiting.runtime,
            &waiting.shared,
            &waiting.account_key,
            &mut waiting.state,
            &mut RecordingSink::default(),
            tombstone,
        )
        .await
        .unwrap();
        if restarted {
            waiting = waiting.restart();
        }
        waiting.removed(true).await;
        waiting.asks_nothing(Duration::from_secs(1)).await;

        let device = RegistryRow {
            enrollment_id: "enrollment-again".into(),
            supersession_generation: Some(4.into()),
            ..waiting.row(true)
        };
        waiting
            .deliver(|server_seq| {
                SignedPayload::RegistryDelta(RegistryDelta {
                    server_seq,
                    device,
                    change: RegistryChange::Added,
                })
            })
            .await;
        let waited = waiting.removed(false).await;
        assert!(
            waited < Duration::from_secs(1),
            "restarted {restarted}: {waited:?}"
        );

        let store = &waiting.shared.store;
        store.roster_commit(waiting.peer, verified()).unwrap();
        waiting
            .runtime
            .refresh_roster_entry_from_store(waiting.peer)
            .await;
        let (_request, waited) = waiting.asks().await;
        assert!(
            waited < Duration::from_secs(1),
            "restarted {restarted}: {waited:?}"
        );
        waiting.end();
    }
}

#[derive(Clone, Copy, Debug)]
enum Rejoin {
    /// The account's list, with the new enrollment of the peer.
    List,
    /// The removal of its former enrollment.
    Removal,
    /// The same, but the store can't save it.
    Unsaved,
    /// The store saves it when it's tried again.
    Saved,
    /// The person pairs the peer again.
    Pair,
}

/// A removed peer joins the account again and is paired again. What this
/// computer hears of it can come in any of these orders: one that was off gets
/// the list first and the old removal after it, a removal is repeated until it
/// is confirmed, and one that couldn't be saved is saved later. The real dialer
/// runs, because it keeps a mark of its own that the store doesn't know about.
#[tokio::test(start_paused = true)]
async fn a_peer_that_joined_again_is_dialed_once_it_is_paired_again() {
    use Rejoin::*;
    let orders: [&[Rejoin]; 9] = [
        &[Removal, List, Pair],
        &[List, Removal, Pair],
        &[List, Pair, Removal],
        &[Removal, List, Removal, Pair],
        &[Removal, List, Pair, Removal],
        &[Unsaved, Saved, List, Pair],
        &[Unsaved, List, Saved, Pair],
        &[Unsaved, List, Pair, Saved],
        &[List, Unsaved, Pair, Saved],
    ];
    for order in orders {
        let mut waiting = Waiting::new("orders-of-rejoin", true).await;
        let store = Arc::clone(&waiting.shared.store);
        let mut paired = false;
        for step in order {
            match step {
                List => {
                    let row = RegistryRow {
                        enrollment_id: "enrollment-again".into(),
                        supersession_generation: Some(5.into()),
                        reenrolled_after_tombstone: true,
                        ..waiting.row(true)
                    };
                    waiting.list_row(row).await;
                }
                Removal => waiting.remove("enrollment-test", 3).await.unwrap(),
                Unsaved => {
                    store.fault_hooks().arm(FaultPoint::RdvAppendTombstone);
                    let refused = waiting.remove("enrollment-test", 3).await;
                    assert!(matches!(refused, Err(ControlError::TombstoneNotDurable)));
                }
                Saved => {
                    while store.rdv_tombstones(waiting.peer).unwrap().is_empty() {
                        sleep(Duration::from_millis(100)).await;
                    }
                }
                Pair => {
                    waiting.pair_again().await;
                    paired = true;
                }
            }
            let allowed = || waiting.runtime.new_session_allowed_for_test(waiting.peer);
            assert_eq!(allowed(), Some(paired), "{order:?}, right after {step:?}");
            // The dialer hears of it a moment later. It must not take the peer
            // for removed again.
            sleep(Duration::from_millis(50)).await;
            assert_eq!(allowed(), Some(paired), "{order:?}, after {step:?}");
        }
        let (request, _) = waiting.asks().await;
        assert!(
            waiting.state.authoritative_peers.contains(&waiting.peer),
            "{order:?}: it isn't asked for its addresses any more"
        );

        // A removal of the new enrollment counts, although the peer is paired.
        waiting.remove("enrollment-again", 6).await.unwrap();
        let allowed = waiting.runtime.new_session_allowed_for_test(waiting.peer);
        assert_eq!(allowed, Some(false), "{order:?}");
        waiting.removed(true).await;
        assert!(request.response.is_closed(), "{order:?}");
        assert!(store.rdv_is_tombstoned(waiting.peer).unwrap());
        assert!(!waiting.state.authoritative_peers.contains(&waiting.peer));
        waiting.end();
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_comes_online_is_dialed_without_waiting_out_the_pause() {
    let mut waiting = Waiting::new("came-online", false).await;
    // Each request counts against what the service allows this computer for all
    // its peers, so nobody asks for a relay to one that is off.
    let two_minutes = Duration::from_secs(120);
    // The service may call it an update.
    for change in [RegistryChange::Online, RegistryChange::Updated] {
        waiting.asks_nothing(two_minutes).await;
        waiting.change(change, true).await;
        waiting.starts_over(&format!("{change:?}")).await;
        waiting.goes_offline().await;
    }
    // The other computer came back while this one had no connection to the
    // service, so its next device list says it.
    waiting.asks_nothing(two_minutes).await;
    waiting.list(true).await;
    waiting.starts_over("device list").await;
    // The service restarted, and this computer was back first: the peer is
    // still listed as online when the service announces it.
    waiting.long_pause().await;
    waiting.change(RegistryChange::Online, true).await;
    waiting.starts_over("announced again").await;
    waiting.end();
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_was_online_before_does_not_end_the_pause() {
    let mut waiting = Waiting::new("was-online", true).await;
    waiting.long_pause().await;
    waiting.change(RegistryChange::Updated, true).await;
    waiting.list(true).await;
    waiting.change(RegistryChange::Offline, false).await;
    waiting.asks_nothing(Duration::from_secs(8)).await;
    waiting.end();
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_comes_online_during_a_dial_does_not_restart_it() {
    let mut waiting = Waiting::new("came-online-during-dial", true).await;
    waiting.long_pause().await;
    let (request, _) = waiting.asks().await;
    waiting.change(RegistryChange::Online, true).await;
    waiting.asks_nothing(Duration::from_secs(1)).await;
    assert!(
        !request.response.is_closed(),
        "the running dial was dropped"
    );
    // The peer was away, although it was still listed as online, and the dialer
    // asked for this relay before the peer was back. When that fails, the next
    // request follows at once, and only one.
    Waiting::refuse(request);
    waiting.starts_over("after the dial").await;
    waiting.end();
}

/// The dialer couldn't read whether the peer was removed. It asks the store
/// again half a minute later and goes on.
#[tokio::test(start_paused = true)]
async fn after_a_failed_read_the_dialer_asks_the_store_again() {
    let mut waiting = Waiting::new("gate-failed", true).await;
    let (request, _) = waiting.asks().await;
    crate::blocking::fault::arm_panic("manager turn gate lookup");
    Waiting::refuse(request);
    let (_request, waited) = waiting.asks().await;
    let pauses = Duration::from_secs(30)..Duration::from_secs(33);
    assert!(pauses.contains(&waited), "{waited:?}");
    let removed = waiting.runtime.tombstoned_for_test(waiting.peer);
    assert_eq!(removed, Some(false));
    waiting.end();
}

/// The dialer couldn't read the peer's addresses, so it has nothing to dial.
/// Nothing tells it when the read would work, so it reads again by itself.
#[tokio::test(start_paused = true)]
async fn after_a_failed_read_of_the_addresses_the_dialer_reads_them_again() {
    let mut waiting = Waiting::new("addresses-unread", true).await;
    let (request, _) = waiting.asks().await;
    crate::blocking::fault::arm_panic("candidate refresh");
    Waiting::refuse(request);
    let (_request, waited) = waiting.asks().await;
    assert_eq!(crate::blocking::fault::pending("candidate refresh"), 0);
    let pauses = Duration::from_secs(60)..Duration::from_secs(63);
    assert!(pauses.contains(&waited), "{waited:?}");
    waiting.end();
}

/// The service lets a computer ask for a relay ten times at once and then every
/// six seconds, for all its peers together. It says when to ask again. That
/// neither waits for the peer's own pause nor makes that one longer.
#[tokio::test(start_paused = true)]
async fn a_dialer_that_asked_too_often_waits_as_long_as_the_service_says() {
    let mut waiting = Waiting::new("asked-too-often", true).await;
    let named = Duration::from_millis(6_000)..Duration::from_millis(6_100);
    let (request, _) = waiting.asks().await;
    Waiting::limit(request, 6_000);
    let (request, waited) = waiting.asks().await;
    assert!(named.contains(&waited), "{waited:?}");
    Waiting::refuse(request);
    let (request, waited) = waiting.asks().await;
    assert!(waited < Duration::from_millis(1_300), "{waited:?}");
    Waiting::refuse(request);

    waiting.long_pause().await;
    let (request, waited) = waiting.asks().await;
    assert!(waited > Duration::from_secs(6), "{waited:?}");
    Waiting::limit(request, 6_000);
    let (_request, waited) = waiting.asks().await;
    assert!(named.contains(&waited), "after a long pause: {waited:?}");
    waiting.end();
}

/// The pause was measured on a clock that can stand still during sleep. After a
/// wake it counts no longer, neither for a dialer that waits nor for one whose
/// attempt from before the sleep is still under way.
#[tokio::test(start_paused = true)]
async fn after_a_wake_a_peer_is_dialed_without_waiting_out_the_pause() {
    let mut waiting = Waiting::new("computer-woke", true).await;
    let (wakes, receiver) = watch::channel(Duration::ZERO);
    waiting.runtime.spawn_wake_checks(receiver);
    waiting.long_pause().await;
    wakes.send_replace(Duration::from_secs(3_600));
    waiting.starts_over("in the pause").await;

    waiting.long_pause().await;
    let (request, _) = waiting.asks().await;
    wakes.send_replace(Duration::from_secs(3_600));
    waiting.asks_nothing(Duration::from_secs(1)).await;
    assert!(
        !request.response.is_closed(),
        "the running dial was dropped"
    );
    Waiting::refuse(request);
    waiting.starts_over("during a dial").await;
    waiting.end();
}
