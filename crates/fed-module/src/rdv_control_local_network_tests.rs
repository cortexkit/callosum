use super::*;
use crate::roster::{LocalTrust, OrgMembership, Provenance, RosterEntry};

/// Everything the advertiser under test asked of the network.
type Events = Arc<std::sync::Mutex<Vec<String>>>;

struct RecordingMdns {
    on: bool,
    events: Events,
}

impl MdnsPublisher for RecordingMdns {
    fn set_advertisement(
        &mut self,
        advertisement: Option<MdnsAdvertisement>,
    ) -> MdnsPublicationOutcome {
        assert!(self.on, "an mDNS publisher that is off was used");
        let Some(advertisement) = advertisement else {
            return MdnsPublicationOutcome::Withdrawn;
        };
        note(&self.events, format!("announce {}", advertisement.port));
        MdnsPublicationOutcome::Registered
    }

    fn shutdown(&mut self) {
        if self.on {
            note(&self.events, "mdns stopped".into());
        }
    }
}

/// A router that maps the port it is asked for.
struct RecordingIgd(Events);

#[async_trait::async_trait]
impl IgdPortMapper for RecordingIgd {
    type Gateway = ();

    async fn discover(&mut self) -> Result<(), crate::wan_mapping::DiscoveryError> {
        note(&self.0, "discover router".into());
        Ok(())
    }
    fn current_gateway(&self) -> Option<&Self::Gateway> {
        Some(&())
    }
    async fn map_tcp(
        &mut self,
        requested_external_port: u16,
        _internal_addr: SocketAddr,
        _policy: crate::wan_mapping::RenewalPolicy,
    ) -> Result<crate::wan_mapping::MapOutcome, String> {
        note(&self.0, format!("map {requested_external_port}"));
        Ok(crate::wan_mapping::MapOutcome::mapped(
            requested_external_port,
        ))
    }
    async fn release_own_tcp(
        &mut self,
        _gateway: &(),
        external_port: u16,
        _internal_addr: SocketAddr,
    ) -> bool {
        note(&self.0, format!("unmap {external_port}"));
        true
    }
    async fn remove_stale_tcp(&mut self, _kept_external_port: u16, _internal_addr: SocketAddr) {}
    async fn external_ip(&mut self) -> Result<IpAddr, String> {
        Ok("8.8.8.8".parse().unwrap())
    }
    async fn owns_tcp(
        &mut self,
        _external_port: u16,
        _internal_addr: SocketAddr,
    ) -> Result<bool, String> {
        Ok(true)
    }
    async fn bound_interface(&mut self) -> Result<BoundInterface, String> {
        Ok(BoundInterface {
            name: "en0".into(),
            index: 1,
            gateway_ip: Ipv4Addr::new(192, 168, 1, 1),
            subnet: Ipv4Addr::new(192, 168, 1, 0),
            prefix_len: 24,
        })
    }
}

fn note(events: &Events, event: String) {
    events.lock().unwrap().push(event);
}

/// The production need, listener and advertiser loop over a recording
/// announcer and router. The configured address is a LAN one, so there is
/// something to announce; the held socket is on loopback.
struct Rig {
    root: PathBuf,
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    listener: Arc<DirectListener>,
    candidates: watch::Receiver<CandidateSet>,
    events: Events,
    advertiser: tokio::task::JoinHandle<()>,
    /// Accepts and drops connections once the listener is handed over.
    accepting: tokio::task::JoinHandle<()>,
    version: std::cell::Cell<u64>,
}

impl Rig {
    async fn start(tag: &str) -> Self {
        Self::start_with(tag, |_| {}).await
    }

    async fn start_with(tag: &str, before: impl FnOnce(&Arc<DirectListener>)) -> Self {
        let (root, shared, runtime) = test_runtime(tag);
        let listener = DirectListener::new(
            "192.168.1.44:7841",
            bind_candidate_socket("127.0.0.1:0").unwrap(),
            Arc::clone(&shared.health),
        )
        .unwrap();
        before(&listener);
        let network = LocalNetwork::watch(&shared, listener.bound.subscribe()).await;
        let events = Events::default();
        let accepting = tokio::spawn({
            let (listener, network) = (Arc::clone(&listener), network.clone());
            let shutdown = shared.shutdown.clone();
            async move {
                let Some(listener) = listener.opened(network, &shutdown).await else {
                    return;
                };
                loop {
                    tokio::select! {
                        () = shutdown.cancelled() => return,
                        accepted = listener.accept() => drop(accepted),
                    }
                }
            }
        });
        let (updates, candidates) = watch::channel(CandidateSet::empty());
        let (ready, started) = tokio::sync::oneshot::channel();
        let (mdns_events, mapping_events) = (Arc::clone(&events), Arc::clone(&events));
        let advertiser = tokio::spawn(run_local_candidate_advertiser(
            Arc::clone(&shared),
            network,
            updates,
            ready,
            move |on| RecordingMdns {
                on,
                events: Arc::clone(&mdns_events),
            },
            move |port| {
                Some(PortMappingController::new(
                    RecordingIgd(Arc::clone(&mapping_events)),
                    startup_cost::NoEcho,
                    startup_cost::NoMemory,
                    crate::reachability::ProbeWatch::default(),
                    port,
                    Instant::now(),
                ))
            },
        ));
        started.await.unwrap();
        Self {
            root,
            shared,
            runtime,
            listener,
            candidates,
            events,
            advertiser,
            accepting,
            version: std::cell::Cell::new(0),
        }
    }

    fn publish(&self, peer: PublicKey, provenance: Provenance) {
        self.version.set(self.version.get() + 1);
        let mut entry = RosterEntry::local(LocalTrust::Pending, self.version.get());
        entry.provenance = provenance;
        self.shared.roster.publish(peer, entry);
    }

    async fn connects(&self) -> bool {
        tokio::net::TcpStream::connect(self.listener.local_addr())
            .await
            .is_ok()
    }

    /// Waits for `expected` as the complete record so far. The bound is well
    /// under the advertiser's 30-second interval, which must not be what
    /// brings the change about.
    async fn expect(&self, expected: &[&str]) {
        let reached = tokio::time::timeout(Duration::from_secs(15), async {
            while *self.events.lock().unwrap() != expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            reached.is_ok(),
            "expected {expected:?}, saw {:?}",
            self.events.lock().unwrap()
        );
    }

    /// Gives the watchers time to react to something they must ignore.
    async fn expect_untouched(&self, why: &str) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            *self.events.lock().unwrap(),
            Vec::<String>::new(),
            "{why} must not announce or map anything"
        );
    }

    async fn stop(self) {
        self.shared.shutdown.cancel();
        self.advertiser.await.unwrap();
        self.accepting.await.unwrap();
        drop((self.runtime, self.shared, self.listener));
        std::fs::remove_dir_all(self.root).ok();
    }
}

fn key() -> PublicKey {
    DeviceKeypair::generate().unwrap().public()
}

fn removed_from_account(peer: PublicKey) -> LocalTombstoneRecord {
    LocalTombstoneRecord {
        x25519_pubkey_hex: peer.to_hex(),
        enrollment_id: "local-network".into(),
        generation: DecimalString::new("1").unwrap(),
        supersession_generation: None,
        issued_at_ms: DecimalString::new("1").unwrap(),
    }
}

const VERIFIED: Provenance = Provenance::Local(LocalTrust::Verified);

#[tokio::test]
async fn without_a_paired_device_nothing_listens_announces_or_asks_the_router() {
    let rig = Rig::start("local-network-idle").await;
    assert_eq!(
        rig.candidates.borrow().lan_addrs(),
        ["192.168.1.44:7841"],
        "publication to the account's cloud doesn't wait for a paired device"
    );
    rig.expect_untouched("starting up").await;
    assert!(!rig.connects().await, "the held port refuses connections");

    let tombstoned = key();
    rig.shared
        .store
        .rdv_append_tombstone(&removed_from_account(tombstoned))
        .unwrap();
    for (peer, provenance, why) in [
        (key(), Provenance::Local(LocalTrust::Pending), "pending"),
        (key(), Provenance::Local(LocalTrust::Revoked), "revoked"),
        (
            key(),
            Provenance::OrgGrant(OrgMembership::Suspended),
            "suspended",
        ),
        (
            key(),
            Provenance::OrgGrant(OrgMembership::Tombstoned),
            "tombstoned",
        ),
        (tombstoned, VERIFIED, "a device the account removed"),
        (
            rig.shared.keypair.public(),
            Provenance::OrgGrant(OrgMembership::Member),
            "this computer itself",
        ),
    ] {
        rig.publish(peer, provenance);
        rig.expect_untouched(why).await;
        assert!(!rig.connects().await, "{why} must not open the listener");
    }
    // Something listening for these changes must be alive for the silence
    // above to mean anything.
    rig.publish(key(), VERIFIED);
    rig.expect(&["announce 7841", "discover router", "map 7841"])
        .await;
    rig.stop().await;
}

#[tokio::test]
async fn first_paired_device_starts_all_three_and_the_last_one_leaving_stops_two() {
    let rig = Rig::start("local-network-pairing").await;
    let (phone, laptop) = (key(), key());
    rig.publish(phone, VERIFIED);
    let mut expected = vec!["announce 7841", "discover router", "map 7841"];
    rig.expect(&expected).await;
    assert!(rig.connects().await);

    // A second device changes nothing, and neither does losing one of two.
    rig.publish(laptop, VERIFIED);
    rig.publish(phone, Provenance::Local(LocalTrust::Revoked));
    tokio::time::sleep(Duration::from_millis(200)).await;
    rig.expect(&expected).await;

    rig.publish(laptop, Provenance::Local(LocalTrust::Revoked));
    expected.extend(["mdns stopped", "unmap 7841"]);
    rig.expect(&expected).await;
    assert!(
        rig.connects().await,
        "the listener stays open until the process ends"
    );

    let tablet = key();
    rig.publish(tablet, VERIFIED);
    expected.extend(["announce 7841", "discover router", "map 7841"]);
    rig.expect(&expected).await;

    // The account removing the device leaves its roster entry verified.
    rig.shared
        .store
        .rdv_append_tombstone(&removed_from_account(tablet))
        .unwrap();
    expected.extend(["mdns stopped", "unmap 7841"]);
    rig.expect(&expected).await;
    rig.stop().await;
}

/// A pairing that another process writes to the store arrives with the next
/// roster refresh, which reads the row before it raises any signal here.
#[tokio::test]
async fn a_device_paired_by_another_process_starts_all_three() {
    let rig = Rig::start("local-network-external").await;
    rusqlite::Connection::open(rig.root.join("store.db"))
        .unwrap()
        .execute(
            "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch)
             VALUES (?1, 'local_verified', 1, 0)",
            [key().to_hex()],
        )
        .unwrap();
    rig.shared.store.management_signals.pairing_changed();
    rig.expect_untouched("a signal ahead of the roster in memory")
        .await;
    rig.runtime.refresh_roster_from_store().await;
    rig.expect(&["announce 7841", "discover router", "map 7841"])
        .await;
    assert!(rig.connects().await);
    rig.stop().await;
}

#[tokio::test]
async fn a_restart_with_a_paired_device_listens_before_anything_is_announced() {
    let (root, shared, runtime) =
        test_runtime_with_peer_and_control("local-network-restart", Some((key(), true)), None);
    let listener = DirectListener::for_test(Arc::clone(&shared.health));
    let network = LocalNetwork::watch(&shared, listener.bound.subscribe()).await;
    listener.listen_if_needed(&network);
    assert!(listener.bound.borrow().listening);
    assert!(network.announces(true) && !network.announces(false));
    tokio::net::TcpStream::connect(listener.local_addr())
        .await
        .unwrap();
    shared.shutdown.cancel();
    drop((runtime, shared));
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn a_qr_window_opens_the_listener_but_announces_nothing() {
    let rig = Rig::start("local-network-qr").await;
    assert!(rig.listener.listen());
    assert!(rig.connects().await);
    rig.expect_untouched("an open QR window").await;
    // The announcement comes when that pairing has worked.
    rig.publish(key(), VERIFIED);
    rig.expect(&["announce 7841", "discover router", "map 7841"])
        .await;
    rig.stop().await;
}

/// Another program listens on the port by the time a device is paired.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_failed_listen_degrades_health_and_withdraws_every_address() {
    let mut other = None;
    let mut rig = Rig::start_with("local-network-taken", |listener| {
        other = Some(take_held_port(listener));
    })
    .await;
    assert!(!rig.shared.health.listen_failed());
    assert_eq!(rig.candidates.borrow().lan_addrs(), ["192.168.1.44:7841"]);

    rig.publish(key(), VERIFIED);
    tokio::time::timeout(
        Duration::from_secs(15),
        rig.candidates.wait_for(|set| set.lan_addrs().is_empty()),
    )
    .await
    .expect("the address another program holds is withdrawn at once")
    .unwrap();
    let (_, degraded) = rig.shared.health.status();
    assert!(degraded && rig.shared.health.listen_failed());
    rig.expect_untouched("a listener that failed").await;
    assert_eq!(rig.listener.bound.borrow().address(), None);
    drop(other);
    assert!(!rig.listener.listen(), "nothing retries before a restart");
    rig.stop().await;
}
