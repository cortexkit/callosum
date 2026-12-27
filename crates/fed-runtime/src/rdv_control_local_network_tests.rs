use super::local_network_refusal::LocalSend;
use super::*;
use crate::roster::{LocalTrust, OrgMembership, Provenance, RosterEntry};
use tokio::io::AsyncReadExt as _;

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

/// When the advertiser read this computer's interfaces.
type Looks = Arc<std::sync::Mutex<Vec<Instant>>>;

/// A router that maps the port it is asked for.
struct RecordingIgd(Events, Looks);

#[async_trait::async_trait]
impl IgdPortMapper for RecordingIgd {
    type Gateway = ();

    fn set_interface_snapshot(&mut self, _interfaces: InterfaceTable) {
        self.1.lock().unwrap().push(Instant::now());
    }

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
    ) -> Result<crate::wan_mapping::MapOutcome, crate::wan_mapping::MapError> {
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
        _unread: crate::wan_mapping::UnreadEntry,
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

/// What the local network answers the refusal check, and when it was asked.
#[derive(Clone)]
struct LocalAnswers {
    answer: Arc<std::sync::Mutex<LocalSend>>,
    sends: Arc<std::sync::Mutex<Vec<Instant>>>,
}

impl LocalAnswers {
    fn new() -> Self {
        Self {
            answer: Arc::new(std::sync::Mutex::new(LocalSend::Worked)),
            sends: Arc::default(),
        }
    }

    /// Every address counts as Wi-Fi or Ethernet: the test address isn't on
    /// this computer.
    fn sender(&self) -> LocalSender {
        let answers = self.clone();
        LocalSender {
            on_network_hardware: |_, _| true,
            send: Box::new(move |address| {
                assert_eq!(address, Ipv4Addr::new(192, 168, 1, 44));
                answers.sends.lock().unwrap().push(Instant::now());
                *answers.answer.lock().unwrap()
            }),
        }
    }

    fn set(&self, answer: LocalSend) {
        *self.answer.lock().unwrap() = answer;
    }

    fn sends(&self) -> Vec<Instant> {
        self.sends.lock().unwrap().clone()
    }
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
    looks: Looks,
    wakes: watch::Sender<Duration>,
    local: LocalAnswers,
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
        Self::start_with_profile(tag, &[], before).await
    }

    async fn start_with_profile(
        tag: &str,
        network: &[(&str, bool)],
        before: impl FnOnce(&Arc<DirectListener>),
    ) -> Self {
        let keypair = Arc::new(DeviceKeypair::generate().unwrap());
        let (root, shared, runtime) = test_runtime_with_profile(tag, None, None, keypair, network);
        let listener = DirectListener::new(
            "192.168.1.44:7841",
            bind_candidate_socket("127.0.0.1:0").unwrap(),
            Arc::clone(&shared.health),
        )
        .unwrap();
        before(&listener);
        let network = LocalNetwork::watch(&shared, listener.bound.subscribe()).await;
        let events = Events::default();
        let local = LocalAnswers::new();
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
        let looks = Looks::default();
        let mapping_looks = Arc::clone(&looks);
        let (wakes, wakes_receiver) = watch::channel(Duration::ZERO);
        let advertiser = tokio::spawn(run_local_candidate_advertiser(
            Arc::clone(&shared),
            network,
            wakes_receiver,
            updates,
            ready,
            move |on| RecordingMdns {
                on,
                events: Arc::clone(&mdns_events),
            },
            move |port| {
                Some(PortMappingController::new(
                    RecordingIgd(Arc::clone(&mapping_events), Arc::clone(&mapping_looks)),
                    startup_cost::NoEcho,
                    startup_cost::NoMemory,
                    crate::reachability::ProbeWatch::default(),
                    port,
                    Instant::now(),
                ))
            },
            Some(local.sender()),
        ));
        started.await.unwrap();
        Self {
            root,
            shared,
            runtime,
            listener,
            candidates,
            events,
            looks,
            wakes,
            local,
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
        assert_eq!(self.local.sends(), [], "{why} must not send anything");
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

/// Two people with their own accounts on one computer: the second one gets the
/// next port and announces that one.
#[tokio::test]
async fn a_taken_port_moves_to_the_next_free_one() {
    let health = Arc::new(crate::runtime::HealthState::default());
    let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let held = DirectListener::for_test(Arc::clone(&health));
    let free = {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap()
    };
    let addresses =
        [first.local_addr().unwrap(), held.local_addr(), free].map(|address| address.to_string());
    let startup = hold_first_free(&addresses[0], &addresses, &health).unwrap();
    let listener = startup.listener.unwrap();
    assert_eq!(listener.local_addr(), free);
    assert_eq!(startup.bound.borrow().address(), Some(&*addresses[2]));
    assert!(!health.listen_failed(), "a spare port is no fault");
    let (status, summary, _, _) = health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    assert_eq!(
        summary.unwrap(),
        format!(
            "Port {} is taken on this computer, so Connected Devices listens on port {}",
            first.local_addr().unwrap().port(),
            free.port()
        )
    );
    assert!(listener.listen());
    assert_eq!(startup.bound.borrow().port_to_map(), Some(free.port()));

    // With every port taken, health names the configured address.
    let startup = hold_first_free(&addresses[0], &addresses, &health).unwrap();
    assert!(startup.listener.is_none() && health.listen_failed());
    let (_, summary, _, _) = health.report_async().await;
    assert!(summary.unwrap().contains(&addresses[0]));
}

/// The first one hasn't paired a device yet, so its port is held but refuses
/// connections.
#[test]
fn a_held_port_that_does_not_listen_yet_is_taken() {
    let first = DirectListener::for_test(Default::default());
    let address = first.local_addr().to_string();
    for _ in 0..2 {
        let error = bind_candidate_socket(&address).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
    }
    drop(first);
    bind_candidate_socket(&address).unwrap();
}

/// A restart gets its port back while closed connections of the last process
/// still wait on it, and holds it alone again.
#[tokio::test]
async fn a_restart_keeps_the_port_despite_closed_connections() {
    let first = DirectListener::for_test(Default::default());
    let address = first.local_addr();
    assert!(first.listen());
    let listener = match &mut *crate::lock_poison::lock(&first.stage) {
        ListenStage::Listening(listener) => listener.take().unwrap(),
        _ => panic!("the listener is open"),
    };
    let (client, accepted) =
        tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
    // The side that closes first keeps the closed connection.
    drop(accepted.unwrap());
    let mut client = client.unwrap();
    assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
    drop((client, listener));

    let next = bind_candidate_socket(&address.to_string()).unwrap();
    let error = bind_candidate_socket(&address.to_string()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
    listen_on_socket(next).unwrap();
}

#[test]
fn only_the_default_port_has_spare_ones() {
    let default = listen_addresses(crate::settings::DEFAULT_LISTEN_ADDRESS);
    assert_eq!(default.len(), 10);
    assert_eq!(default[0], "0.0.0.0:7841");
    assert_eq!(default[1], "0.0.0.0:7842");
    assert_eq!(default[9], "0.0.0.0:7850");
    assert_eq!(listen_addresses("[::]:7841")[1], "[::]:7842");
    for chosen in ["0.0.0.0:7842", "192.168.1.20:9000", "127.0.0.1:0"] {
        assert_eq!(listen_addresses(chosen), [chosen]);
    }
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

#[tokio::test]
async fn the_refusal_check_sends_only_while_a_setting_uses_the_local_network() {
    for (mdns, router) in [(false, false), (true, false), (false, true)] {
        let settings = [("mdns_advertise", mdns), ("wan_port_mapping", router)];
        let rig = Rig::start_with_profile("local-network-settings", &settings, |_| {}).await;
        rig.publish(key(), VERIFIED);
        tokio::time::timeout(Duration::from_secs(15), async {
            while !rig.connects().await || ((mdns || router) && rig.local.sends().is_empty()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the paired device is acted on");
        if !mdns && !router {
            rig.expect_untouched("both settings off").await;
        }
        rig.stop().await;
    }
}

fn shown_refusal(reply: &serde_json::Value) -> Option<&str> {
    let member = reply["self"].get("local_network")?;
    Some(member.as_str().expect("the member is always text"))
}

#[tokio::test(start_paused = true)]
async fn a_lasting_refusal_shows_in_the_device_list_until_a_send_works() {
    let rig = Rig::start("local-network-refused").await;
    rig.local.set(LocalSend::Refused);
    let (notices, mut received) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
    let ended = CancellationToken::new();
    let watching = tokio::spawn({
        let (runtime, ended) = (Arc::clone(&rig.runtime), ended.clone());
        async move {
            crate::devices_watch::serve(
                Some(&runtime),
                Some(&subc_protocol::Principal::Direct),
                &serde_json::json!({"method": crate::DEVICES_WATCH_OPERATION, "params": {}}),
                None,
                || Some(Vec::new()),
                move |notice| {
                    let sent = notices.send(serde_json::from_slice(&notice).unwrap());
                    std::future::ready(sent.is_ok())
                },
                ended.cancelled_owned(),
                crate::devices_watch::NOTICE_INTERVAL,
            )
            .await
        }
    });
    rig.publish(key(), VERIFIED);

    // Skips notices about anything else, such as the new device.
    let mut notice_showing = async |expected: Option<&str>, within: Duration| {
        tokio::time::timeout(within, async {
            while shown_refusal(&received.recv().await.unwrap()) != expected {}
            Instant::now()
        })
        .await
        .unwrap_or_else(|_| panic!("no notice showing {expected:?} within {within:?}"))
    };
    notice_showing(None, Duration::from_secs(5)).await;
    let shown = notice_showing(Some("refused"), Duration::from_secs(100)).await;
    let refused_since = rig.local.sends()[0];
    assert!(shown >= refused_since + Duration::from_secs(60));

    rig.local.set(LocalSend::Worked);
    notice_showing(None, Duration::from_secs(32)).await;
    ended.cancel();
    watching.await.unwrap();
    let allowed = rig.local.sends();

    rig.local.set(LocalSend::Refused);
    tokio::time::sleep(Duration::from_secs(9 * 60)).await;
    assert_eq!(rig.local.sends(), allowed, "a send that worked stands");
    assert_eq!(shown_refusal(&rig.runtime.devices_read().unwrap()), None);
    tokio::time::sleep(Duration::from_secs(3 * 60)).await;
    assert_eq!(
        shown_refusal(&rig.runtime.devices_read().unwrap()),
        Some("refused")
    );
    rig.stop().await;
}

/// The network can come up a few seconds after the computer, so one look at the
/// moment of the wake isn't enough.
#[tokio::test(start_paused = true)]
async fn a_wake_makes_the_advertiser_look_at_once_and_twice_more() {
    let settings = [("mdns_advertise", false), ("wan_port_mapping", true)];
    let rig = Rig::start_with_profile("wake-looks", &settings, |_| {}).await;
    rig.publish(key(), VERIFIED);
    tokio::time::timeout(Duration::from_secs(15), async {
        while rig.looks.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the paired device is acted on");

    // The second wake comes seven seconds after the first and starts over.
    let woke = Instant::now();
    rig.looks.lock().unwrap().clear();
    rig.wakes.send_replace(Duration::from_secs(3_600));
    tokio::time::sleep(Duration::from_secs(7)).await;
    rig.wakes.send_replace(Duration::from_secs(3_600));
    tokio::time::sleep(Duration::from_secs(47)).await;
    let looks: Vec<_> = rig
        .looks
        .lock()
        .unwrap()
        .iter()
        .map(|look| look.duration_since(woke).as_secs())
        .collect();
    assert_eq!(looks, [0, 5, 7, 12, 22, 52]);
    rig.stop().await;
}
