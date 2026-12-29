//! Leaf bridges between two in-process callosum runtimes, with a local TCP
//! listener standing in for the hub computer's NATS leaf port. Each runtime
//! has its own store, roster, hub row and connection manager; the tests
//! connect them through the same code paths the listener and the relay use.
use super::*;
use crate::roster::{LocalTrust, RosterEntry};
use fed_core::bridge::{BYE_BRIDGE_UNAVAILABLE, BYE_BUSY, FEATURE_LEAF_BRIDGE_V1};
use fed_core::frame::{HubAnnouncement, HubChoice, HubPin};
use fed_core::session::{exchange_hello, SessionDriver};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A hang guard for waits on something that should happen.
const WAIT: Duration = Duration::from_secs(30);

fn temp_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("leaf-bridge-{tag}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// One callosum process paired with one other computer.
struct Computer {
    root: PathBuf,
    keypair: Arc<DeviceKeypair>,
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    router: Arc<AcceptRouter>,
    // Keep an installed control client open without granting any relay pipes.
    offline_control: Option<cortexkit_fed_client::control::RelayControlReceiver>,
    /// Hands accepted or redeemed connections to the peer's connection
    /// manager, which runs the real hello and bridge admission.
    prepare: mpsc::UnboundedSender<RawConnection>,
}

impl Drop for Computer {
    fn drop(&mut self) {
        self.shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Computer {
    /// Build the process. `peer_address` is the peer's profile address, the
    /// only direct candidate the bridge dials. `peer_class` is the class
    /// the roster records for the peer.
    fn start(
        tag: &str,
        keypair: Arc<DeviceKeypair>,
        peer: PublicKey,
        peer_address: Option<SocketAddr>,
        peer_class: Option<&str>,
    ) -> Self {
        Self::start_with_control(tag, keypair, peer, peer_address, peer_class, false)
    }

    fn start_with_control(
        tag: &str,
        keypair: Arc<DeviceKeypair>,
        peer: PublicKey,
        peer_address: Option<SocketAddr>,
        peer_class: Option<&str>,
        signed_out: bool,
    ) -> Self {
        let root = temp_root(tag);
        let store = Arc::new(
            FedStore::open(&cortexkit_store::StorageDescriptor {
                module_id: "callosum".to_string(),
                storage_namespace: "default".to_string(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: root.join("store.db").to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        let mut peer_entry = serde_json::json!({
            "name": "other",
            "public_key_hex": peer.to_hex(),
            "expose_profile": "none",
            "bind_identity": {"project_root": ".", "session": "s"},
        });
        if let Some(address) = peer_address {
            peer_entry["address"] = serde_json::json!(address.to_string());
        }
        let profile = Profile::parse(
            &serde_json::json!({
                "device_key_path": "/tmp/leaf-bridge.key",
                "expose_profiles": {"none": {"expose": []}},
                "peers": [peer_entry],
            })
            .to_string(),
            keypair.public(),
        )
        .unwrap();
        let mut shared = Shared::for_test(Arc::clone(&keypair), profile, store, &root);
        let offline_control = signed_out.then(|| {
            let (handle, receiver) = cortexkit_fed_client::control::relay_control_channel();
            shared.relay_control = Some(handle);
            shared.health.set_rendezvous(RendezvousHealth::NotEnrolled);
            receiver
        });
        let shared = Arc::new(shared);
        let (mut runtimes, router, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        if peer_class == Some("computer") {
            entry.device_class = Some(DeviceClass::Computer);
        }
        let entry = shared.store.roster_upsert(peer, entry).unwrap();
        if let Some(class) = peer_class {
            crate::store::roster_cli_set_class(
                &root.join("store.db"),
                peer,
                entry.roster_version,
                None,
                class,
            )
            .unwrap();
        }
        let entry = shared.store.roster_entry(peer).unwrap().unwrap();
        runtime.publish_roster_entry_startup(peer, entry);
        let mut manager = ConnectionManager::new(runtimes.remove(0));
        let (prepare, mut connections) = mpsc::unbounded_channel::<RawConnection>();
        tokio::spawn(async move {
            loop {
                let raw = tokio::select! {
                    raw = connections.recv() => raw,
                    accepted = manager.runtime.accepted_rx.recv() => {
                        accepted
                    }
                };
                let Some(raw) = raw else {
                    break;
                };
                // A bridge hello never becomes an ordinary session.
                assert!(manager.prepare_session(raw).await.is_none());
            }
        });
        Self {
            root,
            keypair,
            shared,
            runtime,
            router: Arc::new(router),
            offline_control,
            prepare,
        }
    }

    fn run_listener(&self, listener: TcpListener, peer: PublicKey) {
        tokio::spawn(run_listener(
            listener,
            Arc::clone(&self.keypair),
            vec![peer],
            Arc::clone(&self.router),
            self.shared.probe_watch.clone(),
            self.shared.shutdown.clone(),
            Arc::clone(&self.shared.health),
        ));
    }

    fn key(&self) -> PublicKey {
        self.keypair.public()
    }

    fn admission(&self, peer: PublicKey) -> Arc<PeerAdmission> {
        Arc::clone(
            &self
                .runtime
                .peers
                .lock()
                .unwrap()
                .get(&peer)
                .expect("peer admission")
                .admission,
        )
    }

    /// Make this computer the hub, with `leaf_port` as its leaf port.
    fn be_hub(&self, leaf_port: Option<u16>) {
        let own = self.key().fingerprint();
        self.shared.store.hub_set(Some(&own), &own, None).unwrap();
        self.shared
            .store
            .hub_update_local_pin(&own, leaf_port.map(pin))
            .unwrap();
    }

    /// Learn from `hub`'s hello that it is the hub.
    fn follow_hub(&self, hub: PublicKey) {
        let captured = self
            .shared
            .store
            .roster_ceremony_counter(hub)
            .unwrap()
            .unwrap();
        let announcement = HubAnnouncement {
            choice: HubChoice {
                kind: "computer".into(),
                fingerprint: Some(hub.fingerprint()),
                generation: 1,
                set_by: hub.fingerprint(),
            },
            pin: Some(pin(7422)),
        };
        self.shared
            .store
            .record_session_facts(
                hub,
                captured,
                fed_store::store::HubHelloAttempt {
                    role_revision: 0,
                    pairing: Some(captured),
                },
                &HelloAnnouncement {
                    hub: Some(announcement),
                    ..Default::default()
                },
                unix_now_ms(),
            )
            .unwrap();
        assert_eq!(self.runtime.hub_read().unwrap()["hub"]["source"], "peer");
    }

    /// Hand `raw` to this computer's connection manager, as the listener or
    /// a relay redemption does.
    fn accept(&self, raw: RawConnection) {
        self.prepare.send(raw).unwrap();
    }
}

fn pin(leaf_port: u16) -> HubPin {
    HubPin {
        spki_sha256: "ab".repeat(32),
        leaf_port,
    }
}

/// Two keypairs ordered so that `lower_pubkey_initiates(first, second)`
/// equals `first_lower`.
fn ordered_keys(first_lower: bool) -> (Arc<DeviceKeypair>, Arc<DeviceKeypair>) {
    loop {
        let first = DeviceKeypair::generate().unwrap();
        let second = DeviceKeypair::generate().unwrap();
        if lower_pubkey_initiates(first.public(), second.public()) == first_lower {
            return (Arc::new(first), Arc::new(second));
        }
    }
}

/// A Noise connection from `dialer` to `listener`: the dialer's end, and the
/// listener's end as the connection its manager receives.
async fn noise_pair(
    dialer: &Shared,
    listener: &Shared,
    carrier: CarrierKind,
) -> (RawConnection, RawConnection) {
    let (mut a, mut b) = tokio::io::duplex(1 << 20);
    let pinned = [dialer.keypair.public()];
    let dial_capture = dialer
        .store
        .hub_hello_attempt(listener.keypair.public())
        .unwrap();
    let accept_capture = listener
        .store
        .hub_hello_attempt(dialer.keypair.public())
        .unwrap();
    let (dialed, accepted) = tokio::join!(
        initiate(&mut a, dialer.keypair.clone(), listener.keypair.public()),
        respond(&mut b, listener.keypair.clone(), &pinned),
    );
    let raw = |stream: tokio::io::DuplexStream, noise, hub_attempt| RawConnection {
        hub_attempt,
        stream: Box::new(stream),
        noise,
        local_attempt_id: None,
        source: CandidateSource::PersistedDiscovery,
        carrier,
        remote_endpoint: if carrier == CarrierKind::RelayWs {
            RemoteEndpoint::Relay
        } else {
            RemoteEndpoint::Unknown
        },
    };
    (
        raw(a, dialed.unwrap(), dial_capture),
        raw(b, accepted.unwrap(), accept_capture),
    )
}

/// A relay stand-in: the dialing computer's end of a pipe whose other end
/// its peer's connection manager redeems, as a relay grant would.
fn relay_through(dialer: &Computer, peer: &Computer) -> TestRelayDial {
    let dialer = Arc::clone(&dialer.shared);
    let peer_shared = Arc::clone(&peer.shared);
    let prepare = peer.prepare.clone();
    Arc::new(move |_| {
        let dialer = Arc::clone(&dialer);
        let peer_shared = Arc::clone(&peer_shared);
        let prepare = prepare.clone();
        Box::pin(async move {
            let (dialed, accepted) = noise_pair(&dialer, &peer_shared, CarrierKind::RelayWs).await;
            prepare.send(accepted).ok()?;
            Some(dialed)
        })
    })
}

/// A listener on `127.0.0.1` that hands each connection to the test.
async fn listen() -> (SocketAddr, mpsc::UnboundedReceiver<TcpStream>) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            if tx.send(stream).is_err() {
                return;
            }
        }
    });
    (address, rx)
}

/// The hub computer's real listener, reduced to its Noise responder pinning
/// `paired`: each accepted connection goes to the hub's connection manager.
async fn hub_listener(hub: &Computer, paired: PublicKey) -> SocketAddr {
    let (address, mut accepted) = listen().await;
    let keypair = Arc::clone(&hub.keypair);
    let store = Arc::clone(&hub.shared.store);
    let prepare = hub.prepare.clone();
    tokio::spawn(async move {
        while let Some(mut stream) = accepted.recv().await {
            let hub_attempt = store.hub_hello_attempt(paired).unwrap();
            let Ok(noise) =
                respond(&mut stream, std::sync::Arc::new(keypair.clone()), &[paired]).await
            else {
                continue;
            };
            let _ = prepare.send(RawConnection {
                hub_attempt,
                stream: Box::new(stream),
                noise,
                local_attempt_id: None,
                source: CandidateSource::StaticProfile,
                carrier: CarrierKind::Tcp,
                remote_endpoint: RemoteEndpoint::Unknown,
            });
        }
    });
    address
}

/// An ordinary session between the two computers that negotiated
/// `leaf-bridge-v1`, registered on the bridging computer. The hub side's
/// events are served by the same functions its peer session calls.
async fn ordinary_session(
    bridging: &Computer,
    hub: &Computer,
    carrier: CarrierKind,
) -> Arc<AtomicUsize> {
    let params = |name: &str| HelloParams {
        max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
        max_body_bytes: fed_core::profile::DEFAULT_MAX_BODY_BYTES,
        max_in_flight: 8,
        keepalive_interval_ms: fed_core::profile::DEFAULT_KEEPALIVE_MS,
        incarnation: uuid::Uuid::new_v4().to_string(),
        ledger_epoch: format!("ledger-{name}"),
        device_name: name.to_string(),
        features: vec![
            FEATURE_MGMT_V1.to_string(),
            FEATURE_LEAF_BRIDGE_V1.to_string(),
        ],
        connection_attempt_id: None,
        quantum_safe_link: true,
        app_version: None,
    };
    let (mut a, mut b) = if carrier == CarrierKind::Tcp {
        let (hub_end, bridging_end) = noise_pair(&hub.shared, &bridging.shared, carrier).await;
        (bridging_end, hub_end)
    } else {
        noise_pair(&bridging.shared, &hub.shared, carrier).await
    };
    let (ours_a, ours_b) = (params("bridging"), params("hub"));
    let (na, nb) = tokio::join!(
        exchange_hello(&mut a.stream, &mut a.noise, &ours_a),
        exchange_hello(&mut b.stream, &mut b.noise, &ours_b),
    );
    let (na, nb) = (na.unwrap(), nb.unwrap());
    assert!(na.peer_supports_leaf_bridge());
    let (driver_a, handle_a, mut events_a) =
        SessionDriver::new(a.stream, a.noise, na.clone(), ours_a);
    let (driver_b, handle_b, mut events_b) = SessionDriver::new(b.stream, b.noise, nb, ours_b);
    tokio::spawn(driver_a.run());
    tokio::spawn(driver_b.run());
    bridging
        .shared
        .leaf_bridges
        .note_ordinary_session(hub.key(), Some((&handle_a, &na, carrier)));
    let bridges = Arc::clone(&bridging.shared.leaf_bridges);
    let hub_key = hub.key();
    tokio::spawn(async move {
        while let Some(event) = events_a.recv().await {
            if let SessionEvent::Frame(frame) = event {
                if let FedHeader::BridgeRefused { bridge_id, code } = frame.header {
                    bridges.refuse_request(&bridge_id, hub_key, code);
                }
            }
        }
    });
    let shared = Arc::clone(&hub.shared);
    let admission = hub.admission(bridging.key());
    let bridging_key = bridging.key();
    let requests = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&requests);
    tokio::spawn(async move {
        while let Some(event) = events_b.recv().await {
            if let SessionEvent::Frame(frame) = event {
                if let FedHeader::BridgeRequest { bridge_id } = frame.header {
                    count.fetch_add(1, Ordering::Relaxed);
                    on_request(
                        Arc::clone(&shared),
                        Arc::clone(&admission),
                        BridgePeer {
                            public_key: bridging_key,
                            name: "bridging".into(),
                        },
                        bridge_id,
                        handle_b.clone(),
                    )
                    .await;
                }
            }
        }
    });
    requests
}

/// Two paired computers: the bridging one follows the hub, and the hub's
/// leaf port is a local listener the test drives.
struct Pair {
    bridging: Computer,
    hub: Computer,
    leaf: mpsc::UnboundedReceiver<TcpStream>,
    requests: Arc<AtomicUsize>,
}

/// `direct`: the bridging computer can dial the hub's listener.
/// `bridging_lower`: the bridging computer's key sorts first.
async fn pair(tag: &str, direct: bool, bridging_lower: bool) -> Pair {
    let (bridging_key, hub_key) = ordered_keys(bridging_lower);
    let (leaf_address, leaf) = listen().await;
    let hub = Computer::start(
        &format!("{tag}-hub"),
        hub_key,
        bridging_key.public(),
        None,
        Some("computer"),
    );
    let hub_address = if direct {
        Some(hub_listener(&hub, bridging_key.public()).await)
    } else {
        None
    };
    let bridging = Computer::start(
        &format!("{tag}-bridging"),
        bridging_key,
        hub.key(),
        hub_address,
        Some("computer"),
    );
    hub.be_hub(Some(leaf_address.port()));
    bridging.follow_hub(hub.key());
    let carrier = if direct {
        CarrierKind::Tcp
    } else {
        CarrierKind::RelayWs
    };
    let requests = ordinary_session(&bridging, &hub, carrier).await;
    Pair {
        bridging,
        hub,
        leaf,
        requests,
    }
}

/// Only the hub has a direct candidate. The spoke has a stale address for
/// the hub, like a device whose hub just restarted on a different port.
async fn reverse_pair(
    tag: &str,
    spoke_lower: bool,
    spoke_addr: Option<SocketAddr>,
    carrier: CarrierKind,
    signed_out: bool,
) -> Pair {
    let (spoke_key, hub_key) = ordered_keys(spoke_lower);
    let (leaf_address, leaf) = listen().await;
    let dead_hub_address = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let hub = Computer::start_with_control(
        &format!("{tag}-hub"),
        hub_key,
        spoke_key.public(),
        spoke_addr,
        Some("computer"),
        signed_out,
    );
    let bridging = Computer::start_with_control(
        &format!("{tag}-spoke"),
        spoke_key,
        hub.key(),
        Some(dead_hub_address.local_addr().unwrap()),
        Some("computer"),
        signed_out,
    );
    drop(dead_hub_address);
    hub.be_hub(Some(leaf_address.port()));
    bridging.follow_hub(hub.key());
    let requests = ordinary_session(&bridging, &hub, carrier).await;
    Pair {
        bridging,
        hub,
        leaf,
        requests,
    }
}

impl Pair {
    async fn open(&self) -> Result<u16, LeafBridgeRefusal> {
        tokio::time::timeout(
            WAIT,
            self.bridging
                .runtime
                .leaf_bridge_open(&self.hub.key().fingerprint()),
        )
        .await
        .expect("leaf_bridge_open must answer")
    }

    /// Open a bridge and connect ck-bus's side: the bridging computer's
    /// loopback connection and the hub's leaf connection. The hub connects
    /// its leaf port only once the leaf's first bytes arrive, so the loopback
    /// side sends a short greeting first, and the hub's leaf reads it.
    async fn connected(&mut self) -> (u16, TcpStream, TcpStream) {
        let port = self.open().await.expect("the bridge opens");
        let mut ckbus = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        assert!(
            self.leaf.try_recv().is_err(),
            "the hub must not connect its leaf port before the leaf sends anything"
        );
        ckbus.write_all(GREETING).await.unwrap();
        let mut leaf = tokio::time::timeout(WAIT, self.leaf.recv())
            .await
            .expect("the hub connects its leaf port")
            .unwrap();
        let mut greeting = vec![0u8; GREETING.len()];
        tokio::time::timeout(WAIT, leaf.read_exact(&mut greeting))
            .await
            .expect("the leaf's first bytes reach the hub's leaf port")
            .unwrap();
        assert_eq!(greeting, GREETING);
        (port, ckbus, leaf)
    }
}

/// The first bytes the test leaf sends, standing in for a TLS ClientHello.
const GREETING: &[u8] = b"leaf hello";

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(13).wrapping_add(seed))
        .collect()
}

/// Send `body` in through `from` and read it out of `to`.
async fn carry(from: &mut TcpStream, to: &mut TcpStream, body: &[u8]) {
    let (mut read, mut write) = to.split();
    let mut received = vec![0u8; body.len()];
    let (sent, got) = tokio::join!(from.write_all(body), read.read_exact(&mut received));
    sent.unwrap();
    got.unwrap();
    assert_eq!(received, body);
    let _ = write.flush().await;
}

/// Wait for `stream` to see its peer close.
async fn closes(stream: &mut TcpStream) {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(WAIT, stream.read_to_end(&mut rest))
        .await
        .expect("the connection must close");
    assert!(
        read.is_err() || rest.is_empty(),
        "unexpected bytes: {rest:?}"
    );
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("condition must become true");
}

/// The audit decisions recorded for leaf bridges, in order.
fn bridge_audit_rows(computer: &Computer) -> Vec<crate::store::AuditEvent> {
    crate::store::audit_cli_rows(&computer.root.join("store.db"))
        .unwrap()
        .into_iter()
        .filter(|row| row.tool == "leaf_bridge")
        .collect()
}

#[tokio::test]
async fn bridge_pump_and_slot_release_do_not_wait_for_audit() {
    let mut pair = pair("audit-stalled", true, true).await;
    let audit = Arc::new(tokio::sync::Barrier::new(2));
    *crate::lock_poison::lock(&pair.hub.shared.leaf_bridges.test_before_audit_append) =
        Some(Arc::clone(&audit));
    let port = pair.open().await.expect("the bridge opens");
    let mut ckbus = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    ckbus.write_all(GREETING).await.unwrap();
    let mut leaf = tokio::time::timeout(WAIT, pair.leaf.recv())
        .await
        .expect("the hub connects its leaf port")
        .unwrap();
    tokio::time::timeout(WAIT, audit.wait())
        .await
        .expect("the opened audit write is held at the barrier");
    let mut greeting = vec![0; GREETING.len()];
    tokio::time::timeout(WAIT, leaf.read_exact(&mut greeting))
        .await
        .expect("the first bytes must cross before the audit append can finish")
        .unwrap();
    assert_eq!(greeting, GREETING);

    drop(ckbus);
    closes(&mut leaf).await;
    wait_until(|| {
        pair.hub
            .shared
            .leaf_bridges
            .serving_count(pair.bridging.key())
            == 0
    })
    .await;
    assert!(bridge_audit_rows(&pair.hub).is_empty());

    tokio::time::timeout(WAIT, audit.wait())
        .await
        .expect("release the audit append");
    wait_until(|| bridge_audit_rows(&pair.hub).len() == 2).await;
    let rows = bridge_audit_rows(&pair.hub);
    assert_eq!(rows[0].decision, "bridge_opened");
    assert_eq!(rows[1].decision, "bridge_closed");
    assert_eq!(rows[0].incarnation, rows[1].incarnation);
}

#[tokio::test]
async fn direct_bridge_carries_bytes_both_ways_and_closes_with_ckbus() {
    let mut pair = pair("direct", true, true).await;
    let (port, mut ckbus, mut leaf) = pair.connected().await;
    // Larger than one Noise record each way.
    let up = pattern(3 * fed_core::transport::MAX_PLAINTEXT + 11, 1);
    let down = pattern(2 * fed_core::transport::MAX_PLAINTEXT + 7, 5);
    carry(&mut ckbus, &mut leaf, &up).await;
    carry(&mut leaf, &mut ckbus, &down).await;

    // The listener accepted its one connection and closed.
    assert!(
        TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .is_err(),
        "a second connection to the bridge port must be refused"
    );

    drop(ckbus);
    closes(&mut leaf).await;
    wait_until(|| {
        pair.hub
            .shared
            .leaf_bridges
            .serving_count(pair.bridging.key())
            == 0
    })
    .await;
    for computer in [&pair.bridging, &pair.hub] {
        wait_until(|| {
            bridge_audit_rows(computer)
                .iter()
                .any(|row| row.decision == "bridge_closed")
        })
        .await;
        let rows = bridge_audit_rows(computer);
        let closed = rows
            .iter()
            .find(|row| row.decision == "bridge_closed")
            .expect("a closed row");
        assert!(rows.iter().any(|row| row.decision == "bridge_opened"));
        let detail: serde_json::Value =
            serde_json::from_str(closed.detail.as_deref().unwrap()).unwrap();
        // The loopback side's greeting crossed before `up`.
        let up_len = GREETING.len() + up.len();
        let (to_leaf, from_leaf) = if computer.key() == pair.hub.key() {
            (up_len, down.len())
        } else {
            (down.len(), up_len)
        };
        assert_eq!(detail["to_leaf"], to_leaf as u64, "{detail}");
        assert_eq!(detail["from_leaf"], from_leaf as u64, "{detail}");
    }
}

#[tokio::test]
async fn closing_the_hub_leaf_closes_ckbus_connection() {
    let mut pair = pair("leaf-close", true, false).await;
    let (_, mut ckbus, mut leaf) = pair.connected().await;
    carry(&mut ckbus, &mut leaf, b"ping").await;
    drop(leaf);
    closes(&mut ckbus).await;
}

#[tokio::test]
async fn lower_key_bridging_computer_opens_the_relay_itself() {
    let mut pair = pair("relay-lower", false, true).await;
    let dial = relay_through(&pair.bridging, &pair.hub);
    pair.bridging.shared.leaf_bridges.set_test_relay_dial(dial);
    let (_, mut ckbus, mut leaf) = pair.connected().await;
    assert_eq!(pair.requests.load(Ordering::Relaxed), 0);
    carry(&mut ckbus, &mut leaf, &pattern(70_000, 2)).await;
    carry(&mut leaf, &mut ckbus, &pattern(9, 3)).await;
}

async fn assert_reverse_tcp_bridge(spoke_lower: bool) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mut pair = reverse_pair(
        "reverse-tcp",
        spoke_lower,
        Some(listener.local_addr().unwrap()),
        CarrierKind::Tcp,
        false,
    )
    .await;
    pair.bridging.run_listener(listener, pair.hub.key());
    let (_, mut ckbus, mut leaf) = pair.connected().await;
    carry(&mut ckbus, &mut leaf, b"spoke to hub").await;
    carry(&mut leaf, &mut ckbus, b"hub to spoke").await;
    assert_eq!(pair.requests.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn higher_key_spoke_opens_a_requested_bridge_through_the_tcp_listener() {
    assert_reverse_tcp_bridge(false).await;
}

#[tokio::test]
async fn lower_key_spoke_opens_a_requested_bridge_through_the_tcp_listener() {
    assert_reverse_tcp_bridge(true).await;
}

#[tokio::test]
async fn signed_out_computers_do_not_request_relay_grants() {
    for spoke_lower in [false, true] {
        let mut pair = reverse_pair("signed-out", spoke_lower, None, CarrierKind::Tcp, true).await;
        let fingerprint = pair.hub.key().fingerprint();
        let spoke_control = pair.bridging.offline_control.as_mut().unwrap();
        let hub_control = pair.hub.offline_control.as_mut().unwrap();
        tokio::select! {
            biased;
            _ = spoke_control.recv() => panic!("a signed-out spoke asked for a relay grant"),
            _ = hub_control.recv() => panic!("a signed-out hub asked for a relay grant"),
            result = tokio::time::timeout(WAIT, pair.bridging.runtime.leaf_bridge_open(&fingerprint)) => {
                assert_eq!(result.unwrap(), Err(LeafBridgeRefusal::Unavailable));
            }
        }
        assert_eq!(pair.requests.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test]
async fn lower_key_spoke_on_tcp_falls_back_to_relay_after_one_refusal() {
    let mut pair = reverse_pair("request-then-relay", true, None, CarrierKind::Tcp, false).await;
    let relay = relay_through(&pair.bridging, &pair.hub);
    let requests = Arc::clone(&pair.requests);
    pair.bridging
        .shared
        .leaf_bridges
        .set_test_relay_dial(Arc::new(move |peer| {
            assert_eq!(
                requests.load(Ordering::Relaxed),
                1,
                "the relay follows the refusal"
            );
            relay(peer)
        }));
    let (_, mut ckbus, mut leaf) = pair.connected().await;
    carry(&mut ckbus, &mut leaf, b"relay after refusal").await;
    assert_eq!(pair.requests.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn higher_key_hub_with_no_direct_address_refuses_without_admission() {
    let pair = reverse_pair("higher-no-address", true, None, CarrierKind::Tcp, false).await;
    let bridges = &pair.hub.shared.leaf_bridges;
    let relay = relay_through(&pair.hub, &pair.bridging);
    bridges.set_test_relay_dial(relay);
    let (send, mut entered) = mpsc::unbounded_channel();
    park_hub_reads(&pair.hub.shared.store, Arc::new(AtomicUsize::new(0)), send);
    tokio::select! {
        biased;
        Some(_) = entered.recv() => panic!("no-route request read the hub row"),
        verdict = pair.open() => assert_eq!(verdict, Err(LeafBridgeRefusal::Unavailable)),
    }
    assert_eq!(pair.requests.load(Ordering::Relaxed), 1);
    assert_eq!(bridges.serving_count(pair.bridging.key()), 0);
}

#[tokio::test]
async fn lower_key_spoke_on_a_relay_session_requests_reverse_tcp_only_after_relay_fails() {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mut pair = reverse_pair(
        "relay-then-request",
        true,
        Some(listener.local_addr().unwrap()),
        CarrierKind::RelayWs,
        false,
    )
    .await;
    pair.bridging.run_listener(listener, pair.hub.key());
    let relay_dials = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&relay_dials);
    let requests = Arc::clone(&pair.requests);
    pair.bridging
        .shared
        .leaf_bridges
        .set_test_relay_dial(Arc::new(move |_| {
            assert_eq!(requests.load(Ordering::Relaxed), 0);
            count.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { None })
        }));
    let (_, mut ckbus, mut leaf) = pair.connected().await;
    carry(&mut ckbus, &mut leaf, b"reverse after failed relay").await;
    assert_eq!(relay_dials.load(Ordering::Relaxed), 1);
    assert_eq!(pair.requests.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn former_hub_refuses_a_reverse_request_even_with_a_direct_address() {
    let (address, mut incoming) = listen().await;
    let pair = reverse_pair("former-hub", false, Some(address), CarrierKind::Tcp, false).await;
    pair.hub
        .shared
        .store
        .hub_set(None, &pair.hub.key().fingerprint(), None)
        .unwrap();
    let reads = Arc::new(StdMutex::new(Vec::new()));
    record_hub_reads(&pair.hub.shared.store, Arc::clone(&reads));
    tokio::select! {
        biased;
        Some(_) = incoming.recv() => panic!("a former hub dialed a bridge"),
        verdict = pair.open() => assert_eq!(verdict, Err(LeafBridgeRefusal::Unavailable)),
    }
    assert_eq!(
        reads.lock().unwrap().len(),
        1,
        "the former hub checks admission"
    );
    assert_eq!(
        pair.hub
            .shared
            .leaf_bridges
            .serving_count(pair.bridging.key()),
        0
    );
}

#[tokio::test]
async fn revocation_cancels_the_hubs_direct_dial_and_releases_the_serving_slot() {
    let (address, mut incoming) = listen().await;
    let pair = reverse_pair(
        "revoke-reverse",
        true,
        Some(address),
        CarrierKind::Tcp,
        false,
    )
    .await;
    let peer = pair.bridging.key();
    let bridges = &pair.hub.shared.leaf_bridges;
    let revoke = async {
        let mut raw = tokio::time::timeout(WAIT, incoming.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(
            WAIT,
            respond(&mut raw, pair.bridging.keypair.clone(), &[pair.hub.key()]),
        )
        .await
        .unwrap()
        .unwrap();
        // Withhold the responder's hello so the hub cannot finish opening
        // the bridge before we revoke the spoke.
        assert_eq!(bridges.serving_count(peer), 1);
        let started = TokioInstant::now();
        let revoked = pair
            .hub
            .shared
            .store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Revoked, 0))
            .unwrap();
        pair.hub.admission(peer).publish_roster_downgrade(revoked);
        bridges.close_peer(peer);
        closes(&mut raw).await;
        wait_until(|| bridges.serving_count(peer) == 0).await;
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "revocation must not wait for the ten-second hello timeout"
        );
    };
    let (verdict, ()) = tokio::join!(pair.open(), revoke);
    assert_eq!(verdict, Err(LeafBridgeRefusal::Unavailable));
    assert_eq!(pair.requests.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn higher_key_bridging_computer_asks_the_hub_to_dial() {
    let mut pair = pair("relay-higher", false, false).await;
    let dial = relay_through(&pair.hub, &pair.bridging);
    pair.hub.shared.leaf_bridges.set_test_relay_dial(dial);
    let (_, mut ckbus, mut leaf) = pair.connected().await;
    carry(&mut ckbus, &mut leaf, &pattern(70_000, 4)).await;
    carry(&mut leaf, &mut ckbus, &pattern(70_000, 6)).await;
    assert_eq!(pair.bridging.shared.leaf_bridges.pending_requests(), 0);
}

#[tokio::test]
async fn higher_key_bridging_computer_reports_the_hub_refusal() {
    // The hub's own row does not name it, so it refuses before dialing.
    let pair = pair("relay-refused", false, false).await;
    let dial = relay_through(&pair.hub, &pair.bridging);
    pair.hub.shared.leaf_bridges.set_test_relay_dial(dial);
    pair.hub
        .shared
        .store
        .hub_set(None, &pair.hub.key().fingerprint(), None)
        .unwrap();
    assert_eq!(pair.open().await, Err(LeafBridgeRefusal::Unavailable));
    assert_eq!(pair.bridging.shared.leaf_bridges.pending_requests(), 0);
}

/// Dial the bridging computer as the hub would on a request, carrying
/// `bridge_id`, and return the code it closes with.
async fn requested_bridge_verdict(pair: &Pair, bridge_id: &str) -> String {
    let (mut dialed, accepted) = noise_pair(
        &pair.hub.shared,
        &pair.bridging.shared,
        CarrierKind::RelayWs,
    )
    .await;
    pair.bridging.accept(accepted);
    let hello = exchange_leaf_bridge_hello(
        &mut dialed.stream,
        &mut dialed.noise,
        &bridge_hello_params(&pair.hub.shared),
        Some(bridge_id),
    )
    .await
    .unwrap();
    assert!(hello.quantum_safe, "a bridge the hub computer dials");
    let mut reader = RecordReader::new();
    match await_bridge_ready(
        &mut dialed.stream,
        &mut dialed.noise,
        &mut reader,
        tokio::time::Instant::now() + WAIT,
    )
    .await
    {
        Err(BridgeSetupError::Bye(code)) => code,
        other => panic!("expected a bye, got {other:?}"),
    }
}

#[tokio::test]
async fn requested_bridges_need_a_live_single_use_request_from_the_hub() {
    let pair = pair("request-ids", false, false).await;
    let bridges = &pair.bridging.shared.leaf_bridges;

    // Never requested.
    assert_eq!(
        requested_bridge_verdict(&pair, &mint_bridge_id()).await,
        BYE_BRIDGE_UNAVAILABLE
    );

    // Expired.
    let (expired, _answer) = bridges.register_request(
        pair.hub.key(),
        tokio::time::Instant::now() - Duration::from_secs(1),
    );
    assert_eq!(
        requested_bridge_verdict(&pair, &expired).await,
        BYE_BRIDGE_UNAVAILABLE
    );

    // Claimed once, then replayed.
    let (id, answer) = bridges.register_request(
        pair.hub.key(),
        tokio::time::Instant::now() + BRIDGE_REQUEST_TTL,
    );
    let (mut dialed, accepted) = noise_pair(
        &pair.hub.shared,
        &pair.bridging.shared,
        CarrierKind::RelayWs,
    )
    .await;
    pair.bridging.accept(accepted);
    exchange_leaf_bridge_hello(
        &mut dialed.stream,
        &mut dialed.noise,
        &bridge_hello_params(&pair.hub.shared),
        Some(&id),
    )
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(WAIT, answer).await.unwrap(),
        Ok(RequestAnswer::Dialed(_))
    ));
    assert_eq!(
        requested_bridge_verdict(&pair, &id).await,
        BYE_BRIDGE_UNAVAILABLE
    );

    // A request sent to one peer cannot be answered by another.
    let other = DeviceKeypair::generate().unwrap().public();
    let (foreign, _answer) =
        bridges.register_request(other, tokio::time::Instant::now() + BRIDGE_REQUEST_TTL);
    assert!(bridges.claim_request(&foreign, pair.hub.key()).is_none());

    // A live request, but the dialer is no longer this computer's hub.
    let (live, _answer) = bridges.register_request(
        pair.hub.key(),
        tokio::time::Instant::now() + BRIDGE_REQUEST_TTL,
    );
    let own = pair.bridging.key().fingerprint();
    pair.bridging
        .shared
        .store
        .hub_set(Some(&own), &own, None)
        .unwrap();
    assert_eq!(
        requested_bridge_verdict(&pair, &live).await,
        BYE_BRIDGE_UNAVAILABLE
    );
}

/// Dial the hub computer with a bridge hello and return how it answers:
/// `Ok` for `bridge_ready`, else the `bye` code.
async fn hub_verdict(bridging: &Computer, hub: &Computer) -> Result<(), String> {
    let (mut dialed, accepted) = noise_pair(&bridging.shared, &hub.shared, CarrierKind::Tcp).await;
    hub.accept(accepted);
    let hello = exchange_leaf_bridge_hello(
        &mut dialed.stream,
        &mut dialed.noise,
        &bridge_hello_params(&bridging.shared),
        None,
    )
    .await
    .unwrap();
    assert!(hello.quantum_safe, "a bridge the bridging computer dials");
    let mut reader = RecordReader::new();
    let verdict = await_bridge_ready(
        &mut dialed.stream,
        &mut dialed.noise,
        &mut reader,
        tokio::time::Instant::now() + WAIT,
    )
    .await;
    match verdict {
        Ok(()) => {
            // Keep the bridge open for the caller's count of open bridges.
            tokio::spawn(async move {
                let _held = dialed;
                std::future::pending::<()>().await;
            });
            Ok(())
        }
        Err(BridgeSetupError::Bye(code)) => Err(code),
        Err(other) => panic!("unexpected bridge setup failure: {other:?}"),
    }
}

#[tokio::test]
async fn a_refused_leaf_port_closes_the_bridge_once_the_leaf_speaks() {
    let mut pair = pair("refused-leaf", true, true).await;
    let closed_port = {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        listener.local_addr().unwrap().port()
    };
    pair.hub.be_hub(Some(closed_port));
    let port = pair.open().await.expect("the bridge opens");
    let mut ckbus = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    ckbus.write_all(GREETING).await.unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(WAIT, ckbus.read_to_end(&mut rest))
        .await
        .expect("the bridge closes when the hub's leaf port refuses");
    assert!(read.is_err() || rest.is_empty());
    assert!(pair.leaf.try_recv().is_err());
}

/// ck-bus on the hub computer. It answers `ckbus.hub_identity_read` with this.
struct Ckbus(Result<serde_json::Value, String>);

#[async_trait::async_trait]
impl crate::subc::LocalManagementCall for Ckbus {
    async fn call_management(
        &self,
        module: &str,
        body: Vec<u8>,
        _: Duration,
    ) -> Result<Vec<u8>, String> {
        assert_eq!(module, "ckbus");
        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(request["method"], "ckbus.hub_identity_read");
        self.0
            .clone()
            .map(|reply| serde_json::to_vec(&serde_json::json!({"result": reply})).unwrap())
    }
}

/// ck-bus moved its hub, and another program accepts connections on the old
/// port. The next bridge finds the hub all the same, and the other computers
/// hear of the new port.
#[tokio::test]
async fn a_bridge_goes_to_the_port_that_the_hub_has_now() {
    let mut pair = pair("moved-hub", true, true).await;
    let here = pair.hub.shared.store.hub_read().unwrap().unwrap().pin;
    let (other_program, mut wrong) = listen().await;
    pair.hub.be_hub(Some(other_program.port()));
    let told = pair.hub.shared.health.own_record_sessions().generation();
    let ckbus = |answer| {
        let answer: Arc<dyn crate::subc::LocalManagementCall> = Arc::new(Ckbus(answer));
        *pair.hub.shared.leaf_bridges.test_ckbus.lock().unwrap() = Some(answer);
    };
    ckbus(Ok(here.as_ref().unwrap().to_wire()));

    let (_, mut ckbus_side, mut leaf) = pair.connected().await;
    carry(&mut ckbus_side, &mut leaf, &pattern(5_000, 3)).await;
    assert!(wrong.try_recv().is_err());
    let store = Arc::clone(&pair.hub.shared.store);
    wait_until(|| store.hub_read().unwrap().unwrap().pin == here).await;
    let sessions = pair.hub.shared.health.own_record_sessions();
    wait_until(|| sessions.generation() == told + 1).await;
}

/// A hub can come back with a new key on the port that it had.
#[tokio::test]
async fn a_bridge_tells_the_other_computers_of_the_hubs_new_key() {
    let mut pair = pair("new-hub-key", true, true).await;
    let shared = Arc::clone(&pair.hub.shared);
    let mut pin = shared.store.hub_read().unwrap().unwrap().pin.unwrap();
    pin.spki_sha256 = "e".repeat(64);
    let answer: Arc<dyn crate::subc::LocalManagementCall> = Arc::new(Ckbus(Ok(pin.to_wire())));
    *shared.leaf_bridges.test_ckbus.lock().unwrap() = Some(answer);
    let told = shared.health.own_record_sessions().generation();
    pair.connected().await;
    wait_until(|| shared.store.hub_read().unwrap().unwrap().pin.as_ref() == Some(&pin)).await;
    wait_until(|| shared.health.own_record_sessions().generation() == told + 1).await;
}

/// While ck-bus doesn't answer, for example because it restarts, a bridge uses
/// the last known port. Once ck-bus says that it has no hub, it uses none.
#[tokio::test]
async fn a_bridge_without_a_new_port_uses_the_last_one_until_the_hub_is_gone() {
    let mut pair = pair("silent-ckbus", true, true).await;
    let known = pair.hub.shared.store.hub_read().unwrap().unwrap().pin;
    let shared = Arc::clone(&pair.hub.shared);
    let ckbus = |answer| {
        let answer: Arc<dyn crate::subc::LocalManagementCall> = Arc::new(Ckbus(answer));
        *shared.leaf_bridges.test_ckbus.lock().unwrap() = Some(answer);
    };
    ckbus(Err("restarting".into()));
    let (_, mut ckbus_side, mut leaf) = pair.connected().await;
    carry(&mut ckbus_side, &mut leaf, &pattern(5_000, 3)).await;
    assert_eq!(shared.store.hub_read().unwrap().unwrap().pin, known);

    ckbus(Ok(serde_json::json!({"hub": null})));
    let port = pair.open().await.expect("the bridge opens");
    let mut late = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    late.write_all(GREETING).await.unwrap();
    closes(&mut late).await;
    assert!(pair.leaf.try_recv().is_err());
    wait_until(|| shared.store.hub_read().unwrap().unwrap().pin.is_none()).await;
}

#[tokio::test]
async fn hub_admission_refusals_answer_typed_byes() {
    let mut pair = pair("admission", false, true).await;
    let (bridging, hub) = (&pair.bridging, &pair.hub);

    // Two bridges per peer, then busy.
    assert_eq!(hub_verdict(bridging, hub).await, Ok(()));
    assert_eq!(hub_verdict(bridging, hub).await, Ok(()));
    assert_eq!(hub_verdict(bridging, hub).await, Err(BYE_BUSY.to_string()));
    while pair.leaf.try_recv().is_ok() {}

    // The hub does not know its leaf port.
    let (bridging, hub) = (&pair.bridging, &pair.hub);
    hub.shared.leaf_bridges.close_peer(bridging.key());
    wait_until(|| hub.shared.leaf_bridges.serving_count(bridging.key()) == 0).await;
    hub.be_hub(None);
    assert_eq!(
        hub_verdict(bridging, hub).await,
        Err(BYE_BRIDGE_UNAVAILABLE.to_string())
    );

    // This computer is not the hub.
    hub.shared
        .store
        .hub_set(None, &hub.key().fingerprint(), None)
        .unwrap();
    assert_eq!(
        hub_verdict(bridging, hub).await,
        Err(BYE_BRIDGE_UNAVAILABLE.to_string())
    );

    // The other computer can still name this hub and cache its pin when this
    // computer detaches from the other computer. A private port is not a shared one.
    hub.shared
        .store
        .hub_set(
            Some(&bridging.key().fingerprint()),
            &hub.key().fingerprint(),
            None,
        )
        .unwrap();
    hub.follow_hub(bridging.key());
    let shared = hub.shared.store.hub_read().unwrap();
    rusqlite::Connection::open(hub.root.join("store.db"))
        .unwrap()
        .execute_batch(
            "INSERT INTO hub_detachment (singleton, previous_generation, finalized)
             VALUES (1, '007', 1)",
        )
        .unwrap();
    assert!(hub
        .shared
        .store
        .hub_update_local_pin(&hub.key().fingerprint(), Some(pin(7422)))
        .unwrap());
    assert_eq!(
        hub_verdict(bridging, hub).await,
        Err(BYE_BRIDGE_UNAVAILABLE.to_string())
    );
    assert!(matches!(
        hub.runtime
            .leaf_bridge_target(&bridging.key().fingerprint()),
        Err(LeafBridgeRefusal::NotHub)
    ));
    assert_eq!(hub.shared.store.hub_read().unwrap(), shared);
}

/// Report each read and park its blocking worker until the test releases it.
fn park_hub_reads(
    store: &Arc<FedStore>,
    reads: Arc<AtomicUsize>,
    entered: mpsc::UnboundedSender<std::sync::mpsc::Sender<()>>,
) {
    let weak = Arc::downgrade(store);
    store
        .fault_hooks()
        .arm_callback(crate::store::FaultPoint::HubRead, move || {
            if let Some(store) = weak.upgrade() {
                park_hub_reads(&store, Arc::clone(&reads), entered.clone());
            }
            reads.fetch_add(1, Ordering::Relaxed);
            let (release, blocked) = std::sync::mpsc::channel();
            if entered.send(release).is_ok() {
                let _ = blocked.recv_timeout(WAIT);
            }
        });
}

async fn assert_reverse_busy_without_a_read(
    pair: &Pair,
    entered: &mut mpsc::UnboundedReceiver<std::sync::mpsc::Sender<()>>,
) {
    tokio::select! {
        biased;
        Some(_) = entered.recv() => panic!("a reverse request scheduled a hub read at capacity"),
        verdict = pair.open() => assert_eq!(verdict, Err(LeafBridgeRefusal::Busy)),
    }
}

#[tokio::test]
async fn reverse_relay_admission_skips_the_store_at_serving_capacity() {
    let pair = pair("reverse-full", false, false).await;
    let bridges = &pair.hub.shared.leaf_bridges;
    bridges.set_test_relay_dial(Arc::new(|_| Box::pin(async { None })));
    let _slots: Vec<_> = (0..BRIDGES_PER_PEER_MAX)
        .map(|_| bridges.serving_slot(pair.bridging.key()).unwrap())
        .collect();
    let reads = Arc::new(AtomicUsize::new(0));
    let (send, mut entered) = mpsc::unbounded_channel();
    park_hub_reads(&pair.hub.shared.store, Arc::clone(&reads), send);

    assert_reverse_busy_without_a_read(&pair, &mut entered).await;
    assert_eq!(reads.load(Ordering::Relaxed), 0);
    assert_eq!(bridges.test_reverse_admissions.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn reverse_relay_admission_stays_bounded_until_blocking_reads_finish() {
    let pair = pair("reverse-pending", false, false).await;
    let bridges = &pair.hub.shared.leaf_bridges;
    bridges.set_test_relay_dial(Arc::new(|_| Box::pin(async { None })));
    let reads = Arc::new(AtomicUsize::new(0));
    let (send, mut entered) = mpsc::unbounded_channel();
    park_hub_reads(&pair.hub.shared.store, Arc::clone(&reads), send);

    let mut pending = Vec::new();
    let mut held = Vec::new();
    for _ in 0..2 {
        let runtime = pair.bridging.runtime.clone();
        let fingerprint = pair.hub.key().fingerprint();
        pending.push(tokio::spawn(async move {
            runtime.leaf_bridge_open(&fingerprint).await
        }));
        held.push(
            tokio::time::timeout(WAIT, entered.recv())
                .await
                .unwrap()
                .unwrap(),
        );
    }
    assert_eq!(bridges.serving_count(pair.bridging.key()), 0);
    assert_reverse_busy_without_a_read(&pair, &mut entered).await;

    // The requests have timed out, but the blocking closures still own both
    // preparation slots. They must not leave space for another queued read.
    tokio::time::pause();
    tokio::time::advance(HUB_ROW_READ_BOUND).await;
    tokio::time::resume();
    for request in pending {
        let verdict = tokio::time::timeout(WAIT, request).await.unwrap().unwrap();
        assert_eq!(verdict, Err(LeafBridgeRefusal::Unavailable));
    }
    assert_reverse_busy_without_a_read(&pair, &mut entered).await;
    assert_eq!(reads.load(Ordering::Relaxed), 2);
    assert_eq!(bridges.test_reverse_admissions.load(Ordering::Relaxed), 2);
    drop(held);
}

/// Collect in `readers` on which threads the hub row of `store` is read. The
/// hook re-arms itself, because each armed callback fires once.
fn record_hub_reads(store: &Arc<FedStore>, readers: Arc<StdMutex<Vec<std::thread::ThreadId>>>) {
    // The store owns the hook, so the hook mustn't keep the store alive.
    let armed_on = Arc::downgrade(store);
    store
        .fault_hooks()
        .arm_callback(crate::store::FaultPoint::HubRead, move || {
            readers.lock().unwrap().push(std::thread::current().id());
            if let Some(store) = armed_on.upgrade() {
                record_hub_reads(&store, readers);
            }
        });
}

#[tokio::test]
async fn a_hub_row_read_never_runs_on_the_async_runtime() {
    // The test runtime has one thread, this one. A slow read on it would stop
    // every other task meanwhile.
    let pair = pair("hub-row-readers", false, true).await;
    let readers = Arc::new(StdMutex::new(Vec::new()));
    record_hub_reads(&pair.hub.shared.store, Arc::clone(&readers));
    let verdict = tokio::time::timeout(WAIT, hub_verdict(&pair.bridging, &pair.hub))
        .await
        .expect("admission must answer");
    assert_eq!(verdict, Ok(()));
    let readers = readers.lock().unwrap();
    // Building the hello, revalidating it before sending, and checking bridge admission.
    assert!(readers.len() >= 3);
    assert!(!readers.contains(&std::thread::current().id()));
}

#[tokio::test]
async fn hub_refuses_a_peer_that_is_not_a_computer() {
    for class in [None, Some("app")] {
        let (bridging_key, hub_key) = ordered_keys(true);
        let (leaf_address, _leaf) = listen().await;
        let hub = Computer::start(
            "not-computer-hub",
            hub_key,
            bridging_key.public(),
            None,
            class,
        );
        let bridging = Computer::start(
            "not-computer-bridging",
            bridging_key,
            hub.key(),
            None,
            Some("computer"),
        );
        hub.be_hub(Some(leaf_address.port()));
        assert_eq!(
            hub_verdict(&bridging, &hub).await,
            Err(BYE_BRIDGE_UNAVAILABLE.to_string()),
            "class {class:?}"
        );
    }
}

#[tokio::test]
async fn bridge_open_needs_a_negotiated_ordinary_session_to_the_hub() {
    let pair = pair("no-session", true, true).await;
    let shared = &pair.bridging.shared;
    let hub = pair.hub.key();
    shared
        .leaf_bridges
        .lock()
        .ordinary
        .get_mut(&hub)
        .unwrap()
        .bridges = false;
    assert_eq!(pair.open().await, Err(LeafBridgeRefusal::Unsupported));
    shared.leaf_bridges.note_ordinary_session(hub, None);
    for (account, why) in [
        (RendezvousHealth::Connected, HubAway::PeerAway),
        (RendezvousHealth::Unreachable, HubAway::PeerAway),
        // It can't sign in while it waits for the approval.
        (RendezvousHealth::WaitingForApproval, HubAway::PeerAway),
        (RendezvousHealth::NotEnrolled, HubAway::SignedOut),
        (RendezvousHealth::DeviceRemoved, HubAway::SignedOut),
    ] {
        shared.health.set_rendezvous(account);
        assert_eq!(
            pair.open().await,
            Err(LeafBridgeRefusal::Away(why)),
            "{account:?}"
        );
    }
    let other = DeviceKeypair::generate().unwrap().public().fingerprint();
    assert_eq!(
        pair.bridging.runtime.leaf_bridge_open(&other).await,
        Err(LeafBridgeRefusal::NotHub)
    );
}

#[tokio::test]
async fn unpairing_the_hub_closes_its_bridges() {
    let mut pair = pair("unpair", true, true).await;
    let (_, mut ckbus, mut leaf) = pair.connected().await;
    carry(&mut ckbus, &mut leaf, b"x").await;
    pair.bridging.shared.leaf_bridges.close_peer(pair.hub.key());
    closes(&mut ckbus).await;
    closes(&mut leaf).await;
}

/// After a sleep or in another network, nothing arrives on the bridge any more,
/// and no write fails for minutes. The ordinary session notices, on both sides.
#[tokio::test]
async fn a_silent_bridge_ends_after_the_silent_session_beside_it() {
    const LIMIT: u64 = 45;
    for on_hub in [false, true] {
        let clock = crate::runtime::wake::TurnedClock::new();
        let mut pair = pair("silent", true, true).await;
        let (_, mut ckbus, mut leaf) = pair.connected().await;
        let (side, peer) = if on_hub {
            (&pair.hub.shared, pair.bridging.key())
        } else {
            (&pair.bridging.shared, pair.hub.key())
        };
        let session_went_stale = || {
            let limit = Duration::from_secs(LIMIT);
            side.leaf_bridges.ordinary_session_stale(peer, limit);
        };
        clock.sleep(LIMIT);
        // Something arrives on both ends of the bridge.
        carry(&mut ckbus, &mut leaf, b"up").await;
        carry(&mut leaf, &mut ckbus, b"down").await;
        session_went_stale();
        carry(&mut ckbus, &mut leaf, b"still up").await;
        carry(&mut leaf, &mut ckbus, b"still down").await;

        clock.sleep(LIMIT);
        session_went_stale();
        closes(&mut ckbus).await;
        closes(&mut leaf).await;
        let hub = &pair.hub.shared.leaf_bridges;
        wait_until(|| hub.serving_count(pair.bridging.key()) == 0).await;
        wait_until(|| !side.leaf_bridges.has_stop_entry(peer)).await;
    }
}

#[tokio::test]
async fn hub_unpair_between_admission_and_stop_registration_prevents_leaf_connect() {
    let mut pair = pair("hub-unpair-before-stop", true, true).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    *crate::lock_poison::lock(&pair.hub.shared.leaf_bridges.test_before_hub_stop) =
        Some(Arc::clone(&barrier));
    let port = pair.open().await.expect("the hub admitted the bridge");
    let mut ckbus = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    ckbus.write_all(GREETING).await.unwrap();

    let peer = pair.bridging.key();
    let revoked = pair
        .hub
        .shared
        .store
        .roster_commit(peer, RosterEntry::local(LocalTrust::Revoked, 0))
        .unwrap();
    let admission = pair.hub.admission(peer);
    admission.publish_roster_downgrade(revoked);
    assert!(!admission.new_session_allowed());
    pair.hub.shared.leaf_bridges.close_peer(peer);
    tokio::time::timeout(WAIT, barrier.wait())
        .await
        .expect("the admitted bridge reaches the stop registration barrier");

    tokio::select! {
        biased;
        Some(_) = pair.leaf.recv() => panic!("the hub connected the leaf port after unpair"),
        () = closes(&mut ckbus) => {}
    }
}

/// Run `action` when the hub checks bridge admission while the bridging
/// computer waits for `bridge_ready`. Skip the two reads for the hub's hello
/// (building and revalidating the announcement).
fn on_bridge_admission_hub_read(store: &Arc<FedStore>, action: impl FnOnce() + Send + 'static) {
    on_hub_read(store, 3, action);
}

fn on_hub_read(store: &Arc<FedStore>, read: usize, action: impl FnOnce() + Send + 'static) {
    let weak = Arc::downgrade(store);
    store
        .fault_hooks()
        .arm_callback(crate::store::FaultPoint::HubRead, move || {
            if read == 1 {
                action();
            } else if let Some(store) = weak.upgrade() {
                on_hub_read(&store, read - 1, action);
            }
        });
}

#[tokio::test]
async fn bridging_unpair_during_the_dial_refuses_the_bridge() {
    let mut pair = pair("bridging-unpair-during-dial", true, true).await;
    let hub = pair.hub.key();
    let store = Arc::clone(&pair.bridging.shared.store);
    let bridges = Arc::clone(&pair.bridging.shared.leaf_bridges);
    let admission = pair.bridging.admission(hub);
    let unpaired = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&unpaired);
    // Unpair the hub on the bridging computer while it waits for
    // `bridge_ready`, in the order the peer manager uses: publish the
    // downgrade, then close the peer's bridges.
    on_bridge_admission_hub_read(&pair.hub.shared.store, move || {
        let revoked = store
            .roster_commit(hub, RosterEntry::local(LocalTrust::Revoked, 0))
            .unwrap();
        admission.publish_roster_downgrade(revoked);
        bridges.close_peer(hub);
        counted.fetch_add(1, Ordering::SeqCst);
    });

    assert_eq!(pair.open().await, Err(LeafBridgeRefusal::Unavailable));
    assert_eq!(
        unpaired.load(Ordering::SeqCst),
        1,
        "the unpair ran during the dial"
    );
    assert!(
        pair.leaf.try_recv().is_err(),
        "the hub's leaf port never got a connection"
    );
    assert!(
        !pair.bridging.shared.leaf_bridges.has_stop_entry(hub),
        "the refused bridge leaves no stop entry for the removed peer"
    );
}

#[tokio::test]
async fn a_finished_bridge_leaves_no_stop_entry() {
    let mut pair = pair("stop-entry-released", true, true).await;
    let hub = pair.hub.key();
    let (_, mut ckbus, mut leaf) = pair.connected().await;
    carry(&mut ckbus, &mut leaf, b"x").await;
    assert!(pair.bridging.shared.leaf_bridges.has_stop_entry(hub));
    drop(ckbus);
    closes(&mut leaf).await;
    wait_until(|| !pair.bridging.shared.leaf_bridges.has_stop_entry(hub)).await;
}

#[tokio::test]
async fn an_unused_bridge_port_closes_after_the_accept_window() {
    let mut pair = pair("accept-window", true, true).await;
    let port = pair.open().await.expect("the bridge opens");
    tokio::time::pause();
    tokio::time::sleep(BRIDGE_ACCEPT_WINDOW + Duration::from_secs(1)).await;
    tokio::time::resume();
    // No leaf bytes ever crossed, so the hub never connected its leaf port.
    assert!(pair.leaf.try_recv().is_err());
    assert!(
        TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .is_err(),
        "the port must be closed once its window passed"
    );
    wait_until(|| {
        bridge_audit_rows(&pair.bridging)
            .iter()
            .any(|row| row.decision == "bridge_closed")
    })
    .await;
}
