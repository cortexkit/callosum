// What an app's link shows when this computer stops, over the real listener and
// with the client library's own reconnecting link.

use super::*;
use cortexkit_fed_client::{
    AwayReason, ClientCoordinator, ClientStore, LeafDialConfig, LinkStatus, ReconnectingSession,
};
use fed_app_stdio::MemoryStore;
use std::net::SocketAddr;
use subc_client_rs::RouteCloseReason;

const LIMIT: Duration = Duration::from_secs(30);

/// One run of this computer's program, from its start to its shutdown.
pub(super) struct Instance {
    pub(super) shared: Arc<Shared>,
    pub(super) address: SocketAddr,
    control: Arc<RendezvousRuntime>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Instance {
    pub(super) async fn start(
        key: &Arc<DeviceKeypair>,
        store: &Arc<FedStore>,
        root: &Path,
        app: PublicKey,
        address: SocketAddr,
    ) -> Self {
        let listener = TcpListener::bind(address).await.unwrap();
        Self::serve(key, store, root, app, None, listener).await
    }

    /// Serve `device`, and dial it at `dial` if that is given.
    pub(super) async fn serve(
        key: &Arc<DeviceKeypair>,
        store: &Arc<FedStore>,
        root: &Path,
        device: PublicKey,
        dial: Option<SocketAddr>,
        listener: TcpListener,
    ) -> Self {
        let mut peer = json!({
            "name": "app",
            "public_key_hex": device.to_hex(),
            "bind_identity": {"session": "app"},
        });
        if let Some(address) = dial {
            peer["address"] = address.to_string().into();
        }
        let profile = Profile::parse(&json!({"peers": [peer]}).to_string(), key.public()).unwrap();
        let shared = Shared::for_test(Arc::clone(key), profile, Arc::clone(store), root);
        Self::run(shared, device, listener)
    }

    /// Serve `device` as this program's settings say.
    pub(super) fn run(shared: Shared, device: PublicKey, listener: TcpListener) -> Self {
        Self::listen(shared, listener, Some(device))
    }

    async fn managed(shared: Shared) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self::listen(shared, listener, None)
    }

    fn listen(shared: Shared, listener: TcpListener, explicit_pin: Option<PublicKey>) -> Self {
        let shared = Arc::new(shared);
        shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(local_catalog(1)))));
        let (runtimes, router, control) = build_runtimes_with_control(Arc::clone(&shared));
        for (device, entry) in shared.store.roster_entries().unwrap() {
            control.publish_roster_entry_startup(device, entry);
        }
        let address = listener.local_addr().unwrap();
        let mut tasks: Vec<_> = runtimes
            .into_iter()
            .map(|runtime| tokio::spawn(runtime.run()))
            .collect();
        let listen = Arc::clone(&shared);
        tasks.push(tokio::spawn(async move {
            let key = Arc::clone(&listen.keypair);
            let router = Arc::new(router);
            let shutdown = listen.shutdown.clone();
            let health = Arc::clone(&listen.health);
            if let Some(device) = explicit_pin {
                run_listener(
                    listener,
                    key,
                    vec![device],
                    router,
                    Default::default(),
                    shutdown,
                    health,
                )
                .await;
            } else {
                run_managed_listener(listener, key, router, Default::default(), shutdown, health)
                    .await;
            }
        }));
        Self {
            shared,
            address,
            control,
            tasks,
        }
    }

    /// Wait until this computer has taken the app's session over. The app counts
    /// as connected a moment earlier, and a computer that stops in between ends
    /// the connection without a goodbye.
    pub(super) async fn session_is_open(&self, app: PublicKey) {
        timeout(LIMIT, async {
            while self.shared.health.peer_snapshot(app)["tunnel"] != "established" {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the computer never took the session over");
    }

    /// Stop as the daemon has it done: drain notices first, then the shutdown.
    pub(super) async fn stop(self, notices: &[RouteCloseReason]) {
        let drain = self.shared.health.serving_drain();
        for reason in notices {
            drain.begin_draining_for(reason);
        }
        self.shared.shutdown.cancel();
        for task in self.tasks {
            timeout(LIMIT, task).await.unwrap().unwrap();
        }
    }
}

fn configured(store: &FedStore, computer: PublicKey) -> Profile {
    store
        .device_configuration()
        .unwrap()
        .policy(computer, |key| {
            store
                .roster_entry(key)
                .unwrap()
                .and_then(|row| row.device_class)
                .map(DeviceClass::exposure_class)
                .unwrap_or_default()
        })
        .unwrap()
}

fn pair_device(path: &Path, computer: PublicKey, peer: PublicKey, class: DeviceClass) {
    crate::store::add_unpaired_device(
        path,
        computer,
        crate::store::PairedDevice {
            public_key: peer,
            name: format!("{}-{}", class.as_str(), peer.fingerprint()),
            address: None,
            bind_session: format!("device-{}", peer.fingerprint()),
            permission_group: None,
        },
    )
    .unwrap();
    crate::store::rdv_cli_begin_pairing_ceremony(path, peer, unix_now_ms() + 60_000).unwrap();
    assert_eq!(
        crate::store::rdv_cli_confirm_pairing_ceremony_for_device(path, peer, None, class.as_str())
            .unwrap(),
        crate::store::RdvPairingConfirmationOutcome::Granted
    );
}

async fn unpair(instance: &Instance, path: &Path, peer: PublicKey) {
    let pairing = crate::computer_pairing::LocalPairing::from_store(
        path.to_owned(),
        Arc::clone(&instance.shared.store),
        instance.shared.keypair.public(),
    );
    let reply = crate::computer_pairing::handle_value(
        Some(&pairing),
        Some(&subc_protocol::Principal::Direct),
        &json!({
            "method": "callosum.unpair", "params": { "fingerprint": peer.fingerprint() }
        }),
    )
    .await;
    assert!(matches!(reply, subc_client_rs::HandlerOutcome::Response(_)));
}

async fn reload_devices(instance: &Instance) {
    let control = Arc::clone(&instance.control);
    run_blocking("reload test device configuration", move || {
        control.reload_device_configuration(None)
    })
    .await
    .unwrap()
    .unwrap();
}

async fn phone_status(instance: &Instance, phone: &Arc<DeviceKeypair>) -> LinkStatus {
    let computer = instance.shared.keypair.public();
    let store = Arc::new(MemoryStore::new());
    store.pin_peer(computer).unwrap();
    let library = Arc::new(ClientCoordinator::new(store));
    let mut config = LeafDialConfig::new(phone.clone(), "phone".into(), computer);
    config.direct = vec![instance.address.to_string()].into();
    let link = library.reconnect_leaf(config).unwrap();
    let status = next(&link, &LinkStatus::Connecting).await;
    link.shutdown().await;
    status
}

#[tokio::test]
async fn offline_phone_hears_unpair_before_hello_and_after_module_restart() {
    let root = temp_dir("offline-phone-unpair");
    let path = root.join("store.db");
    let computer = Arc::new(DeviceKeypair::generate().unwrap());
    let phone = Arc::new(DeviceKeypair::generate().unwrap());
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    pair_device(&path, computer.public(), phone.public(), DeviceClass::Phone);
    let start = |store: Arc<FedStore>| {
        let profile = configured(&store, computer.public());
        Instance::managed(Shared::for_test(computer.clone(), profile, store, &root))
    };
    let instance = start(store.clone()).await;
    assert_eq!(phone_status(&instance, &phone).await, LinkStatus::Connected);

    // phone_status has stopped the phone's connection before the operator runs unpair.
    unpair(&instance, &path, phone.public()).await;
    let removed = LinkStatus::Away(AwayReason::RemovedByComputer);
    assert_eq!(phone_status(&instance, &phone).await, removed);
    instance.stop(&[]).await;
    drop(store);

    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    assert!(store.unpaired_device_candidates().is_empty());
    let instance = start(store.clone()).await;
    assert_eq!(phone_status(&instance, &phone).await, removed);

    pair_device(&path, computer.public(), phone.public(), DeviceClass::Phone);
    reload_devices(&instance).await;
    instance.control.refresh_roster_from_store().await;
    assert!(!store.unpaired_device_candidates().contains(&phone.public()));
    assert_eq!(phone_status(&instance, &phone).await, LinkStatus::Connected);

    // The list in memory can be older than the new pairing. The store decides.
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO unpaired_devices (peer_pubkey_hex, unpaired_at_ms) VALUES (?1, ?2)",
            rusqlite::params![phone.public().to_hex(), unix_now_ms() as i64],
        )
        .unwrap();
    store.refresh_unpaired_devices(unix_now_ms()).unwrap();
    assert!(store.unpaired_device_candidates().contains(&phone.public()));
    assert_eq!(phone_status(&instance, &phone).await, LinkStatus::Connected);
    instance.stop(&[]).await;
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn a_managed_startup_computer_gets_no_message_two_after_unpairing() {
    let root = temp_dir("computer-unpair-pin");
    let path = root.join("store.db");
    let local = Arc::new(DeviceKeypair::generate().unwrap());
    let peer = Arc::new(DeviceKeypair::generate().unwrap());
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    pair_device(&path, local.public(), peer.public(), DeviceClass::Computer);
    let profile = configured(&store, local.public());
    let instance = Instance::managed(Shared::for_test(local.clone(), profile, store, &root)).await;
    let handshake = || async {
        let mut stream = TcpStream::connect(instance.address).await.unwrap();
        timeout(
            LIMIT,
            fed_core::transport::initiate(&mut stream, peer.clone(), local.public()),
        )
        .await
        .unwrap()
    };
    assert!(handshake().await.is_ok());
    unpair(&instance, &path, peer.public()).await;
    reload_devices(&instance).await;
    assert!(
        matches!(handshake().await, Err(fed_core::transport::TransportError::Io(error))
        if error.kind() == std::io::ErrorKind::UnexpectedEof)
    );
    instance.stop(&[]).await;
    std::fs::remove_dir_all(root).unwrap();
}

async fn next(link: &ReconnectingSession<MemoryStore>, seen: &LinkStatus) -> LinkStatus {
    timeout(LIMIT, link.wait_for_status_change(seen))
        .await
        .expect("the link's status never changed")
}

/// Connect an app, stop the computer with `notices`, and start it again on the
/// same address. Returns every status of the link in between.
async fn statuses_across(notices: &[RouteCloseReason]) -> Vec<LinkStatus> {
    let root = temp_dir("restart-goodbye");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let computer = Arc::new(DeviceKeypair::generate().unwrap());
    let app = Arc::new(DeviceKeypair::generate().unwrap());
    let mut paired = RosterEntry::local(LocalTrust::Verified, 1);
    paired.device_class = Some(DeviceClass::App);
    store.roster_upsert(app.public(), paired).unwrap();
    let any_port = SocketAddr::from(([127, 0, 0, 1], 0));
    let first = Instance::start(&computer, &store, &root, app.public(), any_port).await;
    let address = first.address;

    let app_store = Arc::new(MemoryStore::new());
    app_store.pin_peer(computer.public()).unwrap();
    let mut config = LeafDialConfig::new(app.clone(), "app".into(), computer.public());
    config.direct = vec![address.to_string()].into();
    let library = Arc::new(ClientCoordinator::new(app_store));
    let link = library.reconnect_leaf(config).unwrap();
    assert_eq!(
        next(&link, &LinkStatus::Connecting).await,
        LinkStatus::Connected
    );

    first.session_is_open(app.public()).await;

    // Watched during the stop, because the link soon tries again.
    let (left, ()) = tokio::join!(next(&link, &LinkStatus::Connected), first.stop(notices));
    let mut seen = vec![left];
    let second = Instance::start(&computer, &store, &root, app.public(), address).await;
    let _ = link.check_now().await;
    while seen.last() != Some(&LinkStatus::Connected) {
        let status = next(&link, seen.last().unwrap()).await;
        seen.push(status);
    }
    link.shutdown().await;
    second.stop(&[]).await;
    drop(store);
    let _ = std::fs::remove_dir_all(root);
    seen
}

const RESTARTING: LinkStatus = LinkStatus::Away(AwayReason::Restarting);

#[tokio::test]
async fn an_app_sees_a_restart_and_then_the_next_connection() {
    for reason in [RouteCloseReason::Restart, RouteCloseReason::Reload] {
        assert_eq!(
            statuses_across(&[reason]).await,
            [RESTARTING, LinkStatus::Connected]
        );
    }
}

/// Nobody knows then when the computer is back. A later notice doesn't change
/// what the first one said.
#[tokio::test]
async fn an_app_sees_no_restart_if_the_computer_stops_for_another_reason() {
    for notices in [
        &[RouteCloseReason::DaemonShutdown][..],
        &[RouteCloseReason::Disable],
        &[],
        &[RouteCloseReason::DaemonShutdown, RouteCloseReason::Restart],
    ] {
        let seen = statuses_across(notices).await;
        assert_eq!(seen.first(), Some(&LinkStatus::Connecting), "{notices:?}");
        assert!(!seen.contains(&RESTARTING), "{notices:?}: {seen:?}");
    }
    assert_eq!(
        statuses_across(&[RouteCloseReason::Restart, RouteCloseReason::Disable]).await,
        [RESTARTING, LinkStatus::Connected]
    );
}
