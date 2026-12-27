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
        Self::run_with(shared, device, listener, |peer| tokio::spawn(peer.run()))
    }

    fn run_with(
        shared: Shared,
        device: PublicKey,
        listener: TcpListener,
        start_peer: impl FnMut(PeerRuntime) -> tokio::task::JoinHandle<()>,
    ) -> Self {
        Self::listen(shared, listener, Some(device), start_peer)
    }

    async fn managed(shared: Shared) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self::listen(shared, listener, None, |peer| tokio::spawn(peer.run()))
    }

    fn listen(
        shared: Shared,
        listener: TcpListener,
        explicit_pin: Option<PublicKey>,
        start_peer: impl FnMut(PeerRuntime) -> tokio::task::JoinHandle<()>,
    ) -> Self {
        let shared = Arc::new(shared);
        shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(local_catalog(1)))));
        let (runtimes, router, control) = build_runtimes_with_control(Arc::clone(&shared));
        for (device, entry) in shared.store.roster_entries().unwrap() {
            control.publish_roster_entry_startup(device, entry);
        }
        let address = listener.local_addr().unwrap();
        let mut tasks: Vec<_> = runtimes.into_iter().map(start_peer).collect();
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

const REMOVED: LinkStatus = LinkStatus::Away(AwayReason::RemovedByComputer);

fn store_phone(root: &Path, store: &FedStore, phone: PublicKey) {
    use crate::store::{device_configuration_cli_write, PairedDevice, PermissionGroup};

    let path = root.join("store.db");
    let entry = store
        .roster_upsert(phone, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    crate::store::roster_cli_set_class(&path, phone, entry.roster_version, None, "phone").unwrap();
    device_configuration_cli_write(&path, |state| {
        state.groups.insert(
            "allowed".into(),
            PermissionGroup {
                expose: vec![json!({"module":"remote","tool":"mutate"})],
                share_operations: Vec::new(),
            },
        );
        state.devices.push(PairedDevice {
            public_key: phone,
            name: "Phone".into(),
            address: None,
            bind_session: "personal".into(),
            permission_group: Some("allowed".into()),
        });
        Ok(())
    })
    .unwrap();
}

async fn unpair_phone(computer: &Instance, root: &Path, phone: PublicKey) {
    use crate::computer_pairing::{handle_value, LocalPairing};
    let pairing = LocalPairing::from_store(
        root.join("store.db"),
        Arc::clone(&computer.shared.store),
        computer.shared.keypair.public(),
    );
    let outcome = handle_value(
        Some(&pairing),
        Some(&subc_protocol::Principal::Direct),
        &json!({"method":"callosum.unpair", "params":{"fingerprint":phone.fingerprint()}}),
    )
    .await;
    assert!(matches!(
        outcome,
        subc_client_rs::HandlerOutcome::Response(_)
    ));
    assert!(computer.shared.store.roster_entry(phone).unwrap().is_none());
}

async fn reload_phone_policy(computer: &Instance) {
    let control = Arc::clone(&computer.control);
    tokio::task::spawn_blocking(move || control.reload_device_configuration(None))
        .await
        .unwrap()
        .unwrap()
        .expect("forced policy reload");
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Removal {
    ProfileFirst,
    RosterFirst,
    FromAccount,
    AfterHello,
}

async fn phone_hears_removal(case: Removal) {
    let root = temp_dir("phone-hears-removal");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let computer = Arc::new(DeviceKeypair::generate().unwrap());
    let phone = Arc::new(DeviceKeypair::generate().unwrap());
    let key = phone.public();
    store_phone(&root, &store, key);
    let profile = store
        .device_configuration()
        .unwrap()
        .policy(computer.public(), |_| DeviceClass::Phone.exposure_class())
        .unwrap();
    let shared = Shared::for_test(Arc::clone(&computer), profile, Arc::clone(&store), &root);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (prepared_tx, prepared_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    let mut setup = Some((prepared_tx, resume_rx));
    let running = Instance::run_with(shared, key, listener, |peer| {
        if case != Removal::AfterHello {
            return tokio::spawn(peer.run());
        }
        let (prepared_tx, resume_rx) = setup.take().unwrap();
        tokio::spawn(async move {
            let mut manager = ConnectionManager::new(peer);
            let (stream, noise, remote) = manager.runtime.accepted_rx.recv().await.unwrap();
            let prepared = manager
                .prepare_session(RawConnection::accepted_tcp(stream, noise, remote))
                .await
                .expect("hello negotiated before unpair");
            prepared_tx.send(()).unwrap();
            resume_rx.await.unwrap();
            let (mut active, mut dormant) = (None, None);
            manager
                .admit_prepared(&mut active, &mut dormant, prepared)
                .await;
            assert!(
                active.is_none(),
                "the removed phone's prepared session was installed"
            );
        })
    });

    let binding = if case == Removal::FromAccount {
        let account = "01K00000000000000000000F01";
        let pin = fed_core::rdv::AccountSigningKeyPair::from_seed(account, [1; 32]).pin();
        store
            .set_sign_in_fields(&[
                ("account_signing_key", json!(pin)),
                ("account_id", json!(account)),
            ])
            .unwrap();
        store
            .qr_select_vault_credential(true, unix_now_ms())
            .unwrap();
        let binding = store.qr_account_binding().unwrap();
        assert!(binding.is_some());
        let mut row = snapshot_registry_row(key);
        row.enrollment_id = "enrolled-phone".into();
        row.supersession_generation = Some(DecimalString::from(1));
        assert!(
            running
                .control
                .apply_registry_snapshot_bound(&[row], 1, binding.clone())
                .await
        );
        binding
    } else {
        None
    };

    if case == Removal::RosterFirst {
        let mut module = sender_local_module("remote".into(), vec!["mutate".into()], vec![]);
        module.tools[0].execution_mode = WireExecutionMode::Mutating;
        let local = sender_local_catalog(1, vec![module]);
        running.shared.sharing.install_access_catalog(&local);
        running
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(local))));
    }

    let phone_store = Arc::new(MemoryStore::new());
    phone_store.pin_peer(computer.public()).unwrap();
    let mut config = LeafDialConfig::new(phone, "Phone".into(), computer.public());
    config.direct = vec![running.address.to_string()].into();
    let library = Arc::new(ClientCoordinator::new(phone_store));
    let link = library.reconnect_leaf(config.clone()).unwrap();
    if case == Removal::AfterHello {
        timeout(LIMIT, prepared_rx).await.unwrap().unwrap();
    } else {
        timeout(LIMIT, link.session()).await.unwrap().unwrap();
        running.session_is_open(key).await;
    }

    let admission = Arc::clone(&running.control.peers.lock().unwrap()[&key].admission);
    match case {
        Removal::FromAccount => {
            assert!(
                running
                    .control
                    .apply_registry_snapshot_bound(&[], 1, binding)
                    .await
            );
            assert!(store.roster_entry(key).unwrap().unwrap().gone_from_account);
        }
        Removal::ProfileFirst => {
            // Drive the policy reload without running the independent roster poller.
            unpair_phone(&running, &root, key).await;
            reload_phone_policy(&running).await;
            assert!(running.control.refresh_roster_pass().await);
        }
        Removal::RosterFirst => {
            let dispatch = &running.shared.dispatch;
            dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
                body: b"answer".to_vec(),
                binary: false,
            });
            let gate = dispatch.gate_dispatches();
            let session = link.session().await.unwrap();
            timeout(LIMIT, session.wait_for_catalog_change(None))
                .await
                .expect("the phone never received a catalog")
                .unwrap();
            let origin = Arc::clone(&library);
            let mut call = tokio::spawn(async move {
                origin
                    .call_mutating(
                        &session,
                        "remote",
                        cortexkit_fed_client::OriginRequest::Unary {
                            surface: CallSurface::Tool,
                            body: call_body("mutate"),
                        },
                        cortexkit_fed_client::ChangeOrder::Now,
                        600_000,
                    )
                    .await
            });
            tokio::select! {
                ended = &mut call => panic!("the phone's call ended before dispatch: {ended:?}"),
                started = timeout(LIMIT, async {
                    while dispatch.dispatched_calls() == 0 {
                        sleep(Duration::from_millis(5)).await;
                    }
                }) => {
                    started.expect("the phone's call never started");
                }
            }
            let draining = admission.drain_wait_entered.notified();
            tokio::pin!(draining);
            draining.as_mut().enable();
            unpair_phone(&running, &root, key).await;
            assert!(running.control.refresh_roster_pass().await);
            timeout(LIMIT, draining)
                .await
                .expect("roster change never entered its drain");
            assert!(
                !call.is_finished(),
                "the running call must still block the drain"
            );
            reload_phone_policy(&running).await;
            gate.add_permits(1);
            call.abort();
            let _ = timeout(LIMIT, call).await.unwrap();
        }
        Removal::AfterHello => {
            unpair_phone(&running, &root, key).await;
            assert!(running.control.refresh_roster_pass().await);
            resume_tx.send(()).unwrap();
        }
    }

    let observed = timeout(LIMIT, async {
        let mut status = link.status();
        while !matches!(status, LinkStatus::Away(_)) {
            status = link.wait_for_status_change(&status).await;
        }
        status
    })
    .await
    .expect("the phone never went away");
    assert_eq!(observed, REMOVED, "{case:?}");
    if case == Removal::ProfileFirst {
        // Pairing again opens a new link; shutting down the old link would
        // shut down its whole coordinator, rather than just dropping the link.
        drop(link);
        store_phone(&root, &store, key);
        reload_phone_policy(&running).await;
        let repaired = library.reconnect_leaf(config).unwrap();
        timeout(LIMIT, repaired.session()).await.unwrap().unwrap();
        running.session_is_open(key).await;
        repaired.shutdown().await;
    } else {
        link.shutdown().await;
    }
    let control = Arc::clone(&running.control);
    running.stop(&[]).await;
    control.await_peer_shutdown(LIMIT).await;
    drop((control, store));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn a_phone_hears_that_it_was_unpaired() {
    phone_hears_removal(Removal::ProfileFirst).await;
}

#[tokio::test]
async fn a_phone_hears_that_it_was_unpaired_when_the_roster_drains_first() {
    phone_hears_removal(Removal::RosterFirst).await;
}

#[tokio::test]
async fn a_phone_hears_that_it_was_unpaired_when_the_account_drops_it() {
    phone_hears_removal(Removal::FromAccount).await;
}

#[tokio::test]
async fn a_phone_hears_that_it_was_unpaired_after_hello_before_install() {
    phone_hears_removal(Removal::AfterHello).await;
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
