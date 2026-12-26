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
        let shared = Arc::new(shared);
        shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(local_catalog(1)))));
        let (runtimes, router, control) = build_runtimes_with_control(Arc::clone(&shared));
        let entry = shared.store.roster_entry(device).unwrap().unwrap();
        control.publish_roster_entry_startup(device, entry);
        let address = listener.local_addr().unwrap();
        let mut tasks: Vec<_> = runtimes
            .into_iter()
            .map(|runtime| tokio::spawn(runtime.run()))
            .collect();
        tasks.push(tokio::spawn(run_listener(
            listener,
            Arc::clone(&shared.keypair),
            vec![device],
            Arc::new(router),
            Default::default(),
            shared.shutdown.clone(),
            Arc::clone(&shared.health),
        )));
        Self {
            shared,
            address,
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
