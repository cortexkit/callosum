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
struct Instance {
    shared: Arc<Shared>,
    address: SocketAddr,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Instance {
    async fn start(
        key: &Arc<DeviceKeypair>,
        store: &Arc<FedStore>,
        root: &Path,
        app: PublicKey,
        address: SocketAddr,
    ) -> Self {
        let profile = Profile::parse(
            &json!({"peers": [{
                "name": "app",
                "public_key_hex": app.to_hex(),
                "bind_identity": {"session": "app"},
            }]})
            .to_string(),
            key.public(),
        )
        .unwrap();
        let shared = Arc::new(Shared::for_test(
            Arc::clone(key),
            profile,
            Arc::clone(store),
            root,
        ));
        shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(local_catalog(1)))));
        let (runtimes, router, control) = build_runtimes_with_control(Arc::clone(&shared));
        control.publish_roster_entry_startup(app, store.roster_entry(app).unwrap().unwrap());
        let listener = TcpListener::bind(address).await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut tasks: Vec<_> = runtimes
            .into_iter()
            .map(|runtime| tokio::spawn(runtime.run()))
            .collect();
        tasks.push(tokio::spawn(run_listener(
            listener,
            Arc::clone(key),
            vec![app],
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
    async fn session_is_open(&self, app: PublicKey) {
        timeout(LIMIT, async {
            while self.shared.health.peer_snapshot(app)["tunnel"] != "established" {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the computer never took the session over");
    }

    /// Stop as the daemon has it done: drain notices first, then the shutdown.
    async fn stop(self, notices: &[RouteCloseReason]) {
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

// Throwaway tests of an audit before the release.

/// Stands for the network between an app and this computer. `lose` cuts every
/// connection that is open, without either end hearing of it, as when a phone
/// leaves its Wi-Fi. New connections work.
struct Network {
    address: SocketAddr,
    lost: Arc<watch::Sender<u64>>,
    /// Nothing from the computer passes any more, but it doesn't notice.
    stalled: Arc<watch::Sender<bool>>,
    connections: Arc<std::sync::atomic::AtomicUsize>,
}

impl Network {
    async fn to(computer: SocketAddr) -> Self {
        use tokio::io::AsyncWriteExt as _;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let lost = Arc::new(watch::channel(0).0);
        let stalled = Arc::new(watch::channel(false).0);
        let stalling = Arc::clone(&stalled);
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (losing, counting) = (Arc::clone(&lost), Arc::clone(&connections));
        tokio::spawn(async move {
            loop {
                let (mut near, _) = listener.accept().await.unwrap();
                counting.fetch_add(1, Ordering::SeqCst);
                let (mut losing, mut stalling) = (losing.subscribe(), stalling.subscribe());
                tokio::spawn(async move {
                    let mut far = TcpStream::connect(computer).await.unwrap();
                    let (mut near_read, mut near_write) = near.split();
                    let (mut far_read, mut far_write) = far.split();
                    let up = async {
                        let _ = tokio::io::copy(&mut near_read, &mut far_write).await;
                        let _ = far_write.shutdown().await;
                    };
                    let down = async {
                        tokio::select! {
                            _ = tokio::io::copy(&mut far_read, &mut near_write) => {
                                let _ = near_write.shutdown().await;
                            }
                            _ = async { stalling.wait_for(|stalled| *stalled).await.map(drop) } => {
                                std::future::pending::<()>().await;
                            }
                        }
                    };
                    tokio::select! {
                        _ = async { tokio::join!(up, down) } => {}
                        // Both sockets stay open, and nothing passes any more.
                        _ = losing.changed() => std::future::pending::<()>().await,
                    }
                });
            }
        });
        Self {
            address,
            lost,
            stalled,
            connections,
        }
    }

    fn lose(&self) {
        self.lost.send_modify(|count| *count += 1);
        self.stalled.send_replace(false);
    }
}

/// How long an app is without a connection after its network changed, and how
/// many connections it opened meanwhile.
///
/// With `downloading`, a long answer is on its way to the app at that moment.
async fn time_to_reconnect_after_a_network_change(downloading: bool) -> (Duration, usize) {
    let root = temp_dir("audit-network-change");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let computer = Arc::new(DeviceKeypair::generate().unwrap());
    let app = Arc::new(DeviceKeypair::generate().unwrap());
    let mut paired = RosterEntry::local(LocalTrust::Verified, 1);
    paired.device_class = Some(DeviceClass::App);
    store.roster_upsert(app.public(), paired).unwrap();
    let any_port = SocketAddr::from(([127, 0, 0, 1], 0));
    let running = Instance::start(&computer, &store, &root, app.public(), any_port).await;
    let network = Network::to(running.address).await;

    let app_store = Arc::new(MemoryStore::new());
    app_store.pin_peer(computer.public()).unwrap();
    let mut config = LeafDialConfig::new(app.clone(), "app".into(), computer.public());
    config.direct = vec![network.address.to_string()].into();
    let library = Arc::new(ClientCoordinator::new(Arc::clone(&app_store)));
    let link = library.reconnect_leaf(config).unwrap();
    let session = link.session().await.unwrap();
    running.session_is_open(app.public()).await;
    // A change was on its way when the network changed.
    let mut effect = EffectRef {
        incarnation: app_store.local_identity().unwrap().incarnation,
        seq: app_store.next_sequence().unwrap(),
    };
    if downloading {
        effect.seq += 1;
        let fingerprint = app.public().fingerprint();
        store
            .ledger_admit_typed(
                &fingerprint,
                &effect,
                1 << 24,
                4096,
                1 << 30,
                0,
                None,
                &mut || true,
            )
            .unwrap();
        store
            .ledger_record(
                &fingerprint,
                &effect,
                "response",
                &vec![b'x'; 12 << 20],
                false,
                0,
            )
            .unwrap();
        session.wait_for_catalog_change(None).await.unwrap();
        network.stalled.send_replace(true);
        let (library, session) = (Arc::clone(&library), session.clone());
        tokio::spawn(async move {
            let request = cortexkit_fed_client::OriginRequest::Unary {
                surface: CallSurface::Management,
                body: br#"{"method":"photos.get","params":{}}"#.to_vec(),
            };
            let order = cortexkit_fed_client::ChangeOrder::Now;
            library
                .call_mutating(&session, "photos", request, order, 300_000)
                .await
        });
        // The answer fills the connection.
        tokio::time::sleep(Duration::from_secs(1)).await;
    } else {
        app_store
            .record_intent(session.peer_epoch(), &effect, "module", "change")
            .unwrap();
    }

    network.lose();
    let before = network.connections.load(Ordering::SeqCst);
    let start = tokio::time::Instant::now();
    assert_eq!(
        link.check_now().await,
        cortexkit_fed_client::LinkCheck::Dialing
    );
    loop {
        let status = link.status();
        // It counts only if the connection stays.
        if status == LinkStatus::Connected
            && timeout(
                Duration::from_millis(500),
                link.wait_for_status_change(&status),
            )
            .await
            .is_err()
        {
            break;
        }
        if status != LinkStatus::Connected {
            let _ = timeout(
                Duration::from_secs(120),
                link.wait_for_status_change(&status),
            )
            .await
            .expect("the link comes back");
        }
    }
    let took = start.elapsed();
    let dials = network.connections.load(Ordering::SeqCst) - before;
    link.shutdown().await;
    running.stop(&[]).await;
    drop(store);
    let _ = std::fs::remove_dir_all(root);
    (took, dials)
}

/// A phone that leaves its Wi-Fi reaches the computer at once over another
/// path. The computer still holds the old connection, which it can't know to be
/// dead yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_an_app_is_back_soon_after_its_network_changed() {
    let mut runs = tokio::task::JoinSet::new();
    for _ in 0..12 {
        runs.spawn(time_to_reconnect_after_a_network_change(false));
    }
    let mut results = runs.join_all().await;
    results.sort();
    let slow = results
        .iter()
        .filter(|(took, _)| *took > Duration::from_secs(5))
        .count();
    assert_eq!(
        slow, 0,
        "seconds without a connection, and dials: {results:?}"
    );
}

/// The same while the computer sends a long answer. Whichever of the two
/// connections the computer keeps, at least one app of six should be back soon.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_an_app_is_back_soon_if_its_network_changed_during_a_long_answer() {
    let mut runs = tokio::task::JoinSet::new();
    for _ in 0..6 {
        runs.spawn(time_to_reconnect_after_a_network_change(true));
    }
    let mut results = runs.join_all().await;
    results.sort();
    assert!(
        results[0].0 < Duration::from_secs(10),
        "seconds without a connection, and dials: {results:?}"
    );
}

/// The person restores the app's files, and with them the same device key, from
/// yesterday's backup. The app then gives out numbers a second time that it had
/// used after the backup. A new change must not get the answer of the old one
/// that had its number.
#[tokio::test]
async fn audit_a_new_change_after_a_restored_backup_gets_no_old_answer() {
    use cortexkit_fed_client::{ChangeOrder, OriginRequest};
    let root = temp_dir("audit-restored-backup");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let computer = Arc::new(DeviceKeypair::generate().unwrap());
    let app = Arc::new(DeviceKeypair::generate().unwrap());
    let mut paired = RosterEntry::local(LocalTrust::Verified, 1);
    paired.device_class = Some(DeviceClass::App);
    store.roster_upsert(app.public(), paired).unwrap();

    // The backup: it has given out one number so far.
    let restored = Arc::new(MemoryStore::new());
    restored.pin_peer(computer.public()).unwrap();
    let before = restored.next_sequence().unwrap();
    // What the app did after the backup, as this computer recorded it.
    let fingerprint = app.public().fingerprint();
    for seq in before + 1..before + 5 {
        let effect = EffectRef {
            incarnation: restored.local_identity().unwrap().incarnation,
            seq,
        };
        store
            .ledger_admit_typed(
                &fingerprint,
                &effect,
                1024,
                4096,
                1 << 30,
                0,
                None,
                &mut || true,
            )
            .unwrap();
        store
            .ledger_record(
                &fingerprint,
                &effect,
                "response",
                br#"{"deleted":"yesterday"}"#,
                false,
                0,
            )
            .unwrap();
    }

    let any_port = SocketAddr::from(([127, 0, 0, 1], 0));
    let running = Instance::start(&computer, &store, &root, app.public(), any_port).await;
    let mut config = LeafDialConfig::new(app.clone(), "app".into(), computer.public());
    config.direct = vec![running.address.to_string()].into();
    let library = Arc::new(ClientCoordinator::new(restored));
    let link = library.reconnect_leaf(config).unwrap();
    let session = link.session().await.unwrap();
    session.wait_for_catalog_change(None).await.unwrap();
    let request = OriginRequest::Unary {
        surface: CallSurface::Management,
        body: br#"{"method":"notes.delete","params":{"id":"today"}}"#.to_vec(),
    };
    let result = library
        .call_mutating_with_verdict(&session, "notes", request, ChangeOrder::Now, 20_000)
        .await
        .map(|(terminal, verdict)| (String::from_utf8(terminal.body).unwrap(), verdict));
    link.shutdown().await;
    running.stop(&[]).await;
    drop(store);
    let _ = std::fs::remove_dir_all(root);
    assert!(
        !matches!(&result, Ok((_, cortexkit_fed_client::MutationVerdict::Ran))),
        "nobody ran this change, but the app was told {result:?}"
    );
}

/// A phone sends photos and files in pieces, and each piece is a change. All of
/// them have run, and the phone has confirmed all of them. Then the person
/// sends a message.
#[test]
fn audit_confirmed_changes_leave_room_for_the_next_one() {
    use crate::store::LedgerAdmitDecision;
    use fed_core::profile::{
        DEFAULT_LEDGER_RETENTION_GRACE_MS, DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
        DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
    };
    let root = temp_dir("audit-many-changes");
    let store = FedStore::open(&descriptor(&root)).unwrap();
    let change = |seq| EffectRef {
        incarnation: "6f0a1c5e-4a3b-4f0e-9d1c-2b7a8c9d0e1f".into(),
        seq,
    };
    let admit = |seq| {
        store
            .ledger_admit_typed(
                "phone",
                &change(seq),
                1024,
                DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                Some(&change(seq - 1)),
                &mut || true,
            )
            .unwrap()
            .decision
    };
    let pieces = DEFAULT_MAX_LEDGER_ROWS_PER_PEER;
    for seq in 1..=pieces {
        assert!(matches!(admit(seq), LedgerAdmitDecision::Admit));
        store
            .ledger_record("phone", &change(seq), "response", b"{}", false, 0)
            .unwrap();
    }
    store
        .ledger_note_confirmed_watermark("phone", &change(pieces))
        .unwrap();
    // The phone was connected for 23 more hours, which can take weeks.
    let hour = 3_600_000;
    store
        .ledger_prune_due("phone", 23 * hour, DEFAULT_LEDGER_RETENTION_GRACE_MS)
        .unwrap();
    let message = admit(pieces + 1);
    drop(store);
    let _ = std::fs::remove_dir_all(root);
    assert!(
        matches!(message, LedgerAdmitDecision::Admit),
        "the message was refused: {message:?}"
    );
}
