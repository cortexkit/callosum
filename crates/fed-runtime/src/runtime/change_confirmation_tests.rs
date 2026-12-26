// An app that never pauses, over the real listener, with the client library and
// a module that answers every change.

use super::{restart_goodbye_tests::Instance, *};
use crate::subc::scripted_daemon;
use cortexkit_fed_client::{
    ChangeOrder, ClientCoordinator, ClientStore, LeafDialConfig, MutationVerdict, OriginRequest,
};
use fed_app_stdio::MemoryStore;
use subc_protocol::FrameType;

/// What this computer keeps of the device's changes.
const KEPT: u64 = 8;
const CHANGES: u64 = 100;

/// A computer keeps each change until the device confirms it, and refuses new
/// ones when its record is full. An app that sends one change after the other,
/// such as the pieces of an upload, never sends a keepalive, so each change has
/// to confirm those before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_that_never_pauses_changes_more_than_a_computer_keeps() {
    let limit = Duration::from_secs(30);
    let root = temp_dir("never-pauses");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let computer = Arc::new(DeviceKeypair::generate().unwrap());
    let app = Arc::new(DeviceKeypair::generate().unwrap());
    let mut paired = RosterEntry::local(LocalTrust::Verified, 1);
    paired.device_class = Some(DeviceClass::App);
    store.roster_upsert(app.public(), paired).unwrap();
    let profile = json!({
        "expose_profiles": {"app": {"expose": [{"module": "files", "tool": "put"}]}},
        "peers": [{
            "name": "app",
            "public_key_hex": app.public().to_hex(),
            "bind_identity": {"session": "app"},
            "expose_profile": "app",
            "max_ledger_rows_per_peer": KEPT,
        }],
    });
    let profile = Profile::parse(&profile.to_string(), computer.public()).unwrap();
    let (dispatch, mut daemon) = scripted_daemon::start_pin_capable("never-pauses", true).await;
    let module = tokio::spawn(async move {
        for _ in 0..CHANGES {
            let request = daemon.next_of(FrameType::Request).await.header;
            let (channel, epoch) = (request.channel, request.epoch);
            let body = b"saved".to_vec();
            daemon.send(scripted_daemon::reply(
                FrameType::Response,
                channel,
                epoch,
                request.corr,
                body,
            ));
        }
        daemon
    });
    let shared = Shared {
        dispatch,
        ..Shared::for_test(computer.clone(), profile, Arc::clone(&store), &root)
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let running = Instance::run(shared, app.public(), listener);

    let app_store = Arc::new(MemoryStore::new());
    app_store.pin_peer(computer.public()).unwrap();
    let mut config = LeafDialConfig::new(app.clone(), "app".into(), computer.public());
    config.direct = vec![running.address.to_string()].into();
    let library = Arc::new(ClientCoordinator::new(app_store));
    let link = library.reconnect_leaf(config).unwrap();
    let session = timeout(limit, link.session()).await.unwrap().unwrap();
    timeout(limit, session.wait_for_catalog_change(None))
        .await
        .unwrap()
        .unwrap();
    for number in 1..=CHANGES {
        let request = OriginRequest::Unary {
            surface: CallSurface::Tool,
            body: br#"{"name":"put","arguments":{}}"#.to_vec(),
        };
        let order = ChangeOrder::InTurn(String::new());
        let (answer, verdict) = library
            .call_mutating_with_verdict(&session, "files", request, order, 30_000)
            .await
            .unwrap();
        let answer = String::from_utf8_lossy(&answer.body).into_owned();
        assert_eq!(
            (verdict, answer.as_str()),
            (MutationVerdict::Ran, "saved"),
            "change {number}"
        );
    }
    let (rows, _) = store
        .ledger_quota_usage(&app.public().fingerprint())
        .unwrap();
    assert!(rows <= KEPT, "{rows} changes are kept");

    link.shutdown().await;
    running.stop(&[]).await;
    drop(timeout(limit, module).await.unwrap().unwrap());
    drop(store);
    let _ = std::fs::remove_dir_all(root);
}
