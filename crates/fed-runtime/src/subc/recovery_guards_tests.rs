use std::{path::Path, time::Duration};

use cortexkit_store_types::{StorageBackend, StorageDescriptor};
use serde_json::{json, Value};
use subc_protocol::{Flags, Frame, FrameType, Priority};
use subc_transport::{read_frame, write_frame};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

use super::*;
use crate::{
    store::TestDir,
    subc::{tests::phone_catalog_script_modules, CONTROL_TIMEOUT},
};

fn guard(id: &str, spawn: u64, capable: bool) -> CatalogEntry {
    let mut entry = CatalogEntry::new(id, vec![], vec![])
        .with_nonce_verified(true)
        .with_role_declarations(BTreeMap::from([(
            "fleet-guard/v1".into(),
            json!({"kinds":["fleet-revoke/v1"]})
                .as_object()
                .unwrap()
                .clone(),
        )]));
    entry.state = Some(CatalogState::Running);
    entry.incarnation = Some("daemon-incarnation".into());
    entry.spawn = Some(spawn);
    if capable {
        entry.capabilities = Some(
            serde_json::from_value(json!({
                "provides": ["record-hold/v1"], "requires": []
            }))
            .unwrap(),
        );
    }
    entry
}

#[tokio::test]
async fn recovery_guards_remember_each_catalog_reply_and_distinguish_failure_from_absence() {
    let dir = TestDir::new("required-guards");
    let descriptor = descriptor(&dir);
    let store = Arc::new(FedStore::open(&descriptor).unwrap());
    let mut filing = guard("cingulate", 3, true);
    filing.role_declarations.clear();
    let mut settings = filing.clone();
    settings.module_id = "subc-settings".into();
    let mut unverified = guard("unverified", 4, true);
    unverified.nonce_verified = false;
    let rows = vec![
        guard("plexus", 1, true),
        guard("short-lived", 2, true),
        filing,
        settings,
        unverified,
    ];
    let (client, server, _, _) = phone_catalog_script_modules(vec![
        (None, 1, rows, Duration::ZERO),
        (None, 1, vec![guard("plexus", 5, false)], Duration::ZERO),
        (None, 3, vec![], Duration::ZERO),
        (None, 4, vec![guard("short-lived", 2, true)], Duration::ZERO),
    ])
    .await;
    let client = client.with_recovery_guards(store);
    let recovery = client.recovery_guards.as_ref().unwrap();
    assert!(recovery.published.borrow().current.is_none());
    client.list().await.unwrap();
    let first = recovery.published.borrow().revision;
    let live = client.fleet_guards();
    let before_loss = live.borrow()["short-lived"].clone();
    client.catalog_read(None, CONTROL_TIMEOUT).await.unwrap();
    assert!(!live.borrow().contains_key("short-lived"));
    assert!(recovery.published.borrow().revision > first);
    client.list().await.unwrap();

    let expected = BTreeMap::from([("plexus".into(), false), ("short-lived".into(), true)]);
    let healthy = recovery.published.borrow().clone();
    assert!(healthy.current.unwrap().live.is_empty());
    assert_eq!(healthy.known, expected);
    client.catalog_read(None, CONTROL_TIMEOUT).await.unwrap();
    let after_loss = live.borrow()["short-lived"].clone();
    assert_eq!(after_loss.pin, before_loss.pin);
    assert_ne!(after_loss, before_loss);
    server.await.unwrap();
    assert!(client.catalog_read(None, CONTROL_TIMEOUT).await.is_err());
    assert!(live.borrow().is_empty());
    let failed = recovery.published.borrow().clone();
    assert!(failed.current.is_none());
    assert!(failed.revision > healthy.revision);
    assert_eq!(failed.known, expected);
    drop(client);

    let reopened = Arc::new(FedStore::open(&descriptor).unwrap());
    assert_eq!(
        reopened
            .record_permission_recovery_guards(&BTreeMap::new())
            .unwrap(),
        expected
    );

    let mut no_longer_guard = guard("short-lived", 6, true);
    no_longer_guard.role_declarations.clear();
    let (client, server, _, _) =
        phone_catalog_script_modules(vec![(None, 1, vec![no_longer_guard], Duration::ZERO)]).await;
    let client = client.with_recovery_guards(Arc::clone(&reopened));
    client.list().await.unwrap();
    server.await.unwrap();
    assert_eq!(
        reopened
            .record_permission_recovery_guards(&BTreeMap::new())
            .unwrap(),
        BTreeMap::from([("plexus".into(), false), ("short-lived".into(), false)])
    );
}

fn descriptor(dir: &TestDir) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

async fn script_guard_checks(
    store: Arc<FedStore>,
    cuts: Vec<(Vec<CatalogEntry>, Value)>,
) -> (CatalogClient, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = CatalogClient::new(Path::new("no-reconnect")).with_recovery_guards(store);
    *client.stream.lock().await = Some(
        TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap(),
    );
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for (entries, supervisor) in cuts {
            let catalog = json!({
                "op": "catalog.list", "generation": 7, "modules": entries, "subc_ops": []
            });
            for (method, reply) in [
                (json!({"op":"catalog.list", "module_id":null}), catalog),
                (json!({"op":"supervisor.list"}), supervisor),
            ] {
                let request = timeout(Duration::from_secs(30), read_frame(&mut stream))
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(request.header.ty, FrameType::Request);
                assert_eq!(request.header.channel, 0);
                assert_eq!(
                    serde_json::from_slice::<Value>(&request.body).unwrap(),
                    method
                );
                let response = Frame::build(
                    FrameType::Response,
                    Flags::new(false, Priority::Passive, false),
                    0,
                    0,
                    request.header.corr,
                    serde_json::to_vec(&reply).unwrap(),
                )
                .unwrap();
                write_frame(&mut stream, &response).await.unwrap();
            }
        }
    });
    (client, server)
}

fn supervisor() -> Value {
    json!({
        "op": "supervisor.list", "generation": 7,
        "daemon": {"pid": 100, "start_time_ms": 200},
        "modules": [
            {"module_id": "claustrum", "state": "running", "live": true,
                "enabled": true, "spawn_generation": 1},
            {"module_id": "plexus", "state": "disabled", "live": false,
                "enabled": false, "configured_enabled": false},
            {"module_id": "cerebellum", "state": "future-state", "live": false,
                "enabled": true},
            {"module_id": "cingulate", "state": "retrying", "live": false,
                "enabled": true}
        ]
    })
}

#[tokio::test]
async fn recovery_guards_name_blockers_and_restart_on_every_changed_cut() {
    let dir = TestDir::new("required-guard-check");
    let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
    store
        .record_permission_recovery_guards(&BTreeMap::from([(
            "formerly-installed".into(),
            Some(true),
        )]))
        .unwrap();
    let entries = vec![
        guard("claustrum", 1, true),
        guard("plexus", 2, true),
        guard("live-only", 3, true),
        guard("legacy", 4, false),
    ];
    let base = supervisor();
    let mut cuts = vec![(entries.clone(), base.clone()); 3];

    for (field, replacement) in [
        ("generation", json!(8)),
        ("daemon", json!({"pid": 100, "start_time_ms": 201})),
    ] {
        let mut changed = base.clone();
        changed[field] = replacement;
        cuts.push((entries.clone(), changed));
        cuts.push((entries.clone(), base.clone()));
    }
    let mut restarted = base.clone();
    restarted["modules"][0]["spawn_generation"] = json!(2);
    cuts.push((entries.clone(), restarted));
    cuts.push((entries.clone(), base.clone()));
    let mut expanded = entries.clone();
    expanded.push(guard("new-guard", 17, true));
    cuts.push((expanded, base.clone()));
    let mut invalid = base.clone();
    invalid["modules"][1]["live"] = json!({"pid":1});
    cuts.push((entries, invalid));

    let (client, server) = script_guard_checks(store, cuts).await;
    let old = client.check_permission_recovery_guards().await.unwrap();
    assert_eq!(old.running()["claustrum"].pin.spawn, 1);
    assert_eq!(
        old.running().keys().map(String::as_str).collect::<Vec<_>>(),
        ["claustrum", "live-only"]
    );
    let blockers = ["cerebellum", "formerly-installed", "legacy", "plexus"];
    assert_eq!(old.held_blockers(|_| true), blockers);
    assert_eq!(old.inventory_blockers(|_| true), blockers);
    assert_eq!(
        old.held_blockers(|guard| guard.module == "claustrum"),
        [
            "cerebellum",
            "formerly-installed",
            "legacy",
            "live-only",
            "plexus"
        ]
    );
    assert_eq!(
        client
            .recheck_permission_recovery_guards(&old)
            .await
            .unwrap()
            .while_catalog_current(|| "committed"),
        Some("committed")
    );
    let fenced = client
        .recheck_permission_recovery_guards(&old)
        .await
        .unwrap();
    let mut old = old;
    for _ in 0..3 {
        assert!(matches!(
            client.recheck_permission_recovery_guards(&old).await,
            Err(RecoveryGuardCheckError::Changed { .. })
        ));
        old = client.check_permission_recovery_guards().await.unwrap();
    }
    assert_eq!(
        fenced.while_catalog_current(|| panic!("a stale guard check committed")),
        None::<()>
    );
    let Err(RecoveryGuardCheckError::Changed { modules }) =
        client.recheck_permission_recovery_guards(&old).await
    else {
        panic!("a new guard must restart the check")
    };
    assert!(modules.iter().any(|id| id == "new-guard"));
    let Err(RecoveryGuardCheckError::Unavailable { modules }) =
        client.check_permission_recovery_guards().await
    else {
        panic!("a malformed row must invalidate the whole supervisor reply")
    };
    assert_eq!(
        modules,
        [
            "cerebellum",
            "claustrum",
            "formerly-installed",
            "legacy",
            "live-only",
            "new-guard",
            "plexus"
        ]
    );
    server.await.unwrap();
}
