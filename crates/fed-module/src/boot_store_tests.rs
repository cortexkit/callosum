//! Boot opens the managed store off the async worker.

use super::*;
use cortexkit_store::repair::kit::{Damager, PageUse};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_module::store::{
    repair::{repair_store, StoreRepairOutcome},
    AuditEvent,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "callosum".to_string(),
        storage_namespace: "default".to_string(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

fn audit_row(seq: u64) -> AuditEvent {
    AuditEvent {
        ts_unix_ms: seq,
        peer_fingerprint: String::new(),
        incarnation: "test-audit".into(),
        seq,
        module: "notes".into(),
        tool: "write".into(),
        decision: "allowed".into(),
        outcome: None,
        duration_ms: None,
        detail: None,
    }
}

fn seed_damaged_audit(root: &std::path::Path) -> StorageDescriptor {
    let path = root.join("store.db");
    let descriptor = descriptor(root);
    let store = FedStore::open(&descriptor).unwrap();
    store
        .append_audit_rows(&(1..=192).map(audit_row).collect::<Vec<_>>())
        .unwrap();
    drop(store);
    let mut damager = Damager::new(&path, 410).unwrap();
    let page = damager.any_page_of("fed_audit", PageUse::Leaf).unwrap();
    damager.noise(page).unwrap();
    descriptor
}

#[tokio::test]
async fn boot_store_acknowledges_the_repair_once_even_after_an_interrupted_start() {
    for interrupted in [false, true] {
        let root = super::tests::temp_dir("boot-store-report-repair");
        let descriptor = seed_damaged_audit(&root);
        let path = root.join("store.db");
        let StoreRepairOutcome::Repaired(summary) = repair_store(&path, &mut |_| {}).unwrap()
        else {
            panic!("expected a repaired store");
        };
        assert!(summary.audit_gap);
        if interrupted {
            let sqlite = cortexkit_store::open_sqlite(&descriptor).unwrap();
            let repair = sqlite.finished_repair().unwrap().unwrap();
            drop(sqlite);
            // The interrupted process committed the row but never acknowledged the report.
            let store = FedStore::open(&descriptor).unwrap();
            store
                .append_audit(&AuditEvent {
                    incarnation: repair.kept.name,
                    module: "callosum".into(),
                    tool: "store_repair".into(),
                    decision: "store_repaired".into(),
                    detail: Some("audit_gap=true;unknown_send_outcomes=0".into()),
                    ..audit_row(0)
                })
                .unwrap();
        }
        let (store, _) = open_boot_store_off_worker(descriptor, None, None)
            .await
            .unwrap();
        let reader = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let rows: Vec<String> = reader
            .prepare("SELECT detail FROM fed_audit WHERE decision = 'store_repaired'")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, ["audit_gap=true;unknown_send_outcomes=0"]);
        assert_eq!(store.acknowledge_finished_repair().unwrap(), None);
        drop((reader, store));
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[tokio::test]
async fn boot_store_clears_a_damage_notice_if_the_store_is_sound() {
    let root = super::tests::temp_dir("boot-store-clear-notice");
    let marker = root.join("store-damaged");
    let desc = descriptor(&root);
    let store = FedStore::open_for_serving(&desc).unwrap();
    store.write_damage_notice().unwrap();
    assert!(fed_module::store::has_damage_notice(&root));
    drop(store);
    let (store, check_after) = open_boot_store_off_worker(desc, None, None).await.unwrap();
    assert!(!marker.exists());
    assert!(!store.store_is_damaged());
    assert_eq!(check_after, Duration::from_secs(86_400));
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn boot_store_health_reports_damage_found_while_serving_but_keeps_working() {
    let root = super::tests::temp_dir("serving-store-damaged");
    let descriptor = seed_damaged_audit(&root);
    let (store, check_after) = open_boot_store_off_worker(descriptor, None, None)
        .await
        .unwrap();
    let handler = super::tests::test_handler();
    *handler.state.store.lock().unwrap() = Some(Arc::clone(&store));
    assert!(!handler.state.store_damaged());
    let (before, _) = handler.health_report_and_causes().await;
    assert_ne!(before.summary.as_deref(), Some(STORE_DAMAGED.1));

    let shutdown = CancellationToken::new();
    assert_eq!(check_after, Duration::from_secs(3_600));
    let task = boot_store::spawn_daily_check(Arc::clone(&store), shutdown.clone(), check_after);
    assert!(store.verify_audit_chain().unwrap_err().is_damaged());
    assert!(store.roster_entries().unwrap().is_empty());
    let (after, causes) = handler.health_report_and_causes().await;
    assert_eq!(after.status, subc_protocol::session::HealthStatus::Failing);
    assert_eq!(after.summary.as_deref(), Some(STORE_DAMAGED_LIVE));
    assert_eq!(causes.unwrap().first(), &fed_core::causes::store_damaged());
    assert!(
        !handler.state.store_damaged(),
        "only damage at startup refuses all calls"
    );
    tokio::time::timeout(Duration::from_secs(30), async {
        while !fed_module::store::has_damage_notice(&root) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    shutdown.cancel();
    task.await.unwrap();
    drop((handler, store));
    std::fs::remove_dir_all(root).unwrap();
}

/// On a single-threaded runtime, the store open must not run on the worker:
/// while it runs, another task on the same runtime has to make progress. The
/// open waits for a message that only such a task sends; run on the worker
/// itself, it would wait out the timeout instead.
#[tokio::test(flavor = "current_thread")]
async fn boot_store_open_leaves_the_async_worker_free() {
    let root = super::tests::temp_dir("boot-store-off-worker");
    let (ping_tx, ping_rx) = std::sync::mpsc::channel::<()>();
    let worker_ran = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&worker_ran);
    *BOOT_STORE_OPEN_HOOK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((
        root.join("store.db").to_string_lossy().into_owned(),
        Box::new(move || {
            let received = ping_rx.recv_timeout(Duration::from_secs(30)).is_ok();
            observed.store(received, Ordering::SeqCst);
        }),
    ));
    let ping = tokio::spawn(async move {
        let _ = ping_tx.send(());
    });

    let machine_id = MachineId::parse("fedcba9876543210fedcba9876543210").unwrap();
    let (store, _) = open_boot_store_off_worker(descriptor(&root), Some(machine_id.clone()), None)
        .await
        .unwrap();
    ping.await.unwrap();

    assert!(
        worker_ran.load(Ordering::SeqCst),
        "another task on the runtime must run while the store opens"
    );
    // The open still makes both boot writes.
    assert_eq!(store.machine_id().unwrap(), Some(machine_id));
    assert!(root.join("engram-catalog.json").is_file());
    // SQLite handles must close before Windows can delete their files.
    drop(store);
    std::fs::remove_dir_all(root).ok();
}

/// Whether `run_module` in `source` reaches the store only through
/// [`open_boot_store_off_worker`]: no direct open on the worker.
fn run_module_opens_store_off_worker(source: &str) -> bool {
    let code = crate::source_scan::code(source);
    let start = code
        .find("async fn run_module(")
        .expect("run_module is defined");
    let body = &code[start..];
    let body = &body[..body.find("\n}\n").expect("run_module ends")];
    body.contains("open_boot_store_off_worker(")
        && !body.contains("open_boot_store(")
        && !body.contains("FedStore::open(")
}

/// Boot itself must use the off-worker open; the helper alone proves
/// nothing if `run_module` opens the store in place.
#[test]
fn run_module_opens_the_store_through_the_blocking_pool() {
    // Self-test first, so a check that cannot fail fails here instead.
    let inline = "async fn run_module() -> Result<Stop, String> {\n    \
                  let store = Arc::new(open_boot_store(&descriptor, None)?);\n}\n";
    assert!(!run_module_opens_store_off_worker(inline));
    let direct = "async fn run_module() -> Result<Stop, String> {\n    \
                  let store = open_boot_store_off_worker(d, None).await?;\n    \
                  let again = FedStore::open(&descriptor)?;\n}\n";
    assert!(!run_module_opens_store_off_worker(direct));

    assert!(run_module_opens_store_off_worker(include_str!("main.rs")));
}

/// Only a file that SQLite calls damaged keeps the module registered. A store
/// of a newer version ends the start, so that an update goes back by itself.
#[tokio::test]
async fn a_damaged_store_differs_from_one_of_a_newer_version() {
    let root = super::tests::temp_dir("boot-store-damaged");
    let path = root.join("store.db");
    let garbage = vec![0x5a_u8; 8192];
    std::fs::write(&path, &garbage).unwrap();
    assert!(matches!(
        open_boot_store_off_worker(descriptor(&root), None, None).await,
        Err(BootStoreError::Damaged(_))
    ));
    assert_eq!(std::fs::read(&path).unwrap(), garbage);
    assert!(fed_module::store::has_damage_notice(&root));

    std::fs::remove_file(&path).unwrap();
    drop(
        open_boot_store_off_worker(descriptor(&root), None, None)
            .await
            .unwrap(),
    );
    assert!(!root.join("store-damaged").exists());
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "INSERT INTO cortexkit_schema_version VALUES ('fed', 100000, 0);
             UPDATE cortexkit_schema_needed SET version = 100000 WHERE namespace = 'fed';",
        )
        .unwrap();
    drop(connection);
    assert!(matches!(
        open_boot_store_off_worker(descriptor(&root), None, None).await,
        Err(BootStoreError::Other(_))
    ));
    std::fs::remove_dir_all(root).ok();
}
