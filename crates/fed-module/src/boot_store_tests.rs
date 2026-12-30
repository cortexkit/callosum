//! Boot opens the managed store off the async worker.

use super::*;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "callosum-boot-store-test".to_string(),
        storage_namespace: "default".to_string(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    }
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
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(move || {
        let received = ping_rx.recv_timeout(Duration::from_secs(30)).is_ok();
        observed.store(received, Ordering::SeqCst);
    }));
    let ping = tokio::spawn(async move {
        let _ = ping_tx.send(());
    });

    let machine_id = MachineId::parse("fedcba9876543210fedcba9876543210").unwrap();
    let store = open_boot_store_off_worker(descriptor(&root), Some(machine_id.clone()), None)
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

    std::fs::remove_file(&path).unwrap();
    drop(
        open_boot_store_off_worker(descriptor(&root), None, None)
            .await
            .unwrap(),
    );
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
