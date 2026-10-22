//! Boot opens the managed store off the async worker.

use super::*;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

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
        let received = ping_rx.recv_timeout(Duration::from_secs(5)).is_ok();
        observed.store(received, Ordering::SeqCst);
    }));
    let ping = tokio::spawn(async move {
        let _ = ping_tx.send(());
    });

    let machine_id = MachineId::parse("853ecdb6e1681c3dc8c1c578d14c23a2").unwrap();
    let store = open_boot_store_off_worker(descriptor(&root), Some(machine_id.clone()))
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
    std::fs::remove_dir_all(root).unwrap();
}

/// Whether `run_module` in `source` reaches the store only through
/// [`open_boot_store_off_worker`]: no direct open on the worker.
fn run_module_opens_store_off_worker(source: &str) -> bool {
    let code = crate::source_scan::code(source);
    let start = code
        .find("async fn run_module()")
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

/// The longest gap between ticks of a 1 ms timer running beside `open` on
/// the same single-threaded runtime: how long `open` held the worker. The
/// opened store is dropped only after the timer stops, so closing it is not
/// charged to the open.
async fn longest_worker_stall(open: impl std::future::Future<Output = Arc<FedStore>>) -> Duration {
    let stop = Arc::new(AtomicBool::new(false));
    let ticker = tokio::spawn({
        let stop = Arc::clone(&stop);
        async move {
            let mut last = Instant::now();
            let mut worst = Duration::ZERO;
            while !stop.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(1)).await;
                let now = Instant::now();
                worst = worst.max(now - last);
                last = now;
            }
            worst
        }
    });
    tokio::task::yield_now().await;
    let store = open.await;
    stop.store(true, Ordering::SeqCst);
    let stall = ticker.await.unwrap();
    drop(store);
    stall
}

/// Measurement only, not a pass/fail check: how long opening a fresh store
/// holds the async worker, opened in place as boot used to and on the
/// blocking pool as it does now. Run with `cargo test -p fed-module --bin
/// ck-callosum boot_store_open_timing -- --ignored --nocapture`.
#[tokio::test(flavor = "current_thread")]
#[ignore = "timing measurement; run explicitly"]
async fn boot_store_open_timing() {
    let mut inline = Vec::new();
    let mut offloaded = Vec::new();
    for _ in 0..11 {
        let root = super::tests::temp_dir("boot-store-timing-inline");
        let inline_descriptor = descriptor(&root);
        inline.push(
            longest_worker_stall(async {
                Arc::new(open_boot_store(&inline_descriptor, None).unwrap())
            })
            .await,
        );
        std::fs::remove_dir_all(root).unwrap();

        let root = super::tests::temp_dir("boot-store-timing-offloaded");
        let offloaded_descriptor = descriptor(&root);
        offloaded.push(
            longest_worker_stall(async {
                open_boot_store_off_worker(offloaded_descriptor, None)
                    .await
                    .unwrap()
            })
            .await,
        );
        std::fs::remove_dir_all(root).unwrap();
    }
    inline.sort();
    offloaded.sort();
    eprintln!(
        "fresh store open, longest async worker stall, median of 11: \
         in place {:?}, on the blocking pool {:?}",
        inline[inline.len() / 2],
        offloaded[offloaded.len() / 2]
    );
}
