//! The removal publisher reports every bus attempt to health: a failure
//! starts (or keeps) the 60 s run, the first success clears it, and an empty
//! outbox attempts nothing so it notes nothing. Time is the runtime's tokio
//! clock, paused and advanced here instead of waited on.
use super::*;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use std::sync::atomic::{AtomicU64, Ordering};

struct FailingBus;

#[async_trait::async_trait]
impl RemovalPublisher for FailingBus {
    async fn publish(&mut self, _event: &DeviceRemovedEvent) -> Result<(), BusError> {
        Err(BusError::HubUnavailable(
            cortexkit_bus_client::HubUnavailableReason::Unreachable,
        ))
    }
}

/// A failing bus that counts attempts and wakes a waiter on the first one,
/// so a test can wait for the publisher task's first attempt instead of a
/// fixed number of task yields (a yield spin can finish before the blocking
/// pool delivers the outbox read on a loaded machine).
struct CountingFailingBus {
    attempts: Arc<AtomicU64>,
    attempted: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl RemovalPublisher for CountingFailingBus {
    async fn publish(&mut self, _event: &DeviceRemovedEvent) -> Result<(), BusError> {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        self.attempted.notify_one();
        Err(BusError::Transport("bus down for test".into()))
    }
}

struct SucceedingBus;

#[async_trait::async_trait]
impl RemovalPublisher for SucceedingBus {
    async fn publish(&mut self, _event: &DeviceRemovedEvent) -> Result<(), BusError> {
        Ok(())
    }
}

struct HubNotSetUp;

#[async_trait::async_trait]
impl RemovalPublisher for HubNotSetUp {
    async fn publish(&mut self, _event: &DeviceRemovedEvent) -> Result<(), BusError> {
        Err(BusError::HubUnavailable(
            cortexkit_bus_client::HubUnavailableReason::NotSetUp,
        ))
    }
}

struct UnknownModuleRoute;

#[async_trait::async_trait]
impl RemovalPublisher for UnknownModuleRoute {
    async fn publish(&mut self, _event: &DeviceRemovedEvent) -> Result<(), BusError> {
        Err(BusError::RouteRefused {
            code: "unknown_module".into(),
            expected_back: Some(false),
        })
    }
}

fn test_root(tag: &str) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "fed-device-removed-bus-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_descriptor(root: &std::path::Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "device-removed-bus-test".into(),
        storage_namespace: "default".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

fn open_store(root: &std::path::Path) -> Arc<FedStore> {
    Arc::new(FedStore::open(&test_descriptor(root)).unwrap())
}

/// A store whose outbox holds one removal, inserted the way the tombstone
/// path leaves it: the row is written before the store handle under test
/// opens, so no store internals are needed to enqueue it.
fn store_with_one_removal(tag: &str) -> (std::path::PathBuf, Arc<FedStore>) {
    let root = test_root(tag);
    drop(open_store(&root));
    rusqlite::Connection::open(root.join("store.db"))
        .unwrap()
        .execute(
            "INSERT INTO device_removed_outbox (fingerprint, removal_id) VALUES (?1, ?2)",
            rusqlite::params!["0123456789abcdef0123456789abcdef", "100:permanent:7"],
        )
        .unwrap();
    let store = open_store(&root);
    assert_eq!(
        store.device_removed_outbox().unwrap().len(),
        1,
        "the outbox row must be visible to the store under test"
    );
    (root, store)
}

fn noting<P>(publisher: P, health: &Arc<HealthState>) -> HealthNotingPublisher<P> {
    HealthNotingPublisher {
        inner: publisher,
        health: Arc::clone(health),
    }
}

#[tokio::test(start_paused = true)]
async fn bus_unreachable_empty_outbox_records_nothing() {
    let root = test_root("empty-outbox");
    let store = open_store(&root);
    let health = Arc::new(HealthState::default());
    // An empty outbox attempts nothing: it neither starts a run nor degrades.
    assert_eq!(
        drain(&store, &mut noting(SucceedingBus, &health))
            .await
            .unwrap(),
        0
    );
    tokio::time::advance(Duration::from_secs(600)).await;
    assert_eq!(
        health.status(),
        (false, false),
        "an empty outbox idling for minutes stays ok"
    );
    assert!(
        health.snapshot()["bus_unreachable"].is_null(),
        "no reason without attempts"
    );
    // And it clears nothing either: a running failure survives empty drains.
    health.note_bus_publish_failed();
    assert_eq!(
        drain(&store, &mut noting(SucceedingBus, &health))
            .await
            .unwrap(),
        0
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(
        health.status(),
        (false, true),
        "an empty drain must not clear a running failure"
    );
    drop(store);
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test(start_paused = true)]
async fn bus_unreachable_failed_drain_starts_the_run() {
    let (root, store) = store_with_one_removal("failed-drain");
    let health = Arc::new(HealthState::default());
    assert!(
        drain(&store, &mut noting(FailingBus, &health))
            .await
            .is_err(),
        "the failing publish must still fail the drain"
    );
    tokio::time::advance(Duration::from_secs(59)).await;
    assert!(!health.status().1, "59 s of failing drains stay ok");
    assert!(
        health.snapshot()["bus_unreachable"].is_null(),
        "no reason before the 60 s window closes"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        health.status(),
        (false, true),
        "60 s of failing drains degrade health without failing it"
    );
    assert_eq!(
        health.snapshot()["bus_unreachable"],
        "bus_unreachable",
        "the failed drain reports the fixed reason, never the bus error text"
    );
    drop(store);
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test(start_paused = true)]
async fn bus_unreachable_no_hub_is_reported_only_as_a_metric() {
    let (root, store) = store_with_one_removal("hub-not-set-up");
    let health = Arc::new(HealthState::default());
    assert!(drain(&store, &mut noting(HubNotSetUp, &health))
        .await
        .is_err());
    tokio::time::advance(Duration::from_secs(75)).await;
    let (status, summary, metrics, _) = health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    assert_eq!(summary, None);
    assert!(metrics["bus_unreachable"].is_null());
    assert_eq!(metrics["bus"], "not_set_up");
    assert_eq!(store.device_removed_outbox().unwrap().len(), 1);

    assert!(drain(&store, &mut noting(FailingBus, &health))
        .await
        .is_err());
    let (status, _, metrics, _) = health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    assert!(metrics["bus"].is_null());
    tokio::time::advance(Duration::from_secs(60)).await;
    let (status, _, _, _) = health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Degraded);

    assert!(drain(&store, &mut noting(HubNotSetUp, &health))
        .await
        .is_err());
    let (status, summary, _, _) = health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    assert_eq!(summary, None);
    drop(store);
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test(start_paused = true)]
async fn bus_unreachable_unknown_module_degrades_after_sixty_seconds() {
    let (root, store) = store_with_one_removal("hub-unknown-module");
    let health = Arc::new(HealthState::default());
    assert!(drain(&store, &mut noting(UnknownModuleRoute, &health))
        .await
        .is_err());
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(health.status(), (false, false));
    tokio::time::advance(Duration::from_secs(1)).await;
    let (status, summary, metrics, _) = health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Degraded);
    assert_eq!(
        summary.as_deref(),
        Some("Message bus unreachable for 1 minute")
    );
    assert_eq!(metrics["bus_unreachable"], "bus_unreachable");
    assert!(metrics["bus"].is_null());
    drop(store);
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test(start_paused = true)]
async fn bus_unreachable_successful_drain_clears_the_run() {
    let (root, store) = store_with_one_removal("successful-drain");
    let health = Arc::new(HealthState::default());
    health.note_bus_publish_failed();
    assert_eq!(
        drain(&store, &mut noting(SucceedingBus, &health))
            .await
            .unwrap(),
        1,
        "the succeeding publish drains and acks the row"
    );
    assert!(
        store.device_removed_outbox().unwrap().is_empty(),
        "the successful drain still acks the outbox row"
    );
    assert_eq!(
        health.status(),
        (false, false),
        "the first successful publish clears the failure run"
    );
    assert!(
        health.snapshot()["bus_unreachable"].is_null(),
        "the reason clears with the run"
    );
    tokio::time::advance(Duration::from_secs(600)).await;
    assert_eq!(health.status(), (false, false), "a cleared run stays clear");
    drop(store);
    std::fs::remove_dir_all(&root).ok();
}

#[tokio::test(start_paused = true)]
async fn bus_unreachable_publisher_run_reports_through_health() {
    // The publisher task itself must carry attempts into health: run() with a
    // failing bus degrades after 60 s, and shutdown still stops it.
    let (root, store) = store_with_one_removal("publisher-run");
    let health = Arc::new(HealthState::default());
    let attempts = Arc::new(AtomicU64::new(0));
    let attempted = Arc::new(tokio::sync::Notify::new());
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(run(
        Arc::clone(&store),
        noting(
            CountingFailingBus {
                attempts: Arc::clone(&attempts),
                attempted: Arc::clone(&attempted),
            },
            &health,
        ),
        shutdown.clone(),
    ));
    // Wait for the publisher task's first failing publish before moving the
    // clock, so the run starts near zero instead of after time has run ahead
    // of the task. The wait is event-driven (no timers), so the paused clock
    // stays put while the blocking outbox read lands.
    super::super::async_progress_probe::wait_until(&attempted, || {
        attempts.load(Ordering::Relaxed) > 0
    })
    .await;
    tokio::time::advance(Duration::from_secs(61)).await;
    // No further publisher progress is needed: the run started near zero,
    // so 61 s of clock is 61 s of failure.
    assert_eq!(
        health.status(),
        (false, true),
        "the publisher run must surface a 60 s bus outage as Degraded"
    );
    assert_eq!(
        health.snapshot()["bus_unreachable"],
        "bus_unreachable",
        "the publisher run reports the fixed reason"
    );
    shutdown.cancel();
    task.await.unwrap();
    drop(store);
    std::fs::remove_dir_all(&root).ok();
}
