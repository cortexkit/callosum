use std::{path::Path, sync::Arc, time::Duration};

use cortexkit_store_types::{StorageBackend, StorageDescriptor};
use fed_module::store::{clear_damage_notice, write_startup_damage_notice, StoreCheck};
use subc_protocol::MachineId;
use tokio_util::sync::CancellationToken;

use super::{record_daemon_machine_id, run_blocking, FedStore};

const FIRST_CHECK: Duration = Duration::from_secs(3_600);
const CHECK_INTERVAL: Duration = Duration::from_secs(86_400);
const CHECK_RETRY: Duration = Duration::from_secs(600);

/// Why the store didn't open.
#[derive(Debug)]
pub(super) enum BootStoreError {
    /// SQLite calls the file damaged, so another start wouldn't help.
    Damaged(String),
    Other(String),
}

fn open_boot_store(
    descriptor: &StorageDescriptor,
    machine_id: Option<&MachineId>,
    lease: Option<cortexkit_store::StoreLease>,
) -> Result<(FedStore, Duration), BootStoreError> {
    #[cfg(test)]
    {
        let hook = {
            let mut slot = super::BOOT_STORE_OPEN_HOOK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match &descriptor.backend {
                StorageBackend::Sqlite { path }
                    if slot.as_ref().is_some_and(|(target, _)| target == path) =>
                {
                    slot.take()
                }
                _ => None,
            }
        };
        if let Some((_, hook)) = hook {
            hook();
        }
    }
    let store = FedStore::open_for_serving_with_lease(descriptor, lease).map_err(|error| {
        let message = format!("store open: {error}");
        if error.is_damaged() {
            if let StorageBackend::Sqlite { path } = &descriptor.backend {
                let dir = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
                log_damage_notice_result(write_startup_damage_notice(dir));
            }
            BootStoreError::Damaged(message)
        } else {
            BootStoreError::Other(message)
        }
    })?;
    match store.acknowledge_finished_repair() {
        Ok(Some(summary)) => tracing::info!(target: "callosum",
            audit_gap = u64::from(summary.audit_gap),
            unknown_send_outcomes = summary.unknown_send_outcomes,
            "recorded the store repair"),
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(target: "callosum", %error, "could not record the store repair")
        }
    }
    let check_after = if store.has_damage_notice_file() {
        check_delay(check_store(&store))
    } else {
        FIRST_CHECK
    };
    // A failed write of the machine id is logged, not fatal: the id is a name,
    // and failing to record it must not take federation down. The cost is
    // weaker protection for this one store: it exports no `machine_id`, so a
    // later import of it skips the machine comparison, exactly as for a store
    // served by a daemon that predates the id.
    if let Err(error) = record_daemon_machine_id(&store, machine_id) {
        tracing::warn!(target: "callosum", %error,
            "could not record this computer's machine id; continuing without it");
    }
    // The backup catalog only tells engram what to copy, so failing to write
    // it is logged rather than fatal: federation keeps running unbacked.
    if let StorageBackend::Sqlite { path } = &descriptor.backend {
        let store_dir = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
        match fed_module::store::ensure_engram_catalog(store_dir) {
            Ok(true) => {
                tracing::info!(target: "callosum", path = %store_dir.display(),
                    "wrote the backup catalog for Engram")
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(target: "callosum", path = %store_dir.display(), %error,
                    "could not write the backup catalog for Engram")
            }
        }
    }
    Ok((store, check_after))
}

/// Keep migrations and filesystem writes off the async worker at startup.
pub(super) async fn open_boot_store_off_worker(
    descriptor: StorageDescriptor,
    machine_id: Option<MachineId>,
    lease: Option<cortexkit_store::StoreLease>,
) -> Result<(Arc<FedStore>, Duration), BootStoreError> {
    run_blocking("boot store setup", move || {
        open_boot_store(&descriptor, machine_id.as_ref(), lease)
    })
    .await
    .map_err(|error| BootStoreError::Other(format!("store open task failed: {error}")))?
    .map(|(store, check_after)| (Arc::new(store), check_after))
}

fn check_store(store: &FedStore) -> StoreCheck {
    let check = store.quick_check_if_idle();
    if check != StoreCheck::Healthy {
        return check;
    }
    if let Err(error) = clear_damage_notice(store.data_dir()) {
        tracing::warn!(target: "callosum", %error, "could not clear the store damage notice");
    }
    check
}

fn check_delay(check: StoreCheck) -> Duration {
    match check {
        StoreCheck::Healthy | StoreCheck::Damaged => CHECK_INTERVAL,
        StoreCheck::Unavailable => CHECK_RETRY,
    }
}

fn log_damage_notice_result(result: std::io::Result<()>) {
    if let Err(error) = result {
        tracing::warn!(target: "callosum", %error, "could not save the store damage notice");
    }
}

pub(super) async fn save_damage_notice(store: Arc<FedStore>) {
    let _ = run_blocking("save store damage notice", move || {
        log_damage_notice_result(store.write_damage_notice());
    })
    .await;
}

pub(super) fn spawn_daily_check(
    store: Arc<FedStore>,
    shutdown: CancellationToken,
    first_check_after: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut next = tokio::time::Instant::now() + first_check_after;
        loop {
            tokio::select! {
                biased;
                () = store.damage_notice_due() => {
                    save_damage_notice(Arc::clone(&store)).await;
                }
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep_until(next) => {
                    let store = Arc::clone(&store);
                    let check = run_blocking("daily store check", move || check_store(&store))
                        .await.unwrap_or(StoreCheck::Unavailable);
                    next = tokio::time::Instant::now() + check_delay(check);
                }
            }
        }
    })
}
