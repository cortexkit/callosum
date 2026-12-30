use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use subc_control::{CatalogEntry, CatalogState};
use tokio::sync::{watch, Mutex, OwnedMutexGuard};

use crate::{
    blocking::run_blocking,
    fleet_carrier::{guard_registry, recovery_guard_observations, Guards},
    store::FedStore,
};

use super::CatalogClient;

#[path = "required_guard_check.rs"]
mod check;
pub use check::{RecheckedRecoveryGuards, RecoveryGuardCheck, RecoveryGuardCheckError};

#[cfg(test)]
#[path = "recovery_guards_tests.rs"]
mod tests;

pub(super) struct GuardCatalog {
    store: Arc<FedStore>,
    serial: Arc<Mutex<PendingObservations>>,
    published: watch::Sender<CatalogGuards>,
}

// Cancellation drops the control stream too. Invalidate proofs without waiting
// for the next poll to discover a disconnected stream.
pub(super) struct UnfinishedRead<F: FnOnce()>(pub(super) Option<F>);

impl<F: FnOnce()> Drop for UnfinishedRead<F> {
    fn drop(&mut self) {
        if let Some(invalidate) = self.0.take() {
            invalidate();
        }
    }
}

#[derive(Default)]
pub(super) struct PendingObservations {
    guards: BTreeMap<String, Option<bool>>,
    loaded: bool,
}

#[derive(Clone, Debug, Default)]
struct CatalogGuards {
    revision: u64,
    current: Option<CatalogCut>,
    supervisor: Option<check::SupervisorCut>,
    known: BTreeMap<String, bool>,
    uncommitted: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CatalogCut {
    generation: u64,
    live: Guards,
    // A row that might be running is not evidence that a guard stopped.
    possibly_running: BTreeSet<String>,
}

impl CatalogClient {
    /// Keep observations at the source, before watch subscribers can miss a
    /// short-lived registration. Use this on the daemon's main catalog client.
    pub fn with_recovery_guards(mut self, store: Arc<FedStore>) -> Self {
        self.recovery_guards = Some(GuardCatalog {
            store,
            serial: Default::default(),
            published: Default::default(),
        });
        self
    }
}

impl GuardCatalog {
    pub(super) async fn lock(&self) -> OwnedMutexGuard<PendingObservations> {
        self.serial.clone().lock_owned().await
    }

    pub(super) fn unavailable(&self) {
        self.published.send_if_modified(|catalog| {
            if catalog.current.take().is_none() {
                return false;
            }
            catalog.supervisor = None;
            catalog.revision += 1;
            true
        });
    }

    pub(super) async fn observe(
        &self,
        mut serial: OwnedMutexGuard<PendingObservations>,
        generation: u64,
        entries: &[CatalogEntry],
        reconnected: bool,
    ) {
        let ids: BTreeSet<_> = entries.iter().map(|entry| &entry.module_id).collect();
        if ids.len() != entries.len() {
            self.unavailable();
            return;
        }
        let cut = CatalogCut {
            generation,
            live: guard_registry(entries),
            possibly_running: entries
                .iter()
                .filter(|entry| {
                    matches!(
                        entry.state,
                        None | Some(
                            CatalogState::Running
                                | CatalogState::Starting
                                | CatalogState::Restarting
                        )
                    )
                })
                .map(|entry| entry.module_id.clone())
                .collect(),
        };
        {
            let previous = self.published.borrow();
            for (id, capability) in recovery_guard_observations(entries) {
                let prior = previous.known.get(&id).copied();
                if capability.is_none() {
                    if matches!(serial.guards.get(&id), Some(Some(_))) {
                        // Keep the enrollment if it was observed but the store
                        // has not yet been able to write it.
                        serial.guards.insert(id, Some(false));
                    } else if !serial.loaded || prior == Some(true) {
                        serial.guards.insert(id, None);
                    }
                } else if capability != prior || serial.guards.contains_key(&id) {
                    serial.guards.insert(id, capability);
                }
            }
            if !reconnected && previous.current.as_ref() == Some(&cut) && serial.guards.is_empty() {
                return;
            }
        }

        self.published.send_if_modified(|catalog| {
            let lost_cut = catalog.current.take().is_some();
            if lost_cut {
                catalog.supervisor = None;
                catalog.revision += 1;
            }
            let before = catalog.uncommitted.len();
            catalog.uncommitted.extend(
                serial
                    .guards
                    .iter()
                    .filter(|(_, capability)| capability.is_some())
                    .map(|(id, _)| id.clone()),
            );
            lost_cut || catalog.uncommitted.len() != before
        });
        let store = self.store.clone();
        let published = self.published.clone();
        // The worker owns the lock even if its caller is cancelled. A newer
        // catalog reply must not overtake an older registration at the writer.
        let _ = run_blocking("remember permission recovery guards", move || {
            match store.record_permission_recovery_guards(&serial.guards) {
                Ok(known) => {
                    serial.guards.clear();
                    serial.loaded = true;
                    published.send_modify(|catalog| {
                        catalog.revision += 1;
                        catalog.current = Some(cut);
                        catalog.known = known;
                        catalog.uncommitted.clear();
                    });
                }
                Err(error) => tracing::warn!(target: "subc", %error, "could not remember permission recovery guards"),
            }
        })
        .await;
    }
}
