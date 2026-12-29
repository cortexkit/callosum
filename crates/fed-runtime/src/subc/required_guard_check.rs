use serde::Deserialize;

use super::*;
use crate::fleet_carrier::Guard;

const CONFIGURED_GUARDS: [&str; 3] = ["claustrum", "plexus", "cerebellum"];

#[derive(Debug, Deserialize)]
#[serde(tag = "op")]
enum SupervisorReply {
    #[serde(rename = "supervisor.list")]
    List {
        generation: u64,
        daemon: SupervisorDaemon,
        modules: Vec<SupervisorRow>,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct SupervisorDaemon {
    pid: u32,
    start_time_ms: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct SupervisorRow {
    module_id: String,
    state: String,
    live: bool,
    enabled: bool,
    configured_enabled: Option<bool>,
    spawn_generation: Option<u64>,
}

impl SupervisorRow {
    fn is_running(&self) -> bool {
        self.enabled && self.live && self.state == "running" && self.spawn_generation.is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SupervisorCut {
    generation: u64,
    daemon: SupervisorDaemon,
    rows: BTreeMap<String, SupervisorRow>,
}

impl SupervisorCut {
    fn decode(bytes: &[u8], required: &BTreeSet<String>) -> Option<Self> {
        let SupervisorReply::List {
            generation,
            daemon,
            modules,
        } = serde_json::from_slice(bytes).ok()?;
        let mut seen = BTreeSet::new();
        let mut rows = BTreeMap::new();
        for row in modules {
            if !seen.insert(row.module_id.clone()) {
                return None;
            }
            if required.contains(&row.module_id) {
                rows.insert(row.module_id.clone(), row);
            }
        }
        Some(Self {
            generation,
            daemon,
            rows,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecoveryGuardCheckError {
    /// There is no current, usable pair of catalog and supervisor replies.
    Unavailable { modules: Vec<String> },
    /// Discard work against the previous cut and start the check again.
    Changed { modules: Vec<String> },
}

/// A point-in-time proof to use for pinned guard calls, not release authority.
#[derive(Debug)]
pub struct RecoveryGuardCheck {
    published: watch::Receiver<CatalogGuards>,
    catalog_revision: u64,
    supervisor: SupervisorCut,
    required: BTreeSet<String>,
    running: Guards,
}

impl RecoveryGuardCheck {
    /// Only compatible guards with a verified current route target are callable.
    pub fn running(&self) -> &Guards {
        &self.running
    }

    /// `acknowledged` must check the hold token and the supplied registration,
    /// not an acknowledgment by the same module on another spawn.
    /// Making an exception for a stopped guard would require a gapless
    /// supervisor spawn watch starting at a complete snapshot, no live
    /// registration, and a guarantee that any later spawn starts paused before
    /// its first authoritative key book. A non-running supervisor row and an
    /// absent catalog entry do not establish that proof.
    pub fn held_blockers(&self, acknowledged: impl FnMut(&Guard) -> bool) -> Vec<String> {
        self.blocking_modules(acknowledged)
    }

    /// Receipt and release both require complete evidence from each running
    /// guard. A stopped guard can never stand for an empty inventory.
    pub fn inventory_blockers(&self, complete: impl FnMut(&Guard) -> bool) -> Vec<String> {
        self.blocking_modules(complete)
    }

    fn blocking_modules(&self, mut proved: impl FnMut(&Guard) -> bool) -> Vec<String> {
        self.required
            .iter()
            .filter(|id| !self.running.get(*id).is_some_and(&mut proved))
            .cloned()
            .collect()
    }
}

/// A local check revalidated after paging or other asynchronous work.
#[derive(Debug)]
pub struct RecheckedRecoveryGuards {
    published: watch::Receiver<CatalogGuards>,
    revision: u64,
}

impl RecheckedRecoveryGuards {
    /// Check once more at a synchronous commit so a newer local observation
    /// cannot publish between the check and the write. The caller still owns
    /// all fleet, hold, hub and bucket fences; do not await inside the commit.
    pub fn while_catalog_current<T>(self, commit: impl FnOnce() -> T) -> Option<T> {
        let latest = self.published.borrow();
        (latest.current.is_some()
            && latest.supervisor.is_some()
            && latest.revision == self.revision)
            .then(commit)
    }
}

fn configured() -> BTreeSet<String> {
    CONFIGURED_GUARDS.into_iter().map(str::to_owned).collect()
}

impl CatalogGuards {
    fn required_ids(&self) -> BTreeSet<String> {
        let mut required = configured();
        required.extend(self.known.keys().cloned());
        required.extend(self.uncommitted.iter().cloned());
        if let Some(cut) = &self.current {
            required.extend(cut.live.keys().cloned());
        }
        required
    }
}

impl GuardCatalog {
    async fn unavailable_check(&self) -> RecoveryGuardCheckError {
        let mut modules = self.published.borrow().required_ids();
        // Even when the first catalog read fails, include saved names if they
        // can be read. History is useful for explaining a refusal, not for
        // building a proof without a healthy catalog and supervisor.
        let store = self.store.clone();
        if let Ok(Ok(known)) = run_blocking("read permission recovery guard names", move || {
            store.record_permission_recovery_guards(&BTreeMap::new())
        })
        .await
        {
            modules.extend(known.into_keys());
        }
        RecoveryGuardCheckError::Unavailable {
            modules: modules.into_iter().collect(),
        }
    }

    fn invalidate_supervisor(&self) {
        self.published.send_if_modified(|catalog| {
            if catalog.supervisor.take().is_none() {
                return false;
            }
            catalog.revision += 1;
            true
        });
    }
}

impl CatalogClient {
    /// Begin a fresh local guard check. Both full lists must be usable and
    /// describe the same catalog generation on the same daemon connection.
    pub async fn check_permission_recovery_guards(
        &self,
    ) -> Result<RecoveryGuardCheck, RecoveryGuardCheckError> {
        let Some(catalog) = self.recovery_guards.as_ref() else {
            return Err(RecoveryGuardCheckError::Unavailable {
                modules: configured().into_iter().collect(),
            });
        };
        let timeout = super::super::CONTROL_TIMEOUT;
        let Ok((generation, _, _)) = self.catalog_read(None, timeout).await else {
            return Err(catalog.unavailable_check().await);
        };
        let snapshot = catalog.published.borrow().clone();
        let Some(cut) = snapshot.current.as_ref() else {
            return Err(catalog.unavailable_check().await);
        };
        let required = snapshot.required_ids();
        let changed = || RecoveryGuardCheckError::Changed {
            modules: required
                .union(&catalog.published.borrow().required_ids())
                .cloned()
                .collect(),
        };
        if cut.generation != generation {
            return Err(changed());
        }

        let mut stream = self.stream.lock().await;
        if stream.is_none() {
            catalog.invalidate_supervisor();
            drop(stream);
            return Err(catalog.unavailable_check().await);
        }
        // No filter or cursor: disabled and stopped guards are part of the cut.
        let mut unfinished = UnfinishedRead(Some(|| catalog.invalidate_supervisor()));
        let reply = self
            .control_request(
                &mut stream,
                br#"{"op":"supervisor.list"}"#.to_vec(),
                timeout,
            )
            .await;
        let Some(supervisor) = reply
            .ok()
            .and_then(|bytes| SupervisorCut::decode(&bytes, &required))
        else {
            drop(unfinished);
            drop(stream);
            return Err(catalog.unavailable_check().await);
        };
        if supervisor.generation != generation {
            drop(unfinished);
            return Err(changed());
        }
        unfinished.0 = None;
        if catalog.published.borrow().revision != snapshot.revision {
            return Err(changed());
        }
        // The socket lock keeps another catalog or supervisor read from
        // overtaking this publication. Keep the supervisor revision as well:
        // the catalog counter alone cannot prove the daemon or spawn is the same.
        catalog.published.send_if_modified(|state| {
            if state.supervisor.as_ref() == Some(&supervisor) {
                return false;
            }
            state.supervisor = Some(supervisor.clone());
            state.revision += 1;
            true
        });
        let catalog_revision = catalog.published.borrow().revision;
        let running = cut
            .live
            .iter()
            .filter(|(id, _)| {
                snapshot.known.get(*id) == Some(&true)
                    && supervisor
                        .rows
                        .get(*id)
                        .is_none_or(SupervisorRow::is_running)
            })
            .map(|(id, guard)| (id.clone(), guard.clone()))
            .collect();
        Ok(RecoveryGuardCheck {
            published: catalog.published.subscribe(),
            catalog_revision,
            supervisor,
            required,
            running,
        })
    }

    /// Read both sources again at the end of the local check. If a guard
    /// appeared, disappeared or replaced its registration, retry from the start.
    pub async fn recheck_permission_recovery_guards(
        &self,
        checked: &RecoveryGuardCheck,
    ) -> Result<RecheckedRecoveryGuards, RecoveryGuardCheckError> {
        let latest = self.check_permission_recovery_guards().await?;
        if !latest.published.same_channel(&checked.published)
            || latest.catalog_revision != checked.catalog_revision
            || latest.supervisor != checked.supervisor
            || latest.required != checked.required
            || latest.running != checked.running
        {
            return Err(RecoveryGuardCheckError::Changed {
                modules: latest.required.union(&checked.required).cloned().collect(),
            });
        }
        Ok(RecheckedRecoveryGuards {
            published: latest.published,
            revision: latest.catalog_revision,
        })
    }
}
