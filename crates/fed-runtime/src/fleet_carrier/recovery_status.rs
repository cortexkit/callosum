use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use cortexkit_store::StoreError;
use fed_core::profile::valid_identifier;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subc_protocol::Principal;
use tokio::sync::watch;

use super::{
    management::{params, Error},
    protocol::id_hex,
    Fence, FleetCarrier, Guards, HubLink, ENTORHINAL_MODULE,
};
use crate::{
    blocking::run_blocking,
    store::{RecoveryStoredPhase, RecoveryStoredStart, RecoveryStoredStatus},
};

const MAX_BLOCKERS: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    incident_id: String,
}

pub(super) async fn read(
    carrier: Option<&Arc<FleetCarrier>>,
    caller: Option<&Principal>,
    request: &[u8],
) -> Result<Value, Error> {
    match caller {
        Some(Principal::Direct) => (),
        Some(Principal::Reserved { module_id }) if module_id == ENTORHINAL_MODULE => (),
        _ => return Err(Error::denied()),
    }
    let Request { incident_id } = params(request)?;
    if !id_hex(&incident_id, 32) {
        return Err(Error::bad("incident_id must be 32 lowercase hex digits"));
    }
    let carrier = carrier.ok_or_else(Error::not_ready)?.clone();
    run_blocking("read permission recovery status", move || {
        carrier.read_recovery_status(&incident_id)
    })
    .await
    .map_err(Error::backend)?
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryActivity {
    Waiting,
    Refilling,
    Checking,
}

/// A producer must distinguish an unreadable witness state from an observed
/// lack of a verified receipt, and a verified receipt from a counted one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryReceiptStatus {
    Unknown,
    NoVerifiedReceipt,
    Verified { first_missing_page: Option<u16> },
    Counted,
}

#[derive(Clone, Copy, Debug)]
pub struct RecoveryWitnessStatus {
    pub receipt: RecoveryReceiptStatus,
    pub removed_after_start: bool,
}

/// Display facts from the recovery workers' checked inputs. Default means
/// unobserved, not an empty inventory, acknowledgment or witness set.
#[derive(Default)]
pub struct RecoveryStatusFacts {
    activity: Option<RecoveryActivity>,
    guards: Option<(bool, BTreeSet<String>)>,
    witnesses: BTreeMap<String, RecoveryWitnessStatus>,
    blockers: Blockers,
}

impl RecoveryStatusFacts {
    pub fn set_activity(&mut self, activity: RecoveryActivity) {
        self.activity = Some(activity);
    }

    /// Supply the held result and all guards blocking inventory or release,
    /// including missing acknowledgments and an unknown `to_sign` record ID.
    pub fn set_guard_check(&mut self, held: bool, blocked_modules: BTreeSet<String>) {
        self.guards = blocked_modules
            .iter()
            .all(|id| valid_identifier(id))
            .then_some((held, blocked_modules));
    }

    pub fn set_witness(&mut self, machine: &str, status: RecoveryWitnessStatus) {
        if id_hex(machine, 32)
            && !matches!(status.receipt, RecoveryReceiptStatus::Verified {
                first_missing_page: Some(index),
            } if index >= 4096)
        {
            self.witnesses.insert(machine.to_owned(), status);
        }
    }

    pub fn note_capacity(&mut self) {
        self.blockers.insert(Blocker::RecoveryCapacity);
    }

    /// The caller has identified a relevant permission slot, not just an
    /// arbitrary key from the bucket. Refused contents use this same reason.
    pub fn note_missing_slot(&mut self, key: &str) {
        if permission_slot(key) {
            self.blockers.insert(Blocker::RecoveryEvidenceMissing {
                bucket_key: key.to_owned(),
            });
        }
    }

    pub fn note_unresolved_removal(&mut self, module: &str, record: &str) {
        if valid_identifier(module) && id_hex(record, 32) {
            self.blockers.insert(Blocker::RecoveryRemovalUnresolved {
                module_id: module.to_owned(),
                record_id: record.to_owned(),
            });
        }
    }

    /// For a computer, the signed form names its machine, not necessarily
    /// its key. A device's signed form always names a key, not a machine.
    pub fn note_unknown_signer(&mut self, machine: Option<&str>, key_fingerprint: Option<&str>) {
        if !(machine.is_none() && key_fingerprint.is_none())
            && machine.is_none_or(|id| id_hex(id, 32))
            && key_fingerprint.is_none_or(|id| id_hex(id, 64))
        {
            self.blockers.insert(Blocker::RecoverySignerUnknown {
                machine_id: machine.map(str::to_owned),
                key_fingerprint: key_fingerprint.map(str::to_owned),
            });
        }
    }
}

// Declaration order is wire-reason order. Fields are in identifier tuple
// order, and Option sorts an absent identifier before a present one.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
enum Blocker {
    RecoveryCapacity,
    RecoveryEvidenceConflict {
        bucket_key: String,
    },
    RecoveryEvidenceMissing {
        bucket_key: String,
    },
    RecoveryHubChanged,
    RecoveryRemovalUnresolved {
        module_id: String,
        record_id: String,
    },
    RecoverySignerUnknown {
        #[serde(skip_serializing_if = "Option::is_none")]
        machine_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        key_fingerprint: Option<String>,
    },
    RecoveryStartMissing {
        origin: String,
    },
    RemovedWithoutReceipt {
        machine_id: String,
    },
}

#[derive(Clone, Default)]
struct Blockers(BTreeSet<Blocker>);

impl Blockers {
    fn insert(&mut self, blocker: Blocker) {
        self.0.insert(blocker);
        // The extra entry proves there were more than 64 unique entries. A
        // later source can add earlier entries but can't make the set smaller.
        if self.0.len() > MAX_BLOCKERS + 1 {
            self.0.pop_last();
        }
    }
}

fn permission_slot(key: &str) -> bool {
    key.split_once('.').is_some_and(|(kind, id)| {
        matches!(kind, "grant" | "revoke" | "deny" | "lift") && id_hex(id, 32)
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Scope {
    lease_generation: u64,
    book_generation: u64,
    hold: String,
    membership: String,
    link: Option<HubLink>,
}

/// Capture before making the observations used in the status projection.
/// This stamps the facts for display; it is not a guard or release proof.
#[derive(Debug)]
pub struct RecoveryStatusCut {
    incident_id: String,
    recovery_id: Option<String>,
    scope: Scope,
    guard_changes: watch::Receiver<Guards>,
}

#[derive(Default)]
pub(super) struct Snapshots {
    scope: Option<Scope>,
    incidents: BTreeMap<String, IncidentFacts>,
}

struct IncidentFacts {
    recovery_id: Option<String>,
    guard_changes: watch::Receiver<Guards>,
    facts: RecoveryStatusFacts,
}

impl FleetCarrier {
    /// On a blocking thread without the fleet fence held, capture the scope
    /// for the recovery check. Off-fleet or uninitialized incidents have no cut.
    pub fn recovery_status_cut(
        &self,
        incident_id: &str,
    ) -> Result<Option<RecoveryStatusCut>, StoreError> {
        let fence = self.fence.lock().map_err(|_| status_lock_error())?;
        self.capture_recovery_status(&fence, incident_id)
    }

    /// Replace the incident's observations after the producer rechecks its
    /// inputs. Replace with default facts when those inputs become unknown.
    /// A delayed producer cannot overwrite the view of a new hold or guard.
    pub fn set_recovery_status(
        &self,
        cut: RecoveryStatusCut,
        facts: RecoveryStatusFacts,
    ) -> Result<bool, StoreError> {
        let fence = self.fence.lock().map_err(|_| status_lock_error())?;
        let current = self.capture_recovery_status(&fence, &cut.incident_id)?;
        if !guards_unchanged(&cut.guard_changes)
            || !current
                .is_some_and(|now| now.scope == cut.scope && now.recovery_id == cut.recovery_id)
        {
            return Ok(false);
        }
        let mut snapshots = self
            .recovery_status
            .lock()
            .map_err(|_| status_lock_error())?;
        if snapshots.scope.as_ref() != Some(&cut.scope) {
            snapshots.incidents.clear();
            snapshots.scope = Some(cut.scope);
        }
        snapshots.incidents.insert(
            cut.incident_id,
            IncidentFacts {
                recovery_id: cut.recovery_id,
                guard_changes: cut.guard_changes,
                facts,
            },
        );
        Ok(true)
    }

    fn capture_recovery_status(
        &self,
        fence: &Fence,
        incident_id: &str,
    ) -> Result<Option<RecoveryStatusCut>, StoreError> {
        let Some(stored) = self.store.permission_recovery_stored_status(incident_id)? else {
            return Ok(None);
        };
        let link = self.recovery_status_link(fence, &stored);
        let mut guard_changes = self.guards.clone();
        drop(guard_changes.borrow_and_update());
        Ok(self
            .recovery_status_scope(fence, &stored, link)
            .map(|scope| RecoveryStatusCut {
                incident_id: incident_id.to_owned(),
                recovery_id: stored.start.map(|start| start.recovery_id),
                scope,
                guard_changes,
            }))
    }

    fn recovery_status_link(
        &self,
        fence: &Fence,
        stored: &RecoveryStoredStatus,
    ) -> Option<HubLink> {
        if stored.outside || fence.answer.as_ref()?.as_deref()? != stored.fleet {
            return None;
        }
        self.bucket.as_ref()?.link(&stored.fleet)
    }

    fn recovery_status_scope(
        &self,
        fence: &Fence,
        stored: &RecoveryStoredStatus,
        link: Option<HubLink>,
    ) -> Option<Scope> {
        if stored.phase != RecoveryStoredPhase::Active
            || stored.outside
            || fence.answer.as_ref()?.as_deref()? != stored.fleet
        {
            return None;
        }
        let live = self.current.borrow();
        let lease = live
            .as_ref()
            .filter(|lease| lease.id == stored.fleet && !lease.cancelled.is_cancelled())?;
        Some(Scope {
            lease_generation: lease.generation,
            book_generation: fence.book_generation,
            hold: stored.hold.clone()?,
            membership: stored.membership.clone()?,
            link,
        })
    }

    fn read_recovery_status(&self, incident_id: &str) -> Result<Value, Error> {
        let fence = self.fence.lock().map_err(|_| Error::not_ready())?;
        let stored = self
            .store
            .permission_recovery_stored_status(incident_id)
            .map_err(Error::backend)?
            .ok_or_else(|| {
                Error::new(
                    "recovery_unknown",
                    "the recovery incident is not known here",
                )
            })?;
        let link = self.recovery_status_link(&fence, &stored);
        let hub = link
            .as_ref()
            .and_then(|link| link.hub.as_deref())
            .filter(|hub| id_hex(hub, 64));
        let scope = self.recovery_status_scope(&fence, &stored, link.clone());
        let snapshots = self
            .recovery_status
            .lock()
            .map_err(|_| Error::not_ready())?;
        let facts = scope
            .as_ref()
            .filter(|scope| Some(*scope) == snapshots.scope.as_ref())
            .and_then(|_| snapshots.incidents.get(incident_id))
            .filter(|entry| {
                guards_unchanged(&entry.guard_changes)
                    && entry.recovery_id.as_ref()
                        == stored.start.as_ref().map(|start| &start.recovery_id)
            })
            .map(|entry| &entry.facts);
        let out_of_scope = stored.outside
            || fence
                .answer
                .as_ref()
                .is_some_and(|answer| answer.as_deref() != Some(stored.fleet.as_str()));
        Ok(project(
            incident_id,
            &self.machine,
            stored,
            hub,
            out_of_scope,
            facts,
        ))
    }
}

fn guards_unchanged(changes: &watch::Receiver<Guards>) -> bool {
    changes.has_changed().is_ok_and(|changed| !changed)
}

fn status_lock_error() -> StoreError {
    StoreError::Backend("permission recovery status lock unavailable".into())
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Holding,
    Waiting,
    Refilling,
    Checking,
    Complete,
    Overridden,
}

impl From<RecoveryActivity> for Phase {
    fn from(activity: RecoveryActivity) -> Self {
        match activity {
            RecoveryActivity::Waiting => Self::Waiting,
            RecoveryActivity::Refilling => Self::Refilling,
            RecoveryActivity::Checking => Self::Checking,
        }
    }
}

#[derive(Serialize)]
struct Status<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    held: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocked_modules: Option<&'a BTreeSet<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    missing_witnesses: Option<Vec<String>>,
    phase: Phase,
    blockers: Vec<IncidentBlocker<'a>>,
    more_blockers: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    done: Option<&'static str>,
}

#[derive(Serialize)]
struct IncidentBlocker<'a> {
    incident_id: &'a str,
    #[serde(flatten)]
    blocker: Blocker,
}

fn project(
    incident_id: &str,
    machine: &str,
    stored: RecoveryStoredStatus,
    hub: Option<&str>,
    out_of_scope: bool,
    facts: Option<&RecoveryStatusFacts>,
) -> Value {
    let start = stored.start.as_ref().and_then(validated_start);
    let mut blockers = Blockers::default();
    let mut status = Status {
        held: Some(false),
        blocked_modules: None,
        missing_witnesses: None,
        phase: Phase::Overridden,
        blockers: Vec::new(),
        more_blockers: false,
        done: Some("none"),
    };
    match stored.phase {
        RecoveryStoredPhase::Overridden => (),
        RecoveryStoredPhase::Complete => {
            status.phase = Phase::Complete;
            status.done = start.and_then(|(_, witnesses)| {
                if witnesses.iter().all(|witness| witness != machine) {
                    return Some("none");
                }
                let done = stored.done?;
                if done.acknowledged {
                    Some("acknowledged")
                } else {
                    if done.capacity_blocked {
                        blockers.insert(Blocker::RecoveryCapacity);
                    }
                    Some("pending")
                }
            });
        }
        RecoveryStoredPhase::Active => {
            let bound_hub = hub == Some(stored.hub.as_str());
            status.phase = if stored.start.is_none() {
                if id_hex(&stored.origin, 32) {
                    blockers.insert(Blocker::RecoveryStartMissing {
                        origin: stored.origin,
                    });
                }
                Phase::Holding
            } else {
                let activity = facts
                    .filter(|_| bound_hub && start.is_some())
                    .and_then(|facts| facts.activity)
                    .unwrap_or(RecoveryActivity::Waiting);
                activity.into()
            };
            if hub.is_some() && !bound_hub {
                blockers.insert(Blocker::RecoveryHubChanged);
            }
            if stored.active_capacity_blocked {
                blockers.insert(Blocker::RecoveryCapacity);
            }
            for bucket_key in stored
                .skips
                .bucket_keys
                .into_iter()
                .filter(|key| permission_slot(key))
            {
                blockers.insert(Blocker::RecoveryEvidenceMissing { bucket_key });
            }
            for bucket_key in stored
                .conflicts
                .into_iter()
                .filter(|key| permission_slot(key))
            {
                blockers.insert(Blocker::RecoveryEvidenceConflict { bucket_key });
            }
            status.held = out_of_scope.then_some(false);
            if let Some(facts) = facts {
                if let Some((held, modules)) = &facts.guards {
                    status.held = Some(*held);
                    status.blocked_modules = Some(modules);
                }
                for blocker in &facts.blockers.0 {
                    blockers.insert(blocker.clone());
                }
                if let Some((recovery, witnesses)) = start.filter(|_| bound_hub) {
                    status.missing_witnesses =
                        witness_blockers(machine, recovery, witnesses, facts, &mut blockers);
                }
            }
        }
    }
    status.more_blockers = blockers.0.len() > MAX_BLOCKERS;
    status.blockers = blockers
        .0
        .into_iter()
        .take(MAX_BLOCKERS)
        .map(|blocker| IncidentBlocker {
            incident_id,
            blocker,
        })
        .collect();
    serde_json::to_value(status).expect("recovery status serializes")
}

fn validated_start(start: &RecoveryStoredStart) -> Option<(&str, Vec<String>)> {
    if !id_hex(&start.recovery_id, 64) {
        return None;
    }
    let witnesses: Vec<String> = serde_json::from_slice(&start.witnesses_json).ok()?;
    (!witnesses.is_empty()
        && witnesses.iter().all(|id| id_hex(id, 32))
        && witnesses.windows(2).all(|pair| pair[0] < pair[1]))
    .then_some((&start.recovery_id, witnesses))
}

fn witness_blockers(
    machine: &str,
    recovery: &str,
    witnesses: Vec<String>,
    facts: &RecoveryStatusFacts,
    blockers: &mut Blockers,
) -> Option<Vec<String>> {
    let outside = witnesses.iter().all(|witness| witness != machine);
    let mut complete = true;
    let mut missing = Vec::new();
    for signer in witnesses {
        let Some(witness) = facts.witnesses.get(&signer) else {
            complete = false;
            continue;
        };
        use RecoveryReceiptStatus::*;
        match witness.receipt {
            Unknown => {
                complete = false;
                continue;
            }
            Counted => continue,
            NoVerifiedReceipt if outside => blockers.insert(Blocker::RecoveryEvidenceMissing {
                bucket_key: format!("recovery.receipt.{recovery}.{signer}"),
            }),
            Verified {
                first_missing_page: Some(index),
            } => blockers.insert(Blocker::RecoveryEvidenceMissing {
                bucket_key: format!("recovery.page.{recovery}.{signer}.{index}"),
            }),
            _ => (),
        }
        if witness.removed_after_start {
            blockers.insert(Blocker::RemovedWithoutReceipt {
                machine_id: signer.clone(),
            });
        }
        missing.push(signer);
    }
    complete.then_some(missing)
}
