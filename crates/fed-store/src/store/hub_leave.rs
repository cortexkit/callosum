//! The durable intent for cancelling an unfinished join on this computer.

use super::*;
use fed_core::frame::{HubChoice, HubPin};

#[derive(Default)]
pub struct HubMoveTurn {
    /// A leave commit did not report its outcome and still needs a durable read.
    /// This only classifies read failures; the store decides whether to abort or finalize.
    pub leave_commit_unknown: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HubLeaveStatus {
    None,
    Intent(String),
    Pending {
        role_revision: u64,
        leave: PendingHubLeave,
    },
    Finalized {
        role_revision: u64,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum HubLeaveTargetRead {
    NoRemoteChoice,
    Unproved,
    Remote(HubLeaveTarget),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubLeaveTarget {
    pub role_revision: u64,
    pub fingerprint: String,
    pub generation: u64,
    pub set_by: String,
    pub pin: HubPin,
    pub pairing: i64,
    pub target_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubLeaveIntent {
    pub request_key: String,
    pub join_id: String,
    pub fleet_id: String,
    pub own_hub_id: String,
    pub own_generation: Option<String>,
    pub target: HubLeaveTarget,
}

/// A choice that this computer is trying to join, even without a usable pin.
#[derive(Debug, PartialEq, Eq)]
pub struct OwnListsLeavePlan {
    role_revision: u64,
    choice: HubChoice,
    pub target_name: Option<String>,
    pub machine_id: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HubLeaveBegin {
    Saved,
    Changed,
    MoveHeld,
    Outstanding(HubLeaveStatus),
    SaveUnknown,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HubLeaveCommit {
    Saved,
    Changed,
    OutsideAccount,
    SaveUnknown,
}

fn status(conn: &rusqlite::Connection) -> rusqlite::Result<HubLeaveStatus> {
    if let Some(key) = conn
        .query_row("SELECT request_key FROM hub_leave_intent", [], |row| {
            row.get(0)
        })
        .optional()?
    {
        return Ok(HubLeaveStatus::Intent(key));
    }
    conn.query_row(
        "SELECT d.finalized, d.request_key, d.reservation_id, d.own_hub_id, s.role_revision
         FROM hub_detachment d JOIN hub_local_state s USING (singleton)",
        [],
        |row| {
            if row.get::<_, bool>(0)? {
                Ok(HubLeaveStatus::Finalized {
                    role_revision: sql_unsigned(row, 4)?,
                })
            } else {
                Ok(HubLeaveStatus::Pending {
                    role_revision: sql_unsigned(row, 4)?,
                    leave: PendingHubLeave {
                        request_key: row.get(1)?,
                        reservation_id: row.get(2)?,
                        own_hub_id: row.get(3)?,
                    },
                })
            }
        },
    )
    .optional()
    .map(|state| state.unwrap_or(HubLeaveStatus::None))
}

fn target(
    conn: &rusqlite::Connection,
    own: &str,
    incarnation: &str,
) -> rusqlite::Result<HubLeaveTargetRead> {
    use HubLeaveTargetRead::*;
    let Some(hub) = hub::read(conn)? else {
        return Ok(NoRemoteChoice);
    };
    let Some(fingerprint) = hub.choice.fingerprint.filter(|fp| fp != own) else {
        return Ok(NoRemoteChoice);
    };
    if hub.choice.kind != "computer" {
        return Ok(NoRemoteChoice);
    }
    let Some(pin) = hub.pin else {
        return Ok(Unproved);
    };
    // Resolve the fingerprint against the store under the same snapshot as the
    // choice. A runtime roster entry could describe an earlier pairing.
    let mut statement = conn.prepare_cached(
        "SELECT peer_pubkey_hex, ceremony_counter FROM roster WHERE device_class = 'computer'",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let hex: String = row.get(0)?;
        let Ok(peer) = PublicKey::from_hex(&hex) else {
            continue;
        };
        if peer.fingerprint() != fingerprint {
            continue;
        }
        let name_withheld = roster::learned_facts_conn(conn, &hex, incarnation)?
            .is_some_and(|facts| facts.name_withheld);
        let target_name = if name_withheld {
            None
        } else {
            paired_devices::paired_device_name_conn(conn, peer)?
        };
        return Ok(Remote(HubLeaveTarget {
            role_revision: hub_local::hello_role_state(conn)?.0,
            fingerprint,
            generation: hub.choice.generation,
            set_by: hub.choice.set_by,
            pin,
            pairing: row.get(1)?,
            target_name,
        }));
    }
    Ok(Unproved)
}

fn own_lists_plan(
    conn: &rusqlite::Connection,
    own: &str,
    incarnation: &str,
) -> rusqlite::Result<Option<OwnListsLeavePlan>> {
    let Some(hub) = hub::read(conn)? else {
        return Ok(None);
    };
    let Some(fingerprint) = hub.choice.fingerprint.as_deref().filter(|fp| *fp != own) else {
        return Ok(None);
    };
    if hub.choice.kind != "computer" {
        return Ok(None);
    }
    let mut target_name = None;
    for (peer, _) in roster::roster_entries_conn(conn)? {
        if peer.fingerprint() == fingerprint {
            if remote_pair::verified_generation(conn, peer, "computer")?.is_some()
                && !roster::learned_facts_conn(conn, &peer.to_hex(), incarnation)?
                    .is_some_and(|facts| facts.name_withheld)
            {
                target_name = paired_devices::paired_device_name_conn(conn, peer)?;
            }
            break;
        }
    }
    let machine_id = conn.query_row(
        "SELECT machine_id FROM fed_identity WHERE id = 0",
        [],
        |row| row.get(0),
    )?;
    Ok(Some(OwnListsLeavePlan {
        role_revision: hub_local::hello_role_state(conn)?.0,
        choice: hub.choice,
        target_name,
        machine_id,
    }))
}

impl FedStore {
    pub fn hub_own_lists_leave_plan(
        &self,
        own: &str,
    ) -> Result<Option<OwnListsLeavePlan>, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            own_lists_plan(&snapshot, own, self.incarnation())
        })
    }

    pub fn hub_own_lists_leave_begin(
        &self,
        own: &str,
        plan: &OwnListsLeavePlan,
        request_key: &str,
    ) -> Result<HubLeaveBegin, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let state = status(&tx)?;
            if state != HubLeaveStatus::None {
                return Ok(HubLeaveBegin::Outstanding(state));
            }
            let earlier = hub_move::move_recovery(&tx)?;
            if earlier.pending.is_some() || earlier.notification.is_some() {
                return Ok(HubLeaveBegin::MoveHeld);
            }
            if plan.machine_id.is_none()
                || own_lists_plan(&tx, own, self.incarnation())?.as_ref() != Some(plan)
            {
                return Ok(HubLeaveBegin::Changed);
            }
            hub_move::save_pending(&tx, request_key, true, plan.machine_id.as_deref(), true)?;
            if let Err(error) = tx.commit() {
                tracing::warn!(target: "store", %error, "could not confirm saving the hold key to cancel the join");
                return Ok(HubLeaveBegin::SaveUnknown);
            }
            Ok(HubLeaveBegin::Saved)
        })
    }

    pub fn hub_own_lists_leave_commit(
        &self,
        own: PublicKey,
        plan: &OwnListsLeavePlan,
        request_key: &str,
    ) -> Result<HubLeaveCommit, StoreError> {
        let written = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if rendezvous::rdv_is_tombstoned_conn(&tx, &own.to_hex())? {
                return Ok(HubLeaveCommit::OutsideAccount);
            }
            let own = own.fingerprint();
            let saved = hub_move::move_recovery(&tx)?;
            if status(&tx)? != HubLeaveStatus::None
                || own_lists_plan(&tx, &own, self.incarnation())?.as_ref() != Some(plan)
                || saved.notification.is_some()
                || !saved.pending.is_some_and(|pending| {
                    pending.request_key == request_key && pending.own_lists
                        && pending.target_machine_id == plan.machine_id
                })
            {
                return Ok(HubLeaveCommit::Changed);
            }
            // There is no previous hub to resume and no reservation to finalize.
            // The insert advances the role revision without changing the shared choice.
            tx.execute(
                "INSERT INTO hub_detachment (singleton, previous_generation, finalized)
                 VALUES (1, ?1, 1)",
                [plan.choice.generation.to_string()],
            )?;
            tx.execute("DELETE FROM hub_move_pending WHERE request_key = ?1", [request_key])?;
            hub_move::save_binding(&tx, request_key, &own, None, true)?;
            if let Err(error) = self.commit_hub_hello(tx) {
                tracing::warn!(target: "store", %error, "could not confirm saving the detachment after cancelling the join");
                return Ok(HubLeaveCommit::SaveUnknown);
            }
            Ok(HubLeaveCommit::Saved)
        });
        if matches!(
            written,
            Ok(HubLeaveCommit::Saved | HubLeaveCommit::SaveUnknown)
        ) {
            self.management_signals.hub_changed();
        }
        written
    }

    pub fn hub_leave_status(&self) -> Result<HubLeaveStatus, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            status(&snapshot)
        })
    }

    pub fn hub_leave_target(&self, own: &str) -> Result<HubLeaveTargetRead, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            target(&snapshot, own, self.incarnation())
        })
    }

    /// Only a confirmed save permits a prepare. An error from COMMIT is distinct
    /// from a failed insert: the caller must reread before touching this key.
    pub fn hub_leave_begin(
        &self,
        own: &str,
        intent: &HubLeaveIntent,
    ) -> Result<HubLeaveBegin, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let state = status(&tx)?;
            if state != HubLeaveStatus::None {
                return Ok(HubLeaveBegin::Outstanding(state));
            }
            let earlier = hub_move::move_recovery(&tx)?;
            if earlier.pending.is_some() || earlier.notification.is_some() {
                return Ok(HubLeaveBegin::MoveHeld);
            }
            if !matches!(target(&tx, own, self.incarnation())?, HubLeaveTargetRead::Remote(current) if current == intent.target) {
                return Ok(HubLeaveBegin::Changed);
            }
            let saved = &intent.target;
            tx.execute(
                "INSERT INTO hub_leave_intent (singleton, request_key, join_id, fleet_id, hub_id,
                     own_hub_id, own_generation, fingerprint, generation, set_by, leaf_port, pairing, target_name)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                rusqlite::params![
                    intent.request_key, intent.join_id, intent.fleet_id, saved.pin.spki_sha256,
                    intent.own_hub_id, intent.own_generation, saved.fingerprint, sql_integer(saved.generation)?,
                    saved.set_by, saved.pin.leaf_port, saved.pairing, saved.target_name,
                ],
            )?;
            if let Err(error) = tx.commit() {
                tracing::warn!(target: "store", %error, "could not confirm saving the intent to leave a main computer");
                return Ok(HubLeaveBegin::SaveUnknown);
            }
            Ok(HubLeaveBegin::Saved)
        })
    }

    /// Forget only the intent whose exact key Agents and Projects acknowledged.
    pub fn hub_leave_forget_intent(&self, request_key: &str) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let deleted = conn.execute(
                "DELETE FROM hub_leave_intent WHERE request_key = ?1",
                [request_key],
            )?;
            Ok(deleted == 1)
        })
    }

    pub fn hub_leave_commit(
        &self,
        own: &str,
        intent: &HubLeaveIntent,
        reservation_id: &str,
        previous_generation: &str,
    ) -> Result<HubLeaveCommit, StoreError> {
        let written = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let earlier = hub_move::move_recovery(&tx)?;
            if earlier.pending.is_some() || earlier.notification.is_some()
                || !matches!(target(&tx, own, self.incarnation())?, HubLeaveTargetRead::Remote(current) if current == intent.target)
            {
                return Ok(HubLeaveCommit::Changed);
            }
            let saved = &intent.target;
            let deleted = tx.execute(
                "DELETE FROM hub_leave_intent WHERE singleton = 1 AND request_key = ?1
                    AND join_id = ?2 AND fleet_id = ?3 AND hub_id = ?4 AND own_hub_id = ?5
                    AND own_generation IS ?6 AND fingerprint = ?7 AND generation = ?8
                    AND set_by = ?9 AND leaf_port = ?10 AND pairing = ?11 AND target_name IS ?12
                    AND NOT EXISTS (SELECT 1 FROM hub_detachment)",
                rusqlite::params![
                    intent.request_key, intent.join_id, intent.fleet_id, saved.pin.spki_sha256,
                    intent.own_hub_id, intent.own_generation, saved.fingerprint, sql_integer(saved.generation)?,
                    saved.set_by, saved.pin.leaf_port, saved.pairing, saved.target_name,
                ],
            )?;
            if deleted != 1 {
                return Ok(HubLeaveCommit::Changed);
            }
            // The insert trigger advances the role revision, remembers the shared
            // generation for future local choices, and clears the old membership.
            tx.execute("DELETE FROM hub_local_pin", [])?;
            tx.execute(
                "INSERT INTO hub_detachment (singleton, previous_generation, request_key, reservation_id, own_hub_id)
                 VALUES (1, ?1, ?2, ?3, ?4)",
                rusqlite::params![previous_generation, intent.request_key, reservation_id, intent.own_hub_id],
            )?;
            tx.execute(
                "UPDATE hub_move_binding SET refinement_state = 'suspended' WHERE null_acknowledged = 1",
                [],
            )?;
            if let Err(error) = self.commit_hub_hello(tx) {
                tracing::warn!(target: "store", %error, "could not confirm committing the leave of a main computer");
                return Ok(HubLeaveCommit::SaveUnknown);
            }
            Ok(HubLeaveCommit::Saved)
        });
        if matches!(
            written,
            Ok(HubLeaveCommit::Saved | HubLeaveCommit::SaveUnknown)
        ) {
            self.management_signals.hub_changed();
        }
        written
    }

    /// An acknowledgment is only for the detachment that sent it. A retry may
    /// have finished that leave and the computer may already have left again.
    pub fn hub_leave_finish(
        &self,
        role_revision: u64,
        leave: &PendingHubLeave,
    ) -> Result<bool, StoreError> {
        let written = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let updated = tx.execute(
                "UPDATE hub_detachment SET finalized = 1, request_key = NULL, reservation_id = NULL, own_hub_id = NULL
                 WHERE singleton = 1 AND finalized = 0 AND request_key = ?1 AND reservation_id = ?2 AND own_hub_id = ?3
                   AND (SELECT role_revision FROM hub_local_state WHERE singleton = 1) = ?4",
                rusqlite::params![leave.request_key, leave.reservation_id, leave.own_hub_id, sql_integer(role_revision)?],
            )?;
            if updated != 1 {
                return Ok(false);
            }
            tx.execute(
                "DELETE FROM hub_move_binding WHERE null_acknowledged = 1 AND refinement_state = 'suspended'",
                [],
            )?;
            tx.commit()?;
            Ok(true)
        });
        // A failed COMMIT may have landed, so projections must also reread then.
        if !matches!(written, Ok(false)) {
            self.management_signals.hub_changed();
        }
        written
    }
}
