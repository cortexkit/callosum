//! The choice a person was asked about and the durable handoff of its move hold.

use super::enrollment::{read_field, write_fields};
use super::*;
use crate::hub::AfterPairingChoice;
use fed_core::frame::HubAnnouncement;

pub(super) const ACCOUNT_HUB_MOVE: &str = "account_hub_move";

/// After a confirmed account move, the chosen main computer isn't paired here: the move took
/// its access away, or the pairing had ended before, when this computer left the former
/// account. Keep this intent until the ordinary hub move commits or the choice can be used.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountHubMove {
    pub id: String,
    /// Empty if the pairing had ended before the move. Only versions up to 0.1.21 read it, and
    /// they refuse an intent without the member.
    former_key: String,
    former_fingerprint: String,
    generation: u64,
    set_by: String,
    role_revision: u64,
    pub issue: Option<AccountHubMoveIssue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountHubMoveIssue {
    AgentMoveOpen,
    BackfillIncomplete,
    Unavailable,
}

fn clear_account_hub_move(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM fed_enrollment_state WHERE name = ?1",
        [ACCOUNT_HUB_MOVE],
    )?;
    Ok(())
}

pub(super) fn note_account_hub_move(
    tx: &rusqlite::Connection,
    formerly_paired: &[(PublicKey, RosterEntry)],
) -> rusqlite::Result<()> {
    clear_account_hub_move(tx)?;
    let role = hub_local::read_effective(tx, || Ok(String::new()))?;
    let EffectiveHubChoice::Shared(Some(hub)) = role.choice else {
        return Ok(());
    };
    let Some(fingerprint) = hub
        .choice
        .fingerprint
        .filter(|_| hub.choice.kind == "computer")
    else {
        return Ok(());
    };
    let own = super::shared_permissions::own_key(tx)?;
    if own.is_none_or(|own| own.fingerprint() == fingerprint)
        || hub::is_paired_hub(tx, &fingerprint)?
    {
        return Ok(());
    }
    let former_key = formerly_paired
        .iter()
        .find(|(peer, _)| peer.fingerprint() == fingerprint)
        .map(|(peer, _)| peer.to_hex())
        .unwrap_or_default();
    let saved = AccountHubMove {
        id: uuid::Uuid::new_v4().to_string(),
        former_key,
        former_fingerprint: fingerprint,
        generation: hub.choice.generation,
        set_by: hub.choice.set_by,
        role_revision: role.role_revision,
        issue: None,
    };
    write_fields(tx, &[(ACCOUNT_HUB_MOVE, serde_json::json!(saved))])
}

fn account_hub_move(conn: &rusqlite::Connection) -> rusqlite::Result<Option<AccountHubMove>> {
    let Some(value) = read_field(conn, ACCOUNT_HUB_MOVE)? else {
        return Ok(None);
    };
    let saved: AccountHubMove = serde_json::from_value(value)
        .map_err(|_| domain_error(StoreDomain::Roster, "invalid account hub move"))?;
    let role = hub_local::read_effective(conn, || Ok(String::new()))?;
    let same_choice = matches!(role.choice, EffectiveHubChoice::Shared(Some(hub)) if
        role.role_revision == saved.role_revision &&
        hub.choice.kind == "computer"
            && hub.choice.fingerprint.as_deref() == Some(saved.former_fingerprint.as_str())
            && hub.choice.generation == saved.generation
            && hub.choice.set_by == saved.set_by);
    if !same_choice
        || super::shared_permissions::is_outside(conn)?
        || hub::is_paired_hub(conn, &saved.former_fingerprint)?
    {
        return Ok(None);
    }
    Ok(Some(saved))
}

/// The recorded choice and the wanted computer, as they were when the question was
/// put together. A write goes through only if both are still the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubMovePlan {
    own: PublicKey,
    wanted: HubMoveTarget,
    role: EffectiveHubRole,
    target: Target,
    targeted: bool,
    after_pairing: Option<AfterPairingChoice>,
    restored_hub: Option<HubAnnouncement>,
    confirmed: bool,
    account_move: Option<String>,
    can_start_own_lists: bool,
    own_lists: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubMoveTarget {
    Own,
    Peer(PublicKey),
    Clear,
}

impl HubMoveTarget {
    fn fingerprint(self, own: PublicKey) -> Option<String> {
        match self {
            Self::Own => Some(own.fingerprint()),
            Self::Peer(peer) => Some(peer.fingerprint()),
            Self::Clear => None,
        }
    }

    fn peer(self) -> Option<PublicKey> {
        match self {
            Self::Peer(peer) => Some(peer),
            Self::Own | Self::Clear => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    /// The number of this pairing with another computer.
    pairing: Option<i64>,
    /// The saved name.
    name: Option<String>,
    name_withheld: bool,
    eligible: bool,
    machine_id: Option<String>,
}

impl HubMovePlan {
    pub fn with_confirmed_account_move(mut self, id: String) -> Self {
        self.account_move = Some(id);
        self
    }

    pub fn role(&self) -> &EffectiveHubRole {
        &self.role
    }

    pub fn target_name(&self) -> Option<&str> {
        self.target.name.as_deref()
    }

    pub fn target_name_withheld(&self) -> bool {
        self.target.name_withheld
    }

    pub fn target_pairing(&self) -> Option<i64> {
        self.target.pairing
    }

    pub fn is_rejoin(&self) -> bool {
        self.targeted
            && self.wanted.peer().is_some()
            && matches!(self.role.choice, EffectiveHubChoice::Detached(_))
    }

    /// Whether the computers that this one shares a main computer with have chosen one.
    /// While it has left them, or without a choice, naming another computer is a join.
    pub fn has_shared_main(&self) -> bool {
        matches!(self.role.choice, EffectiveHubChoice::Shared(Some(_)))
            && self.role.fingerprint().is_some()
    }

    pub fn target_is_eligible(&self) -> bool {
        self.target.eligible
    }

    pub fn target_machine_id(&self) -> Option<&str> {
        self.target.machine_id.as_deref()
    }

    pub fn after_pairing_choice(&self) -> Option<AfterPairingChoice> {
        self.after_pairing
    }

    pub fn with_confirmation(mut self, confirmed: bool) -> Self {
        self.confirmed = confirmed && self.after_pairing.is_none();
        self
    }

    pub fn can_start_own_lists(&self) -> bool {
        self.can_start_own_lists && self.account_move.is_none()
    }

    pub fn with_own_lists(mut self) -> Self {
        self.own_lists = self.can_start_own_lists();
        self
    }

    pub fn own_lists(&self) -> bool {
        self.own_lists
    }

    fn pairing_still_covers(
        &self,
        conn: &rusqlite::Connection,
        restored_hub: Option<&HubAnnouncement>,
    ) -> rusqlite::Result<bool> {
        if self.after_pairing.is_none() {
            return Ok(true);
        }
        let old = hub::read(conn)?;
        Ok(hub::after_pairing_choice(
            conn,
            old.as_ref(),
            &self.own.fingerprint(),
            self.wanted.peer(),
            fed_core::time::now_ms(),
            restored_hub,
        )? == AfterPairingChoice::Chosen)
    }

    /// Why the plan doesn't hold any more, if it doesn't.
    fn overtaken(
        &self,
        tx: &rusqlite::Transaction<'_>,
        incarnation: &str,
    ) -> rusqlite::Result<Option<HubMoveWrite>> {
        #[cfg(test)]
        tests::before_revalidation();
        let role = hub_local::read_effective(tx, || Ok(self.own.fingerprint()))?;
        if !role.same_choice(&self.role) {
            return Ok(Some(HubMoveWrite::ChoiceChanged(
                role.fingerprint().map(str::to_owned),
            )));
        }
        if let Some(id) = &self.account_move {
            if self.wanted != HubMoveTarget::Own
                || !account_hub_move(tx)?.is_some_and(|pending| pending.id == *id)
            {
                return Ok(Some(HubMoveWrite::ChoiceChanged(
                    role.fingerprint().map(str::to_owned),
                )));
            }
        }
        if matches!(role.choice, EffectiveHubChoice::Detached(_))
            && (!self.is_rejoin() || !self.confirmed)
        {
            return Ok(Some(HubMoveWrite::Detached));
        }
        let target = target(tx, self.own, self.wanted, self.targeted, incarnation)?;
        Ok(
            if !target.eligible || target.pairing != self.target.pairing {
                Some(HubMoveWrite::TargetChanged)
            } else if target.name != self.target.name
                || (self.is_rejoin()
                    && target.name.is_some()
                    && target.name_withheld != self.target.name_withheld)
            {
                Some(HubMoveWrite::NameChanged)
            } else if target.machine_id != self.target.machine_id {
                Some(HubMoveWrite::MachineChanged)
            } else {
                None
            },
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubMoveWrite {
    Done,
    /// Another choice was recorded meanwhile, even if it names the same computer
    /// again. Holds the computer that it names, if any.
    ChoiceChanged(Option<String>),
    Detached,
    TargetChanged,
    NameChanged,
    MachineChanged,
    ConfirmationRequired,
    HoldEnded,
    HoldOutstanding,
    PersistentRequired,
    LeaveAborting,
    LeavePending,
    /// Another key than the caller's is pending, or none.
    NotPending,
}

#[derive(Debug, Clone, Copy)]
pub enum HubMoveHold {
    Timed(i64),
    Persistent,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PendingHubMove {
    pub request_key: String,
    /// Also true for an explicitly null target machine ID.
    pub targeted: bool,
    pub target_machine_id: Option<String>,
    pub own_lists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubMoveNotification {
    pub request_key: String,
    pub target_hub_id: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HubMoveRefinement {
    WaitingForPin {
        request_key: String,
        target_fingerprint: String,
    },
    Saved(HubMoveNotification),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct HubMoveRecovery {
    pub pending: Option<PendingHubMove>,
    pub notification: Option<HubMoveNotification>,
    pub null_binding: bool,
}

fn target(
    conn: &rusqlite::Connection,
    own: PublicKey,
    wanted: HubMoveTarget,
    targeted: bool,
    incarnation: &str,
) -> rusqlite::Result<Target> {
    let HubMoveTarget::Peer(peer) = wanted else {
        let clear = wanted == HubMoveTarget::Clear;
        return Ok(Target {
            pairing: None,
            name: if clear {
                None
            } else {
                rendezvous::own_registry_name_conn(conn, own)?
            },
            name_withheld: false,
            eligible: clear || !rendezvous::rdv_is_tombstoned_conn(conn, &own.to_hex())?,
            machine_id: if targeted {
                conn.query_row(
                    "SELECT machine_id FROM fed_identity WHERE id = 0",
                    [],
                    |row| row.get(0),
                )?
            } else {
                None
            },
        });
    };
    let hex = peer.to_hex();
    let pairing = conn
        .query_row(
            "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
            [&hex],
            |row| row.get(0),
        )
        .optional()?;
    let facts = if targeted {
        roster::learned_facts_conn(conn, &hex, incarnation)?
    } else {
        None
    };
    let name_withheld = facts.as_ref().is_some_and(|facts| facts.name_withheld);
    Ok(Target {
        pairing,
        name: paired_devices::paired_device_name_conn(conn, peer)?,
        name_withheld,
        eligible: hub::may_be_hub(conn, peer)?,
        machine_id: facts
            .filter(|_| !name_withheld)
            .and_then(|facts| facts.bound_machine_id),
    })
}

fn leave_blocker(conn: &rusqlite::Connection) -> rusqlite::Result<Option<HubMoveWrite>> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM hub_leave_intent),
                EXISTS (SELECT 1 FROM hub_detachment WHERE finalized = 0)",
        [],
        |row| {
            Ok(if row.get::<_, bool>(0)? {
                Some(HubMoveWrite::LeaveAborting)
            } else if row.get::<_, bool>(1)? {
                Some(HubMoveWrite::LeavePending)
            } else {
                None
            })
        },
    )
}

fn has_paired_computer(conn: &rusqlite::Connection, own: PublicKey) -> rusqlite::Result<bool> {
    for (peer, entry) in roster::roster_entries_conn(conn)? {
        if peer == own
            || !matches!(entry.device_class, None | Some(DeviceClass::Computer))
            || entry.provenance != Provenance::Local(LocalTrust::Verified)
            || entry.gone_from_account
        {
            continue;
        }
        let hex = peer.to_hex();
        if !rendezvous::rdv_is_tombstoned_conn(conn, &hex)?
            && !cpair::computer_pairing_ended_by_rejoin(conn, &hex, Some(&entry))?
        {
            // A restore hold blocks use of a pairing; it doesn't end it.
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn save_pending(
    conn: &rusqlite::Connection,
    request_key: &str,
    targeted: bool,
    machine_id: Option<&str>,
    own_lists: bool,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO hub_move_pending
             (singleton, request_key, target_admission, target_machine_id, own_lists)
         VALUES (1, ?1, ?2, ?3, ?4)",
        rusqlite::params![request_key, targeted, machine_id, own_lists],
    )?;
    Ok(())
}

pub(super) fn save_binding(
    conn: &rusqlite::Connection,
    request_key: &str,
    target: &str,
    exact: Option<&str>,
    own_lists: bool,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO hub_move_binding
             (singleton, request_key, target_fingerprint, target_hub_id, own_lists)
         VALUES (1, ?1, ?2, ?3, ?4)",
        rusqlite::params![request_key, target, exact, own_lists],
    )?;
    Ok(())
}

pub(super) fn move_recovery(conn: &rusqlite::Connection) -> rusqlite::Result<HubMoveRecovery> {
    let pending = conn
        .query_row(
            "SELECT request_key, target_admission, target_machine_id, own_lists FROM hub_move_pending",
            [],
            |row| {
                Ok(PendingHubMove {
                    request_key: row.get(0)?,
                    targeted: row.get(1)?,
                    target_machine_id: row.get(2)?,
                    own_lists: row.get(3)?,
                })
            },
        )
        .optional()?;
    let binding = conn
        .query_row(
            "SELECT request_key, target_hub_id, null_acknowledged FROM hub_move_binding",
            [],
            |row| {
                Ok((
                    HubMoveNotification {
                        request_key: row.get(0)?,
                        target_hub_id: row.get(1)?,
                    },
                    row.get::<_, bool>(2)?,
                ))
            },
        )
        .optional()?;
    let (notification, null_binding) = match binding {
        Some((_, true)) => (None, true),
        Some((notification, false)) => (Some(notification), false),
        None => (None, false),
    };
    Ok(HubMoveRecovery {
        pending,
        notification,
        null_binding,
    })
}

fn refinement(conn: &rusqlite::Connection) -> rusqlite::Result<Option<HubMoveRefinement>> {
    conn.query_row(
        "SELECT b.request_key, b.target_fingerprint, b.target_hub_id
         FROM hub_move_binding b LEFT JOIN hub h ON h.singleton = b.singleton
         WHERE b.null_acknowledged = 1 AND b.refinement_state = 'allowed'
           AND NOT EXISTS (SELECT 1 FROM hub_detachment)
           AND (b.target_hub_id IS NOT NULL
                OR (h.kind = 'computer' AND h.fingerprint = b.target_fingerprint))",
        [],
        |row| {
            let request_key = row.get(0)?;
            Ok(match row.get::<_, Option<String>>(2)? {
                Some(id) => HubMoveRefinement::Saved(HubMoveNotification {
                    request_key,
                    target_hub_id: Some(id),
                }),
                None => HubMoveRefinement::WaitingForPin {
                    request_key,
                    target_fingerprint: row.get(1)?,
                },
            })
        },
    )
    .optional()
}

/// A merged choice of another computer (or a clear) ends refinement even if
/// the same computer later becomes the hub again. First notifications are
/// still delivered and acknowledged independently of refinement's state.
pub(super) fn end_refinement_for_merge(
    conn: &rusqlite::Connection,
    fingerprint: Option<&str>,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE hub_move_binding SET refinement_state = 'ended'
         WHERE refinement_state = 'allowed' AND target_fingerprint IS NOT ?1",
        [fingerprint],
    )?;
    Ok(())
}

fn save_refinement(conn: &rusqlite::Connection, key: &str, pin: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE hub_move_binding SET target_hub_id = ?2 WHERE request_key = ?1",
        [key, pin],
    )?;
    Ok(())
}

/// Called only after pin publication has revalidated the self choice, role
/// revision and registration in its write transaction.
pub(super) fn refine_local_pin(
    conn: &rusqlite::Connection,
    own: &str,
    pin: &str,
) -> rusqlite::Result<bool> {
    if let Some(HubMoveRefinement::WaitingForPin {
        request_key,
        target_fingerprint,
    }) = refinement(conn)?
    {
        if target_fingerprint == own {
            save_refinement(conn, &request_key, pin)?;
            return Ok(true);
        }
    }
    Ok(false)
}

impl FedStore {
    pub fn account_hub_move(&self) -> Result<Option<AccountHubMove>, StoreError> {
        self.store.with_read(account_hub_move)
    }

    pub fn note_account_hub_move_issue(
        &self,
        id: &str,
        issue: AccountHubMoveIssue,
    ) -> Result<(), StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let Some(mut pending) = account_hub_move(tx)?.filter(|pending| pending.id == id) else {
                return Ok(((), false));
            };
            if pending.issue == Some(issue) {
                return Ok(((), false));
            }
            pending.issue = Some(issue);
            write_fields(tx, &[(ACCOUNT_HUB_MOVE, serde_json::json!(pending))])?;
            Ok(((), true))
        })
    }
    /// Check for an outstanding leave before reading the role used by the selection token.
    pub fn hub_selection_role(
        &self,
        own: PublicKey,
    ) -> Result<Result<EffectiveHubRole, HubMoveWrite>, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            Ok(match leave_blocker(&snapshot)? {
                Some(blocker) => Err(blocker),
                None => Ok(hub_local::read_effective(&snapshot, || {
                    Ok(own.fingerprint())
                })?),
            })
        })
    }

    /// `peer` is the wanted computer, or `None` for this one.
    pub fn hub_move_plan(
        &self,
        own: PublicKey,
        peer: Option<PublicKey>,
    ) -> Result<HubMovePlan, StoreError> {
        self.plan_move(
            own,
            peer.map_or(HubMoveTarget::Own, HubMoveTarget::Peer),
            false,
            false,
            None,
        )
    }

    pub fn hub_targeted_move_plan(
        &self,
        own: PublicKey,
        wanted: HubMoveTarget,
    ) -> Result<HubMovePlan, StoreError> {
        self.plan_move(own, wanted, true, false, None)
    }

    pub fn hub_after_pairing_move_plan(
        &self,
        own: PublicKey,
        wanted: HubMoveTarget,
    ) -> Result<HubMovePlan, StoreError> {
        self.plan_move(own, wanted, true, true, None)
    }

    pub fn hub_restored_after_pairing_move_plan(
        &self,
        own: PublicKey,
        peer: PublicKey,
        targeted: bool,
        announcement: HubAnnouncement,
    ) -> Result<HubMovePlan, StoreError> {
        self.plan_move(
            own,
            HubMoveTarget::Peer(peer),
            targeted,
            true,
            Some(announcement),
        )
    }

    fn plan_move(
        &self,
        own: PublicKey,
        wanted: HubMoveTarget,
        targeted: bool,
        after_pairing: bool,
        restored_hub: Option<HubAnnouncement>,
    ) -> Result<HubMovePlan, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            let role = hub_local::read_effective(&snapshot, || Ok(own.fingerprint()))?;
            let can_start_own_lists = targeted
                && wanted == HubMoveTarget::Own
                && !after_pairing
                && matches!(&role.choice, EffectiveHubChoice::Shared(Some(hub))
                    if hub.choice.kind == "computer" && hub.choice.fingerprint.as_deref()
                        .is_some_and(|fingerprint| fingerprint != own.fingerprint()))
                && !has_paired_computer(&snapshot, own)?;
            let after_pairing = match (&role.choice, after_pairing) {
                (EffectiveHubChoice::Shared(old), true) => Some(hub::after_pairing_choice(
                    &snapshot,
                    old.as_ref(),
                    &own.fingerprint(),
                    wanted.peer(),
                    fed_core::time::now_ms(),
                    restored_hub.as_ref(),
                )?),
                _ => None,
            };
            Ok(HubMovePlan {
                own,
                wanted,
                role,
                target: target(&snapshot, own, wanted, targeted, self.incarnation())?,
                targeted,
                after_pairing,
                restored_hub,
                confirmed: false,
                account_move: None,
                can_start_own_lists,
                own_lists: false,
            })
        })
    }

    /// Save the request key before Agents and Projects is asked for the hold. Fails
    /// while another key is pending.
    pub fn hub_move_begin(
        &self,
        plan: &HubMovePlan,
        request_key: &str,
    ) -> Result<HubMoveWrite, StoreError> {
        self.hub_move_begin_checked(plan, request_key, |_, _| false)
    }

    /// A rejoin or hub recovery must still have the session that supplied the choice.
    pub fn hub_move_begin_checked(
        &self,
        plan: &HubMovePlan,
        request_key: &str,
        hub_session_current: impl FnOnce(PublicKey, Option<i64>) -> bool,
    ) -> Result<HubMoveWrite, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if let Some(blocked) = leave_blocker(&tx)? {
                return Ok(blocked);
            }
            if let Some(overtaken) = plan.overtaken(&tx, self.incarnation())? {
                return Ok(overtaken);
            }
            if !plan.pairing_still_covers(&tx, plan.restored_hub.as_ref())? {
                return Ok(HubMoveWrite::ConfirmationRequired);
            }
            if let Some(peer) = plan
                .wanted
                .peer()
                .filter(|_| plan.is_rejoin() || plan.restored_hub.is_some())
            {
                if !hub_session_current(peer, plan.target.pairing) {
                    return Ok(HubMoveWrite::ChoiceChanged(
                        plan.role.fingerprint().map(str::to_owned),
                    ));
                }
            }
            let recovery = move_recovery(&tx)?;
            if recovery.notification.is_some()
                || (recovery.null_binding
                    && (!plan.targeted || plan.wanted == HubMoveTarget::Clear))
                || (recovery.pending.is_some() && plan.targeted)
            {
                return Ok(HubMoveWrite::HoldOutstanding);
            }
            if plan.wanted == HubMoveTarget::Clear && plan.target_machine_id().is_none() {
                return Ok(HubMoveWrite::MachineChanged);
            }
            if plan.own_lists && !plan.confirmed {
                return Ok(HubMoveWrite::ConfirmationRequired);
            }
            save_pending(
                &tx,
                request_key,
                plan.targeted,
                plan.target_machine_id(),
                plan.own_lists,
            )?;
            tx.commit()?;
            Ok(HubMoveWrite::Done)
        })
    }

    pub fn hub_move_commit(
        &self,
        plan: &HubMovePlan,
        request_key: &str,
        hold_until_ms: i64,
    ) -> Result<HubMoveWrite, StoreError> {
        self.hub_move_commit_hold(
            plan,
            request_key,
            HubMoveHold::Timed(hold_until_ms),
            |_, _| None::<((), HubAnnouncement)>,
        )
    }

    /// Write the choice and remove its pending admission key in one transaction. For a
    /// persistent hold, the same write saves the notification before any send.
    /// A remote announcement must come with a session guard kept until commit.
    pub fn hub_move_commit_hold<G>(
        &self,
        plan: &HubMovePlan,
        request_key: &str,
        hold: HubMoveHold,
        lock_remote_hub: impl FnOnce(PublicKey, Option<i64>) -> Option<(G, HubAnnouncement)>,
    ) -> Result<HubMoveWrite, StoreError> {
        self.commit_move(
            plan,
            request_key,
            hold,
            lock_remote_hub,
            fed_core::time::now_ms,
        )
    }

    fn commit_move<G>(
        &self,
        plan: &HubMovePlan,
        request_key: &str,
        hold: HubMoveHold,
        lock_remote_hub: impl FnOnce(PublicKey, Option<i64>) -> Option<(G, HubAnnouncement)>,
        clock: impl FnOnce() -> u64,
    ) -> Result<HubMoveWrite, StoreError> {
        let written = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if let Some(blocked) = leave_blocker(&tx)? {
                return Ok(blocked);
            }
            if let Some(overtaken) = plan.overtaken(&tx, self.incarnation())? {
                return Ok(overtaken);
            }
            if plan.own_lists && has_paired_computer(&tx, plan.own)? {
                return Ok(HubMoveWrite::ChoiceChanged(
                    plan.role.fingerprint().map(str::to_owned),
                ));
            }
            let restoring = plan.restored_hub.is_some();
            if !restoring && !plan.pairing_still_covers(&tx, None)? {
                return Ok(HubMoveWrite::ConfirmationRequired);
            }
            let recovery = move_recovery(&tx)?;
            if !recovery.pending.as_ref().is_some_and(|pending| {
                pending.request_key == request_key
                    && pending.targeted == plan.targeted
                    && pending.target_machine_id.as_deref() == plan.target_machine_id()
                    && pending.own_lists == plan.own_lists
            }) {
                return Ok(HubMoveWrite::NotPending);
            }
            if recovery.notification.is_some() {
                return Ok(HubMoveWrite::HoldOutstanding);
            }
            let own = plan.own.fingerprint();
            let wanted = plan.wanted.fingerprint(plan.own);
            let old = hub::read(&tx)?;
            match hold {
                HubMoveHold::Timed(_) => {
                    if plan.own_lists
                        || recovery.null_binding
                        || (plan.targeted && plan.target_machine_id().is_none())
                    {
                        return Ok(HubMoveWrite::PersistentRequired);
                    }
                }
                HubMoveHold::Persistent => {
                    if !plan.targeted || wanted.is_none() {
                        return Ok(HubMoveWrite::NotPending);
                    }
                }
            }
            let rejoin = plan.is_rejoin();
            let remote = plan
                .wanted
                .peer()
                .filter(|_| rejoin || restoring || matches!(hold, HubMoveHold::Persistent))
                .and_then(|peer| lock_remote_hub(peer, plan.target.pairing))
                .filter(|(_, hub)| {
                    hub.choice.kind == "computer"
                        && hub.choice.fingerprint.as_deref() == wanted.as_deref()
                });
            let remote_hub = remote.as_ref().map(|(_, hub)| hub);
            if restoring && (remote_hub.is_none() || !plan.pairing_still_covers(&tx, remote_hub)?) {
                return Ok(HubMoveWrite::ConfirmationRequired);
            }
            let exact = match (hold, plan.wanted) {
                // Only a pin for the choice revalidated in this transaction is usable.
                (HubMoveHold::Persistent, HubMoveTarget::Own) => old
                    .as_ref()
                    .filter(|hub| hub.choice.fingerprint.as_deref() == Some(&own))
                    .and_then(|hub| hub.pin.as_ref())
                    .map(|pin| pin.spki_sha256.clone()),
                _ => remote_hub
                    .and_then(|hub| hub.pin.as_ref())
                    .map(|pin| pin.spki_sha256.clone()),
            };
            let can_write = || match hold {
                HubMoveHold::Timed(until_ms) => Ok(sql_integer(clock())? < until_ms),
                HubMoveHold::Persistent => Ok(true),
            };
            let wrote = if rejoin {
                let Some(remote_hub) = remote_hub else {
                    return Ok(HubMoveWrite::ChoiceChanged(Some(own)));
                };
                hub::adopt_rejoined(&tx, old.as_ref(), remote_hub, can_write)?
            } else {
                let matched_pin = if restoring {
                    remote_hub.and_then(|hub| hub.pin.clone())
                } else {
                    None
                };
                hub::choose_with_pin_if(&tx, old, wanted.as_deref(), &own, matched_pin, can_write)?
            };
            if !wrote {
                return Ok(HubMoveWrite::HoldEnded);
            }
            // Only a first join can be undone by the simultaneous-pairing step back.
            if plan.after_pairing.is_some() && !restoring {
                hub::mark_after_pairing(&tx)?;
            } else if plan.confirmed && !rejoin {
                hub::end_outbound_suppression(&tx)?;
            }
            if plan.account_move.is_some() {
                clear_account_hub_move(&tx)?;
            }
            tx.execute(
                "DELETE FROM hub_move_pending WHERE request_key = ?1",
                [request_key],
            )?;
            if let (HubMoveHold::Persistent, Some(wanted)) = (hold, wanted) {
                save_binding(&tx, request_key, &wanted, exact.as_deref(), plan.own_lists)?;
            }
            self.commit_hub_hello(tx)?;
            Ok(HubMoveWrite::Done)
        });
        // After an error the choice may be written all the same, so readers look again.
        if matches!(written, Ok(HubMoveWrite::Done) | Err(_)) {
            self.management_signals.hub_changed();
        }
        written
    }

    pub fn hub_move_recovery(&self) -> Result<HubMoveRecovery, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            move_recovery(&snapshot)
        })
    }

    /// Refinements don't prevent a later selection or leave from starting.
    pub fn hub_move_refinement(&self) -> Result<Option<HubMoveRefinement>, StoreError> {
        self.store.with_conn(refinement)
    }

    /// The guard compares the candidate with the installed session and its
    /// current pairing. Take it after SQLite's write lock and keep it through
    /// commit, so arbitration can continue while we wait for SQLite.
    pub fn hub_move_refine_peer<G>(
        &self,
        request_key: &str,
        peer: PublicKey,
        lock_remote_pin: impl FnOnce(Option<i64>) -> Option<(G, String)>,
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let expected = HubMoveRefinement::WaitingForPin {
                request_key: request_key.to_owned(),
                target_fingerprint: peer.fingerprint(),
            };
            if refinement(&tx)? != Some(expected) || !hub::may_be_hub(&tx, peer)? {
                return Ok(());
            }
            let pairing = hub_local::pairing(&tx, &peer.to_hex())?;
            let Some((_session, pin)) = lock_remote_pin(pairing) else {
                return Ok(());
            };
            save_refinement(&tx, request_key, &pin)?;
            tx.commit()
        })
    }

    pub fn hub_move_acknowledge_refinement(
        &self,
        sent: &HubMoveNotification,
    ) -> Result<(), StoreError> {
        let Some(id) = &sent.target_hub_id else {
            return Ok(());
        };
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM hub_move_binding
                 WHERE request_key = ?1 AND target_hub_id = ?2 AND null_acknowledged = 1
                   AND refinement_state = 'allowed' AND NOT EXISTS (SELECT 1 FROM hub_detachment)",
                [&sent.request_key, id],
            )?;
            Ok(())
        })
    }

    /// An acknowledgment only covers the saved notification this call sent.
    pub fn hub_move_acknowledge(&self, sent: &HubMoveNotification) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let sql = if sent.target_hub_id.is_some() {
                "DELETE FROM hub_move_binding
                 WHERE request_key = ?1 AND target_hub_id IS ?2 AND null_acknowledged = 0"
            } else {
                // The new lists renew the hub, not the move. There is no refinement to send.
                tx.execute(
                    "DELETE FROM hub_move_binding WHERE request_key = ?1 AND target_hub_id IS NULL
                     AND null_acknowledged = 0 AND own_lists = 1",
                    [&sent.request_key],
                )?;
                "UPDATE hub_move_binding SET null_acknowledged = 1
                 WHERE request_key = ?1 AND target_hub_id IS ?2 AND null_acknowledged = 0"
            };
            tx.execute(sql, rusqlite::params![sent.request_key, sent.target_hub_id])?;
            tx.commit()
        })
    }

    pub fn hub_move_pending(&self) -> Result<Option<String>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row("SELECT request_key FROM hub_move_pending", [], |row| {
                row.get(0)
            })
            .optional()
        })
    }

    /// Forget a key whose choice wasn't written, once no hold can remain under it.
    pub fn hub_move_forget(&self, request_key: &str) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM hub_move_pending WHERE request_key = ?1",
                [request_key],
            )
            .map(drop)
        })
    }
}

#[cfg(test)]
#[path = "hub_move_tests.rs"]
mod tests;
