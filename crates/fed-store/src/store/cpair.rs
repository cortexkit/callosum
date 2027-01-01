//! Durable computer pairing windows (fed-wire §3.8).
//!
//! A window names one other computer by its static key. It is single use and
//! lives five minutes, and opening a new one ends the old one. The store owns
//! every transition that the one-exchange rules depend on, each as one
//! compare-and-set transaction on the window's id and generation:
//!
//! - `open` → `held`: the acceptor's provisional hold after a valid message 1.
//!   A hold is released back to `open` and never consumes the window.
//! - `open`/`held` → `owned`: the first attempt to send (dialer) or receive
//!   (acceptor) a valid `pair_commit`.
//! - `owned` → `consumed`: written before `pair_nonce` or `pair_reveal` is
//!   sent, so a crash after either restarts into a failed window.
//! - `consumed` → `granted`: the pinned grant, one transaction with the roster
//!   write.
//!
//! Every other end is terminal too (`failed`, `declined`, `expired`). On
//! restart an `owned` or `consumed` window becomes `failed` for good.

use super::pairing_cli::{retire_roster_entry_tx, retirement_committed, RetirementJournal};
use super::trust::append_locked_roster_retirement_journal;
use super::*;
use fed_core::cpair::{Role, CONFIRM_DEADLINE_MS, WINDOW_LIFETIME_MS};

/// How long past the latest confirmation deadline an owned or consumed window waits
/// before a store sweep fails it. The session ends it at the deadline itself;
/// the sweep only catches a session that died without saying so.
const SWEEP_SLACK_MS: u64 = 5_000;

#[cfg(test)]
thread_local! {
    pub(super) static CRASH_REPLACEMENT_BEFORE_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The `end_detail` of a granted window whose grant was withdrawn before
/// this computer could use it (see [`FedStore::cpair_mark_grant_withdrawn`]).
pub const GRANT_WITHDRAWN: &str = "grant_withdrawn";

/// The `end_detail` of a window that failed because another device paired here
/// has the other computer's machine id: usually the same computer under its old
/// key, or a copy of it. Also if this computer itself has that id.
pub const MACHINE_ALREADY_PAIRED: &str = "machine_already_paired";

/// The paired device that stood in the way of a pairing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OldDevice {
    /// Safe to print.
    pub name: String,
    pub fingerprint: String,
}

/// A machine ID is reserved by any roster row, but only a verified computer
/// that is still paired here can be replaced by a person.
pub enum CpairMachineHolder {
    Eligible(PublicKey, OldDevice),
    Ineligible,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ReplacementGrant {
    confirmed_with: String,
    took_place_of: OldDevice,
}

/// The states a window can be in. Only the first four are active; at most one
/// active window exists at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpairState {
    Open,
    Held,
    Owned,
    Consumed,
    Granted,
    Failed,
    Declined,
    Expired,
}

impl CpairState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Held => "held",
            Self::Owned => "owned",
            Self::Consumed => "consumed",
            Self::Granted => "granted",
            Self::Failed => "failed",
            Self::Declined => "declined",
            Self::Expired => "expired",
        }
    }

    fn parse(text: &str) -> rusqlite::Result<Self> {
        Ok(match text {
            "open" => Self::Open,
            "held" => Self::Held,
            "owned" => Self::Owned,
            "consumed" => Self::Consumed,
            "granted" => Self::Granted,
            "failed" => Self::Failed,
            "declined" => Self::Declined,
            "expired" => Self::Expired,
            _ => return Err(rusqlite::Error::InvalidQuery),
        })
    }

    pub fn is_active(self) -> bool {
        matches!(self, Self::Open | Self::Held | Self::Owned | Self::Consumed)
    }
}

/// One computer pairing window as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpairWindow {
    pub id: i64,
    pub generation: i64,
    pub target: PublicKey,
    /// The target's registry name as of opening, exactly as stored.
    pub target_name: Option<String>,
    pub role: Role,
    pub pinned_roster_version: u64,
    pub pinned_enrollment_id: Option<String>,
    pub opened_at_ms: u64,
    pub expires_at_ms: u64,
    pub state: CpairState,
    pub hold_token: Option<String>,
    /// When a hold lapses by itself: a `held` window past this reads as open.
    pub hold_expires_at_ms: Option<u64>,
    pub owner: Option<String>,
    pub claimed_at_ms: Option<u64>,
    pub own_machine_id: Option<String>,
    pub peer_machine_id: Option<String>,
    /// How an ended window ended, in the watch's words: the `failed` reason
    /// (`commit_mismatch`, `protocol`, `device_changed`, `confirm_failed`,
    /// `peer_failed`, `interrupted`, `machine_already_paired`), who declined or
    /// let it expire (`here`, `peer`), or for a granted window how the local
    /// operator confirmed (`prompt`, `typed`).
    pub end_detail: Option<String>,
    /// For a window that ended as `machine_already_paired`, the device that has
    /// the machine id, while it is still paired here. Read with the window, not
    /// stored in it. For a granted replacement, the old device actually retired.
    pub old_device: Option<OldDevice>,
}

impl CpairWindow {
    /// The pairing failed because the other computer has this computer's own machine id, so one
    /// of the two is a copy of the other.
    pub fn is_with_a_copy(&self) -> bool {
        self.end_detail.as_deref() == Some(MACHINE_ALREADY_PAIRED)
            && self.own_machine_id.is_some()
            && self.own_machine_id == self.peer_machine_id
    }
}

/// Why a window could not be opened. Nothing changed in the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpairOpenRefusal {
    /// This computer isn't in an account.
    NotEnrolled,
    /// It is, but the account's signed device list isn't here yet.
    NoDeviceList,
    /// The key is this computer's own.
    OwnKey,
    /// The key isn't an `available` computer in the account's device list:
    /// unknown, not a computer, tombstoned, revoked, or already paired.
    NotAvailable,
}

/// How a computer pairing hold attempt ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpairHold {
    /// The window is held for this handshake.
    Held(Box<CpairWindow>),
    /// No hold, but the initiator is a live device of the signed account
    /// list and not this computer: it dialed with no open window naming it,
    /// or while another handshake held the window.
    RefusedAccountDevice,
    /// No hold, and the initiator isn't a live account device.
    Refused,
}

/// How a grant ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpairGrantOutcome {
    /// The peer is on the roster as a verified computer and the window is
    /// granted.
    Granted,
    /// As `Granted`, but the retirement journal repair failed afterwards.
    GrantedJournalRepairFailed(String),
    /// Nothing was written to the roster; the window is failed.
    Refused(&'static str),
}

/// What the person here allowed the other computer with the yes to a pairing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PairingAllows {
    /// Add phones and apps here (fed-wire §3.10).
    pub remote_pairing: bool,
    /// Introduce other computers here (fed-wire §3.12).
    pub introductions: bool,
}

impl From<bool> for PairingAllows {
    /// The older form of the answer, whose words name no computers.
    fn from(remote_pairing: bool) -> Self {
        Self {
            remote_pairing,
            introductions: false,
        }
    }
}

macro_rules! cpair_columns {
    () => {
        "id, generation, target_pubkey_hex, target_name, role, pinned_roster_version,
         pinned_enrollment_id, opened_at_ms, expires_at_ms, state, hold_token, owner,
         claimed_at_ms, own_machine_id, peer_machine_id, end_detail, hold_expires_at_ms"
    };
}

fn cpair_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CpairWindow> {
    let target: String = row.get(2)?;
    let role: String = row.get(4)?;
    let state: String = row.get(9)?;
    let mut end_detail: Option<String> = row.get(15)?;
    let mut old_device = None;
    if let Some(replacement) = end_detail
        .as_deref()
        .filter(|_| state == "granted")
        .and_then(|detail| serde_json::from_str::<ReplacementGrant>(detail).ok())
    {
        end_detail = Some(replacement.confirmed_with);
        old_device = Some(replacement.took_place_of);
    }
    Ok(CpairWindow {
        id: row.get(0)?,
        generation: row.get(1)?,
        target: PublicKey::from_hex(&target).map_err(|_| rusqlite::Error::InvalidQuery)?,
        target_name: row.get(3)?,
        role: match role.as_str() {
            "dialer" => Role::Dialer,
            "acceptor" => Role::Acceptor,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        pinned_roster_version: sql_unsigned(row, 5)?,
        pinned_enrollment_id: row.get(6)?,
        opened_at_ms: sql_unsigned(row, 7)?,
        expires_at_ms: sql_unsigned(row, 8)?,
        state: CpairState::parse(&state)?,
        hold_token: row.get(10)?,
        owner: row.get(11)?,
        claimed_at_ms: sql_optional_unsigned(row, 12)?,
        own_machine_id: row.get(13)?,
        peer_machine_id: row.get(14)?,
        end_detail,
        hold_expires_at_ms: sql_optional_unsigned(row, 16)?,
        old_device,
    })
}

/// The device that [`CpairWindow::old_device`] names.
fn old_device(
    conn: &rusqlite::Connection,
    window: &CpairWindow,
) -> rusqlite::Result<Option<OldDevice>> {
    let Some(machine_id) = window
        .peer_machine_id
        .as_deref()
        .filter(|_| window.end_detail.as_deref() == Some(MACHINE_ALREADY_PAIRED))
    else {
        return Ok(None);
    };
    let Some(holder) = machine_id_holder(conn, &window.target.to_hex(), machine_id)? else {
        return Ok(None);
    };
    let holder = PublicKey::from_hex(&holder).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let name = super::paired_devices::paired_device_name_conn(conn, holder)?;
    Ok(Some(old_device_display(
        holder,
        name.as_deref().unwrap_or(""),
    )))
}

fn old_device_display(holder: PublicKey, name: &str) -> OldDevice {
    OldDevice {
        name: super::paired_devices::computer_display_name(holder, name),
        fingerprint: holder.fingerprint(),
    }
}

pub(super) fn replacement_holder(
    conn: &rusqlite::Connection,
    peer: PublicKey,
    machine_id: &MachineId,
) -> rusqlite::Result<Option<CpairMachineHolder>> {
    let Some(hex) = machine_id_holder(conn, &peer.to_hex(), machine_id.as_str())? else {
        return Ok(None);
    };
    let holder = PublicKey::from_hex(&hex).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let verified = super::roster::roster_entry_conn(conn, &hex)?.is_some_and(|entry| {
        entry.device_class == Some(DeviceClass::Computer)
            && entry.provenance == Provenance::Local(LocalTrust::Verified)
            && entry.effective_verified()
    });
    Ok(Some(
        match super::paired_devices::paired_device_name_conn(conn, holder)? {
            Some(name) if verified => {
                CpairMachineHolder::Eligible(holder, old_device_display(holder, &name))
            }
            _ => CpairMachineHolder::Ineligible,
        },
    ))
}

/// Retire the holder after the caller has checked its identity and fenced its
/// sessions. Failure must roll back this retirement and the new grant together.
pub(super) fn retire_replaced_computer_tx(
    tx: &rusqlite::Transaction<'_>,
    journal: &mut RetirementJournal<'_>,
    data_dir: &Path,
    old: PublicKey,
) -> rusqlite::Result<bool> {
    let (outcome, renamed) =
        retire_roster_entry_tx(tx, journal, data_dir, &old.to_hex(), None, false, true)
            .map_err(|error| rusqlite::Error::InvalidParameterName(error.to_string()))?;
    if outcome != RosterRetirementOutcome::Retired {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(renamed)
}

pub(super) fn repair_uncommitted_replacement(
    store: &FedStore,
    journal: &mut File,
    old: PublicKey,
    line: serde_json::Value,
) -> Result<(), StoreError> {
    let old = old.to_hex();
    let committed = store
        .store
        .with_conn(|conn| retirement_committed(conn, &old, &line))?;
    if !committed {
        append_locked_roster_retirement_journal(
            journal,
            &RosterJournalEntry::Repair {
                peer_pubkey_hex: old,
                at_ms: now_unix_ms(),
            },
        )?;
    }
    Ok(())
}

fn cpair_window_conn(
    conn: &rusqlite::Connection,
    id: i64,
) -> rusqlite::Result<Option<CpairWindow>> {
    conn.query_row(
        concat!(
            "SELECT ",
            cpair_columns!(),
            " FROM cpair_windows WHERE id = ?1"
        ),
        [id],
        cpair_row,
    )
    .optional()?
    .map(|mut window| {
        if window.state == CpairState::Failed {
            window.old_device = old_device(conn, &window)?;
        }
        Ok(window)
    })
    .transpose()
}

fn cpair_active_conn(conn: &rusqlite::Connection) -> rusqlite::Result<Option<CpairWindow>> {
    conn.query_row(
        concat!(
            "SELECT ",
            cpair_columns!(),
            " FROM cpair_windows WHERE state IN ('open', 'held', 'owned', 'consumed')"
        ),
        [],
        cpair_row,
    )
    .optional()
}

fn cpair_audit(
    tx: &rusqlite::Transaction<'_>,
    row: &CpairWindow,
    outcome: &str,
    reason: Option<&str>,
    now: u64,
) -> rusqlite::Result<()> {
    let event = AuditEvent {
        ts_unix_ms: now,
        peer_fingerprint: row.target.fingerprint(),
        incarnation: String::new(),
        seq: 0,
        module: "callosum".into(),
        tool: "pair_computer".into(),
        decision: outcome.into(),
        outcome: Some(outcome.into()),
        duration_ms: None,
        detail: Some(
            serde_json::json!({"window_id": row.id, "generation": row.generation, "detail": reason})
                .to_string(),
        ),
    };
    append_audit_rows_tx(tx, std::slice::from_ref(&event))?;
    Ok(())
}

/// End one active window. A held window loses its hold token with its state.
fn end_window(
    tx: &rusqlite::Transaction<'_>,
    row: &CpairWindow,
    state: CpairState,
    reason: &str,
    now: u64,
) -> rusqlite::Result<bool> {
    debug_assert!(!state.is_active());
    let changed = tx.execute(
        "UPDATE cpair_windows SET state = ?2, hold_token = NULL, hold_expires_at_ms = NULL,
             end_detail = ?3,
             ended_at_ms = ?4
         WHERE id = ?1 AND state IN ('open', 'held', 'owned', 'consumed')",
        rusqlite::params![row.id, state.as_str(), reason, sql_integer(now)?],
    )? == 1;
    if changed {
        cpair_audit(tx, row, state.as_str(), Some(reason), now)?;
    }
    Ok(changed)
}

/// Retire windows whose time is up: an open or held window past its five
/// minutes, and an owned or consumed one well past its confirmation deadline
/// (see [`SWEEP_SLACK_MS`]).
fn sweep(tx: &rusqlite::Transaction<'_>, now: u64) -> rusqlite::Result<()> {
    // A hold past its own deadline is released, whoever was meant to
    // release it: its connection, or a caller that was cancelled.
    tx.execute(
        "UPDATE cpair_windows SET state = 'open', hold_token = NULL, hold_expires_at_ms = NULL
         WHERE state = 'held' AND (hold_expires_at_ms IS NULL OR hold_expires_at_ms <= ?1)",
        [sql_integer(now)?],
    )?;
    let Some(row) = cpair_active_conn(tx)? else {
        return Ok(());
    };
    let due = match row.state {
        CpairState::Open | CpairState::Held => row.expires_at_ms <= now,
        CpairState::Owned | CpairState::Consumed => row
            .claimed_at_ms
            // The store doesn't know when the first yes came, so it allows both waits.
            .is_none_or(|claimed| claimed + 2 * CONFIRM_DEADLINE_MS + SWEEP_SLACK_MS <= now),
        _ => false,
    };
    if due {
        end_window(tx, &row, CpairState::Expired, "here", now)?;
    }
    Ok(())
}

fn is_paired(entry: &RosterEntry) -> bool {
    entry.provenance == Provenance::Local(LocalTrust::Verified)
}

pub(super) fn current_pairing_id(
    conn: &rusqlite::Connection,
    hex: &str,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT i.incarnation, r.ceremony_counter FROM roster r, fed_identity i
         WHERE i.id = 0 AND r.peer_pubkey_hex = ?1",
        [hex],
        |row| {
            Ok(super::consent_key::pairing_id(
                &row.get::<_, String>(0)?,
                sql_unsigned(row, 1)?,
            ))
        },
    )
    .optional()
}

/// The devices paired here now, as an object from peer key to pairing id.
pub(super) fn current_pairings(conn: &rusqlite::Connection) -> rusqlite::Result<serde_json::Value> {
    let mut pairings = serde_json::Map::new();
    for (peer, entry) in super::roster::roster_entries_conn(conn)? {
        if is_paired(&entry) {
            let hex = peer.to_hex();
            if let Some(id) = current_pairing_id(conn, &hex)? {
                pairings.insert(hex, id.into());
            }
        }
    }
    Ok(serde_json::Value::Object(pairings))
}

/// Whether the pairing saved here with this device ended because one of the
/// two was removed from the account and joined it again. It can't work any more,
/// so it must not stand in the way of a new ceremony, although its row and its
/// paired device are still here:
///
/// - This computer rejoined. The device saw that this computer had been removed,
///   and nothing here shows that, so the row stays verified. It counts only
///   while it is the very pairing remembered at the rejoin.
/// - The device rejoined, and its re-enrollment reset the row to pending.
///
/// Callers use the two forms below, because a computer pairs only in its own
/// ceremony and every other device only by QR code or through another computer.
fn pairing_ended_by_rejoin(
    conn: &rusqlite::Connection,
    hex: &str,
    entry: Option<&RosterEntry>,
) -> rusqlite::Result<bool> {
    let Some(entry) = entry else {
        return Ok(false);
    };
    if is_paired(entry) {
        let remembered = super::enrollment::read_field(conn, super::PAIRINGS_BEFORE_REJOIN)?;
        let Some(remembered) = remembered
            .as_ref()
            .and_then(|pairings| pairings[hex].as_str())
        else {
            return Ok(false);
        };
        return Ok(current_pairing_id(conn, hex)?.as_deref() == Some(remembered));
    }
    Ok(entry.provenance == Provenance::Local(LocalTrust::Pending)
        && entry
            .reenrollment_enrollment_id
            .as_deref()
            .is_some_and(|enrollment| !enrollment.is_empty()))
}

/// [`pairing_ended_by_rejoin`] for a computer. A row without a class counts as
/// one here, as everywhere in computer pairing.
pub(super) fn computer_pairing_ended_by_rejoin(
    conn: &rusqlite::Connection,
    hex: &str,
    entry: Option<&RosterEntry>,
) -> rusqlite::Result<bool> {
    let class = entry.and_then(|entry| entry.device_class);
    Ok(matches!(class, None | Some(DeviceClass::Computer))
        && pairing_ended_by_rejoin(conn, hex, entry)?)
}

/// Whether a new pairing by code may take the place of the one that is saved for this computer,
/// without unpairing it first. That is so if the pairing is over ([`computer_pairing_ended_by_rejoin`]),
/// or if the computer is held back since this store was restored: then the pairing counts for
/// nothing until the account or a person says so, and here a person does.
pub(super) fn computer_may_be_paired_again(
    conn: &rusqlite::Connection,
    hex: &str,
    entry: Option<&RosterEntry>,
) -> rusqlite::Result<bool> {
    Ok(computer_pairing_ended_by_rejoin(conn, hex, entry)?
        || (is_trusted_computer(entry) && super::introduce::held_after_restore(conn, hex)?))
}

/// Whether the row is a computer's that was paired here, not through an organisation.
fn is_trusted_computer(entry: Option<&RosterEntry>) -> bool {
    entry.is_some_and(|entry| {
        entry.provenance == Provenance::Local(LocalTrust::Verified)
            && matches!(entry.device_class, None | Some(DeviceClass::Computer))
    })
}

/// The verified computers whose pairing ended when this computer joined the account again, for
/// readers of the whole inventory. A row without a class is left out: it may be a phone's, and
/// phones don't end a pairing for that.
pub(super) fn computers_ended_by_own_rejoin(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<std::collections::HashSet<String>> {
    let Some(remembered) = super::enrollment::read_field(conn, super::PAIRINGS_BEFORE_REJOIN)?
    else {
        return Ok(Default::default());
    };
    let mut statement = conn.prepare_cached(
        "SELECT r.peer_pubkey_hex, i.incarnation, r.ceremony_counter FROM roster r, fed_identity i
         WHERE i.id = 0 AND r.provenance = ?1 AND r.device_class = 'computer'",
    )?;
    let verified = super::roster::encode_provenance(Provenance::Local(LocalTrust::Verified));
    let paired = statement
        .query_map([verified], |row| {
            Ok((
                row.get::<_, String>(0)?,
                super::consent_key::pairing_id(&row.get::<_, String>(1)?, sql_unsigned(row, 2)?),
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(paired
        .into_iter()
        .filter(|(hex, id)| remembered[hex.as_str()].as_str() == Some(id.as_str()))
        .map(|(hex, _)| hex)
        .collect())
}

/// [`pairing_ended_by_rejoin`] for a phone, a simulator or a desktop app. A row
/// without a class may be a computer's, so it doesn't count.
pub(super) fn device_pairing_ended_by_rejoin(
    conn: &rusqlite::Connection,
    peer: PublicKey,
) -> rusqlite::Result<bool> {
    let hex = peer.to_hex();
    let entry = super::roster::roster_entry_conn(conn, &hex)?;
    let class = entry.as_ref().and_then(|entry| entry.device_class);
    Ok(matches!(
        class,
        Some(DeviceClass::Phone | DeviceClass::Sim | DeviceClass::App)
    ) && pairing_ended_by_rejoin(conn, &hex, entry.as_ref())?)
}

/// Whether `target` is a computer this one may open a window for: a
/// serving registry computer, a live device of the signed account list, and
/// without trust on the roster yet (no row, or a pending one) or with a pairing
/// that a new one may replace ([`computer_may_be_paired_again`]). This is the same
/// classification as `available` in `callosum.pairing_candidates_read`.
fn available_target(
    tx: &rusqlite::Transaction<'_>,
    target: PublicKey,
) -> rusqlite::Result<Option<Option<String>>> {
    let hex = target.to_hex();
    let registry: Option<(String, String, bool)> = tx
        .query_row(
            "SELECT registry_name, platform, capabilities FROM rdv_registry_platform
             WHERE peer_pubkey_hex = ?1 AND registry_name IS NOT NULL",
            [&hex],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    super::rendezvous::registry_row_serves(row, 2)?,
                ))
            },
        )
        .optional()?;
    let Some((name, platform, serves)) = registry else {
        return Ok(None);
    };
    if !COMPUTER_PLATFORMS.contains(&platform.as_str()) || !serves {
        return Ok(None);
    }
    if !target_is_live(tx, target)? {
        return Ok(None);
    }
    match super::roster::roster_entry_conn(tx, &hex)? {
        Some(entry) if entry.device_class == Some(DeviceClass::App) => Ok(None),
        None
        | Some(RosterEntry {
            provenance: Provenance::Local(LocalTrust::Pending),
            ..
        }) => Ok(Some(Some(name))),
        entry if computer_may_be_paired_again(tx, &hex, entry.as_ref())? => Ok(Some(Some(name))),
        Some(_) => Ok(None),
    }
}

/// The target is still a live, non-tombstoned device in the signed account
/// device list (the same check QR pairing makes at its claim).
fn target_is_live(conn: &rusqlite::Connection, target: PublicKey) -> rusqlite::Result<bool> {
    Ok(pairing::live_device(conn, target)?.is_some())
}

/// What the grant compares against: the roster row's version (0 without a row)
/// and the id of the target's enrollment in the account. A device that joins the
/// account again gets a new id. The supersession generation doesn't belong here,
/// because it also rises when the device changes its addresses.
fn coordinates(
    conn: &rusqlite::Connection,
    target: PublicKey,
) -> rusqlite::Result<(u64, Option<String>)> {
    let hex = target.to_hex();
    let version: u64 = conn
        .query_row(
            "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
            [&hex],
            |row| sql_unsigned(row, 0),
        )
        .optional()?
        .unwrap_or(0);
    let enrollment = conn
        .query_row(
            "SELECT reenrollment_enrollment_id FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
            [&hex],
            |row| row.get(0),
        )
        .optional()?;
    Ok((version, enrollment))
}

impl FedStore {
    /// Read the current holder from one SQLite snapshot.
    pub fn cpair_replacement_holder(
        &self,
        peer: PublicKey,
        machine_id: &MachineId,
    ) -> Result<Option<CpairMachineHolder>, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            replacement_holder(&snapshot, peer, machine_id)
        })
    }

    /// Open a window naming `target`, ending any older one. The role is frozen
    /// here from the two keys, and the target's registry coordinates are
    /// pinned for the grant.
    pub fn cpair_open(
        &self,
        own: PublicKey,
        target: PublicKey,
        now: u64,
    ) -> Result<Result<CpairWindow, CpairOpenRefusal>, StoreError> {
        let Ok(role) = fed_core::cpair::role(own.as_bytes(), target.as_bytes()) else {
            return Ok(Err(CpairOpenRefusal::OwnKey));
        };
        with_write_transaction(self, |tx| {
            sweep(tx, now)?;
            if !pairing::bound(tx)? {
                return Ok(Err(if pairing::selected_binding(tx)?.is_some() {
                    CpairOpenRefusal::NoDeviceList
                } else {
                    CpairOpenRefusal::NotEnrolled
                }));
            }
            let Some(name) = available_target(tx, target)? else {
                return Ok(Err(CpairOpenRefusal::NotAvailable));
            };
            if let Some(older) = cpair_active_conn(tx)? {
                end_window(tx, &older, CpairState::Expired, "here", now)?;
            }
            let (version, enrollment) = coordinates(tx, target)?;
            let generation: i64 = tx.query_row(
                "SELECT COALESCE(MAX(generation), 0) + 1 FROM cpair_windows",
                [],
                |row| row.get(0),
            )?;
            tx.execute(
                "INSERT INTO cpair_windows (generation, target_pubkey_hex, target_name, role,
                     pinned_roster_version, pinned_enrollment_id, opened_at_ms, expires_at_ms,
                     state)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open')",
                rusqlite::params![
                    generation,
                    target.to_hex(),
                    name,
                    role.as_str(),
                    sql_integer(version)?,
                    enrollment,
                    sql_integer(now)?,
                    sql_integer(now.saturating_add(WINDOW_LIFETIME_MS))?,
                ],
            )?;
            let id = tx.last_insert_rowid();
            let row = cpair_window_conn(tx, id)?.ok_or(rusqlite::Error::InvalidQuery)?;
            cpair_audit(tx, &row, "open", None, now)?;
            Ok(Ok(row))
        })
    }

    /// One window, after retiring windows whose time is up.
    pub fn cpair_window(&self, id: i64, now: u64) -> Result<Option<CpairWindow>, StoreError> {
        with_write_transaction(self, |tx| {
            sweep(tx, now)?;
            cpair_window_conn(tx, id)
        })
    }

    /// The active window, if any, after retiring windows whose time is up.
    pub fn cpair_active(&self, now: u64) -> Result<Option<CpairWindow>, StoreError> {
        with_write_transaction(self, |tx| {
            sweep(tx, now)?;
            cpair_active_conn(tx)
        })
    }

    /// Responder order steps 2 and 3 (fed-wire §3.8), in one transaction:
    /// the active window must be open, in the acceptor role, name exactly
    /// `initiator`, not be this computer's own key, and the key must still be
    /// a live device of the signed account list. Then the window is held under
    /// `token` until `now + hold_ms`, when it lapses by itself if nothing
    /// released or claimed it first. `None` means message 2 must not be sent.
    pub fn cpair_hold(
        &self,
        own: PublicKey,
        initiator: PublicKey,
        token: &str,
        now: u64,
        hold_ms: u64,
    ) -> Result<Option<CpairWindow>, StoreError> {
        Ok(
            match self.cpair_hold_checked(own, initiator, token, now, hold_ms)? {
                CpairHold::Held(row) => Some(*row),
                CpairHold::RefusedAccountDevice | CpairHold::Refused => None,
            },
        )
    }

    /// [`Self::cpair_hold`], also saying whether a refused `initiator` is a
    /// live device of the signed account list other than this computer, so
    /// the listener can tell a computer that dialed too early (no window for
    /// it yet, or another attempt holds it) from a stranger.
    pub fn cpair_hold_checked(
        &self,
        own: PublicKey,
        initiator: PublicKey,
        token: &str,
        now: u64,
        hold_ms: u64,
    ) -> Result<CpairHold, StoreError> {
        with_write_transaction(self, |tx| {
            sweep(tx, now)?;
            let account_device =
                initiator != own && pairing::bound(tx)? && target_is_live(tx, initiator)?;
            let refused = if account_device {
                CpairHold::RefusedAccountDevice
            } else {
                CpairHold::Refused
            };
            let window = cpair_active_conn(tx)?;
            let Some(row) = window.filter(|row| {
                row.state == CpairState::Open
                    && row.role == Role::Acceptor
                    && row.target == initiator
                    && row.expires_at_ms > now
            }) else {
                return Ok(refused);
            };
            if !account_device {
                return Ok(refused);
            }
            let held = tx.execute(
                "UPDATE cpair_windows SET state = 'held', hold_token = ?3,
                     hold_expires_at_ms = ?4
                 WHERE id = ?1 AND generation = ?2 AND state = 'open'",
                rusqlite::params![
                    row.id,
                    row.generation,
                    token,
                    sql_integer(now.saturating_add(hold_ms))?
                ],
            )? == 1;
            if !held {
                return Ok(refused);
            }
            Ok(
                cpair_window_conn(tx, row.id)?
                    .map_or(refused, |row| CpairHold::Held(Box::new(row))),
            )
        })
    }

    /// Release a hold: the window is open again, with the same id,
    /// generation and no owner. Returns whether this hold was still current.
    pub fn cpair_release_hold(&self, id: i64, token: &str) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            Ok(tx.execute(
                "UPDATE cpair_windows SET state = 'open', hold_token = NULL,
                     hold_expires_at_ms = NULL
                 WHERE id = ?1 AND state = 'held' AND hold_token = ?2",
                rusqlite::params![id, token],
            )? == 1)
        })
    }

    /// Rule 2: take ownership with a compare-and-set on (window id,
    /// generation). A dialer passes no hold token and needs an open dialer
    /// window; an acceptor passes the token of the hold its message 2 came
    /// from. At most one attempt ever succeeds for a window.
    pub fn cpair_take_ownership(
        &self,
        id: i64,
        generation: i64,
        attempt: &str,
        hold_token: Option<&str>,
        now: u64,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            sweep(tx, now)?;
            let owned = tx.execute(
                "UPDATE cpair_windows SET state = 'owned', hold_token = NULL,
                     hold_expires_at_ms = NULL, owner = ?3,
                     claimed_at_ms = ?5
                 WHERE id = ?1 AND generation = ?2 AND expires_at_ms > ?5
                   AND ((?4 IS NULL AND state = 'open' AND role = 'dialer')
                     OR (state = 'held' AND hold_token = ?4 AND role = 'acceptor'))",
                rusqlite::params![id, generation, attempt, hold_token, sql_integer(now)?],
            )? == 1;
            if owned {
                if let Some(row) = cpair_window_conn(tx, id)? {
                    cpair_audit(tx, &row, "owned", None, now)?;
                }
            }
            Ok(owned)
        })
    }

    /// Rule 3: durably mark the owned window consumed. The caller sends
    /// `pair_nonce` or `pair_reveal` only after this returns true.
    pub fn cpair_consume(
        &self,
        id: i64,
        generation: i64,
        attempt: &str,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            Ok(tx.execute(
                "UPDATE cpair_windows SET state = 'consumed'
                 WHERE id = ?1 AND generation = ?2 AND state = 'owned' AND owner = ?3",
                rusqlite::params![id, generation, attempt],
            )? == 1)
        })
    }

    /// End the window an attempt owns, or the window outright when `attempt`
    /// is `None`. An attempt that doesn't own the window ends nothing.
    pub fn cpair_end(
        &self,
        id: i64,
        attempt: Option<&str>,
        state: CpairState,
        reason: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        let ended = with_write_transaction(self, |tx| {
            let Some(row) = cpair_window_conn(tx, id)?.filter(|row| row.state.is_active()) else {
                return Ok(false);
            };
            if attempt.is_some() && row.owner.as_deref() != attempt {
                return Ok(false);
            }
            end_window(tx, &row, state, reason, now)
        })?;
        if ended {
            self.management_signals.diagnostics_changed();
        }
        Ok(ended)
    }

    /// A window's five minutes are over, measured by elapsed time and not by the
    /// clock: end it if no attempt owns it yet. Returns whether it has ended,
    /// now or before.
    pub fn cpair_lifetime_over(&self, id: i64, now: u64) -> Result<bool, StoreError> {
        let (ended_now, over) = with_write_transaction(self, |tx| {
            let Some(row) = cpair_window_conn(tx, id)? else {
                return Ok((false, false));
            };
            if matches!(row.state, CpairState::Open | CpairState::Held) {
                return Ok((
                    end_window(tx, &row, CpairState::Expired, "here", now)?,
                    true,
                ));
            }
            Ok((false, !row.state.is_active()))
        })?;
        if ended_now {
            self.management_signals.diagnostics_changed();
        }
        Ok(over)
    }

    /// `callosum.pairing_cancel` for a computer window. `None` when no window
    /// has that id; otherwise whether an active window was ended.
    pub fn cpair_cancel(&self, id: i64, now: u64) -> Result<Option<bool>, StoreError> {
        let ended = with_write_transaction(self, |tx| {
            let Some(row) = cpair_window_conn(tx, id)? else {
                return Ok(None);
            };
            if !row.state.is_active() {
                return Ok(Some(false));
            }
            end_window(tx, &row, CpairState::Expired, "here", now).map(Some)
        })?;
        if ended == Some(true) {
            self.management_signals.diagnostics_changed();
        }
        Ok(ended)
    }

    /// Rule 4, run once at startup before the listener binds: a window that
    /// was owned or consumed is failed for good, and a hold, whose connection
    /// is gone with the old process, is released.
    pub fn cpair_recover_after_restart(&self, now: u64) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            if let Some(row) = cpair_active_conn(tx)? {
                match row.state {
                    CpairState::Owned | CpairState::Consumed => {
                        end_window(tx, &row, CpairState::Failed, "interrupted", now)?;
                    }
                    CpairState::Held => {
                        tx.execute(
                            "UPDATE cpair_windows SET state = 'open', hold_token = NULL,
                                 hold_expires_at_ms = NULL
                             WHERE id = ?1 AND state = 'held'",
                            [row.id],
                        )?;
                    }
                    _ => {}
                }
            }
            sweep(tx, now)
        })
    }

    /// The pinned grant (fed-wire §3.8 Confirmation), one transaction. The
    /// window must still be consumed by this attempt, at its generation,
    /// naming `peer`, inside the confirmation deadline; the target's registry
    /// coordinates must equal those pinned at opening, and it must still be a
    /// live account device. One change since the opening doesn't count: another
    /// computer introduced the target meanwhile. That pairing is replaced,
    /// because here a person confirms the same computer. Then the peer is
    /// rostered verified, class `computer`, with the machine id from this
    /// session's transcript, and the window is granted, recording `confirmed_with` (`prompt` or
    /// `typed`). Any refusal ends the window and writes nothing to the roster:
    /// `expired` past the deadline, `failed {machine_already_paired}` if another
    /// row has the machine id, `failed {device_changed}` otherwise. The
    /// refusal's text is for logs; read the window for how it ended.
    ///
    /// `allows` says what the other computer may add here: phones and apps, and
    /// other computers.
    /// If the daemon's question said so (`prompt`), the first app that it adds
    /// within ten minutes starts without the vault hold.
    ///
    /// The deadline is counted from the claim here. [`Self::cpair_grant_with_device`]
    /// counts it from the first yes.
    #[allow(clippy::too_many_arguments)]
    pub fn cpair_grant<Allows: Into<PairingAllows>>(
        &self,
        id: i64,
        generation: i64,
        attempt: &str,
        peer: PublicKey,
        own_machine_id: &MachineId,
        peer_id: &MachineId,
        confirmed_with: &str,
        allows: Allows,
        now: u64,
    ) -> Result<CpairGrantOutcome, StoreError> {
        self.cpair_grant_with_device(
            id,
            generation,
            attempt,
            peer,
            own_machine_id,
            peer_id,
            confirmed_with,
            allows,
            now,
            None,
            None,
        )
    }

    /// [`Self::cpair_grant`], which also stores the row of this computer in the new
    /// pairing (`device`). `first_yes_ms` is when the first of the two operators said
    /// that the codes match; the confirmation deadline starts anew there. A first yes
    /// after the claim's own deadline doesn't count.
    #[allow(clippy::too_many_arguments)]
    pub fn cpair_grant_with_device<Allows: Into<PairingAllows>>(
        &self,
        id: i64,
        generation: i64,
        attempt: &str,
        peer: PublicKey,
        own_machine_id: &MachineId,
        peer_machine_id: &MachineId,
        confirmed_with: &str,
        allows: Allows,
        now: u64,
        device: Option<(PublicKey, &str)>,
        first_yes_ms: Option<u64>,
    ) -> Result<CpairGrantOutcome, StoreError> {
        self.cpair_grant_replacing(
            id,
            generation,
            attempt,
            peer,
            own_machine_id,
            peer_machine_id,
            confirmed_with,
            allows,
            now,
            device,
            first_yes_ms,
            None,
            |_| Some(()),
            |_| {},
        )
    }

    /// Grant a pairing, retiring only the computer that the operator was asked about.
    /// Obtain the session guard after reading the holder in the write transaction, and
    /// keep it through commit and the synchronous withdrawal of cached admission.
    #[allow(clippy::too_many_arguments)]
    pub fn cpair_grant_replacing<H>(
        &self,
        id: i64,
        generation: i64,
        attempt: &str,
        peer: PublicKey,
        own_machine_id: &MachineId,
        peer_machine_id: &MachineId,
        confirmed_with: &str,
        allows: impl Into<PairingAllows>,
        now: u64,
        device: Option<(PublicKey, &str)>,
        first_yes_ms: Option<u64>,
        take_place_of: Option<PublicKey>,
        lock_idle: impl FnOnce(PublicKey) -> Option<H>,
        withdraw: impl FnOnce(PublicKey),
    ) -> Result<CpairGrantOutcome, StoreError> {
        let allows = allows.into();
        let mut journal = match lock_roster_retirement_journal(self.data_dir()) {
            Ok(journal) => journal,
            Err(error) => {
                // Owned windows end only by a grant or for good: a grant that
                // can't start fails the window.
                tracing::warn!(target: "store", %error,
                    "computer pairing grant failed: the roster retirement journal could not be locked");
                self.cpair_end(id, Some(attempt), CpairState::Failed, "interrupted", now)?;
                return Ok(CpairGrantOutcome::Refused(
                    "the roster retirement journal could not be locked",
                ));
            }
        };
        let mut retirement = RetirementJournal::new(&mut journal);
        let mut guard = None;
        let mut replaced = None;
        let mut renamed = false;
        let grant = with_hello_pairing_transaction(self, |tx| {
            // The deadline is judged by the clock now, after the journal and
            // the write lock were taken, not by when the caller asked.
            let now = now.max(fed_core::time::now_ms());
            let Some(row) = cpair_window_conn(tx, id)? else {
                return Ok(Err("the window is gone"));
            };
            if row.state != CpairState::Consumed
                || row.generation != generation
                || row.owner.as_deref() != Some(attempt)
            {
                // Already cancelled, replaced or ended: nothing to end here.
                return Ok(Err("the window was cancelled, replaced or ended"));
            }
            let waits_since = row.claimed_at_ms.map(|claimed| {
                first_yes_ms
                    .filter(|yes| *yes < claimed + CONFIRM_DEADLINE_MS)
                    .map_or(claimed, |yes| yes.max(claimed))
            });
            if waits_since.is_none_or(|since| since + CONFIRM_DEADLINE_MS <= now) {
                end_window(tx, &row, CpairState::Expired, "here", now)?;
                return Ok(Err("the confirmation deadline passed"));
            }
            let hex = peer.to_hex();
            let (roster_version, enrollment) = coordinates(tx, peer)?;
            let introduced =
                super::introduce::only_introduced_since(tx, &hex, row.pinned_roster_version)?;
            let refusal = if row.target != peer {
                Some("the session's key isn't the window's target")
            } else if enrollment != row.pinned_enrollment_id
                || (roster_version != row.pinned_roster_version && !introduced)
            {
                Some("the device was re-enrolled or re-paired")
            } else if !pairing::bound(tx)? || !target_is_live(tx, peer)? {
                Some("the device is no longer a live account device")
            } else {
                None
            };
            if let Some(reason) = refusal {
                end_window(tx, &row, CpairState::Failed, "device_changed", now)?;
                return Ok(Err(reason));
            }
            // A computer that is trusted here got a window only because the new pairing may take
            // the place of the old one ([`computer_may_be_paired_again`]), and its row is still
            // the one that the window opened for. The reason for that can be gone by now: the
            // account's list can have released a computer that was held back. The person's yes
            // counts all the same.
            let entry = super::roster::roster_entry_conn(tx, &hex)?;
            let replaces_trusted = !introduced && is_trusted_computer(entry.as_ref());
            if device.is_some()
                && !introduced
                && !replaces_trusted
                && tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM paired_devices WHERE public_key_hex = ?1)",
                    [&hex],
                    |row| row.get::<_, bool>(0),
                )?
                && !computer_pairing_ended_by_rejoin(tx, &hex, entry.as_ref())?
            {
                end_window(tx, &row, CpairState::Failed, "interrupted", now)?;
                return Ok(Err("the computer is already paired"));
            }
            // A computer with our own id would be left out wherever this computer's others are
            // listed by id, so nobody would see that it's paired.
            let is_a_copy = own_machine_id == peer_machine_id;
            let holder = if is_a_copy {
                None
            } else if take_place_of.is_some() {
                replacement_holder(tx, peer, peer_machine_id)?
            } else {
                machine_id_holder(tx, &hex, peer_machine_id.as_str())?
                    .map(|_| CpairMachineHolder::Ineligible)
            };
            let has_holder = holder.is_some();
            let replacement = match holder {
                Some(CpairMachineHolder::Eligible(old, shown)) if Some(old) == take_place_of => {
                    guard = lock_idle(old);
                    guard.as_ref().map(|_| (old, shown))
                }
                _ => None,
            };
            if is_a_copy || (has_holder && replacement.is_none()) {
                // Kept so that reading the window tells the two apart and finds the old device.
                tx.execute(
                    "UPDATE cpair_windows SET own_machine_id = ?2, peer_machine_id = ?3
                     WHERE id = ?1",
                    rusqlite::params![id, own_machine_id.as_str(), peer_machine_id.as_str()],
                )?;
                end_window(tx, &row, CpairState::Failed, MACHINE_ALREADY_PAIRED, now)?;
                return Ok(Err(if is_a_copy {
                    "the computer has this computer's own machine id"
                } else {
                    "another paired device has the computer's machine id"
                }));
            }
            if take_place_of.is_some() && replacement.is_none() {
                end_window(tx, &row, CpairState::Failed, "device_changed", now)?;
                return Ok(Err("the pairing to replace is no longer there"));
            }
            // The row that this pairing replaces can still name the computer's
            // enrollment in a former account. The window opened for this very
            // row, so the pairing takes it over with the pinned enrollment.
            let replaces_waiting = !introduced
                && entry.is_some_and(|entry| {
                    entry.provenance == Provenance::Local(LocalTrust::Pending)
                });
            if (replaces_waiting || replaces_trusted)
                && !pairing::adopt_enrollment(
                    tx,
                    &hex,
                    row.pinned_roster_version,
                    row.pinned_enrollment_id.as_deref(),
                )?
            {
                end_window(tx, &row, CpairState::Failed, "device_changed", now)?;
                return Ok(Err("the roster row changed since the window opened"));
            }
            let end_detail = if let Some((old, shown)) = replacement {
                // Every error from here must roll back, not just end the window:
                // the old pairing and the grant are one SQLite transaction.
                replaced = Some(old);
                renamed = retire_replaced_computer_tx(tx, &mut retirement, self.data_dir(), old)?;
                cpair_audit(
                    tx,
                    &row,
                    "replaced",
                    Some(&format!(
                        "{}: same machine ID; operator confirmed the replacement",
                        shown.fingerprint
                    )),
                    now,
                )?;
                serde_json::to_string(&ReplacementGrant {
                    confirmed_with: confirmed_with.into(),
                    took_place_of: shown,
                })
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?
            } else {
                confirmed_with.to_owned()
            };
            let granted = roster_cli_compare_and_grant_tx(
                tx,
                &hex,
                row.pinned_enrollment_id.as_deref(),
                roster_version,
                Some(peer_machine_id),
                true,
            )
            .map_err(|error| rusqlite::Error::InvalidParameterName(error.to_string()))?;
            if !granted {
                if replaced.is_some() {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                end_window(tx, &row, CpairState::Failed, "device_changed", now)?;
                return Ok(Err("the roster row changed since the window opened"));
            }
            note_known_retirement_tx(tx, retirement.file_mut(), self.data_dir(), &hex)?;
            tx.execute(
                "UPDATE roster SET device_class = 'computer' WHERE peer_pubkey_hex = ?1",
                [&hex],
            )?;
            sharing::enable_paired_automatic_shares_tx(tx, &hex)?;
            if let Some((own, name)) = device {
                let name = super::paired_devices::computer_display_name(peer, name);
                super::paired_devices::record_paired_device(
                    tx,
                    own,
                    PairedDevice {
                        public_key: peer,
                        name,
                        address: None,
                        bind_session: String::new(),
                        permission_group: None,
                    },
                )
                .map_err(|error| match error {
                    rusqlite::Error::SqliteFailure(..) => error,
                    // Any other error can quote the names or keys of paired
                    // devices, and the caller logs the text.
                    _ => rusqlite::Error::InvalidParameterName(
                        "the saved paired devices can't take the new one".into(),
                    ),
                })?;
            }
            if allows != PairingAllows::default() {
                let before = super::consent_key::voucher_before(tx, &hex)?;
                tx.execute(
                    "INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app, computer)
                     SELECT peer_pubkey_hex, ceremony_counter, ?2, ?2, ?3 FROM roster WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![hex, allows.remote_pairing, allows.introductions],
                )?;
                super::consent_key::voucher_after(tx, &hex, before)?;
            }
            // Only the daemon's question names the sign-ins and keys, or
            // Alfonso. Where the system has no question, the person typed an
            // answer without reading that, so the pairing allows neither.
            let confirmed = if confirmed_with == "prompt" {
                Some(tx.query_row(
                    "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
                    [&hex],
                    |row| sql_unsigned(row, 0),
                )?)
            } else {
                None
            };
            // Replacing the local grant also replaces its evidence. A result
            // from an older session must never confirm a later pairing.
            tx.execute(
                "INSERT OR REPLACE INTO cpair_peer_evidence
                    (peer_pubkey_hex, window_id, generation, attempt, roster_version, peer_granted)
                 SELECT peer_pubkey_hex, ?2, ?3, ?4, roster_version, 0
                 FROM roster WHERE peer_pubkey_hex = ?1",
                rusqlite::params![hex, id, generation, attempt],
            )?;
            tx.execute(
                "UPDATE cpair_windows SET state = 'granted', own_machine_id = ?2,
                     peer_machine_id = ?3, end_detail = ?4, ended_at_ms = ?5
                 WHERE id = ?1",
                rusqlite::params![
                    id,
                    own_machine_id.as_str(),
                    peer_machine_id.as_str(),
                    end_detail,
                    sql_integer(now)?
                ],
            )?;
            cpair_audit(tx, &row, "granted", Some(confirmed_with), now)?;
            super::introduce::paired_by_code_tx(tx, peer, now)?;
            #[cfg(test)]
            if replaced.is_some() && CRASH_REPLACEMENT_BEFORE_COMMIT.replace(false) {
                panic!("crash after retirement append, before grant commit");
            }
            Ok(Ok(confirmed))
        });
        if matches!(grant, Ok(Ok(_))) {
            if let Some(old) = replaced {
                withdraw(old);
            }
        }
        drop(guard);
        let started = retirement.into_started();
        let granted = match grant {
            Ok(granted) => granted,
            Err(error) => {
                if let Some((old, line)) = replaced.zip(started) {
                    let repaired = repair_uncommitted_replacement(self, &mut journal, old, line);
                    if let Err(failure) = repaired {
                        tracing::warn!(target: "store", error = %failure,
                            "could not settle the retirement of a computer pairing that failed");
                    }
                }
                // The transaction rolled back, so the roster is unchanged.
                // Fail the window for good in a transaction of its own.
                let _ = self.cpair_end(id, Some(attempt), CpairState::Failed, "interrupted", now);
                return Err(error);
            }
        };
        match granted {
            Err(reason) => Ok(CpairGrantOutcome::Refused(reason)),
            Ok(confirmed) => {
                if renamed {
                    self.name_only_this_instance();
                }
                self.first_apps
                    .paired(peer, confirmed.filter(|_| allows.remote_pairing));
                self.kept_yeses.paired(id, peer, confirmed);
                self.management_signals.introductions_changed();
                self.management_signals.join_ack_outbox_changed();
                if device.is_some() {
                    self.management_signals.notify_device_configuration();
                }
                match pairing_roster_repair(&mut journal, self.data_dir(), &peer.to_hex(), now) {
                    Ok(()) => Ok(CpairGrantOutcome::Granted),
                    Err(error) => Ok(CpairGrantOutcome::GrantedJournalRepairFailed(
                        error.to_string(),
                    )),
                }
            }
        }
    }

    /// Record an authenticated peer result only for the local grant from the
    /// same session. A late result after retirement or a new grant does nothing.
    pub fn cpair_record_peer_granted(
        &self,
        peer: PublicKey,
        id: i64,
        generation: i64,
        attempt: &str,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            tx.execute(
                "UPDATE cpair_peer_evidence SET peer_granted = 1
                 WHERE peer_pubkey_hex = ?1 AND window_id = ?2 AND generation = ?3
                   AND attempt = ?4 AND roster_version =
                       (SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1)",
                rusqlite::params![peer.to_hex(), id, generation, attempt],
            )
            .map(|changed| changed != 0)
        })
    }

    /// The grant this attempt committed was withdrawn before this computer
    /// could use it: the peer was unpaired, removed from the account or retired while its
    /// admission was being published, and the peer was told the attempt
    /// failed. The window stays `granted`, since the grant did commit, but
    /// records [`GRANT_WITHDRAWN`] as how it ended, so its watchers report a
    /// failure now and after a restart. Returns whether the window was this
    /// attempt's grant.
    pub fn cpair_mark_grant_withdrawn(
        &self,
        id: i64,
        generation: i64,
        attempt: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            let Some(row) = cpair_window_conn(tx, id)?.filter(|row| {
                row.state == CpairState::Granted
                    && row.generation == generation
                    && row.owner.as_deref() == Some(attempt)
            }) else {
                return Ok(false);
            };
            tx.execute(
                "UPDATE cpair_windows SET end_detail = ?2 WHERE id = ?1",
                rusqlite::params![id, GRANT_WITHDRAWN],
            )?;
            cpair_audit(tx, &row, GRANT_WITHDRAWN, Some(GRANT_WITHDRAWN), now)?;
            Ok(true)
        })
    }
}
