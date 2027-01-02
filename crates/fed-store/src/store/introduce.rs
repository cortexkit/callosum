//! Introductions between two paired computers (fed-wire §3.12).
//!
//! `introductions_made` belongs to the introducer: which two computers it
//! introduces, and what each has reported. `introductions_received` belongs to
//! each of the two: what it was asked and what it decided. The pairing itself
//! is written only after [`FedStore::introduction_commit`] checks everything
//! again in the transaction that writes the trust.
//!
//! "Paired" here always means a pairing that works now, see
//! [`working_computer`].

use super::*;
use fed_core::introduce::{
    Refused, State, Waiting, LIFETIME_MS, QUESTIONS_PER_WINDOW, QUESTION_WINDOW_MS,
};
use rand::TryRngCore as _;
use std::collections::HashSet;

#[path = "phone_introduction.rs"]
mod phone;
pub use phone::PhoneIntroductionError;

/// The most introductions of one introducer that can be undecided at a time:
/// an account has at most this many devices.
const MAX_LIVE_PER_INTRODUCER: i64 = 50;
/// The most rows, ended ones included, kept for one introducer. Without it, an
/// introducer that opens and cancels in a loop would fill the store.
const MAX_ROWS_PER_INTRODUCER: i64 = 500;
/// How long an introduction waits for the account to list a removed computer again.
const RETURN_WAIT_MS: u64 = 2 * 60 * 1000;

/// Names one introduction on a computer that is introduced: the introducer,
/// the pairing with it, and the id that it chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceivedId {
    pub introducer: PublicKey,
    pub generation: u64,
    pub id: [u8; 16],
}

impl ReceivedId {
    fn params(&self) -> rusqlite::Result<(String, i64, String)> {
        Ok((
            self.introducer.to_hex(),
            sql_integer(self.generation)?,
            hex::encode(self.id),
        ))
    }
}

/// One of the two computers of an introduction that this computer makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MadeSide {
    pub key: PublicKey,
    pub generation: u64,
    /// What this side reported last.
    pub state: Option<State>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MadeEnd {
    Paired,
    /// One side refused. Its state says why.
    Refused,
    /// One of the two was unpaired here or removed from the account.
    Ended,
}

/// An introduction that this computer makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    pub id: [u8; 16],
    pub left: MadeSide,
    pub right: MadeSide,
    pub created_ms: u64,
    pub committed: bool,
    pub ended: Option<MadeEnd>,
    pub added: bool,
}

impl Made {
    pub fn sides(&self) -> [(&MadeSide, &MadeSide); 2] {
        [(&self.left, &self.right), (&self.right, &self.left)]
    }

    /// Both agree, and at least one still has to write the pairing.
    pub fn both_agree(&self) -> bool {
        let agrees = |side: &MadeSide| matches!(side.state, Some(State::Accepted | State::Paired));
        self.ended.is_none()
            && agrees(&self.left)
            && agrees(&self.right)
            && [&self.left, &self.right]
                .iter()
                .any(|side| side.state == Some(State::Accepted))
    }
}

/// Why this computer can't introduce two computers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MakeRefusal {
    SameComputer,
    /// One of the two isn't paired here.
    NotPaired(PublicKey),
    /// The pairing with this one doesn't say which computer it is, because it
    /// is older than that.
    NoMachineId(PublicKey),
}

/// A question for the person at this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntroductionQuestion {
    pub device: PublicKey,
    pub device_name: String,
    pub introducer: PublicKey,
    pub introducer_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuestionAnswer {
    Yes,
    No,
    NoAnswer,
    /// The question reached nobody, so it doesn't count.
    Unasked,
}

/// What a commit led to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub state: State,
    /// The computer that this commit paired. `None` if it was paired before, or
    /// isn't paired.
    pub granted: Option<PublicKey>,
    /// A dead roster row that had the same machine id and was replaced.
    pub replaced: Option<PublicKey>,
}

/// What the hello of an introduced computer says about its machine id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntroducedMachine {
    /// It's the one that was introduced, or that was settled before.
    Proven,
    /// The hello names none, for example because the computer couldn't read it
    /// just then. The pairing stays, still unproven.
    Missing,
    /// Another one: the pairing must end. Its introduction is already refused
    /// as `changed`.
    Another,
}

/// Who introduced a computer that is paired here.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct IntroducedBy {
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip)]
    pub kind: IntroducerKind,
    #[serde(skip)]
    pub waiting_there: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntroducerKind {
    Computer,
    Phone,
    Approval,
}

impl IntroducerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Computer => "computer",
            Self::Phone => "phone",
            Self::Approval => "approval",
        }
    }

    fn parse(value: &str) -> rusqlite::Result<Self> {
        match value {
            "computer" => Ok(Self::Computer),
            "phone" => Ok(Self::Phone),
            "approval" => Ok(Self::Approval),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }
}

/// A pairing of a computer that works now.
pub(super) struct WorkingComputer {
    pub generation: u64,
    pub machine_id: Option<String>,
}

/// The pairing with `key` if it works now: verified here and not by an
/// organisation, a computer, not removed, still in the account, not ended
/// because one of the two joined the account again, and not held after a
/// restore.
pub(super) fn working_computer(
    conn: &rusqlite::Connection,
    key: PublicKey,
) -> rusqlite::Result<Option<WorkingComputer>> {
    let Some(generation) = super::remote_pair::verified_generation(conn, key, "computer")? else {
        return Ok(None);
    };
    let hex = key.to_hex();
    let entry = super::roster::roster_entry_conn(conn, &hex)?;
    if super::cpair::computer_pairing_ended_by_rejoin(conn, &hex, entry.as_ref())?
        || held_after_restore(conn, &hex)?
    {
        return Ok(None);
    }
    Ok(Some(WorkingComputer {
        generation,
        machine_id: conn.query_row(
            "SELECT peer_machine_id FROM roster WHERE peer_pubkey_hex = ?1",
            [&hex],
            |row| row.get(0),
        )?,
    }))
}

/// Whether the device is refused since this store was restored, until the account's list names it
/// or a person pairs it again.
pub(super) fn held_after_restore(conn: &rusqlite::Connection, hex: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM trust_restore_unconfirmed WHERE peer_pubkey_hex = ?1)",
        [hex],
        |row| row.get(0),
    )
}

/// Every computer whose pairing works now, except `without`.
fn working_computers(
    conn: &rusqlite::Connection,
    without: Option<PublicKey>,
) -> rusqlite::Result<Vec<(PublicKey, WorkingComputer)>> {
    let mut computers = Vec::new();
    for (key, entry) in super::roster::roster_entries_conn(conn)? {
        if Some(key) == without || entry.device_class != Some(DeviceClass::Computer) {
            continue;
        }
        if let Some(working) = working_computer(conn, key)? {
            computers.push((key, working));
        }
    }
    computers.sort_by_key(|(key, _)| *key.as_bytes());
    Ok(computers)
}

/// Remember that a person here unpaired or refused this computer.
pub(super) fn mark_tx(
    tx: &rusqlite::Transaction<'_>,
    device_hex: &str,
    now: u64,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO introduction_marks (device_key, marked_ms) VALUES (?1, ?2)
         ON CONFLICT(device_key) DO UPDATE SET marked_ms = excluded.marked_ms",
        rusqlite::params![device_hex, sql_integer(now)?],
    )?;
    Ok(())
}

pub(super) fn clear_mark_tx(
    tx: &rusqlite::Transaction<'_>,
    device_hex: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM introduction_marks WHERE device_key = ?1",
        [device_hex],
    )?;
    Ok(())
}

/// Whether the computer needs a question. Marks that can't be read count as set.
fn marked(conn: &rusqlite::Connection, device_hex: &str) -> bool {
    marked_conn(conn, device_hex).unwrap_or(true)
}

pub(super) fn marked_conn(conn: &rusqlite::Connection, device_hex: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM introduction_marks WHERE device_key = ?1)",
        [device_hex],
        |row| row.get(0),
    )
}

fn new_id() -> rusqlite::Result<[u8; 16]> {
    let mut id = [0; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut id)
        .map_err(|error| rusqlite::Error::InvalidParameterName(error.to_string()))?;
    Ok(id)
}

fn audit_tx(
    tx: &rusqlite::Transaction<'_>,
    subject: PublicKey,
    outcome: &str,
    detail: serde_json::Value,
    now: u64,
) -> rusqlite::Result<()> {
    append_audit_rows_tx(
        tx,
        &[AuditEvent {
            ts_unix_ms: now,
            peer_fingerprint: subject.fingerprint(),
            incarnation: String::new(),
            seq: 0,
            module: "callosum".into(),
            tool: "introduce_computer".into(),
            decision: outcome.into(),
            outcome: Some(outcome.into()),
            duration_ms: None,
            detail: Some(detail.to_string()),
        }],
    )?;
    Ok(())
}

fn key_column(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<PublicKey> {
    PublicKey::from_hex(&row.get::<_, String>(column)?).map_err(|_| rusqlite::Error::InvalidQuery)
}

fn id_column(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<[u8; 16]> {
    let mut id = [0; 16];
    hex::decode_to_slice(row.get::<_, String>(column)?, &mut id)
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(id)
}

fn state_columns(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<Option<State>> {
    let Some(word) = row.get::<_, Option<String>>(column)? else {
        return Ok(None);
    };
    let reason: Option<String> = row.get(column + 1)?;
    State::parse(&word, reason.as_deref())
        .map(Some)
        .ok_or(rusqlite::Error::InvalidQuery)
}

// ---------------------------------------------------------------------------
// The introducer.

macro_rules! made_columns {
    () => {
        "introduction_id, left_key, left_generation, left_state, left_reason,
         right_key, right_generation, right_state, right_reason,
         created_ms, committed, ended, added"
    };
}

fn made_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Made> {
    let side = |at: usize| -> rusqlite::Result<MadeSide> {
        Ok(MadeSide {
            key: key_column(row, at)?,
            generation: sql_unsigned(row, at + 1)?,
            state: state_columns(row, at + 2)?,
        })
    };
    Ok(Made {
        id: id_column(row, 0)?,
        left: side(1)?,
        right: side(5)?,
        created_ms: sql_unsigned(row, 9)?,
        committed: row.get(10)?,
        ended: match row.get::<_, Option<String>>(11)?.as_deref() {
            None => None,
            Some("paired") => Some(MadeEnd::Paired),
            Some("refused") => Some(MadeEnd::Refused),
            Some(_) => Some(MadeEnd::Ended),
        },
        added: row.get(12)?,
    })
}

fn made_conn(conn: &rusqlite::Connection, id: [u8; 16]) -> rusqlite::Result<Option<Made>> {
    conn.query_row(
        concat!(
            "SELECT ",
            made_columns!(),
            " FROM introductions_made WHERE introduction_id = ?1"
        ),
        [hex::encode(id)],
        made_row,
    )
    .optional()
}

fn sweep_tx(tx: &rusqlite::Transaction<'_>, now: u64) -> rusqlite::Result<usize> {
    let oldest = sql_integer(now.saturating_sub(LIFETIME_MS))?;
    let made = tx.execute(
        "DELETE FROM introductions_made WHERE created_ms <= ?1",
        [oldest],
    )?;
    tx.execute(
        "DELETE FROM introduction_questions WHERE asked_ms <= ?1",
        [sql_integer(now.saturating_sub(QUESTION_WINDOW_MS))?],
    )?;
    let received = tx.execute(
        "DELETE FROM introductions_received WHERE opened_ms <= ?1",
        [oldest],
    )?;
    if made + received != 0 {
        tracing::info!(target: "store", made, received,
            "deleted introductions between computers that began 30 days ago or earlier");
    }
    Ok(made + received)
}

fn make_tx(
    tx: &rusqlite::Transaction<'_>,
    a: (PublicKey, u64),
    b: (PublicKey, u64),
    source: MadeFrom,
    now: u64,
) -> rusqlite::Result<Option<[u8; 16]>> {
    let (left, right) = if a.0.as_bytes() < b.0.as_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    let id = new_id()?;
    let made = tx.execute(
        "INSERT OR IGNORE INTO introductions_made (introduction_id, left_key, left_generation,
             right_key, right_generation, automatic, created_ms, added)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        rusqlite::params![
            hex::encode(id),
            left.0.to_hex(),
            sql_integer(left.1)?,
            right.0.to_hex(),
            sql_integer(right.1)?,
            source != MadeFrom::Request,
            sql_integer(now)?,
            source == MadeFrom::Addition,
        ],
    )?;
    if made == 0 {
        return Ok(None);
    }
    audit_tx(
        tx,
        left.0,
        "introduced",
        serde_json::json!({"introduction_id": hex::encode(id),
            "with": right.0.fingerprint(), "automatic": source != MadeFrom::Request}),
        now,
    )?;
    Ok(Some(id))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MadeFrom {
    Request,
    Pairing,
    Addition,
}

/// This computer has just been paired by code with `new`: introduce it to
/// every other computer that is paired here, and forget a mark against it. Call
/// it in the transaction that writes the pairing.
pub(super) fn paired_by_code_tx(
    tx: &rusqlite::Transaction<'_>,
    new: PublicKey,
    now: u64,
) -> rusqlite::Result<()> {
    clear_mark_tx(tx, &new.to_hex())?;
    received_device_paired_tx(tx, new)?;
    let Some(paired) = working_computer(tx, new)?.filter(|paired| paired.machine_id.is_some())
    else {
        return Ok(());
    };
    for (other, working) in working_computers(tx, Some(new))? {
        if working.machine_id.is_some() {
            make_tx(
                tx,
                (new, paired.generation),
                (other, working.generation),
                MadeFrom::Pairing,
                now,
            )?;
        }
    }
    Ok(())
}

/// Whether the roster row of this computer, which was at `version` before (0
/// without a row), has changed only once since, by the grant of an introduction
/// that still stands.
pub(super) fn only_introduced_since(
    conn: &rusqlite::Connection,
    device_hex: &str,
    version: u64,
) -> rusqlite::Result<bool> {
    let next = if version == 0 {
        super::pairing_cli::first_roster_version(conn, device_hex)?
    } else if let Some(next) = version.checked_add(1) {
        next
    } else {
        return Ok(false);
    };
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM introduced_computers i JOIN roster r USING (peer_pubkey_hex)
             WHERE peer_pubkey_hex = ?1 AND r.roster_version = ?2
                 AND i.pairing_generation = r.ceremony_counter)",
        rusqlite::params![device_hex, sql_integer(next)?],
        |row| row.get(0),
    )
}

/// Every open introduction of a computer that is paired here now has found its
/// end, whoever made it.
pub(super) fn received_device_paired_tx(
    tx: &rusqlite::Transaction<'_>,
    device: PublicKey,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE introductions_received SET state = 'paired', reason = NULL
         WHERE device_key = ?1 AND state IN ('waiting', 'accepted')",
        [device.to_hex()],
    )?;
    Ok(())
}

impl FedStore {
    /// Introduce a computer only after the exchange's own grant, and only to the
    /// exact pairings that were reviewed. Do not start a new introduction on retry.
    pub fn computer_add_introduce(
        &self,
        approval: [u8; 16],
        new: PublicKey,
        confirmed: &[(PublicKey, u64)],
        now: u64,
    ) -> Result<bool, StoreError> {
        let (granted, changed) = with_maybe_write_transaction(self, |tx| {
            let granted: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM computer_approvals WHERE approval_id = ?1
                 AND device_key = ?2 AND source = 'exchange_approver' AND state = 'granted'
                 AND account_binding = ?3)",
                rusqlite::params![
                    hex::encode(approval),
                    new.to_hex(),
                    super::enrollment::account_binding(tx)?
                ],
                |row| row.get(0),
            )?;
            let Some(left) =
                working_computer(tx, new)?.filter(|left| granted && left.machine_id.is_some())
            else {
                return Ok(((false, false), false));
            };
            if tx.execute(
                "INSERT OR IGNORE INTO computer_add_introduced (approval_id) VALUES (?1)",
                [hex::encode(approval)],
            )? == 0
            {
                return Ok(((true, false), false));
            }
            let mut changed = false;
            for &(key, generation) in confirmed {
                let Some(right) = working_computer(tx, key)? else {
                    continue;
                };
                if key == new || right.generation != generation || right.machine_id.is_none() {
                    continue;
                }
                changed |= make_tx(
                    tx,
                    (new, left.generation),
                    (key, generation),
                    MadeFrom::Addition,
                    now,
                )?
                .is_some();
            }
            Ok(((true, changed), true))
        })?;
        if changed {
            self.management_signals.introductions_changed();
        }
        Ok(granted)
    }

    /// The computers that a pairing by code with `new` introduces it to, with
    /// the names they have here.
    pub fn introduction_others(
        &self,
        new: PublicKey,
    ) -> Result<Vec<(PublicKey, String)>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            working_computers(&tx, Some(new))?
                .into_iter()
                .filter(|(_, working)| working.machine_id.is_some())
                .map(|(key, _)| Ok((key, computer_name(&tx, key)?)))
                .collect()
        })
    }

    /// Start an introduction because a person asked for it. A pair has at most
    /// one that runs, so the one that runs already is returned instead.
    pub fn introduction_make(
        &self,
        left: PublicKey,
        right: PublicKey,
        now: u64,
    ) -> Result<Result<Made, MakeRefusal>, StoreError> {
        if left == right {
            return Ok(Err(MakeRefusal::SameComputer));
        }
        let made = with_write_transaction(self, |tx| {
            sweep_tx(tx, now)?;
            let mut pairings = Vec::new();
            for key in [left, right] {
                let Some(working) = working_computer(tx, key)? else {
                    return Ok(Err(MakeRefusal::NotPaired(key)));
                };
                if working.machine_id.is_none() {
                    return Ok(Err(MakeRefusal::NoMachineId(key)));
                }
                pairings.push((key, working.generation));
            }
            let id = match running_conn(tx, left, right)? {
                Some(running) => running.id,
                None => make_tx(tx, pairings[0], pairings[1], MadeFrom::Request, now)?
                    .ok_or(rusqlite::Error::InvalidQuery)?,
            };
            Ok(Ok(made_conn(tx, id)?.ok_or(rusqlite::Error::InvalidQuery)?))
        })?;
        self.management_signals.introductions_changed();
        Ok(made)
    }

    /// The introduction of this pair that runs now, if there is one.
    pub fn introduction_running(
        &self,
        left: PublicKey,
        right: PublicKey,
    ) -> Result<Option<Made>, StoreError> {
        self.store.with_conn(|conn| running_conn(conn, left, right))
    }

    /// Every introduction that this computer makes or made within the last 30
    /// days, the newest first.
    pub fn introductions_made(&self, now: u64) -> Result<Vec<Made>, StoreError> {
        self.store
            .with_conn(|conn| introductions_made_conn(conn, now))
    }

    /// The machine ids of all computers whose pairing works, as bound at the
    /// pairing of the given generation.
    pub fn introduction_machine_ids(
        &self,
    ) -> Result<BTreeMap<[u8; 32], (u64, MachineId)>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            Ok(working_computers(&tx, None)?
                .into_iter()
                .filter_map(|(key, working)| {
                    let id = MachineId::parse(&working.machine_id?).ok()?;
                    Some((*key.as_bytes(), (working.generation, id)))
                })
                .collect())
        })
    }

    /// Take in what one side reported. A report counts only for an introduction
    /// of that computer at that pairing.
    pub fn introduction_report(
        &self,
        from: PublicKey,
        generation: u64,
        id: [u8; 16],
        state: State,
        now: u64,
    ) -> Result<(), StoreError> {
        let changed = with_maybe_write_transaction(self, |tx| {
            let Some(made) = made_conn(tx, id)? else {
                return Ok((false, false));
            };
            let (column, side, other) = if made.left.key == from {
                ("left", &made.left, &made.right)
            } else if made.right.key == from {
                ("right", &made.right, &made.left)
            } else {
                return Ok((false, false));
            };
            if side.generation != generation || side.state == Some(state) {
                return Ok((false, false));
            }
            // A side's refusal is final. After the end, only one report still
            // changes the outcome: the pairing stood, but the other computer
            // then named another machine id than the one it was introduced with.
            let withdrawn = made.ended == Some(MadeEnd::Paired)
                && state == State::Refused(Refused::Changed)
                && side.state == Some(State::Paired);
            if matches!(side.state, Some(State::Refused(_)))
                || (made.ended == Some(MadeEnd::Paired) && !withdrawn)
            {
                return Ok((false, false));
            }
            tx.execute(
                &format!(
                    "UPDATE introductions_made SET {column}_state = ?2, {column}_reason = ?3
                     WHERE introduction_id = ?1"
                ),
                rusqlite::params![hex::encode(id), state.word(), state.reason()],
            )?;
            let ended = match state {
                State::Refused(_) if made.ended.is_none() || withdrawn => Some("refused"),
                State::Paired if made.ended.is_none() && other.state == Some(State::Paired) => {
                    Some("paired")
                }
                _ => None,
            };
            if let Some(ended) = ended {
                tx.execute(
                    "UPDATE introductions_made SET ended = ?2 WHERE introduction_id = ?1",
                    rusqlite::params![hex::encode(id), ended],
                )?;
                audit_tx(
                    tx,
                    from,
                    ended,
                    serde_json::json!({"introduction_id": hex::encode(id),
                        "with": other.key.fingerprint(), "reason": state.reason()}),
                    now,
                )?;
            }
            Ok((true, true))
        })?;
        if changed {
            self.management_signals.introductions_changed();
        }
        Ok(())
    }

    /// Both sides agree and are connected: save that this computer commits.
    /// Returns false if that isn't so any more.
    pub fn introduction_commit_begin(&self, id: [u8; 16], now: u64) -> Result<bool, StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let Some(made) = made_conn(tx, id)?.filter(Made::both_agree) else {
                return Ok((false, false));
            };
            if made.committed {
                return Ok((true, false));
            }
            for side in [&made.left, &made.right] {
                if working_computer(tx, side.key)?.map(|working| working.generation)
                    != Some(side.generation)
                {
                    return Ok((false, false));
                }
            }
            tx.execute(
                "UPDATE introductions_made SET committed = 1 WHERE introduction_id = ?1",
                [hex::encode(id)],
            )?;
            audit_tx(
                tx,
                made.left.key,
                "committed",
                serde_json::json!({"introduction_id": hex::encode(id),
                    "with": made.right.key.fingerprint()}),
                now,
            )?;
            Ok((true, true))
        })
    }

    /// Delete introductions whose 30 days are over.
    pub fn introductions_sweep(&self, now: u64) -> Result<(), StoreError> {
        let deleted = with_maybe_write_transaction(self, |tx| {
            let deleted = sweep_tx(tx, now)? != 0;
            Ok((deleted, deleted))
        })?;
        if deleted {
            self.management_signals.introductions_changed();
        }
        Ok(())
    }
}

pub(super) fn introductions_made_conn(
    conn: &rusqlite::Connection,
    now: u64,
) -> rusqlite::Result<Vec<Made>> {
    conn.prepare_cached(concat!(
        "SELECT ",
        made_columns!(),
        " FROM introductions_made WHERE created_ms > ?1
          ORDER BY created_ms DESC, rowid DESC"
    ))?
    .query_map([sql_integer(now.saturating_sub(LIFETIME_MS))?], made_row)?
    .collect()
}

fn running_conn(
    conn: &rusqlite::Connection,
    a: PublicKey,
    b: PublicKey,
) -> rusqlite::Result<Option<Made>> {
    let (left, right) = if a.as_bytes() < b.as_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    conn.query_row(
        concat!(
            "SELECT ",
            made_columns!(),
            " FROM introductions_made WHERE left_key = ?1 AND right_key = ?2 AND ended IS NULL"
        ),
        [left.to_hex(), right.to_hex()],
        made_row,
    )
    .optional()
}

// ---------------------------------------------------------------------------
// The introduced.

/// What the account and the roster say about a computer. A yes is good only
/// while all of it stays as it was when the computer was first found. That can
/// take days, so nothing here may change with the computer's addresses, as its
/// supersession generation does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Pins {
    pub enrollment_id: Option<String>,
    pub lineage: Option<String>,
    pub roster_version: u64,
}

pub(super) struct AccountComputer {
    pub name: String,
    pub pins: Pins,
}

/// The named computer in this computer's own signed device list. `None` if it
/// isn't there, or isn't a computer.
pub(super) fn account_computer(
    conn: &rusqlite::Connection,
    key: PublicKey,
) -> rusqlite::Result<Option<AccountComputer>> {
    let Some(listed_name) = pairing::live_device(conn, key)? else {
        return Ok(None);
    };
    let hex = key.to_hex();
    let record = conn
        .query_row(
            "SELECT platform, capabilities, registry_name, enrollment_id
             FROM rdv_registry_platform WHERE peer_pubkey_hex = ?1 AND capabilities IS NOT NULL",
            [&hex],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    super::rendezvous::registry_row_serves(row, 1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get(3)?,
                ))
            },
        )
        .optional()?;
    let Some((platform, serves, name, enrollment_id)) = record else {
        return Ok(None);
    };
    if !serves || !COMPUTER_PLATFORMS.contains(&platform.as_str()) {
        return Ok(None);
    }
    Ok(Some(AccountComputer {
        name: super::paired_devices::computer_display_name(
            key,
            &name.or(listed_name).unwrap_or_default(),
        ),
        pins: account_pins(conn, &hex, enrollment_id)?,
    }))
}

pub(super) fn account_pins(
    conn: &rusqlite::Connection,
    hex: &str,
    enrollment_id: Option<String>,
) -> rusqlite::Result<Pins> {
    let lineage = conn
        .query_row(
            "SELECT reenrollment_enrollment_id FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
            [hex],
            |row| row.get(0),
        )
        .optional()?;
    let roster_version =
        super::roster::roster_entry_conn(conn, hex)?.map_or(0, |entry| entry.roster_version);
    Ok(Pins {
        enrollment_id,
        lineage,
        roster_version,
    })
}

/// The name of a paired computer here, safe to show.
fn computer_name(conn: &rusqlite::Connection, key: PublicKey) -> rusqlite::Result<String> {
    Ok(super::paired_devices::computer_display_name(
        key,
        super::paired_devices::paired_device_name_conn(conn, key)?
            .as_deref()
            .unwrap_or_default(),
    ))
}

#[derive(Debug, Clone)]
struct Received {
    at: ReceivedId,
    device: PublicKey,
    machine_id: String,
    added: bool,
    pins: Option<Pins>,
    person_said_yes: bool,
    one_app_without_hold: Option<bool>,
    may_introduce: bool,
    state: State,
}

macro_rules! received_columns {
    () => {
        "introducer_key, introducer_generation, introduction_id, device_key, machine_id,
         pinned, pinned_enrollment_id, pinned_lineage, pinned_roster_version, person_said_yes,
         state, reason, added"
    };
}

fn received_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Received> {
    Ok(Received {
        at: ReceivedId {
            introducer: key_column(row, 0)?,
            generation: sql_unsigned(row, 1)?,
            id: id_column(row, 2)?,
        },
        device: key_column(row, 3)?,
        machine_id: row.get(4)?,
        pins: if row.get(5)? {
            Some(Pins {
                enrollment_id: row.get(6)?,
                lineage: row.get(7)?,
                roster_version: sql_unsigned(row, 8)?,
            })
        } else {
            None
        },
        person_said_yes: row.get(9)?,
        one_app_without_hold: None,
        may_introduce: false,
        state: state_columns(row, 10)?.ok_or(rusqlite::Error::InvalidQuery)?,
        added: row.get(12)?,
    })
}

fn received_conn(
    conn: &rusqlite::Connection,
    at: &ReceivedId,
) -> rusqlite::Result<Option<Received>> {
    let (key, generation, id) = at.params()?;
    conn.query_row(
        concat!(
            "SELECT ",
            received_columns!(),
            " FROM introductions_received WHERE introducer_key = ?1
              AND introducer_generation = ?2 AND introduction_id = ?3"
        ),
        rusqlite::params![key, generation, id],
        received_row,
    )
    .optional()
}

fn set_state_tx(
    tx: &rusqlite::Transaction<'_>,
    row: &mut Received,
    state: State,
    now: u64,
) -> rusqlite::Result<()> {
    if row.state == state {
        return Ok(());
    }
    let (key, generation, id) = row.at.params()?;
    tx.execute(
        "UPDATE introductions_received SET state = ?4, reason = ?5
         WHERE introducer_key = ?1 AND introducer_generation = ?2 AND introduction_id = ?3",
        rusqlite::params![key, generation, id, state.word(), state.reason()],
    )?;
    row.state = state;
    if !matches!(state, State::Waiting(_)) {
        audit_tx(
            tx,
            row.device,
            state.word(),
            serde_json::json!({"introduction_id": hex::encode(row.at.id),
                "introduced_by": row.at.introducer.fingerprint(), "reason": state.reason(),
                "asked": row.person_said_yes}),
            now,
        )?;
    }
    Ok(())
}

/// Who has a machine id here already.
pub(super) enum MachineIdHolder {
    Nobody,
    /// This computer, or another pairing that works or that a person still has
    /// to confirm after a restore. No introduction takes it away.
    Taken(Option<PublicKey>),
    /// Only a row whose pairing is over.
    Dead(PublicKey),
}

pub(super) fn machine_id_holder_state(
    conn: &rusqlite::Connection,
    device: PublicKey,
    machine_id: &str,
) -> rusqlite::Result<MachineIdHolder> {
    // A computer with our own id would be left out wherever this computer's
    // others are listed by id, so nobody would see that it's paired.
    let own: Option<String> = conn.query_row(
        "SELECT machine_id FROM fed_identity WHERE id = 0",
        [],
        |row| row.get(0),
    )?;
    if own.as_deref() == Some(machine_id) {
        return Ok(MachineIdHolder::Taken(None));
    }
    let Some(holder) = machine_id_holder(conn, &device.to_hex(), machine_id)? else {
        return Ok(MachineIdHolder::Nobody);
    };
    let entry = super::roster::roster_entry_conn(conn, &holder)?;
    let works = entry.as_ref().is_some_and(RosterEntry::effective_verified)
        && !rdv_is_tombstoned_conn(conn, &holder)?
        && !super::cpair::computer_pairing_ended_by_rejoin(conn, &holder, entry.as_ref())?;
    let key = PublicKey::from_hex(&holder).map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(if works || held_after_restore(conn, &holder)? {
        MachineIdHolder::Taken(Some(key))
    } else {
        MachineIdHolder::Dead(key)
    })
}

/// Decide an undecided or accepted introduction again from what is stored now.
/// An ended one stays ended.
fn evaluate_tx(
    tx: &rusqlite::Transaction<'_>,
    row: &mut Received,
    now: u64,
    awaits_list: bool,
) -> rusqlite::Result<()> {
    if matches!(row.state, State::Refused(_) | State::Paired) {
        return Ok(());
    }
    let state = decide_tx(tx, row, now, awaits_list)?;
    set_state_tx(tx, row, state, now)
}

/// Whether a computer that is removed here now can still have come back: it can stand in the
/// introducer's device list already and not yet in the one here. That takes moments, so an
/// older introduction was made before the removal and ends with it.
fn may_be_listed_again_tx(
    tx: &rusqlite::Transaction<'_>,
    row: &Received,
    now: u64,
) -> rusqlite::Result<bool> {
    let hex = row.device.to_hex();
    if row.pins.is_some() || super::rendezvous::rdv_removal_is_permanent_conn(tx, &hex)? {
        return Ok(false);
    }
    let (key, generation, id) = row.at.params()?;
    let opened = tx.query_row(
        "SELECT opened_ms FROM introductions_received
         WHERE introducer_key = ?1 AND introducer_generation = ?2 AND introduction_id = ?3",
        rusqlite::params![key, generation, id],
        |row| sql_unsigned(row, 0),
    )?;
    Ok(now.abs_diff(opened) < RETURN_WAIT_MS)
}

fn decide_tx(
    tx: &rusqlite::Transaction<'_>,
    row: &mut Received,
    now: u64,
    awaits_list: bool,
) -> rusqlite::Result<State> {
    if working_computer(tx, row.at.introducer)?.map(|working| working.generation)
        != Some(row.at.generation)
    {
        return Ok(State::Refused(Refused::Ended));
    }
    // The computer can have left the account and come back while this one was off. Then even
    // a pairing that is saved here is over, and only the account's list tells.
    if awaits_list && row.pins.is_none() && pairing::bound(tx)? {
        return Ok(State::Waiting(Waiting::Account));
    }
    let hex = row.device.to_hex();
    if working_computer(tx, row.device)?.is_some() {
        return Ok(State::Paired);
    }
    if rdv_is_tombstoned_conn(tx, &hex)? {
        return Ok(if may_be_listed_again_tx(tx, row, now)? {
            State::Waiting(Waiting::Account)
        } else {
            State::Refused(Refused::Removed)
        });
    }
    let entry = super::roster::roster_entry_conn(tx, &hex)?;
    // A device that is known here as something else, revoked, or trusted
    // through an organisation is never turned into a computer paired by
    // somebody's word.
    let replaceable = match &entry {
        None => true,
        Some(entry) => {
            matches!(entry.device_class, None | Some(DeviceClass::Computer))
                && (entry.provenance == Provenance::Local(LocalTrust::Pending)
                    || entry.gone_from_account
                    || super::cpair::computer_pairing_ended_by_rejoin(tx, &hex, Some(entry))?
                    || held_after_restore(tx, &hex)?)
        }
    };
    if !replaceable {
        return Ok(State::Refused(Refused::Removed));
    }
    // This computer can be without the account's device list for a while, for example after it
    // was signed out. Then nobody can say whether the other one was removed.
    if !pairing::bound(tx)? {
        return Ok(State::Waiting(Waiting::Account));
    }
    let Some(found) = account_computer(tx, row.device)? else {
        return Ok(if row.pins.is_some() {
            State::Refused(Refused::Removed)
        } else {
            State::Waiting(Waiting::Account)
        });
    };
    match &row.pins {
        Some(pins) if *pins != found.pins => return Ok(State::Refused(Refused::Changed)),
        Some(_) => {}
        None => {
            let (key, generation, id) = row.at.params()?;
            tx.execute(
                "UPDATE introductions_received SET pinned = 1, pinned_enrollment_id = ?4,
                     pinned_lineage = ?5, pinned_roster_version = ?6
                 WHERE introducer_key = ?1 AND introducer_generation = ?2 AND introduction_id = ?3",
                rusqlite::params![
                    key,
                    generation,
                    id,
                    found.pins.enrollment_id,
                    found.pins.lineage,
                    sql_integer(found.pins.roster_version)?
                ],
            )?;
            row.pins = Some(found.pins);
        }
    }
    let holder = machine_id_holder_state(tx, row.device, &row.machine_id)?;
    if matches!(holder, MachineIdHolder::Taken(_)) {
        return Ok(State::Refused(Refused::MachineAlreadyPaired));
    }
    use super::computer_approvals::{introduction_approval_tx, IntroductionApproval};
    let approved = match introduction_approval_tx(
        tx,
        row.device,
        &row.machine_id,
        matches!(holder, MachineIdHolder::Dead(_)),
    )? {
        IntroductionApproval::Ready => true,
        IntroductionApproval::Waiting => return Ok(State::Waiting(Waiting::Account)),
        IntroductionApproval::None => false,
    };
    let permission =
        super::remote_pair::permission_conn(tx, &row.at.introducer.to_hex(), row.at.generation)?;
    let allowed = approved || permission.computer;
    // A person may have unpaired the computer after the restored store was saved, and the mark of
    // that is missing here. That holds for every computer while the journal of unpairings can't
    // be read, whether or not the older store knows it.
    let ask = marked(tx, &hex) || held_after_restore(tx, &hex)? || hold_needs_journal(tx)?;
    Ok(if row.person_said_yes || (allowed && !ask) {
        // A saved approval covers later additions. A yes to the introduction
        // alone doesn't; only an automatic acceptance can pass on that permission.
        row.may_introduce = approved || (row.added && permission.computer && !row.person_said_yes);
        row.one_app_without_hold = if approved || row.person_said_yes {
            Some(true)
        } else {
            permission.app.then_some(false)
        };
        State::Accepted
    } else if row.state == State::Accepted {
        // The permission that this acceptance rested on is gone.
        State::Refused(Refused::Ended)
    } else if row.state == State::Waiting(Waiting::Surface) {
        row.state
    } else {
        State::Waiting(Waiting::Person)
    })
}

pub(super) struct ApprovedComputerGrant {
    pub own: PublicKey,
    pub device: PublicKey,
    pub name: String,
    pub machine_id: MachineId,
    pub pins: Pins,
    pub person_said_yes: bool,
    pub one_app_without_hold: Option<bool>,
    pub may_introduce: bool,
    pub introducer: PublicKey,
    pub introducer_pairing_id: String,
    pub introduction_id: [u8; 16],
    pub kind: IntroducerKind,
}

/// Write an approved computer pairing. The caller must check the approval and
/// any conflicting pairing in the same transaction before calling this.
pub(super) fn write_approved_computer_tx(
    tx: &rusqlite::Transaction<'_>,
    journal: &mut std::fs::File,
    data_dir: &Path,
    grant: ApprovedComputerGrant,
    introducer_name: impl FnOnce() -> rusqlite::Result<Option<String>>,
) -> rusqlite::Result<bool> {
    let hex = grant.device.to_hex();
    // The grant clears the switches of an older pairing. A share that
    // was switched off for this computer stays off all the same.
    let switched_off = tx
        .prepare(
            "SELECT module, share FROM peer_sharing
             WHERE peer_pubkey_hex = ?1 AND approval_kind = 'off'",
        )?
        .query_map([&hex], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // A pairing that is over can still name an enrollment in a former account.
    let replaceable = super::roster::roster_entry_conn(tx, &hex)?.is_none()
        || pairing::adopt_enrollment(
            tx,
            &hex,
            grant.pins.roster_version,
            grant.pins.lineage.as_deref(),
        )?;
    let granted = replaceable
        && roster_cli_compare_and_grant_tx(
            tx,
            &hex,
            grant.pins.lineage.as_deref(),
            grant.pins.roster_version,
            Some(&grant.machine_id),
            grant.person_said_yes,
        )
        .map_err(|error| rusqlite::Error::InvalidParameterName(error.to_string()))?;
    if !granted {
        return Ok(false);
    }
    note_known_retirement_tx(tx, journal, data_dir, &hex)?;
    tx.execute(
        "UPDATE roster SET device_class = 'computer' WHERE peer_pubkey_hex = ?1",
        [&hex],
    )?;
    if grant.one_app_without_hold.is_some() || grant.may_introduce {
        super::remote_pair::grant_computer_permissions_tx(
            tx,
            &hex,
            grant.one_app_without_hold,
            grant.may_introduce,
        )?;
    }
    sharing::enable_paired_automatic_shares_tx(tx, &hex)?;
    for (module, share) in switched_off {
        tx.execute(
            "INSERT INTO peer_sharing (peer_pubkey_hex, module, share,
                 approved_operations, approved_digest, approval_kind)
             VALUES (?1, ?2, ?3, '[]', ?4, 'off')
             ON CONFLICT(peer_pubkey_hex, module, share) DO UPDATE SET
                 approved_operations = excluded.approved_operations,
                 approved_digest = excluded.approved_digest,
                 approval_kind = excluded.approval_kind",
            rusqlite::params![
                hex,
                module,
                share,
                crate::sharing::operation_digest(&BTreeSet::new())
            ],
        )?;
    }
    super::paired_devices::record_paired_device(
        tx,
        grant.own,
        PairedDevice {
            public_key: grant.device,
            name: grant.name,
            address: None,
            bind_session: String::new(),
            permission_group: None,
        },
    )
    .map_err(|error| match error {
        rusqlite::Error::SqliteFailure(..) => error,
        // Any other error can quote the names or keys of paired devices.
        _ => rusqlite::Error::InvalidParameterName(
            "the saved paired devices can't take the new one".into(),
        ),
    })?;
    tx.execute(
        "INSERT OR REPLACE INTO introduced_computers (peer_pubkey_hex, pairing_generation,
             introducer_key, introducer_pairing_id, introducer_name, introduction_id, introducer_kind)
         SELECT peer_pubkey_hex, ceremony_counter, ?2, ?3, ?4, ?5, ?6
         FROM roster WHERE peer_pubkey_hex = ?1",
        rusqlite::params![
            hex,
            grant.introducer.to_hex(),
            grant.introducer_pairing_id,
            introducer_name()?,
            hex::encode(grant.introduction_id),
            grant.kind.as_str()
        ],
    )?;
    Ok(true)
}

impl FedStore {
    /// Take in an open, or answer the repeat of one.
    pub fn introduction_open(
        &self,
        own: PublicKey,
        at: ReceivedId,
        device: PublicKey,
        machine_id: &MachineId,
        added: bool,
        now: u64,
    ) -> Result<State, StoreError> {
        let awaits_list = self.management_signals.account_online.awaits_list();
        let state = with_write_transaction(self, |tx| {
            sweep_tx(tx, now)?;
            if let Some(mut row) = received_conn(tx, &at)? {
                if row.device != device || row.machine_id != machine_id.as_str() {
                    if !matches!(row.state, State::Refused(_) | State::Paired) {
                        set_state_tx(tx, &mut row, State::Refused(Refused::Changed), now)?;
                    }
                    return Ok(State::Refused(Refused::Changed));
                }
                // A repeat may arrive on a session with different features.
                // Keep the origin saved on the first open.
                evaluate_tx(tx, &mut row, now, awaits_list)?;
                return Ok(row.state);
            }
            if device == own
                || working_computer(tx, at.introducer)?.map(|working| working.generation)
                    != Some(at.generation)
            {
                return Ok(State::Refused(Refused::Ended));
            }
            let (key, generation, id) = at.params()?;
            let (live, all): (i64, i64) = tx.query_row(
                "SELECT COALESCE(SUM(state IN ('waiting', 'accepted')), 0), COUNT(*)
                 FROM introductions_received WHERE introducer_key = ?1",
                [&key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if live >= MAX_LIVE_PER_INTRODUCER || all >= MAX_ROWS_PER_INTRODUCER {
                return Ok(State::Refused(Refused::TooMany));
            }
            tx.execute(
                "INSERT INTO introductions_received (introducer_key, introducer_generation,
                     introduction_id, device_key, machine_id, opened_ms, state, reason, added)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'waiting', 'account', ?7)",
                rusqlite::params![
                    key,
                    generation,
                    id,
                    device.to_hex(),
                    machine_id.as_str(),
                    sql_integer(now)?,
                    added,
                ],
            )?;
            let mut row = received_conn(tx, &at)?.ok_or(rusqlite::Error::InvalidQuery)?;
            evaluate_tx(tx, &mut row, now, awaits_list)?;
            Ok(row.state)
        })?;
        self.management_signals.introductions_changed();
        Ok(state)
    }

    /// Decide every undecided introduction again, and return the state of each
    /// one that is stored.
    pub fn introductions_evaluate(&self, now: u64) -> Result<Vec<(ReceivedId, State)>, StoreError> {
        let awaits_list = self.management_signals.account_online.awaits_list();
        with_maybe_write_transaction(self, |tx| {
            let mut rows = tx
                .prepare_cached(concat!(
                    "SELECT ",
                    received_columns!(),
                    " FROM introductions_received ORDER BY opened_ms, rowid"
                ))?
                .query_map([], received_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut changed = false;
            for row in &mut rows {
                let (state, pinned) = (row.state, row.pins.is_some());
                evaluate_tx(tx, row, now, awaits_list)?;
                changed |= row.state != state || row.pins.is_some() != pinned;
            }
            Ok((
                rows.into_iter().map(|row| (row.at, row.state)).collect(),
                changed,
            ))
        })
    }

    #[cfg(test)]
    pub(crate) fn introduction_state(&self, at: ReceivedId) -> Result<State, StoreError> {
        self.store.with_conn(|conn| {
            Ok(received_conn(conn, &at)?.map_or(State::Refused(Refused::Unknown), |row| row.state))
        })
    }

    /// The introducer took the introduction back.
    pub fn introduction_cancel(&self, at: ReceivedId, now: u64) -> Result<State, StoreError> {
        let state = with_write_transaction(self, |tx| {
            let Some(mut row) = received_conn(tx, &at)? else {
                return Ok(State::Refused(Refused::Unknown));
            };
            if !matches!(row.state, State::Refused(_) | State::Paired) {
                set_state_tx(tx, &mut row, State::Refused(Refused::Ended), now)?;
            }
            Ok(row.state)
        })?;
        self.management_signals.introductions_changed();
        Ok(state)
    }

    /// The introductions that need a person now, the oldest first, without
    /// those of an introducer that has caused its five questions this hour.
    pub fn introductions_to_ask(&self, now: u64) -> Result<Vec<ReceivedId>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let rows = tx
                .prepare_cached(concat!(
                    "SELECT ",
                    received_columns!(),
                    " FROM introductions_received
                      WHERE state = 'waiting' AND reason IN ('person', 'surface')
                      ORDER BY opened_ms, rowid"
                ))?
                .query_map([], received_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut full = HashSet::new();
            for introducer in rows.iter().map(|row| row.at.introducer) {
                if questions_conn(&tx, introducer, now)? >= QUESTIONS_PER_WINDOW {
                    full.insert(introducer);
                }
            }
            Ok(rows
                .into_iter()
                .map(|row| row.at)
                .filter(|at| !full.contains(&at.introducer))
                .collect())
        })
    }

    /// The question for an introduction that still needs a person, from this
    /// computer's own data.
    pub fn introduction_question(
        &self,
        at: ReceivedId,
        now: u64,
    ) -> Result<Option<IntroductionQuestion>, StoreError> {
        let awaits_list = self.management_signals.account_online.awaits_list();
        with_write_transaction(self, |tx| {
            sweep_tx(tx, now)?;
            let Some(mut row) = received_conn(tx, &at)? else {
                return Ok(None);
            };
            evaluate_tx(tx, &mut row, now, awaits_list)?;
            if !matches!(
                row.state,
                State::Waiting(Waiting::Person | Waiting::Surface)
            ) || questions_conn(tx, at.introducer, now)? >= QUESTIONS_PER_WINDOW
            {
                return Ok(None);
            }
            let Some(device) = account_computer(tx, row.device)? else {
                return Ok(None);
            };
            Ok(Some(IntroductionQuestion {
                device: row.device,
                device_name: device.name,
                introducer: at.introducer,
                introducer_name: computer_name(tx, at.introducer)?,
            }))
        })
    }

    /// Save the end of a question. An answer to an introduction that ended
    /// meanwhile, or whose computer changed, decides nothing; the question
    /// still counts.
    pub fn introduction_answered(
        &self,
        at: ReceivedId,
        answer: QuestionAnswer,
        now: u64,
    ) -> Result<State, StoreError> {
        let awaits_list = self.management_signals.account_online.awaits_list();
        let state = with_write_transaction(self, |tx| {
            if answer != QuestionAnswer::Unasked {
                tx.execute(
                    "INSERT INTO introduction_questions (introducer_key, asked_ms) VALUES (?1, ?2)",
                    rusqlite::params![at.introducer.to_hex(), sql_integer(now)?],
                )?;
            }
            let Some(mut row) = received_conn(tx, &at)? else {
                return Ok(State::Refused(Refused::Unknown));
            };
            evaluate_tx(tx, &mut row, now, awaits_list)?;
            if !matches!(
                row.state,
                State::Waiting(Waiting::Person | Waiting::Surface)
            ) {
                return Ok(row.state);
            }
            let hex = row.device.to_hex();
            match answer {
                QuestionAnswer::Yes => {
                    let (key, generation, id) = at.params()?;
                    tx.execute(
                        "UPDATE introductions_received SET person_said_yes = 1
                         WHERE introducer_key = ?1 AND introducer_generation = ?2
                           AND introduction_id = ?3",
                        rusqlite::params![key, generation, id],
                    )?;
                    row.person_said_yes = true;
                    clear_mark_tx(tx, &hex)?;
                    evaluate_tx(tx, &mut row, now, awaits_list)?;
                }
                QuestionAnswer::No => {
                    mark_tx(tx, &hex, now)?;
                    set_state_tx(tx, &mut row, State::Refused(Refused::Declined), now)?;
                }
                QuestionAnswer::NoAnswer => {
                    set_state_tx(tx, &mut row, State::Refused(Refused::NoAnswer), now)?;
                }
                QuestionAnswer::Unasked => {
                    set_state_tx(tx, &mut row, State::Waiting(Waiting::Surface), now)?;
                }
            }
            Ok(row.state)
        })?;
        self.management_signals.introductions_changed();
        Ok(state)
    }

    /// The introducer says that both sides have agreed: write the pairing, in
    /// one transaction that checks everything again. For a computer that is
    /// paired here already it changes nothing.
    pub fn introduction_commit(
        &self,
        own: PublicKey,
        at: ReceivedId,
        now: u64,
    ) -> Result<Commit, StoreError> {
        let awaits_list = self.management_signals.account_online.awaits_list();
        let mut journal = lock_roster_retirement_journal(self.data_dir())?;
        let mut renamed = false;
        let commit = with_hello_pairing_transaction(self, |tx| {
            // The 30 days are judged after the locks were taken.
            let now = now.max(now_unix_ms());
            let only = |state| Commit {
                state,
                granted: None,
                replaced: None,
            };
            sweep_tx(tx, now)?;
            let Some(mut row) = received_conn(tx, &at)? else {
                return Ok(only(State::Refused(Refused::Unknown)));
            };
            let accepted = row.state == State::Accepted;
            evaluate_tx(tx, &mut row, now, awaits_list)?;
            // Only what was agreed before the commit counts, and only if it
            // still holds.
            if !accepted || row.state != State::Accepted {
                return Ok(only(row.state));
            }
            let sql = |error: StoreError| rusqlite::Error::InvalidParameterName(error.to_string());
            let (Some(pins), Some(found), Ok(machine_id)) = (
                row.pins.clone(),
                account_computer(tx, row.device)?,
                MachineId::parse(&row.machine_id),
            ) else {
                return Err(rusqlite::Error::InvalidQuery);
            };
            let replaced = match machine_id_holder_state(tx, row.device, &row.machine_id)? {
                MachineIdHolder::Dead(old) => {
                    let old_hex = old.to_hex();
                    let version = super::roster::roster_entry_conn(tx, &old_hex)?
                        .map_or(0, |entry| entry.roster_version);
                    if tx.execute(
                        "DELETE FROM paired_devices WHERE public_key_hex = ?1",
                        [&old_hex],
                    )? != 0
                    {
                        super::paired_devices::bump_revision(tx)?;
                    }
                    delete_roster_row_tx(
                        tx,
                        Some(&mut RetirementJournal::new(&mut journal)),
                        &old_hex,
                        version,
                    )
                    .map_err(sql)?;
                    forget_ledgers_tx(tx, &old_hex).map_err(sql)?;
                    renamed = self.renew_instance_tx(tx, instance::Renewal::Unpaired)?;
                    Some(old)
                }
                _ => None,
            };
            let granted = write_approved_computer_tx(
                tx,
                &mut journal,
                self.data_dir(),
                ApprovedComputerGrant {
                    own,
                    device: row.device,
                    name: found.name,
                    machine_id,
                    pins,
                    person_said_yes: row.person_said_yes,
                    one_app_without_hold: row.one_app_without_hold,
                    may_introduce: row.may_introduce,
                    introducer: at.introducer,
                    introducer_pairing_id: pairing_id(self.incarnation(), at.generation),
                    introduction_id: at.id,
                    kind: IntroducerKind::Computer,
                },
                || super::paired_devices::paired_device_name_conn(tx, at.introducer),
            )?;
            if !granted {
                set_state_tx(tx, &mut row, State::Refused(Refused::Changed), now)?;
                return Ok(Commit {
                    replaced,
                    ..only(row.state)
                });
            }
            set_state_tx(tx, &mut row, State::Paired, now)?;
            received_device_paired_tx(tx, row.device)?;
            Ok(Commit {
                state: State::Paired,
                granted: Some(row.device),
                replaced,
            })
        })?;
        if renamed {
            self.name_only_this_instance();
        }
        if let Some(device) = commit.granted {
            self.first_apps.paired(device, None);
            self.management_signals.diagnostics_changed();
            self.management_signals.join_ack_outbox_changed();
            self.management_signals.notify_device_configuration();
            if let Err(error) =
                pairing_roster_repair(&mut journal, self.data_dir(), &device.to_hex(), now)
            {
                tracing::warn!(target: "store", %error,
                    "a computer was paired through an introduction, but the roster retirement journal could not be repaired");
            }
        }
        self.management_signals.introductions_changed();
        Ok(commit)
    }

    /// Whether this computer was itself paired by code with `peer` after
    /// `since_ms`.
    pub fn paired_by_code_since(&self, peer: PublicKey, since_ms: u64) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM cpair_windows WHERE target_pubkey_hex = ?1
                     AND state = 'granted' AND ended_at_ms > ?2)",
                rusqlite::params![peer.to_hex(), sql_integer(since_ms)?],
                |row| row.get(0),
            )
        })
    }

    /// Who introduced each computer that is paired here through somebody.
    pub fn introduced_computers(&self) -> Result<BTreeMap<[u8; 32], IntroducedBy>, StoreError> {
        self.store.with_conn(introduced_computers_conn)
    }

    /// An addition approved here or by a phone, still waiting for the new
    /// computer's first authenticated hello. An approval from another computer
    /// is on the other side of the exchange: Continue was pressed here.
    pub fn computer_approval_waiting_there(&self, peer: PublicKey) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM introduced_computers i JOIN roster r USING (peer_pubkey_hex)
               WHERE i.peer_pubkey_hex = ?1 AND i.pairing_generation = r.ceremony_counter
                 AND i.machine_proven = 0 AND (
                     i.introducer_kind = 'phone' OR (i.introducer_kind = 'approval'
                     AND i.introducer_key IS (SELECT public_key_hex FROM fed_identity WHERE id = 0)))
                 AND r.gone_from_account = 0)",
            [peer.to_hex()], |row| row.get(0),
        ))
    }

    /// The computers that are paired here now, each with the generation of its
    /// pairing, for `computer_links`.
    pub fn introduction_links(&self) -> Result<Vec<(PublicKey, u64)>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            Ok(working_computers(&tx, None)?
                .into_iter()
                .map(|(key, working)| (key, working.generation))
                .collect())
        })
    }

    /// The computers that can be introduced, with the names they have here.
    pub fn introduction_computers(&self) -> Result<Vec<(PublicKey, String)>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            working_computers(&tx, None)?
                .into_iter()
                .map(|(key, _)| Ok((key, computer_name(&tx, key)?)))
                .collect()
        })
    }

    /// End a pairing whose computer turned out to be another one than the one
    /// that was introduced.
    pub fn end_introduced_pairing(&self, peer: PublicKey) -> Result<(), StoreError> {
        unpair_device_unmarked(self, peer).map(|_| ())
    }

    /// Whether an introduced or approved computer hasn't yet named its machine id.
    pub fn introduced_machine_unproven(&self, peer: PublicKey) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM introduced_computers
                     WHERE peer_pubkey_hex = ?1 AND machine_proven = 0)",
                [peer.to_hex()],
                |row| row.get(0),
            )
        })
    }

    /// Check the machine id in the authenticated hello of an introduced
    /// computer.
    pub fn introduced_machine_check(
        &self,
        peer: PublicKey,
        announced: Option<&str>,
        now: u64,
    ) -> Result<IntroducedMachine, StoreError> {
        let machine = with_maybe_write_transaction(self, |tx| {
            let hex = peer.to_hex();
            let row = tx
                .query_row(
                    "SELECT r.peer_machine_id, i.introduction_id, i.introducer_key, i.introducer_kind
                     FROM introduced_computers i JOIN roster r USING (peer_pubkey_hex)
                     WHERE i.peer_pubkey_hex = ?1 AND i.machine_proven = 0",
                    [&hex],
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            IntroducerKind::parse(&row.get::<_, String>(3)?)?,
                        ))
                    },
                )
                .optional()?;
            let Some((bound, introduction, introducer, kind)) = row else {
                return Ok((IntroducedMachine::Proven, false));
            };
            if announced.is_none() {
                return Ok((IntroducedMachine::Missing, false));
            }
            if bound.as_deref() == announced {
                tx.execute(
                    "UPDATE introduced_computers SET machine_proven = 1 WHERE peer_pubkey_hex = ?1",
                    [&hex],
                )?;
                return Ok((IntroducedMachine::Proven, true));
            }
            if kind == IntroducerKind::Computer {
                tx.execute(
                    "UPDATE introductions_received SET state = 'refused', reason = 'changed'
                     WHERE device_key = ?1 AND introducer_key = ?2 AND introduction_id = ?3",
                    [&hex, &introducer, &introduction],
                )?;
            } else {
                tx.execute(
                    "UPDATE computer_approvals SET state = 'refused', reason = 'changed', ended_ms = ?3
                     WHERE device_key = ?1 AND approval_id = ?2 AND state = 'granted'",
                    rusqlite::params![hex, introduction, sql_integer(now)?],
                )?;
            }
            audit_tx(
                tx,
                peer,
                "machine_id_mismatch",
                serde_json::json!({"introduction_id": introduction,
                    "introduced_by": trust_row_fingerprint(&introducer),
                    "machine_id": bound, "announced": announced}),
                now,
            )?;
            Ok((IntroducedMachine::Another, true))
        })?;
        if machine == IntroducedMachine::Another {
            self.management_signals.introductions_changed();
        }
        Ok(machine)
    }
}

fn questions_conn(
    conn: &rusqlite::Connection,
    introducer: PublicKey,
    now: u64,
) -> rusqlite::Result<usize> {
    conn.query_row(
        "SELECT COUNT(*) FROM introduction_questions WHERE introducer_key = ?1 AND asked_ms > ?2",
        rusqlite::params![
            introducer.to_hex(),
            sql_integer(now.saturating_sub(QUESTION_WINDOW_MS))?
        ],
        |row| sql_unsigned(row, 0),
    )
}

/// Only the introducer whose word made each pairing. It says nothing about how
/// that one was paired: two computers can name each other after an unpairing.
pub(super) fn introduced_computers_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<BTreeMap<[u8; 32], IntroducedBy>> {
    let rows = conn
        .prepare_cached(
            "SELECT i.peer_pubkey_hex, i.introducer_key, i.introducer_name, i.introducer_kind,
                    i.machine_proven = 0 AND (
                        i.introducer_kind = 'phone' OR (i.introducer_kind = 'approval'
                        AND i.introducer_key IS (SELECT public_key_hex FROM fed_identity WHERE id = 0)))
             FROM introduced_computers i JOIN roster r USING (peer_pubkey_hex)
             WHERE i.pairing_generation = r.ceremony_counter",
        )?
        .query_map([], |row| {
            Ok((
                key_column(row, 0)?,
                key_column(row, 1)?,
                row.get::<_, Option<String>>(2)?,
                IntroducerKind::parse(&row.get::<_, String>(3)?)?,
                row.get::<_, bool>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut introduced = BTreeMap::new();
    for (peer, introducer, stored, kind, waiting_there) in rows {
        let fingerprint = introducer.fingerprint();
        let paired = match kind {
            IntroducerKind::Computer | IntroducerKind::Phone => {
                super::remote_pair::verified_generation(conn, introducer, kind.as_str())?
            }
            IntroducerKind::Approval => None,
        };
        let name = match paired {
            Some(_) => super::paired_devices::paired_device_name_conn(conn, introducer)?,
            None => stored,
        };
        introduced.insert(
            *peer.as_bytes(),
            IntroducedBy {
                kind,
                waiting_there,
                name: name
                    .and_then(|name| crate::devices_read::paired_display_name(&name, &fingerprint)),
                fingerprint,
            },
        );
    }
    Ok(introduced)
}

/// The names of the computers that `introducer` introduced here and that are
/// still paired, for a command that runs beside the service.
pub fn introduced_cli_names(path: &Path, introducer: PublicKey) -> Result<Vec<String>, StoreError> {
    let conn = open_daemon_migrated_store_read_only(path)?;
    if !table_has_column(&conn, "introduced_computers", "introducer_key")? {
        return Ok(Vec::new());
    }
    let read = || -> rusqlite::Result<Vec<String>> {
        let fingerprint = introducer.fingerprint();
        let mut names = Vec::new();
        for (peer, introduced_by) in introduced_computers_conn(&conn)? {
            if introduced_by.fingerprint != fingerprint {
                continue;
            }
            let Ok(peer) = PublicKey::try_from_bytes(peer) else {
                continue;
            };
            if super::remote_pair::verified_generation(&conn, peer, "computer")?.is_some() {
                names.push(computer_name(&conn, peer)?);
            }
        }
        Ok(names)
    };
    read().map_err(|error| StoreError::Backend(format!("read introduced computers: {error}")))
}

/// List saved inbound introductions that still need a person here, without
/// opening, retrying or counting a question against its prompt limit.
pub fn introduction_cli_questions(
    path: &Path,
    now: u64,
) -> Result<Vec<IntroductionQuestion>, StoreError> {
    let mut conn = open_daemon_migrated_store_read_only(path)?;
    if !table_has_column(&conn, "introductions_received", "reason")? {
        return Ok(Vec::new());
    }
    let mut read = || -> rusqlite::Result<Vec<IntroductionQuestion>> {
        let tx = conn.transaction()?;
        let rows = tx
            .prepare_cached(concat!(
                "SELECT ",
                received_columns!(),
                " FROM introductions_received
                  WHERE state = 'waiting' AND reason IN ('person', 'surface')
                    AND opened_ms > ?1 ORDER BY opened_ms, rowid"
            ))?
            .query_map(
                [sql_integer(now.saturating_sub(LIFETIME_MS))?],
                received_row,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut questions = Vec::new();
        for row in rows {
            let introducer = row.at.introducer;
            if working_computer(&tx, introducer)?.map(|computer| computer.generation)
                != Some(row.at.generation)
                || working_computer(&tx, row.device)?.is_some()
            {
                continue;
            }
            if let Some(device) = account_computer(&tx, row.device)? {
                if row.pins.as_ref() != Some(&device.pins) {
                    continue;
                }
                questions.push(IntroductionQuestion {
                    device: row.device,
                    device_name: device.name,
                    introducer,
                    introducer_name: computer_name(&tx, introducer)?,
                });
            }
        }
        Ok(questions)
    };
    read().map_err(|error| StoreError::Backend(format!("read introduction questions: {error}")))
}

#[cfg(any(test, feature = "fault-hooks"))]
#[path = "introduce_fixture.rs"]
pub mod fixture;
#[cfg(test)]
#[path = "introduce_tests.rs"]
mod tests;
