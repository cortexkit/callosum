//! Durable state of a desktop's removal of another device. The store holds only
//! public protocol material and digests; the vault owns the data needed to sign or send.

use super::{core::with_write_transaction, enrollment::read_field, *};
use fed_core::rdv::approval_wire::{RemovalChallenge, RemovalView};
use serde::{Deserialize, Serialize};

#[path = "removal_other_devices.rs"]
mod devices;
pub use devices::{RemovalOtherDevice, RemovalOtherDeviceList};
#[path = "removal_other_steps.rs"]
mod steps;
use steps::{apply, leave};

#[cfg(test)]
#[path = "removal_other_tests.rs"]
mod tests;

pub const FINISHED_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalOtherSignIn {
    pub account_id: String,
    pub token_id: String,
    pub token_version: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalOtherKind {
    Computer,
    Phone,
}

impl RemovalOtherKind {
    pub fn from_platform(platform: &str) -> Option<Self> {
        match platform {
            "" => None,
            "ios" | "android" => Some(Self::Phone),
            _ => Some(Self::Computer),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalOtherKeys {
    pub x25519_pubkey_hex: String,
    pub ed25519_pubkey_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalOtherTarget {
    pub keys: RemovalOtherKeys,
    pub enrollment_id: String,
    pub kind: RemovalOtherKind,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemovalOtherClaim {
    pub id: String,
    /// Random per claim, even when the caller uses the same operation id again.
    pub attempt_id: String,
    pub app: String,
    pub method: String,
    pub actor: RemovalOtherKeys,
    pub target: RemovalOtherTarget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalOtherScope {
    Account,
    Entry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalOtherRoster {
    Rendezvous,
    Machine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalOtherEntryKind {
    Computer,
    Phone,
    Connection,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalOtherEntry {
    pub roster: RemovalOtherRoster,
    pub device_id: String,
    pub kind: RemovalOtherEntryKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalOtherSet {
    pub scope: RemovalOtherScope,
    pub entries: Vec<RemovalOtherEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalOtherTime {
    pub service_time_ms: u64,
    pub correction_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalOtherRequest {
    BrowserRecovery,
    CompletionChallenge,
    RemovalChallenge,
    FinalPost,
    TimeCheck,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalOtherSchedule {
    pub next_at_ms: u64,
    pub step: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RemovalOtherBrowser {
    Waiting { comparison_phrase: String },
    CodeSaved,
    CompletionMayHaveBeenSent,
    ProofSaved,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemovalOtherReview {
    pub challenge: RemovalChallenge,
    pub value: String,
    pub expires_at_ms: u64,
    pub set: RemovalOtherSet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemovalOtherOutcome {
    NotDecided,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalOtherSendTime {
    pub first_local_ms: u64,
    pub last_local_ms: u64,
    /// `None` until a service response's `Date` header dates the mark in the run that set it.
    pub first_service_ms: Option<u64>,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemovalOtherSend {
    pub body_sha256: [u8; 32],
    pub time: RemovalOtherSendTime,
    pub attempt: u64,
    pub open: bool,
    /// The fact known before an open attempt, or after a closed one.
    pub outcome: RemovalOtherOutcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalOtherRefusal {
    RestartRequired,
    TargetChanged,
    AccountChanged,
    RateLimited,
    ServiceRefused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemovalOtherDecision {
    Retiring,
    Removed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RemovalOtherFinished {
    Cancelled,
    Expired,
    Refused {
        reason: RemovalOtherRefusal,
        retry_at_ms: Option<u64>,
    },
    Decided {
        decision: RemovalOtherDecision,
        removal_id: String,
        approval_generation: String,
        set: RemovalOtherSet,
    },
    Unconfirmed {
        set: RemovalOtherSet,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RemovalOtherStep {
    Browser {
        phase: RemovalOtherBrowser,
        expires_at_ms: u64,
        set: RemovalOtherSet,
    },
    Review {
        proof_expires_at_ms: u64,
        current: Option<Box<RemovalOtherReview>>,
    },
    Confirming {
        proof_expires_at_ms: u64,
        review: Box<RemovalOtherReview>,
    },
    Removing {
        proof_expires_at_ms: u64,
        review: Box<RemovalOtherReview>,
        send: RemovalOtherSend,
    },
    Finished(RemovalOtherFinished),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemovalOtherOperation {
    pub claim: RemovalOtherClaim,
    pub sign_in: RemovalOtherSignIn,
    pub revision: u64,
    pub step: RemovalOtherStep,
    pub time: RemovalOtherTime,
    pub schedules: BTreeMap<RemovalOtherRequest, RemovalOtherSchedule>,
    pub approval_generation: Option<String>,
    pub last_approver_warning: bool,
    pub account_left: bool,
    pub finished_at_ms: Option<u64>,
}

pub struct RemovalOtherStartReply {
    pub comparison_phrase: String,
    pub expires_at_ms: u64,
    pub set: RemovalOtherSet,
    pub last_approver_warning: bool,
}

#[derive(Debug)]
pub enum RemovalOtherWriteResult {
    Applied(Box<RemovalOtherOperation>),
    Stale,
    IdAlreadyStored,
    TargetInProgress(String),
    ListUnavailable,
    TargetMissing,
    TargetChanged,
    ReviewChanged,
    InvalidTransition,
}

pub enum RemovalOtherChange {
    Record,
    SaveCallback {
        expires_at_ms: u64,
    },
    ShortenCompletion {
        expires_at_ms: u64,
    },
    MarkCompletion,
    CompletionNotSent,
    SaveProof {
        expires_at_ms: u64,
    },
    RememberChallenge {
        approval_generation: String,
        last_approver_warning: bool,
    },
    InstallChallenge {
        review: Box<RemovalOtherReview>,
        last_approver_warning: bool,
    },
    Reserve {
        challenge_id: String,
        review: String,
    },
    OpenFirstAttempt {
        body_sha256: [u8; 32],
        time: RemovalOtherSendTime,
    },
    OpenLaterAttempt {
        sign_in: RemovalOtherSignIn,
        time: RemovalOtherSendTime,
    },
    RecordSendTime(RemovalOtherSendTime),
    CloseAttempt(RemovalOtherOutcome),
    CloseAttemptWithTime {
        outcome: RemovalOtherOutcome,
        time: RemovalOtherSendTime,
    },
    RemovalChanged,
    AccountOrActorLeft,
    Cancel,
    Expire,
    /// An authenticated answer can finish an open attempt even after its deadline.
    ExpiredAnswer,
    /// The caller has verified the Date and the answer to an identical resend.
    VerifiedResendExpired(RemovalOtherSendTime),
    Refuse {
        reason: RemovalOtherRefusal,
        retry_at_ms: Option<u64>,
    },
    Unconfirmed,
    Decide(RemovalOtherDecision),
    PromoteRemoved(Box<RemovalView>),
}

pub struct RemovalOtherWrite {
    pub change: RemovalOtherChange,
    pub time: Option<RemovalOtherTime>,
    pub schedule: Option<(RemovalOtherRequest, RemovalOtherSchedule)>,
}

impl From<RemovalOtherChange> for RemovalOtherWrite {
    fn from(change: RemovalOtherChange) -> Self {
        Self {
            change,
            time: None,
            schedule: None,
        }
    }
}

impl FedStore {
    /// Unscoped lookup for start's id-conflict check. Never expose a row from
    /// this lookup without checking the account and app.
    pub fn removal_other_get(&self, id: &str) -> Result<Option<RemovalOtherOperation>, StoreError> {
        self.store.with_conn(|conn| get(conn, id))
    }

    pub fn removal_other_for_owner(
        &self,
        id: &str,
        account_id: &str,
        app: &str,
    ) -> Result<Option<RemovalOtherOperation>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT operation_json FROM device_removal_other_operations
                 WHERE id = ?1 AND account_id = ?2 AND app = ?3",
                rusqlite::params![id, account_id, app],
                decode,
            )
            .optional()
        })
    }

    pub fn removal_other_unfinished_target(
        &self,
        account_id: &str,
        target_key: &str,
    ) -> Result<Option<String>, StoreError> {
        self.store
            .with_conn(|conn| unfinished_target(conn, account_id, target_key))
    }

    pub fn removal_other_operations(&self) -> Result<Vec<RemovalOtherOperation>, StoreError> {
        self.store.with_conn(|conn| {
            let mut query = conn.prepare_cached(
                "SELECT operation_json FROM device_removal_other_operations ORDER BY id",
            )?;
            let rows = query.query_map([], decode)?;
            rows.collect()
        })
    }

    /// Card reads can confirm cleanup only for an already-decided retirement.
    pub fn removal_other_observe_view(&self, view: &RemovalView) -> Result<(), StoreError> {
        if view.state != "removed" || view.validate().is_err() {
            return Ok(());
        }
        with_write_transaction(self, |tx| {
            let mut query = tx.prepare_cached(
                "SELECT operation_json FROM device_removal_other_operations
                 WHERE account_id = ?1 AND target_key = ?2 AND finished_at_ms IS NOT NULL",
            )?;
            let rows = query
                .query_map((&view.account, &view.target_device_id), decode)?
                .collect::<Result<Vec<_>, _>>()?;
            for mut operation in rows {
                if steps::promote(&mut operation, view).is_ok() {
                    update(tx, &mut operation)?;
                }
            }
            Ok(())
        })
    }

    /// Record a departure discovered on restart before the runtime resumes any
    /// work. The runtime holds the lock for the current credential through commit.
    pub fn removal_other_reconcile_identity(
        &self,
        sign_in: &RemovalOtherSignIn,
        actor: &RemovalOtherKeys,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            note_leaving(tx, now_ms, |operation| {
                operation.sign_in != *sign_in || operation.claim.actor != *actor
            })
        })
    }

    /// Accept only a validated start reply, under the host's credential lock.
    /// After rechecking the target in SQLite, acquire the live snapshot guard
    /// described by [`Self::removal_other_write_with_snapshot`].
    pub fn removal_other_accept<G>(
        &self,
        claim: RemovalOtherClaim,
        sign_in: RemovalOtherSignIn,
        reply: RemovalOtherStartReply,
        time: RemovalOtherTime,
        binding: &str,
        lock_current: impl FnOnce() -> Option<G>,
    ) -> Result<RemovalOtherWriteResult, StoreError> {
        self.removal_other_accept_checked(claim, sign_in, binding, lock_current, |_| {
            Some((reply, time))
        })
    }

    /// Build the display set from the same usable list that was used to check
    /// the target. Returning no reply lets a late answer be refused before commit.
    pub fn removal_other_accept_checked<G>(
        &self,
        claim: RemovalOtherClaim,
        sign_in: RemovalOtherSignIn,
        binding: &str,
        lock_current: impl FnOnce() -> Option<G>,
        checked_reply: impl FnOnce(
            &RemovalOtherDeviceList,
        ) -> Option<(RemovalOtherStartReply, RemovalOtherTime)>,
    ) -> Result<RemovalOtherWriteResult, StoreError> {
        let mut held = None;
        let result = with_write_transaction(self, |tx| {
            if get(tx, &claim.id)?.is_some() {
                return Ok(RemovalOtherWriteResult::IdAlreadyStored);
            }
            let pending = unfinished_target(
                tx,
                &sign_in.account_id,
                &claim.target.keys.x25519_pubkey_hex,
            )?;
            if let Some(id) = pending {
                return Ok(RemovalOtherWriteResult::TargetInProgress(id));
            }
            let Some(list) = usable_list(tx, Some(binding), &sign_in.account_id)? else {
                return Ok(RemovalOtherWriteResult::ListUnavailable);
            };
            let target = list.check(&claim.target);
            held = lock_current();
            if held.is_none() {
                return Ok(RemovalOtherWriteResult::ListUnavailable);
            }
            if let Err(failure) = target {
                return Ok(failure);
            }
            let Some((reply, time)) = checked_reply(&list) else {
                return Ok(RemovalOtherWriteResult::InvalidTransition);
            };
            let mut operation = new_operation(
                claim,
                sign_in,
                time,
                RemovalOtherStep::Browser {
                    phase: RemovalOtherBrowser::Waiting {
                        comparison_phrase: reply.comparison_phrase,
                    },
                    expires_at_ms: reply.expires_at_ms,
                    set: reply.set,
                },
            );
            operation.last_approver_warning = reply.last_approver_warning;
            insert(tx, &operation)?;
            Ok(RemovalOtherWriteResult::Applied(Box::new(operation)))
        });
        drop(held);
        result
    }

    /// Persist the cancellation of a visible starting claim; a reservation without
    /// a target claim never reaches this method. The claim is released after commit.
    pub fn removal_other_cancel_start(
        &self,
        claim: RemovalOtherClaim,
        sign_in: RemovalOtherSignIn,
        time: RemovalOtherTime,
        now_ms: u64,
    ) -> Result<RemovalOtherWriteResult, StoreError> {
        with_write_transaction(self, |tx| {
            if get(tx, &claim.id)?.is_some() {
                return Ok(RemovalOtherWriteResult::IdAlreadyStored);
            }
            let mut operation = new_operation(
                claim,
                sign_in,
                time,
                RemovalOtherStep::Finished(RemovalOtherFinished::Cancelled),
            );
            operation.finished_at_ms = Some(now_ms);
            insert(tx, &operation)?;
            Ok(RemovalOtherWriteResult::Applied(Box::new(operation)))
        })
    }

    /// Compare attempt and revision and apply a transition that doesn't require
    /// a target check. A later attempt still requires the host's credential lock.
    pub fn removal_other_write(
        &self,
        observed: &RemovalOtherOperation,
        now_ms: u64,
        write: impl FnOnce(&RemovalOtherOperation) -> RemovalOtherWrite,
    ) -> Result<RemovalOtherWriteResult, StoreError> {
        self.removal_other_write_inner(
            observed,
            None::<(&str, fn() -> Option<()>)>,
            now_ms,
            |operation, _| write(operation),
        )
    }

    /// Create a challenge, reserve a review, or open the first attempt under
    /// the host's credential lock after checking the sign-in and actor.
    /// `write` sees a list only after the live snapshot has been checked and
    /// locked. `None` means unavailable, not that the target is missing. In
    /// that case the callback may record facts independent of the list, but
    /// may not advance a target-dependent step or refuse a changed target.
    /// The callback must not access the store, credentials, vault, signer or
    /// network, or wait for other work.
    ///
    /// `lock_current` must check the original live connection's generation and
    /// binding under its snapshot lock and return the guard only if both still
    /// match. The store holds it through SQLite commit. Take locks in order:
    /// operation, credential, SQLite, snapshot. Snapshot writers must release
    /// that lock before taking the credential lock or entering SQLite.
    pub fn removal_other_write_with_snapshot<G>(
        &self,
        observed: &RemovalOtherOperation,
        binding: &str,
        now_ms: u64,
        lock_current: impl FnOnce() -> Option<G>,
        write: impl FnOnce(&RemovalOtherOperation, Option<&RemovalOtherDeviceList>) -> RemovalOtherWrite,
    ) -> Result<RemovalOtherWriteResult, StoreError> {
        self.removal_other_write_inner(observed, Some((binding, lock_current)), now_ms, write)
    }

    fn removal_other_write_inner<G>(
        &self,
        observed: &RemovalOtherOperation,
        snapshot: Option<(&str, impl FnOnce() -> Option<G>)>,
        now_ms: u64,
        write: impl FnOnce(&RemovalOtherOperation, Option<&RemovalOtherDeviceList>) -> RemovalOtherWrite,
    ) -> Result<RemovalOtherWriteResult, StoreError> {
        let mut held = None;
        let result = with_write_transaction(self, |tx| {
            let Some(mut current) = get(tx, &observed.claim.id)? else {
                return Ok(RemovalOtherWriteResult::Stale);
            };
            if current.claim.attempt_id != observed.claim.attempt_id
                || current.revision != observed.revision
            {
                return Ok(RemovalOtherWriteResult::Stale);
            }
            let (binding, lock_current) = match snapshot {
                Some((binding, lock)) => (Some(binding), Some(lock)),
                None => (None, None),
            };
            let mut list = usable_list(tx, binding, &current.sign_in.account_id)?;
            if list.is_some() {
                held = lock_current.and_then(|lock| lock());
                if held.is_none() {
                    list = None;
                }
            }
            let write = write(&current, list.as_ref());
            if binding.is_some()
                && list.is_none()
                && matches!(
                    write.change,
                    RemovalOtherChange::Refuse {
                        reason: RemovalOtherRefusal::TargetChanged,
                        ..
                    }
                )
            {
                return Ok(RemovalOtherWriteResult::ListUnavailable);
            }
            let needs_target = matches!(
                write.change,
                RemovalOtherChange::InstallChallenge { .. }
                    | RemovalOtherChange::Reserve { .. }
                    | RemovalOtherChange::OpenFirstAttempt { .. }
            );
            if let Err(failure) = apply(&mut current, write, now_ms) {
                return Ok(failure);
            }
            if needs_target {
                let Some(list) = &list else {
                    return Ok(RemovalOtherWriteResult::ListUnavailable);
                };
                if let Err(failure) = list.check(&current.claim.target) {
                    return Ok(failure);
                }
            }
            update(tx, &mut current)?;
            Ok(RemovalOtherWriteResult::Applied(Box::new(current)))
        });
        drop(held);
        result
    }

    pub fn removal_other_purge(&self, now_ms: u64) -> Result<usize, StoreError> {
        let Some(cutoff) = now_ms.checked_sub(FINISHED_RETENTION_MS) else {
            return Ok(0);
        };
        with_write_transaction(self, |tx| {
            tx.execute(
                "DELETE FROM device_removal_other_operations WHERE finished_at_ms <= ?1",
                [sql_integer(cutoff)?],
            )
        })
    }
}

fn usable_list(
    conn: &rusqlite::Connection,
    binding: Option<&str>,
    account: &str,
) -> rusqlite::Result<Option<RemovalOtherDeviceList>> {
    let Some(binding) = binding else {
        return Ok(None);
    };
    if read_field(conn, "account_id")?
        .as_ref()
        .and_then(serde_json::Value::as_str)
        != Some(account)
    {
        return Ok(None);
    }
    let list = devices::read(conn)?;
    Ok(list.usable_for(binding).then_some(list))
}

fn unfinished_target(
    conn: &rusqlite::Connection,
    account_id: &str,
    target_key: &str,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT id FROM device_removal_other_operations
         WHERE account_id = ?1 AND target_key = ?2 AND finished_at_ms IS NULL",
        rusqlite::params![account_id, target_key],
        |row| row.get(0),
    )
    .optional()
}

fn new_operation(
    claim: RemovalOtherClaim,
    sign_in: RemovalOtherSignIn,
    time: RemovalOtherTime,
    step: RemovalOtherStep,
) -> RemovalOtherOperation {
    RemovalOtherOperation {
        claim,
        sign_in,
        revision: 0,
        step,
        time,
        schedules: BTreeMap::new(),
        approval_generation: None,
        last_approver_warning: false,
        account_left: false,
        finished_at_ms: None,
    }
}

fn get(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<Option<RemovalOtherOperation>> {
    conn.query_row(
        "SELECT operation_json FROM device_removal_other_operations WHERE id = ?1",
        [id],
        decode,
    )
    .optional()
}

fn decode(row: &rusqlite::Row<'_>) -> rusqlite::Result<RemovalOtherOperation> {
    serde_json::from_str(&row.get::<_, String>(0)?).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
    })
}

fn encode(operation: &RemovalOtherOperation) -> rusqlite::Result<String> {
    serde_json::to_string(operation)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

fn sql_integer(value: u64) -> rusqlite::Result<i64> {
    i64::try_from(value).map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

fn insert(conn: &rusqlite::Connection, operation: &RemovalOtherOperation) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO device_removal_other_operations
             (id, attempt_id, account_id, app, target_key, revision, finished_at_ms, operation_json)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)",
        rusqlite::params![
            operation.claim.id,
            operation.claim.attempt_id,
            operation.sign_in.account_id,
            operation.claim.app,
            operation.claim.target.keys.x25519_pubkey_hex,
            operation.finished_at_ms.map(sql_integer).transpose()?,
            encode(operation)?
        ],
    )?;
    Ok(())
}

pub(super) fn note_sign_in(
    conn: &rusqlite::Connection,
    account: Option<&str>,
    identity: Option<&RemovalOtherSignIn>,
    now_ms: u64,
) -> rusqlite::Result<()> {
    note_leaving(conn, now_ms, |operation| {
        identity.is_some_and(|identity| identity != &operation.sign_in)
            || account.is_some_and(|account| account != operation.sign_in.account_id)
    })
}

pub(super) fn note_sign_out(
    conn: &rusqlite::Connection,
    account: &str,
    now_ms: u64,
) -> rusqlite::Result<()> {
    note_leaving(conn, now_ms, |operation| {
        operation.sign_in.account_id == account
    })
}

fn note_leaving(
    conn: &rusqlite::Connection,
    now_ms: u64,
    matches: impl Fn(&RemovalOtherOperation) -> bool,
) -> rusqlite::Result<()> {
    let rows = {
        let mut query = conn.prepare_cached("SELECT operation_json FROM device_removal_other_operations WHERE finished_at_ms IS NULL")?;
        let rows = query.query_map([], decode)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for mut operation in rows.into_iter().filter(matches) {
        if operation.account_left {
            continue;
        }
        leave(&mut operation, now_ms);
        update(conn, &mut operation)?;
    }
    Ok(())
}

fn update(
    conn: &rusqlite::Connection,
    operation: &mut RemovalOtherOperation,
) -> rusqlite::Result<()> {
    let previous = operation.revision;
    operation.revision = previous
        .checked_add(1)
        .ok_or(rusqlite::Error::InvalidQuery)?;
    let count = conn.execute(
        "UPDATE device_removal_other_operations SET revision = ?1, finished_at_ms = ?2, operation_json = ?3
         WHERE id = ?4 AND attempt_id = ?5 AND revision = ?6",
        rusqlite::params![sql_integer(operation.revision)?, operation.finished_at_ms.map(sql_integer).transpose()?, encode(operation)?,
            operation.claim.id, operation.claim.attempt_id, sql_integer(previous)?],
    )?;
    if count != 1 {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    Ok(())
}
