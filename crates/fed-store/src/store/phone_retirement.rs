use super::pairing_cli::{
    open_daemon_migrated_store, retire_roster_entry_tx, retirement_committed, RetirementJournal,
};
use super::phone_management::{
    approval_capability_conn, current_device_conn, current_phone_conn, ApprovalCapability,
    CurrentPhoneStatus,
};
use super::trust::{append_locked_roster_retirement_journal, lock_roster_retirement_journal_file};
use super::{
    consent_key, instance, FedStore, RosterJournalEntry, RosterRetirementOutcome, StoreError,
};
use crate::approval_public_key::{ApprovalKey, KeyKind};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::{identity::PublicKey, remote_pair_batch::Fingerprint, strict_json::MAX_SAFE_INT};
use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde::Serialize;
use std::fs::File;

const APPROVAL_MAX_AGE_MS: i128 = 120_000;

pub struct PhoneUnpairApproval {
    pub issued_at_ms: i64,
    pub signature_b64url: String,
}

#[derive(Debug)]
pub enum PhoneRetirementError {
    PairingChanged,
    NotAvailable,
    ApprovalRequired,
    ApprovalInvalid,
    /// The transaction did not commit and the journal append did not start.
    BeforeRetirement(StoreError),
    /// The transaction rolled back and a durable Repair cancels the journal line.
    TakenBack,
    /// The transaction or its journal line could not be settled.
    Unknown,
}

/// The bytes a phone signs to approve removing a specific pairing of another device.
pub fn phone_unpair_approval_statement(
    computer: PublicKey,
    phone: PublicKey,
    phone_pairing_id: &str,
    target: PublicKey,
    target_pairing_id: &str,
    issued_at_ms: i64,
) -> Option<Vec<u8>> {
    if issued_at_ms.unsigned_abs() > MAX_SAFE_INT {
        return None;
    }
    // Fields are in RFC 8785 order. The only number is a safe integer, whose
    // decimal serialization is also its canonical JSON representation.
    #[derive(Serialize)]
    struct Statement<'a> {
        computer: String,
        issued_at_ms: i64,
        phone: String,
        phone_pairing_id: &'a str,
        target: String,
        target_pairing_id: &'a str,
        v: &'static str,
    }
    serde_json::to_vec(&Statement {
        computer: computer.fingerprint(),
        issued_at_ms,
        phone: phone.fingerprint(),
        phone_pairing_id,
        target: target.fingerprint(),
        target_pairing_id,
        v: "ck-phone-unpair/v1",
    })
    .ok()
}

fn read_error(error: rusqlite::Error) -> PhoneRetirementError {
    PhoneRetirementError::BeforeRetirement(StoreError::Backend(format!(
        "check phone retirement: {error}"
    )))
}

fn check_caller(
    tx: &Connection,
    incarnation: &str,
    caller: PublicKey,
    expected_counter: u64,
) -> Result<(), PhoneRetirementError> {
    use PhoneRetirementError::*;
    match current_phone_conn(tx, incarnation, caller, expected_counter).map_err(read_error)? {
        CurrentPhoneStatus::Current => Ok(()),
        CurrentPhoneStatus::PairingChanged => Err(PairingChanged),
        CurrentPhoneStatus::NotCurrent => Err(NotAvailable),
    }
}

fn target_key(tx: &Connection, target: Fingerprint) -> Result<PublicKey, PhoneRetirementError> {
    use PhoneRetirementError::*;
    let fingerprint = hex::encode(target.0);
    let mut statement = tx
        .prepare("SELECT peer_pubkey_hex FROM roster")
        .map_err(read_error)?;
    let mut rows = statement.query([]).map_err(read_error)?;
    let mut found = None;
    while let Some(row) = rows.next().map_err(read_error)? {
        let hex: String = row.get(0).map_err(read_error)?;
        let key = PublicKey::from_hex(&hex).map_err(|_| NotAvailable)?;
        if key.fingerprint() == fingerprint && found.replace(key).is_some() {
            // A fingerprint collision must never choose one device to remove.
            return Err(NotAvailable);
        }
    }
    found.ok_or(PairingChanged)
}

struct Unpair<'a> {
    computer: PublicKey,
    caller: PublicKey,
    expected_counter: u64,
    target: Fingerprint,
    pairing_id: &'a str,
    proof: Option<&'a PhoneUnpairApproval>,
}

impl Unpair<'_> {
    fn authorize(
        &self,
        tx: &Connection,
        incarnation: &str,
        now: u64,
        caller_allowed: impl FnOnce() -> bool,
    ) -> Result<PublicKey, PhoneRetirementError> {
        use PhoneRetirementError::*;
        check_caller(tx, incarnation, self.caller, self.expected_counter)?;
        if !caller_allowed() {
            return Err(NotAvailable);
        }

        let target = target_key(tx, self.target)?;
        let target = current_device_conn(tx, incarnation, target)
            .map_err(read_error)?
            .filter(|device| device.pairing_id == self.pairing_id)
            .ok_or(PairingChanged)?;
        if target.key == self.caller {
            return Err(NotAvailable);
        }
        let approval_required = match approval_capability_conn(tx, incarnation, &target) {
            ApprovalCapability::CanApprove => true,
            ApprovalCapability::CannotApprove => false,
            ApprovalCapability::Unavailable => return Err(NotAvailable),
        };

        let phone_pairing = consent_key::pairing_id(incarnation, self.expected_counter);
        let registered =
            consent_key::strong_phone_key_conn(tx, &self.caller.to_hex(), &phone_pairing)
                .map_err(read_error)?;
        let Some(proof) = self.proof else {
            return if !approval_required {
                Ok(target.key)
            } else if registered.is_some() {
                Err(ApprovalRequired)
            } else {
                Err(ApprovalInvalid)
            };
        };
        let key = registered.ok_or(ApprovalInvalid)?;
        let age = i128::from(now) - i128::from(proof.issued_at_ms);
        if !(0..=APPROVAL_MAX_AGE_MS).contains(&age) {
            return Err(ApprovalInvalid);
        }
        let statement = phone_unpair_approval_statement(
            self.computer,
            self.caller,
            &phone_pairing,
            target.key,
            &target.pairing_id,
            proof.issued_at_ms,
        )
        .ok_or(ApprovalInvalid)?;
        let signature = URL_SAFE_NO_PAD
            .decode(&proof.signature_b64url)
            .map_err(|_| ApprovalInvalid)?;
        if !ApprovalKey::parse(&key)
            .is_some_and(|key| key.kind() == KeyKind::P256 && key.verifies(&statement, &signature))
        {
            return Err(ApprovalInvalid);
        }
        Ok(target.key)
    }
}

fn authorize_leave(
    tx: &Connection,
    incarnation: &str,
    caller: PublicKey,
    expected_counter: u64,
    pairing_id: &str,
) -> Result<PublicKey, PhoneRetirementError> {
    check_caller(tx, incarnation, caller, expected_counter)?;
    if consent_key::pairing_id(incarnation, expected_counter) != pairing_id {
        return Err(PhoneRetirementError::PairingChanged);
    }
    Ok(caller)
}

impl FedStore {
    /// Retire the other device selected by fingerprint and pairing ID. The local
    /// computer key and admitted phone's key and counter come from authenticated state.
    /// Check for a pending removal of the caller before revealing anything about the target.
    /// The callback must not wait for a lock or re-enter the store.
    pub fn guarded_phone_unpair(
        &self,
        computer: PublicKey,
        (caller, expected_counter): (PublicKey, u64),
        target: Fingerprint,
        pairing_id: &str,
        approval: Option<&PhoneUnpairApproval>,
        caller_allowed: impl FnOnce() -> bool,
    ) -> Result<PublicKey, PhoneRetirementError> {
        let unpair = Unpair {
            computer,
            caller,
            expected_counter,
            target,
            pairing_id,
            proof: approval,
        };
        self.retire_phone_pairing(
            super::now_unix_ms,
            |tx, now| unpair.authorize(tx, self.incarnation(), now, caller_allowed),
            || (),
        )
        .map(|(target, ())| target)
    }

    /// Retire only the admitted phone's own pairing. `before_commit` installs
    /// the departing session's teardown hold with both locks still held. It
    /// must not block or re-enter the store. A successful commit hands the hold
    /// back to the caller; on failure the store drops it.
    pub fn guarded_phone_leave<H>(
        &self,
        caller: PublicKey,
        expected_counter: u64,
        pairing_id: &str,
        caller_allowed: impl FnOnce() -> bool,
        before_commit: impl FnOnce() -> H,
    ) -> Result<H, PhoneRetirementError> {
        self.retire_phone_pairing(
            super::now_unix_ms,
            |tx, _| {
                let target =
                    authorize_leave(tx, self.incarnation(), caller, expected_counter, pairing_id)?;
                // A stale departure must report the changed pairing first. A pending
                // account removal of the current phone still prevents a local leave.
                caller_allowed()
                    .then_some(target)
                    .ok_or(PhoneRetirementError::NotAvailable)
            },
            before_commit,
        )
        .map(|(_, hold)| hold)
    }

    fn retire_phone_pairing<H>(
        &self,
        clock: impl FnOnce() -> u64,
        authorize: impl FnOnce(&Connection, u64) -> Result<PublicKey, PhoneRetirementError>,
        before_commit: impl FnOnce() -> H,
    ) -> Result<(PublicKey, H), PhoneRetirementError> {
        use PhoneRetirementError::*;
        let _call = self.store.enter_call();
        let store_dir = self.data_dir();
        // The daemon creates the journal at startup. Do not recreate a missing
        // journal as a side effect of a request that may be refused.
        let mut journal =
            lock_roster_retirement_journal_file(store_dir).map_err(BeforeRetirement)?;
        let mut conn = open_daemon_migrated_store(&self.database_path).map_err(BeforeRetirement)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(read_error)?;
        let target = authorize(&tx, clock())?;

        let target_hex = target.to_hex();
        let mut append = RetirementJournal::new(&mut journal);
        let attempt = match retire_roster_entry_tx(
            &tx,
            &mut append,
            store_dir,
            &target_hex,
            None,
            false,
            true,
        ) {
            Ok((RosterRetirementOutcome::Retired, renamed)) => {
                let hold = before_commit();
                match commit(self, tx) {
                    Ok(()) => Ok((hold, renamed)),
                    Err(error) => Err((error, Some((hold, renamed)))),
                }
            }
            Ok(_) => return Err(NotAvailable),
            Err(error) => {
                drop(tx);
                Err((error, None))
            }
        };
        let (hold, renamed) = match attempt {
            Ok(committed) => committed,
            Err((error, staged)) => {
                let Some(line) = append.into_started() else {
                    return Err(BeforeRetirement(error));
                };
                settle_failed_retirement(&conn, &mut journal, &target_hex, &line, error, staged)?
            }
        };
        if renamed {
            instance::name_only_current(&mut conn, store_dir);
            self.refresh_damage_notice();
        }
        Ok((target, hold))
    }
}

fn commit(store: &FedStore, tx: Transaction<'_>) -> Result<(), StoreError> {
    #[cfg(test)]
    faults::before_commit()?;
    super::pairing_cli::commit_retirement(tx, Some(store), true)?;
    #[cfg(test)]
    faults::after_commit()?;
    Ok(())
}

fn settle_failed_retirement<H>(
    conn: &Connection,
    journal: &mut File,
    target_hex: &str,
    line: &serde_json::Value,
    error: StoreError,
    staged: Option<(H, bool)>,
) -> Result<(H, bool), PhoneRetirementError> {
    use PhoneRetirementError::*;

    let unknown = |reason: &dyn std::fmt::Display| {
        tracing::warn!(target: "store", %error, %reason, "could not settle a phone retirement");
        Unknown
    };
    // SQLite normally rolls back on drop after a failed commit. Never read a
    // marker that might still belong to that same uncommitted transaction.
    if !conn.is_autocommit() {
        return Err(unknown(&"SQLite retirement transaction still open"));
    }
    #[cfg(test)]
    faults::before_recovery_read().map_err(|error| unknown(&error))?;
    match retirement_committed(conn, target_hex, line).map_err(|error| unknown(&error))? {
        true => staged.ok_or_else(|| unknown(&"retirement marker present before commit")),
        false => {
            // The same lock covers the original append, the database check and
            // this Repair. The append also fixes any torn tail left by the error.
            append_locked_roster_retirement_journal(
                journal,
                &RosterJournalEntry::Repair {
                    peer_pubkey_hex: target_hex.to_owned(),
                    at_ms: super::now_unix_ms(),
                },
            )
            .map_err(|error| unknown(&error))?;
            Err(TakenBack)
        }
    }
}

#[cfg(test)]
#[path = "phone_retirement_faults.rs"]
pub(super) mod faults;

#[cfg(test)]
#[path = "phone_retirement_tests.rs"]
mod tests;
