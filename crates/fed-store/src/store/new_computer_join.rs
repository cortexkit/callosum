//! Durable request metadata and the rate limit of the receiving computer.

use super::{computer_approvals, *};
use fed_core::rdv::AccountSigningKeyPin;
use serde::{Deserialize, Serialize};

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewComputerJoin {
    pub account: String,
    pub pin: AccountSigningKeyPin,
    pub name: String,
    pub machine_key_id: String,
    pub machine_public_key: String,
    pub connect_only: bool,
}

pub struct NewComputerJoinSaved {
    pub request: String,
    pub material: NewComputerJoin,
    pub rows: Vec<ComputerApprovalRow>,
    pub phone: Option<PublicKey>,
    pub accepted: bool,
    pub ended: bool,
    pub effective_ms: u64,
    pub waits: bool,
}

pub enum NewComputerGuess {
    Counted(i64),
    Limited(u64),
}

fn retry_after(conn: &rusqlite::Connection, now: u64) -> rusqlite::Result<u64> {
    let mut latest = conn.prepare_cached(
        "SELECT used_ms FROM new_computer_guesses ORDER BY used_ms DESC LIMIT 1 OFFSET ?1",
    )?;
    let retry = |row: u64, window: u64| row.saturating_add(window).saturating_sub(now);
    let hour = latest.query_row([9], |r| sql_unsigned(r, 0)).optional()?;
    let day = latest.query_row([29], |r| sql_unsigned(r, 0)).optional()?;
    Ok(hour
        .map_or(0, |row| retry(row, HOUR_MS))
        .max(day.map_or(0, |row| retry(row, DAY_MS)))
        .div_ceil(1000))
}

impl FedStore {
    pub fn new_computer_retry_after(&self, now: u64) -> Result<u64, StoreError> {
        self.store.with_conn(|conn| retry_after(conn, now))
    }

    /// Reserve a guess in a committed transaction before inspecting its bytes.
    pub fn new_computer_count_guess(&self, now: u64) -> Result<NewComputerGuess, StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let retry = retry_after(tx, now)?;
            if retry > 0 {
                return Ok((NewComputerGuess::Limited(retry), false));
            }
            if let Some(cutoff) = now.checked_sub(DAY_MS) {
                tx.execute(
                    "DELETE FROM new_computer_guesses WHERE used_ms <= ?1",
                    [sql_integer(cutoff)?],
                )?;
            }
            tx.execute(
                "INSERT INTO new_computer_guesses (used_ms) VALUES (?1)",
                [sql_integer(now)?],
            )?;
            Ok((NewComputerGuess::Counted(tx.last_insert_rowid()), true))
        })
    }

    pub fn new_computer_clear_guess(&self, row: i64) -> Result<(), StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let changed = tx.execute("DELETE FROM new_computer_guesses WHERE rowid = ?1", [row])?;
            Ok(((), changed != 0))
        })
    }

    /// Save the approval rows and the enrollment binding in one commit.
    pub fn new_computer_save_approval(
        &self,
        own: PublicKey,
        approval: &ComputerApproval,
        material: &NewComputerJoin,
        own_enrollment_id: &str,
        now: u64,
    ) -> Result<SaveApproval, StoreError> {
        let Some(request) = approval.request.as_deref() else {
            return Ok(SaveApproval::Invalid);
        };
        if approval.source != ApprovalSource::ExchangeNew {
            return Ok(SaveApproval::Invalid);
        }
        let material = serde_json::to_string(material).expect("public enrollment fields serialize");
        let (result, changed) = with_maybe_write_transaction(self, |tx| {
            let previous: Option<String> = tx.query_row(
                "SELECT approval_id FROM computer_approvals WHERE request = ?1 AND source = 'exchange_new' LIMIT 1",
                [request], |row| row.get(0),
            ).optional()?;
            if previous.is_some() {
                return Ok(((SaveApproval::Changed, false), false));
            }
            let (result, changed) =
                computer_approvals::save_rows_tx(tx, approval, own, now, &|| None)?;
            if matches!(result, SaveApproval::Stored(_)) {
                let written = tx.execute(
                    "UPDATE computer_approvals SET new_join_material = ?2, own_enrollment_id = ?4
                     WHERE approval_id = ?1 AND source = 'exchange_new' AND request = ?3 AND new_join_material IS NULL",
                    rusqlite::params![hex::encode(approval.id), material, request, own_enrollment_id],
                )?;
                if written != approval.devices.len() {
                    return Err(rusqlite::Error::InvalidQuery);
                }
            }
            Ok(((result, changed), changed))
        })?;
        if changed {
            self.management_signals.introductions_changed();
        }
        Ok(result)
    }

    /// With no request, return the newest approval that has not been withdrawn.
    /// Refusals of individual devices do not change the account approval.
    pub fn new_computer_saved(
        &self,
        request: Option<&str>,
        now: u64,
    ) -> Result<Option<NewComputerJoinSaved>, StoreError> {
        self.store.with_conn(|conn| {
            let mut query = conn.prepare_cached(
                "SELECT * FROM computer_approvals WHERE approval_id = (
                     SELECT approval_id FROM computer_approvals
                     WHERE source = 'exchange_new' AND new_join_material IS NOT NULL
                     AND ((?1 IS NOT NULL AND request = ?1) OR
                          (?1 IS NULL AND new_join_ended = 0 AND (expires_ms > ?2 OR state = 'granted')))
                     ORDER BY received_ms DESC, rowid DESC LIMIT 1
                 ) ORDER BY (device_key = approver_key) DESC, rowid",
            )?;
            let mut rows = query.query(rusqlite::params![request, sql_integer(now)?])?;
            let Some(first) = rows.next()? else {
                return Ok(None);
            };
            let material = serde_json::from_str(&first.get::<_, String>("new_join_material")?)
                .map_err(|error| rusqlite::Error::FromSqlConversionFailure(
                    0, rusqlite::types::Type::Text, Box::new(error),
                ))?;
            let display = computer_approvals::display_row(first)?;
            let mut saved = NewComputerJoinSaved {
                request: first.get("request")?,
                material,
                accepted: first.get::<_, Option<i64>>("accepted_ms")?.is_some(),
                ended: first.get::<_, bool>("new_join_ended")? || match display.state {
                    ApprovalState::Granted => false,
                    ApprovalState::Refused(ApprovalReason::Cancelled | ApprovalReason::Declined | ApprovalReason::Expired) => true,
                    _ => display.expires_ms <= now,
                },
                effective_ms: display.effective_ms,
                waits: first.get::<_, i64>("delay_ms")? > 0 && display.effective_ms > now,
                phone: (first.get::<_, String>("device_class")? == "phone").then_some(display.device),
                rows: vec![display],
            };
            while let Some(row) = rows.next()? {
                let display = computer_approvals::display_row(row)?;
                if row.get::<_, String>("device_class")? == "phone" {
                    saved.phone = Some(display.device);
                }
                saved.rows.push(display);
            }
            Ok(Some(saved))
        })
    }
}
