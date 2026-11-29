//! Origin-side deferred admission and submission replay protection.

use super::*;
use rusqlite::{params, Connection};
use std::collections::HashMap;

pub const DEFERRED_RECEIPT_RETENTION_MS: u64 = 8 * 24 * 60 * 60 * 1_000;
pub const DEFERRED_YOUNG_TERMINAL_MS: u64 = 24 * 60 * 60 * 1_000;
pub const DEFERRED_RECEIPTS_PER_NAMESPACE: u64 = 1_024;
pub const DEFERRED_RECEIPTS_PER_STACK: u64 = 16_384;
const FUTURE_ID_MARGIN_MS: u64 = 5 * 60 * 1_000;
const IMPORT_ID_MARGIN_MS: u64 = 10 * 60 * 1_000;

// Keep the terminal classification shared by retirement and admission accounting.
const ACTIVE_STATES: &str = "'queued', 'dispatching', 'sent', 'outcome_pending'";

/// Source identity and context are derived by the caller from daemon-stamped
/// admission facts, never from tool arguments. Context is retained for attempts
/// and delivery; namespace is the stable claim identity used for dedup/access.
#[derive(Debug, Clone)]
pub struct DeferredAdmission {
    pub request_id: String,
    pub client_request_id: uuid::Uuid,
    pub namespace: String,
    pub admission_context: serde_json::Value,
    pub target_fingerprint: String,
    pub machine_name: String,
    pub pairing_id: String,
    pub surface: String,
    pub module: String,
    pub name: String,
    pub mutating: bool,
    pub request_body: Vec<u8>,
    pub deadline_ms: u64,
    pub digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredReceipt {
    pub request_id: String,
    /// A surviving receipt whose request row was pruned reports `pruned`.
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeferredSubmitRefusal {
    InvalidRequestId,
    RequestIdConflict,
    RequestIdExpired,
    ReceiptsFull,
    CapacityFull,
}

impl DeferredSubmitRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequestId => "invalid_params",
            Self::RequestIdConflict => "request_id_conflict",
            Self::RequestIdExpired => "request_id_expired",
            Self::ReceiptsFull => "receipts_full",
            Self::CapacityFull => "capacity_full",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeferredReceiptLookup {
    Miss,
    Hit(DeferredReceipt),
    Refused(DeferredSubmitRefusal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeferredAdmitOutcome {
    Admitted(DeferredReceipt),
    Existing(DeferredReceipt),
    Refused(DeferredSubmitRefusal),
}

#[derive(Debug, Clone)]
pub struct DeferredStatus {
    pub request_id: String,
    pub client_request_id: String,
    pub state: String,
    pub stop_requested: bool,
    pub outcome_kind: Option<String>,
    pub outcome_code: Option<String>,
    pub result_body: Option<Vec<u8>>,
    pub result_size: Option<u64>,
    pub result_binary: bool,
}

/// Immutable terminal data used to reconstruct identical delivery bytes after
/// retries and restarts. Display names are captured at admission,
/// rather than read from the live roster.
#[derive(Debug)]
pub(crate) struct DeferredDelivery {
    pub status: DeferredStatus,
    pub admission_context: String,
    pub machine_fingerprint: String,
    pub machine_name: String,
    pub module: String,
    pub name: String,
    pub created_ms: u64,
}

pub(crate) const DEFERRED_DELIVERY_TTL_MS: u64 = 86_400_000;

#[derive(Clone, Debug)]
pub(crate) struct DeferredQueued {
    pub request_id: String,
    pub admission_context: String,
    pub target_fingerprint: String,
    pub pairing_id: String,
    pub surface: String,
    pub module: String,
    pub name: String,
    pub mutating: bool,
    pub body: Vec<u8>,
    pub deadline_ms: u64,
}

/// The attempt id and effect id together fence every event after the row
/// enters `dispatching`, the state where transmission may already have happened.
/// `current_effect_id` is a JSON object with `incarnation` and decimal-string
/// `seq`, preserving every u64 sequence without JSON number rounding.
#[derive(Clone, Debug)]
pub(crate) struct DeferredAttempt {
    pub request_id: String,
    pub attempt_id: String,
    pub effect: EffectRef,
}

/// Provenance is retained independently of the eventual request state. In
/// particular a locally lost transport is never a received not-sent proof.
#[derive(Clone, Debug)]
pub(crate) enum DeferredObservation {
    Received {
        kind: fed_core::frame::CallFrameKind,
        body: Vec<u8>,
        omitted: bool,
        binary: bool,
    },
    TransportLost,
    PurePostDispatchError,
}

pub(crate) fn deferred_effect_id(effect: &EffectRef) -> String {
    serde_json::json!({"incarnation": effect.incarnation, "seq": effect.seq.to_string()})
        .to_string()
}

pub(crate) struct DeferredActivationFacts {
    pub operation: Option<(bool, bool)>,
    pub live: bool,
    pub max_body: u64,
    pub peer_incarnation: String,
    pub peer_ledger_epoch: String,
    pub content_version: Option<String>,
}

/// A transaction-local view of one attempt. Mutation decisions must use the
/// durable send-log winner, even when a newer wire observation disagrees.
pub(crate) struct DeferredReductionInput {
    pub attempt: DeferredAttempt,
    pub mutating: bool,
    pub stop_reason: Option<String>,
    pub deadline_ms: u64,
    pub charged_attempts: u32,
    pub capacity_refusals: u32,
    pub observation_kind: Option<String>,
    pub observation_code: Option<String>,
    pub body: Option<Vec<u8>>,
    pub size: Option<u64>,
    pub binary: bool,
    pub winner: Option<SendLogRow>,
    pub retired: bool,
    pub recovering: bool,
    pub now: u64,
}

pub(crate) enum DeferredDecision {
    Keep,
    Pending,
    Retry {
        charged_attempts: u32,
        capacity_refusals: u32,
        delay_ms: u64,
        code: Option<String>,
    },
    Terminal {
        state: &'static str,
        kind: &'static str,
        code: Option<String>,
        body: Option<Vec<u8>>,
        size: Option<u64>,
        binary: bool,
    },
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeferredFault {
    Activation,
    Settlement,
    Terminalization,
    Retirement,
}

#[cfg(test)]
thread_local! {
    static DEFERRED_FAULT: std::cell::Cell<Option<DeferredFault>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn deferred_fault(point: DeferredFault) -> Result<(), StoreError> {
    DEFERRED_FAULT.with(|hook| {
        if hook.get() == Some(point) {
            hook.set(None);
            Err(StoreError::Backend(format!(
                "deferred crash after {point:?}"
            )))
        } else {
            Ok(())
        }
    })
}

fn outbox_conn(tx: &Connection, id: &str, now: u64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO deferred_outbox (request_id, created_ms, not_before_ms)
         VALUES (?1, ?2, ?2)",
        params![id, sql_seq(now, "outbox time")?],
    )?;
    tx.execute("UPDATE deferred_calls SET outbox_pending = 0 WHERE request_id IN (
        SELECT request_id FROM deferred_outbox ORDER BY created_ms DESC, rowid DESC LIMIT -1 OFFSET 4096)", [])?;
    tx.execute("DELETE FROM deferred_outbox WHERE request_id IN (
        SELECT request_id FROM deferred_outbox ORDER BY created_ms DESC, rowid DESC LIMIT -1 OFFSET 4096)", [])?;
    Ok(())
}

fn queued_terminal_conn(
    tx: &Connection,
    id: &str,
    state: &str,
    code: &str,
    now: u64,
) -> rusqlite::Result<()> {
    let changed = tx.execute(
        "UPDATE deferred_calls SET state = ?2, outcome_kind = 'never_ran',
         outcome_code = ?3, terminal_ms = ?4, request_body = NULL, result_size = 0,
         outbox_pending = 1, capacity_refusals = 0
         WHERE request_id = ?1 AND state = 'queued'",
        params![id, state, code, sql_seq(now, "terminal time")?,],
    )?;
    if changed != 0 {
        outbox_conn(tx, id, now)?;
    }
    Ok(())
}

fn delivery_ack_conn(tx: &Connection, id: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM deferred_outbox WHERE request_id = ?1", [id])?;
    tx.execute(
        "UPDATE deferred_calls SET outbox_pending = 0 WHERE request_id = ?1",
        [id],
    )?;
    Ok(())
}

/// Usage includes young and outbox-pinned terminals: they consume room even
/// though eviction cannot reclaim it. Eviction leaves submission receipts in
/// place so a repeated client request can still discover the pruned result.
fn prune_terminals_conn(tx: &Connection, now: u64) -> rusqlite::Result<()> {
    if now < DEFERRED_YOUNG_TERMINAL_MS {
        return Ok(());
    }
    loop {
        let candidate: Option<String> = tx
            .query_row(
                "SELECT c.request_id FROM deferred_calls c
             JOIN deferred_terminal_usage p ON p.target_fingerprint = c.target_fingerprint
             CROSS JOIN deferred_terminal_stack s
             WHERE c.terminal_ms IS NOT NULL AND c.terminal_ms <= ?1
             AND c.state NOT IN ('queued', 'dispatching', 'sent', 'outcome_pending')
             AND c.outbox_pending = 0
             AND (c.terminal_ms <= ?2 OR p.row_count > 256 OR s.row_count > 4096
                  OR s.body_bytes > 67108864)
             ORDER BY c.terminal_ms, c.request_id LIMIT 1",
                params![
                    sql_seq(
                        now.saturating_sub(DEFERRED_YOUNG_TERMINAL_MS),
                        "young cutoff"
                    )?,
                    now.checked_sub(7 * DEFERRED_YOUNG_TERMINAL_MS)
                        .map(|cutoff| sql_seq(cutoff, "age cutoff"))
                        .transpose()?
                ],
                |r| r.get(0),
            )
            .optional()?;
        let Some(id) = candidate else { break };
        tx.execute("DELETE FROM deferred_calls WHERE request_id = ?1", [id])?;
    }
    Ok(())
}

impl FedStore {
    pub(crate) fn deferred_delivery_next(
        &self,
        now: u64,
    ) -> Result<Option<DeferredDelivery>, StoreError> {
        core::with_write_transaction(self, |tx| {
            let row = tx
                .query_row(
                    "SELECT c.request_id, c.admission_context, c.target_fingerprint,
                  COALESCE(c.machine_name, c.target_fingerprint), c.module, c.name, o.created_ms
                 FROM deferred_outbox o JOIN deferred_calls c USING (request_id)
                 WHERE o.not_before_ms <= ?1 OR (?1 >= ?3 AND o.created_ms <= ?2)
                 ORDER BY o.created_ms, o.rowid LIMIT 1",
                    params![
                        sql_seq(now, "delivery time")?,
                        sql_seq(
                            now.saturating_sub(DEFERRED_DELIVERY_TTL_MS),
                            "delivery cutoff"
                        )?,
                        sql_integer(DEFERRED_DELIVERY_TTL_MS)?
                    ],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            sql_unsigned::<u64>(r, 6)?,
                        ))
                    },
                )
                .optional()?;
            let Some((
                id,
                admission_context,
                machine_fingerprint,
                machine_name,
                module,
                name,
                created_ms,
            )) = row
            else {
                return Ok(None);
            };
            Ok(Some(DeferredDelivery {
                status: status_conn(tx, &id, None)?.ok_or(rusqlite::Error::InvalidQuery)?,
                admission_context,
                machine_fingerprint,
                machine_name,
                module,
                name,
                created_ms,
            }))
        })
    }

    /// Acknowledgement and permanent rejection retire only delivery state. The
    /// terminal result remains available to callers of call_status.
    pub(crate) fn deferred_delivery_ack(&self, id: &str) -> Result<(), StoreError> {
        core::with_write_transaction(self, |tx| delivery_ack_conn(tx, id))
    }

    pub(crate) fn deferred_delivery_retry(&self, id: &str, now: u64) -> Result<(), StoreError> {
        core::with_write_transaction(self, |tx| {
            let row = tx
                .query_row(
                    "SELECT created_ms, attempts FROM deferred_outbox WHERE request_id = ?1",
                    [id],
                    |r| Ok((sql_unsigned::<u64>(r, 0)?, r.get::<_, u32>(1)?)),
                )
                .optional()?;
            let Some((created, attempts)) = row else {
                return Ok(());
            };
            if now >= created.saturating_add(DEFERRED_DELIVERY_TTL_MS) {
                return delivery_ack_conn(tx, id);
            }
            let delay = (30_000_u64 << attempts.min(5)).min(600_000);
            tx.execute(
                "UPDATE deferred_outbox SET attempts = attempts + 1,
                not_before_ms = ?2 WHERE request_id = ?1",
                params![
                    id,
                    sql_seq(now.saturating_add(delay), "delivery retry time")?
                ],
            )?;
            Ok(())
        })
    }

    /// Retirement is already committed before this independent cleanup runs.
    /// A failure here never rolls back revocation; a later scan repeats it.
    pub(crate) fn deferred_reduce(
        &self,
        recovering: bool,
        now: u64,
        decide: fn(&DeferredReductionInput) -> DeferredDecision,
    ) -> Result<Vec<EffectRef>, StoreError> {
        let (terminalized, finished) = core::with_write_transaction(self, |tx| {
            let mut pairings = HashMap::new();
            for (peer, entry) in super::roster::roster_entries_conn(tx)? {
                if !matches!(
                    entry.provenance,
                    crate::roster::Provenance::OrgGrant(crate::roster::OrgMembership::Tombstoned)
                ) && !rdv_is_tombstoned_conn(tx, &peer.to_hex())?
                {
                    let counter: u64 = tx.query_row(
                        "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
                        [peer.to_hex()],
                        |r| sql_unsigned(r, 0),
                    )?;
                    pairings.insert(
                        peer.fingerprint(),
                        format!("{}:{counter}", self.incarnation()),
                    );
                }
            }
            let rows = {
                let mut stmt = tx.prepare("SELECT request_id, target_fingerprint, pairing_id, state
                    FROM deferred_calls WHERE state IN ('queued', 'dispatching', 'sent', 'outcome_pending')")?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut terminalized = false;
            let mut finished = Vec::new();
            for (id, fingerprint, pairing, state) in rows {
                let retired = pairings.get(&fingerprint) != Some(&pairing);
                if retired {
                    #[cfg(test)]
                    deferred_fault(DeferredFault::Retirement)
                        .map_err(|e| rusqlite::Error::InvalidParameterName(e.to_string()))?;
                    tx.execute(
                        "UPDATE deferred_calls SET stop_requested = 1,
                        stop_reason = COALESCE(stop_reason, 'target_gone') WHERE request_id = ?1",
                        [&id],
                    )?;
                    // Only unsettled links change. A recorded or not-sent winner
                    // remains authoritative even when retirement raced its reply.
                    tx.execute(
                        "UPDATE send_log SET state = 'ambiguous', settled_ms = ?2
                        WHERE deferred_request_id = ?1 AND state IN ('intent', 'sent')",
                        params![id, sql_seq(now, "retirement time")?],
                    )?;
                    if state == "queued" {
                        let reason: String = tx.query_row(
                            "SELECT stop_reason FROM deferred_calls WHERE request_id = ?1",
                            [&id],
                            |r| r.get(0),
                        )?;
                        queued_terminal_conn(tx, &id, &reason, &reason, now)?;
                        terminalized = true;
                        continue;
                    }
                }
                if state == "queued" {
                    continue;
                }
                let mut input = tx.query_row("SELECT current_attempt_id, current_effect_id, mutability = 'mutating',
                    stop_reason, deadline_ms, charged_attempts, capacity_refusals, outcome_kind, outcome_code,
                    result_body, result_size, result_binary FROM deferred_calls WHERE request_id = ?1", [&id], |r| {
                    let encoded: String = r.get(1)?;
                    let effect: serde_json::Value = serde_json::from_str(&encoded)
                        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e)))?;
                    let incarnation = effect["incarnation"].as_str().ok_or(rusqlite::Error::InvalidQuery)?;
                    let seq = effect["seq"].as_str().and_then(|s| s.parse::<u64>().ok()).ok_or(rusqlite::Error::InvalidQuery)?;
                    Ok(DeferredReductionInput {
                        attempt: DeferredAttempt { request_id: id.clone(), attempt_id: r.get(0)?,
                            effect: EffectRef { incarnation: incarnation.to_owned(), seq } },
                        mutating: r.get(2)?, stop_reason: r.get(3)?,
                        deadline_ms: sql_unsigned(r, 4)?, charged_attempts: r.get(5)?, capacity_refusals: r.get(6)?,
                        observation_kind: r.get(7)?, observation_code: r.get(8)?, body: r.get(9)?, size: sql_optional_unsigned(r, 10)?,
                        binary: r.get(11)?, winner: None, retired, recovering, now,
                    })
                })?;
                if input.mutating {
                    input.winner = super::send_log::send_log_get_conn(tx, &input.attempt.effect)?;
                }
                let effect = deferred_effect_id(&input.attempt.effect);
                match decide(&input) {
                    DeferredDecision::Keep => continue,
                    DeferredDecision::Pending => {
                        // Waiting for the durable winner is not a non-capacity
                        // outcome and must not erase the previous refusal streak.
                        tx.execute("UPDATE deferred_calls SET state = 'outcome_pending'
                            WHERE request_id = ?1 AND current_attempt_id = ?2 AND current_effect_id = ?3
                            AND state IN ('dispatching', 'sent')", params![id, input.attempt.attempt_id, effect])?;
                        continue;
                    }
                    DeferredDecision::Retry {
                        charged_attempts,
                        capacity_refusals,
                        delay_ms,
                        code,
                    } => {
                        tx.execute("UPDATE deferred_calls SET state = 'queued', charged_attempts = ?4,
                            capacity_refusals = ?5, not_before_ms = ?6, last_transient_reason = ?7,
                            current_attempt_id = NULL, current_effect_id = NULL, outcome_kind = NULL,
                             outcome_code = NULL, result_body = NULL, result_size = NULL, result_binary = 0
                            WHERE request_id = ?1 AND current_attempt_id = ?2 AND current_effect_id = ?3
                            AND state IN ('dispatching', 'sent', 'outcome_pending')",
                            params![id, input.attempt.attempt_id, effect, charged_attempts, capacity_refusals,
                                sql_seq(now.saturating_add(delay_ms), "retry time")?, code])?;
                    }
                    DeferredDecision::Terminal {
                        state,
                        kind,
                        code,
                        body,
                        size,
                        binary,
                    } => {
                        let body = body.filter(|b| b.len() <= 1_048_576);
                        tx.execute("UPDATE deferred_calls SET state = ?4, outcome_kind = ?5, outcome_code = ?6,
                            result_body = ?7, result_size = ?8, terminal_ms = ?9,
                            request_body = NULL, outbox_pending = 1, capacity_refusals = 0, result_binary = ?10
                            WHERE request_id = ?1 AND current_attempt_id = ?2 AND current_effect_id = ?3
                            AND state IN ('dispatching', 'sent', 'outcome_pending')",
                            params![id, input.attempt.attempt_id, effect, state, kind, code, body, size.map(sql_integer).transpose()?,
                                sql_seq(now, "terminal time")?, binary])?;
                        outbox_conn(tx, &id, now)?;
                        prune_terminals_conn(tx, now)?;
                        // Result bytes are not reserved at admission. If all
                        // older space is pinned, keep the outcome without bytes.
                        tx.execute(
                            "UPDATE deferred_calls SET result_body = NULL WHERE request_id = ?1
                            AND (SELECT body_bytes FROM deferred_terminal_stack) > 67108864",
                            [&id],
                        )?;
                        terminalized = true;
                    }
                }
                // Requeue and terminalization both finish this identity. Clearing
                // its link in the same transaction permits later body compaction.
                tx.execute(
                    "UPDATE send_log SET deferred_request_id = NULL
                    WHERE incarnation = ?1 AND seq = ?2 AND deferred_request_id = ?3",
                    params![
                        input.attempt.effect.incarnation,
                        sql_seq(input.attempt.effect.seq, "effect seq")?,
                        id
                    ],
                )?;
                finished.push(input.attempt.effect);
            }
            prune_terminals_conn(tx, now)?;
            Ok((terminalized, finished))
        })?;
        #[cfg(test)]
        if terminalized {
            deferred_fault(DeferredFault::Terminalization)?;
        }
        let _ = terminalized;
        Ok(finished)
    }

    pub(crate) fn deferred_next_activation(&self, now: u64) -> Result<Option<u64>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT MIN(not_before_ms) FROM deferred_calls WHERE state = 'queued'
                AND stop_requested = 0 AND not_before_ms > ?1",
                [sql_seq(now, "activation time")?],
                |r| sql_optional_unsigned(r, 0),
            )
        })
    }

    pub(crate) fn deferred_queued(&self, now: u64) -> Result<Vec<DeferredQueued>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT request_id, admission_context, target_fingerprint,
                pairing_id, surface, module, name, mutability = 'mutating', request_body, deadline_ms
                FROM deferred_calls WHERE state = 'queued' AND stop_requested = 0
                AND not_before_ms <= ?1 ORDER BY admitted_ms, rowid")?;
            let rows = stmt.query_map([sql_seq(now, "activation time")?], |r| Ok(DeferredQueued {
                request_id: r.get(0)?, admission_context: r.get(1)?, target_fingerprint: r.get(2)?,
                pairing_id: r.get(3)?, surface: r.get(4)?, module: r.get(5)?, name: r.get(6)?,
                mutating: r.get(7)?, body: r.get(8)?, deadline_ms: sql_unsigned(r, 9)?,
            }))?;
            rows.collect()
        })
    }

    pub(crate) fn deferred_hold(
        &self,
        id: &str,
        reason: &str,
        until: u64,
    ) -> Result<(), StoreError> {
        core::with_write_transaction(self, |tx| {
            tx.execute(
                "UPDATE deferred_calls SET last_transient_reason = ?2, not_before_ms = ?3
                WHERE request_id = ?1 AND state = 'queued' AND stop_requested = 0",
                params![id, reason, sql_seq(until, "hold time")?],
            )?;
            Ok(())
        })
    }

    pub(crate) fn deferred_end_queued(
        &self,
        id: &str,
        state: &str,
        code: &str,
        now: u64,
    ) -> Result<(), StoreError> {
        core::with_write_transaction(self, |tx| {
            queued_terminal_conn(tx, id, state, code, now)?;
            Ok(())
        })
    }

    pub(crate) fn deferred_expiry_sweep(&self, now: u64) -> Result<(), StoreError> {
        core::with_write_transaction(self, |tx| {
            let rows = {
                let mut stmt = tx.prepare("SELECT request_id, stop_reason, last_transient_reason
                    FROM deferred_calls WHERE state = 'queued' AND (stop_requested = 1 OR deadline_ms <= ?1)")?;
                let rows =
                    stmt.query_map([sql_seq(now.saturating_add(60_000), "cutoff")?], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            for (id, stop, transient) in rows {
                let state = stop.as_deref().unwrap_or("expired");
                let code = stop
                    .as_deref()
                    .or(transient.as_deref())
                    .unwrap_or("expired");
                queued_terminal_conn(tx, &id, state, code, now)?;
            }
            prune_terminals_conn(tx, now)?;
            Ok(())
        })
    }

    /// Re-read eligibility and publish the attempt and mutation intent together.
    /// Sequence gaps are harmless; an effect can never be transmitted without
    /// the transaction which names it having committed first.
    pub(crate) fn deferred_activate(
        &self,
        row: &DeferredQueued,
        facts: &DeferredActivationFacts,
        effect: EffectRef,
        now: u64,
    ) -> Result<Option<DeferredAttempt>, StoreError> {
        let attempt = core::with_write_transaction(self, |tx| {
            let eligible: Option<(bool, u64, u64)> = tx
                .query_row(
                    "SELECT stop_requested, deadline_ms, not_before_ms FROM deferred_calls
                 WHERE request_id = ?1 AND state = 'queued'",
                    [&row.request_id],
                    |r| Ok((r.get(0)?, sql_unsigned(r, 1)?, sql_unsigned(r, 2)?)),
                )
                .optional()?;
            let Some((stop, deadline, not_before)) = eligible else {
                return Ok(None);
            };
            let mut pairing_id = None;
            let mut verified = false;
            for (peer, entry) in super::roster::roster_entries_conn(tx)? {
                if peer.fingerprint() == row.target_fingerprint
                    && !matches!(
                        entry.provenance,
                        crate::roster::Provenance::OrgGrant(
                            crate::roster::OrgMembership::Tombstoned
                        )
                    )
                    && !rdv_is_tombstoned_conn(tx, &peer.to_hex())?
                {
                    let counter: u64 = tx.query_row(
                        "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
                        [peer.to_hex()],
                        |r| sql_unsigned(r, 0),
                    )?;
                    pairing_id = Some(format!("{}:{}", self.incarnation(), counter));
                    verified = entry.effective_verified();
                    break;
                }
            }
            if stop || now < not_before {
                return Ok(None);
            }
            let terminal = if now >= deadline.saturating_sub(60_000) {
                Some(("expired", "expired"))
            } else if pairing_id.as_deref() != Some(row.pairing_id.as_str()) {
                Some(("target_gone", "target_gone"))
            } else if !verified {
                return Ok(None);
            } else if facts
                .operation
                .is_some_and(|(deferrable, mutating)| !deferrable || mutating != row.mutating)
            {
                Some(("refused_before_send", "fed_not_deferrable"))
            } else if row.body.len() as u64 > facts.max_body {
                Some(("refused_before_send", "fed_body_too_large"))
            } else {
                None
            };
            if let Some((state, code)) = terminal {
                queued_terminal_conn(tx, &row.request_id, state, code, now)?;
                return Ok(None);
            }
            if !facts.live || facts.operation.is_none() {
                tx.execute(
                    "UPDATE deferred_calls SET last_transient_reason = ?2 WHERE request_id = ?1",
                    params![
                        row.request_id,
                        if !facts.live {
                            "session_changed"
                        } else {
                            "operation_absent"
                        }
                    ],
                )?;
                return Ok(None);
            }
            let attempt = DeferredAttempt {
                request_id: row.request_id.clone(),
                attempt_id: uuid::Uuid::new_v4().to_string(),
                effect,
            };
            if row.mutating {
                tx.execute("INSERT INTO send_log (incarnation, seq, peer_fp, peer_incarnation,
                    peer_ledger_epoch, state, module, name, mutating, created_ms, deferred_request_id)
                    VALUES (?1, ?2, ?3, ?4, ?5, 'intent', ?6, ?7, 1, ?8, ?9)",
                    params![attempt.effect.incarnation, sql_seq(attempt.effect.seq, "effect seq")?,
                        row.target_fingerprint, facts.peer_incarnation, facts.peer_ledger_epoch,
                        row.module, row.name, sql_seq(now, "intent time")?, row.request_id])?;
            }
            tx.execute(
                "UPDATE deferred_calls SET state = 'dispatching', current_attempt_id = ?2,
                current_effect_id = ?3, content_version = ?4, outcome_kind = NULL, outcome_code = NULL,
                result_body = NULL, result_size = NULL, result_binary = 0 WHERE request_id = ?1",
                params![
                    row.request_id,
                    attempt.attempt_id,
                    deferred_effect_id(&attempt.effect),
                    facts.content_version
                ],
            )?;
            Ok(Some(attempt))
        })?;
        #[cfg(test)]
        if attempt.is_some() {
            deferred_fault(DeferredFault::Activation)?;
        }
        Ok(attempt)
    }

    pub(crate) fn deferred_mark_sent(&self, attempt: &DeferredAttempt) -> Result<(), StoreError> {
        core::with_write_transaction(self, |tx| {
            tx.execute(
                "UPDATE deferred_calls SET state = 'sent' WHERE request_id = ?1
                AND current_attempt_id = ?2 AND current_effect_id = ?3 AND state = 'dispatching'",
                params![
                    attempt.request_id,
                    attempt.attempt_id,
                    deferred_effect_id(&attempt.effect)
                ],
            )?;
            Ok(())
        })
    }

    pub(crate) fn deferred_stop_requested(
        &self,
        attempt: &DeferredAttempt,
    ) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            Ok(conn
                .query_row(
                    "SELECT stop_requested FROM deferred_calls WHERE request_id = ?1
                AND current_attempt_id = ?2 AND current_effect_id = ?3
                AND state IN ('dispatching', 'sent', 'outcome_pending')",
                    params![
                        attempt.request_id,
                        attempt.attempt_id,
                        deferred_effect_id(&attempt.effect)
                    ],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(false))
        })
    }

    pub(crate) fn deferred_settle_not_sent(
        &self,
        effect: &EffectRef,
        code: Option<&str>,
    ) -> Result<SettlementTransition, StoreError> {
        let changed = core::with_write_transaction(self, |tx| {
            let changed = tx.execute("UPDATE send_log SET state = 'not_sent', outcome_code = ?3,
                settled_ms = ?4 WHERE incarnation = ?1 AND seq = ?2 AND state IN ('intent', 'sent')",
                params![effect.incarnation, sql_seq(effect.seq, "effect seq")?, code, sql_seq(now_unix_ms(), "settled time")?])?;
            Ok(changed != 0)
        })?;
        if changed {
            #[cfg(test)]
            deferred_fault(DeferredFault::Settlement)?;
            return Ok(SettlementTransition::Applied);
        }
        Ok(match self.send_log_get(effect)? {
            Some(row) if row.state == "not_sent" => {
                SettlementTransition::AlreadyTerminal(Box::new(row))
            }
            _ => SettlementTransition::Conflict,
        })
    }

    /// Persist received bytes or a local loss before the outcome reducer decides
    /// the request state and how much of its retry budget was spent. Recording
    /// an observation itself changes neither.
    pub(crate) fn deferred_observe(
        &self,
        attempt: &DeferredAttempt,
        observation: &DeferredObservation,
    ) -> Result<(), StoreError> {
        core::with_write_transaction(self, |tx| {
            let (kind, body, code, binary) = match observation {
                DeferredObservation::Received {
                    kind,
                    body,
                    omitted,
                    binary,
                } => {
                    let code = serde_json::from_slice::<subc_protocol::ErrorBody>(body)
                        .ok()
                        .map(|error| error.code);
                    let kind = if *omitted {
                        "received_omitted"
                    } else {
                        match kind {
                            fed_core::frame::CallFrameKind::Response => "received_response",
                            fed_core::frame::CallFrameKind::Error => "received_error",
                            fed_core::frame::CallFrameKind::StreamEnd => "received_stream_end",
                            _ => "received_advisory",
                        }
                    };
                    (kind, Some(body.as_slice()), code, *binary)
                }
                DeferredObservation::TransportLost => ("transport_lost", None, None, false),
                DeferredObservation::PurePostDispatchError => {
                    ("pure_post_dispatch_error", None, None, false)
                }
            };
            tx.execute("UPDATE deferred_calls SET outcome_kind = ?4, outcome_code = ?5,
                result_body = ?6, result_size = ?7, result_binary = ?8 WHERE request_id = ?1 AND current_attempt_id = ?2
                AND current_effect_id = ?3 AND state IN ('dispatching', 'sent', 'outcome_pending')
                AND (outcome_kind IS NULL OR outcome_kind IN ('transport_lost', 'received_advisory', 'pure_post_dispatch_error'))",
                params![attempt.request_id, attempt.attempt_id, deferred_effect_id(&attempt.effect),
                    kind, code, body.filter(|body| body.len() <= 1_048_576), body.map(|body| sql_integer(body.len())).transpose()?, binary])?;
            Ok(())
        })
    }
}

fn status_conn(
    conn: &Connection,
    request_id: &str,
    namespace: Option<&str>,
) -> rusqlite::Result<Option<DeferredStatus>> {
    conn.query_row(
        "SELECT request_id, client_request_id, state, stop_requested, outcome_kind,
                outcome_code, result_body, result_size, result_binary
         FROM deferred_calls WHERE request_id = ?1 AND (?2 IS NULL OR namespace = ?2)",
        params![request_id, namespace],
        |row| {
            Ok(DeferredStatus {
                request_id: row.get(0)?,
                client_request_id: row.get(1)?,
                state: row.get(2)?,
                stop_requested: row.get(3)?,
                outcome_kind: row.get(4)?,
                outcome_code: row.get(5)?,
                result_body: row.get(6)?,
                result_size: sql_optional_unsigned(row, 7)?,
                result_binary: row.get(8)?,
            })
        },
    )
    .optional()
}

impl FedStore {
    /// `None` is reserved for an already-authorized Direct caller. Other callers
    /// must supply their derived namespace so existence does not leak across it.
    pub fn deferred_status(
        &self,
        request_id: &str,
        namespace: Option<&str>,
    ) -> Result<Option<DeferredStatus>, StoreError> {
        self.store
            .with_conn(|conn| status_conn(conn, request_id, namespace))
    }

    /// Queued work has not crossed the possibly-sent boundary. Later states
    /// record only the stop request; the outcome reducer must settle the attempt.
    pub fn deferred_cancel(
        &self,
        request_id: &str,
        namespace: Option<&str>,
    ) -> Result<Option<DeferredStatus>, StoreError> {
        core::with_write_transaction(self, |tx| {
            let Some(row) = status_conn(tx, request_id, namespace)? else {
                return Ok(None);
            };
            if row.state == "queued" {
                tx.execute(
                    "UPDATE deferred_calls SET stop_requested = 1,
                    stop_reason = COALESCE(stop_reason, 'cancelled') WHERE request_id = ?1",
                    [request_id],
                )?;
                let reason: String = tx.query_row(
                    "SELECT stop_reason FROM deferred_calls WHERE request_id = ?1",
                    [request_id],
                    |r| r.get(0),
                )?;
                queued_terminal_conn(tx, request_id, &reason, &reason, now_unix_ms())?;
            } else if matches!(
                row.state.as_str(),
                "dispatching" | "sent" | "outcome_pending"
            ) {
                tx.execute("UPDATE deferred_calls SET stop_requested = 1, stop_reason = COALESCE(stop_reason, 'cancelled')
                    WHERE request_id = ?1", [request_id])?;
            }
            status_conn(tx, request_id, namespace)
        })
    }

    /// Run before the target/authorization checks. A receipt hit wins even if
    /// the target's deferrability or the caller's current authority has changed.
    pub fn deferred_receipt_lookup(
        &self,
        namespace: &str,
        client_request_id: uuid::Uuid,
        digest: &[u8; 32],
    ) -> Result<DeferredReceiptLookup, StoreError> {
        self.deferred_receipt_lookup_at(namespace, client_request_id, digest, now_unix_ms())
    }

    fn deferred_receipt_lookup_at(
        &self,
        namespace: &str,
        client_request_id: uuid::Uuid,
        digest: &[u8; 32],
        now_ms: u64,
    ) -> Result<DeferredReceiptLookup, StoreError> {
        core::with_write_transaction(self, |tx| {
            retire_receipts_conn(tx, now_ms)?;
            check_receipt_conn(tx, namespace, client_request_id, digest, now_ms)
        })
    }

    /// Authorization may await a daemon round trip after the initial lookup.
    /// Repeat replay protection and every cap under the admitting write lock,
    /// then insert the request and its receipt in that same transaction.
    pub fn deferred_admit(
        &self,
        admission: &DeferredAdmission,
    ) -> Result<DeferredAdmitOutcome, StoreError> {
        self.deferred_admit_at(admission, now_unix_ms())
    }

    fn deferred_admit_at(
        &self,
        admission: &DeferredAdmission,
        now_ms: u64,
    ) -> Result<DeferredAdmitOutcome, StoreError> {
        core::with_write_transaction(self, |tx| {
            retire_receipts_conn(tx, now_ms)?;
            match check_receipt_conn(
                tx,
                &admission.namespace,
                admission.client_request_id,
                &admission.digest,
                now_ms,
            )? {
                DeferredReceiptLookup::Hit(hit) => return Ok(DeferredAdmitOutcome::Existing(hit)),
                DeferredReceiptLookup::Refused(reason) => {
                    return Ok(DeferredAdmitOutcome::Refused(reason));
                }
                DeferredReceiptLookup::Miss => {}
            }
            if receipts_full_conn(tx, &admission.namespace)? {
                return Ok(DeferredAdmitOutcome::Refused(
                    DeferredSubmitRefusal::ReceiptsFull,
                ));
            }
            if capacity_full_conn(tx, admission, now_ms)? {
                return Ok(DeferredAdmitOutcome::Refused(
                    DeferredSubmitRefusal::CapacityFull,
                ));
            }
            let client_id = admission.client_request_id.to_string();
            tx.execute(
                "INSERT INTO deferred_calls
                 (request_id, namespace, client_request_id, admission_context,
                  target_fingerprint, pairing_id, surface, module, name, mutability,
                   request_body, admitted_ms, deadline_ms, state, not_before_ms, machine_name)
                  VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'queued', ?12, ?14)",
                params![
                    admission.request_id,
                    admission.namespace,
                    client_id,
                    admission.admission_context.to_string(),
                    admission.target_fingerprint,
                    admission.pairing_id,
                    admission.surface,
                    admission.module,
                    admission.name,
                    if admission.mutating {
                        "mutating"
                    } else {
                        "pure"
                    },
                    admission.request_body,
                    sql_seq(now_ms, "deferred admitted_ms")?,
                    sql_seq(admission.deadline_ms, "deferred deadline_ms")?,
                    admission.machine_name,
                ],
            )?;
            tx.execute(
                "INSERT INTO deferred_receipts
                 (namespace, client_request_id, request_id, digest, client_timestamp_ms, inserted_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![admission.namespace, client_id, admission.request_id, admission.digest.as_slice(),
                    sql_seq(client_timestamp_ms(admission.client_request_id).expect("checked UUIDv7"), "client timestamp")?,
                    sql_seq(now_ms, "receipt inserted_ms")?],
            )?;
            Ok(DeferredAdmitOutcome::Admitted(DeferredReceipt {
                request_id: admission.request_id.clone(),
                state: "queued".into(),
            }))
        })
    }

    /// Retirement never runs during migration/open: an empty migrated store
    /// must remain eligible for trust import.
    pub fn deferred_retire_receipts(&self) -> Result<u64, StoreError> {
        core::with_write_transaction(self, |tx| retire_receipts_conn(tx, now_unix_ms()))
    }
}

fn client_timestamp_ms(id: uuid::Uuid) -> Option<u64> {
    if id.get_version_num() != 7 || id.get_variant() != uuid::Variant::RFC4122 {
        return None;
    }
    let mut bytes = [0_u8; 8];
    bytes[2..].copy_from_slice(&id.as_bytes()[..6]);
    Some(u64::from_be_bytes(bytes))
}

fn check_receipt_conn(
    conn: &Connection,
    namespace: &str,
    id: uuid::Uuid,
    digest: &[u8; 32],
    now_ms: u64,
) -> rusqlite::Result<DeferredReceiptLookup> {
    let receipt = conn
        .query_row(
            "SELECT r.request_id, r.digest, COALESCE(c.state, 'pruned')
         FROM deferred_receipts r LEFT JOIN deferred_calls c ON c.request_id = r.request_id
         WHERE r.namespace = ?1 AND r.client_request_id = ?2",
            params![namespace, id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    if let Some((request_id, stored_digest, state)) = receipt {
        return Ok(if stored_digest == digest {
            DeferredReceiptLookup::Hit(DeferredReceipt { request_id, state })
        } else {
            DeferredReceiptLookup::Refused(DeferredSubmitRefusal::RequestIdConflict)
        });
    }
    let Some(timestamp_ms) = client_timestamp_ms(id) else {
        return Ok(DeferredReceiptLookup::Refused(
            DeferredSubmitRefusal::InvalidRequestId,
        ));
    };
    let retired: Option<u64> = conn
        .query_row(
            "SELECT retired_through_ms FROM deferred_retirement_boundary WHERE singleton = 1",
            [],
            |row| sql_unsigned(row, 0),
        )
        .optional()?;
    let imported: Option<u64> = conn
        .query_row(
            "SELECT applied_ms FROM fed_migration_markers WHERE name = ?1",
            [TRUST_IMPORT_MARKER],
            |row| sql_unsigned(row, 0),
        )
        .optional()?;
    let boundary = retired
        .into_iter()
        .chain(imported.map(|time| time.saturating_add(IMPORT_ID_MARGIN_MS)))
        .max();
    if timestamp_ms > now_ms.saturating_add(FUTURE_ID_MARGIN_MS)
        || boundary.is_some_and(|boundary| timestamp_ms <= boundary)
    {
        return Ok(DeferredReceiptLookup::Refused(
            DeferredSubmitRefusal::RequestIdExpired,
        ));
    }
    Ok(DeferredReceiptLookup::Miss)
}

fn retire_receipts_conn(conn: &Connection, now_ms: u64) -> rusqlite::Result<u64> {
    let Some(cutoff) = now_ms.checked_sub(DEFERRED_RECEIPT_RETENTION_MS) else {
        return Ok(0);
    };
    let mut statement = conn.prepare(&format!(
        "SELECT r.namespace, r.client_request_id, r.client_timestamp_ms
         FROM deferred_receipts r LEFT JOIN deferred_calls c ON c.request_id = r.request_id
         WHERE r.inserted_ms < ?1 AND (c.request_id IS NULL OR c.state NOT IN ({ACTIVE_STATES}))
         ORDER BY r.inserted_ms, r.namespace, r.client_request_id"
    ))?;
    let retired = statement
        .query_map([sql_seq(cutoff, "receipt cutoff")?], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                sql_unsigned::<u64>(row, 2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let Some(boundary) = retired.iter().map(|(_, _, timestamp)| *timestamp).max() else {
        return Ok(0);
    };
    conn.execute(
        "INSERT INTO deferred_retirement_boundary (singleton, retired_through_ms) VALUES (1, ?1)
         ON CONFLICT(singleton) DO UPDATE SET retired_through_ms = MAX(retired_through_ms, excluded.retired_through_ms)",
        [sql_seq(boundary, "retired timestamp")?],
    )?;
    for (namespace, id, _) in &retired {
        conn.execute(
            "DELETE FROM deferred_receipts WHERE namespace = ?1 AND client_request_id = ?2",
            params![namespace, id],
        )?;
    }
    Ok(retired.len() as u64)
}

fn receipts_full_conn(conn: &Connection, namespace: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT (SELECT COUNT(*) FROM deferred_receipts WHERE namespace = ?1) >= ?2
             OR (SELECT COUNT(*) FROM deferred_receipts) >= ?3",
        params![
            namespace,
            sql_integer(DEFERRED_RECEIPTS_PER_NAMESPACE)?,
            sql_integer(DEFERRED_RECEIPTS_PER_STACK)?
        ],
        |row| row.get(0),
    )
}

fn capacity_full_conn(
    conn: &Connection,
    admission: &DeferredAdmission,
    now_ms: u64,
) -> rusqlite::Result<bool> {
    // Terminal age is measured from settlement, not admission. NULL is treated
    // conservatively as young so an incomplete row cannot evade reservation.
    let young_since = sql_seq(
        now_ms.saturating_sub(DEFERRED_YOUNG_TERMINAL_MS),
        "young terminal cutoff",
    )?;
    conn.query_row(&format!(
        "SELECT
            SUM(CASE WHEN target_fingerprint = ?1 AND (state IN ({ACTIVE_STATES}) OR terminal_ms IS NULL OR terminal_ms > ?3 OR outbox_pending = 1) THEN 1 ELSE 0 END) >= 256
         OR SUM(CASE WHEN namespace = ?2 AND (state IN ({ACTIVE_STATES}) OR terminal_ms IS NULL OR terminal_ms > ?3 OR outbox_pending = 1) THEN 1 ELSE 0 END) >= 64
         OR SUM(CASE WHEN state IN ({ACTIVE_STATES}) OR terminal_ms IS NULL OR terminal_ms > ?3 OR outbox_pending = 1 THEN 1 ELSE 0 END) >= 4096
         OR SUM(CASE WHEN state IN ({ACTIVE_STATES}) THEN 1 ELSE 0 END) >= 1024
         OR COALESCE(SUM(CASE WHEN target_fingerprint = ?1 AND state IN ({ACTIVE_STATES}) THEN length(request_body) ELSE 0 END), 0) + ?4 > 16777216
         OR COALESCE(SUM(CASE WHEN state IN ({ACTIVE_STATES}) THEN length(request_body) ELSE 0 END), 0) + ?4 > 67108864
         FROM deferred_calls"
    ), params![admission.target_fingerprint, admission.namespace, young_since,
        sql_seq(admission.request_body.len() as u64, "deferred body size")?],
    |row| Ok(row.get::<_, Option<bool>>(0)?.unwrap_or(false)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store::StorageBackend;

    const NOW: u64 = 1_800_000_000_000;

    struct Fixture {
        store: FedStore,
        root: std::path::PathBuf,
        _cleanup: DirectoryCleanup,
    }

    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("deferred-store-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&root).unwrap();
            Self {
                store: FedStore::open(&descriptor(&root)).unwrap(),
                _cleanup: DirectoryCleanup(root.clone()),
                root,
            }
        }

        fn reopen(self) -> Self {
            let Self {
                store,
                root,
                _cleanup,
            } = self;
            drop(store);
            Self {
                store: FedStore::open(&descriptor(&root)).unwrap(),
                root,
                _cleanup,
            }
        }
    }

    struct DirectoryCleanup(std::path::PathBuf);

    impl Drop for DirectoryCleanup {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn descriptor(root: &Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn id(ms: u64, suffix: u64) -> uuid::Uuid {
        uuid::Uuid::parse_str(&format!(
            "{:08x}-{:04x}-7000-8000-{:012x}",
            ms >> 16,
            ms & 0xffff,
            suffix
        ))
        .unwrap()
    }

    fn admission(ms: u64, suffix: u64) -> DeferredAdmission {
        DeferredAdmission {
            request_id: format!("request-{suffix}"),
            client_request_id: id(ms, suffix),
            namespace: "agent:sage".into(),
            admission_context: serde_json::json!({"scope_ref":"head", "epoch":1}),
            target_fingerprint: "peer".into(),
            machine_name: "Study computer".into(),
            pairing_id: "pairing".into(),
            surface: "tool".into(),
            module: "messages".into(),
            name: "send".into(),
            mutating: true,
            request_body: b"{\"name\":\"send\",\"arguments\":{}}".to_vec(),
            deadline_ms: ms + 3_600_000,
            digest: [7; 32],
        }
    }

    fn admit(store: &FedStore, request: &DeferredAdmission, now: u64) -> DeferredAdmitOutcome {
        store.deferred_admit_at(request, now).unwrap()
    }

    fn admitted(outcome: DeferredAdmitOutcome) {
        assert!(
            matches!(outcome, DeferredAdmitOutcome::Admitted(_)),
            "{outcome:?}"
        );
    }

    fn refused(outcome: DeferredAdmitOutcome, reason: DeferredSubmitRefusal) {
        assert_eq!(outcome, DeferredAdmitOutcome::Refused(reason));
    }

    fn counts(store: &FedStore) -> (u64, u64) {
        store.store.with_conn(|conn| conn.query_row(
            "SELECT (SELECT COUNT(*) FROM deferred_calls), (SELECT COUNT(*) FROM deferred_receipts)",
            [], |row| Ok((sql_unsigned(row, 0)?, sql_unsigned(row, 1)?)),
        )).unwrap()
    }

    fn terminal(store: &FedStore, request: &str, at: u64) {
        store.store.with_conn(|conn| {
            conn.execute("UPDATE deferred_calls SET state = 'settled', terminal_ms = ?2, request_body = NULL WHERE request_id = ?1", params![request, sql_integer(at)?])?;
            Ok(())
        }).unwrap();
    }

    // Fill accounting boundaries directly so fixture setup is independent of
    // the admission check under test and does not stop at a smaller cap first.
    fn fill_calls(
        store: &FedStore,
        count: usize,
        young_terminal: bool,
        same_peer: bool,
        same_namespace: bool,
    ) {
        core::with_write_transaction(store, |tx| {
            for i in 0..count {
                tx.execute(
                    "INSERT INTO deferred_calls
                     (request_id, namespace, client_request_id, admission_context, target_fingerprint,
                      pairing_id, surface, module, name, mutability, admitted_ms, deadline_ms, state,
                      terminal_ms, not_before_ms, request_body)
                     VALUES (?1, ?2, ?1, '{}', ?3, 'pair', 'tool', 'module', 'name', 'pure', ?4, ?4,
                             ?5, ?6, ?4, X'')",
                    params![format!("seed-{i}"), if same_namespace { "agent:sage".into() } else { format!("namespace-{i}") },
                        if same_peer { "peer".into() } else { format!("peer-{i}") }, sql_integer(NOW)?,
                        if young_terminal { "settled" } else { "queued" }, young_terminal.then_some(sql_integer(NOW)?)],
                )?;
            }
            Ok(())
        }).unwrap();
    }

    fn activation_row(f: &Fixture, mutating: bool) -> DeferredQueued {
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let path = f.root.join("store.db");
        rdv_cli_begin_pairing_ceremony(&path, peer, i64::MAX as u64).unwrap();
        rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, None, "computer").unwrap();
        let mut request = admission(NOW, 1);
        request.target_fingerprint = peer.fingerprint();
        request.pairing_id = format!(
            "{}:{}",
            f.store.incarnation(),
            f.store.roster_ceremony_counter(peer).unwrap().unwrap()
        );
        request.mutating = mutating;
        admitted(admit(&f.store, &request, NOW));
        f.store.deferred_queued(NOW).unwrap().remove(0)
    }

    fn activation_facts(mutating: bool) -> DeferredActivationFacts {
        DeferredActivationFacts {
            operation: Some((true, mutating)),
            live: true,
            max_body: DEFAULT_MAX_BODY_BYTES,
            peer_incarnation: "remote".into(),
            peer_ledger_epoch: "epoch".into(),
            content_version: Some("0012".into()),
        }
    }

    fn activation_effect(seq: u64) -> EffectRef {
        EffectRef {
            incarnation: "origin".into(),
            seq,
        }
    }

    fn reduce(store: &FedStore, recovering: bool, now: u64) {
        store
            .deferred_reduce(recovering, now, crate::runtime::deferred_reducer::decide)
            .unwrap();
    }

    fn error_observation(code: &str) -> DeferredObservation {
        DeferredObservation::Received {
            binary: false,
            kind: fed_core::frame::CallFrameKind::Error,
            body: serde_json::to_vec(&serde_json::json!({"code": code, "message": "test reply"}))
                .unwrap(),
            omitted: false,
        }
    }

    fn response_observation() -> DeferredObservation {
        DeferredObservation::Received {
            binary: false,
            kind: fed_core::frame::CallFrameKind::Response,
            body: b"{\"ok\":true}".to_vec(),
            omitted: false,
        }
    }

    fn activate(store: &FedStore, row: &DeferredQueued, seq: u64, now: u64) -> DeferredAttempt {
        store
            .deferred_activate(
                row,
                &activation_facts(row.mutating),
                activation_effect(seq),
                now,
            )
            .unwrap()
            .unwrap()
    }

    fn state(store: &FedStore, id: &str) -> String {
        store.deferred_status(id, None).unwrap().unwrap().state
    }

    fn retry_counters(store: &FedStore, id: &str) -> (u32, u32, u64) {
        store
            .store
            .with_conn(|tx| {
                tx.query_row(
                    "SELECT charged_attempts, capacity_refusals, not_before_ms
            FROM deferred_calls WHERE request_id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, sql_unsigned(r, 2)?)),
                )
            })
            .unwrap()
    }

    #[test]
    fn deferred_audit_multiday_ring_keeps_receipts() {
        let f = Fixture::new();
        for day in 0..3 {
            let now = NOW + day * DEFERRED_YOUNG_TERMINAL_MS + day;
            for n in 0..200 {
                let mut request = admission(now, day * 200 + n);
                request.namespace = format!("namespace-{}", n % 4);
                admitted(admit(&f.store, &request, now));
                f.store
                    .deferred_end_queued(&request.request_id, "cancelled", "cancelled", now)
                    .unwrap();
                f.store.deferred_delivery_ack(&request.request_id).unwrap();
            }
            f.store.deferred_expiry_sweep(now).unwrap();
        }
        assert_eq!(counts(&f.store), (256, 600));
        let usage: (u64, u64) = f
            .store
            .store
            .with_conn(|c| {
                c.query_row(
                    "SELECT row_count, body_bytes FROM deferred_terminal_stack",
                    [],
                    |r| Ok((sql_unsigned(r, 0)?, sql_unsigned(r, 1)?)),
                )
            })
            .unwrap();
        assert_eq!(usage, (256, 0));
        let first = admission(NOW, 0);
        assert_eq!(
            f.store
                .deferred_receipt_lookup_at(
                    "namespace-0",
                    first.client_request_id,
                    &first.digest,
                    NOW + 3 * DEFERRED_YOUNG_TERMINAL_MS
                )
                .unwrap(),
            DeferredReceiptLookup::Hit(DeferredReceipt {
                request_id: first.request_id,
                state: "pruned".into()
            })
        );
    }

    fn retention_seed(store: &FedStore, count: u64, same_peer: bool, bytes: usize) {
        core::with_write_transaction(store, |tx| {
            for n in 0..count {
                tx.execute("INSERT INTO deferred_calls (request_id, namespace, client_request_id,
                    admission_context, target_fingerprint, pairing_id, surface, module, name,
                    mutability, admitted_ms, deadline_ms, state, not_before_ms, terminal_ms, result_body)
                    VALUES (?1, 'seed', ?1, '{}', ?2, 'pair', 'tool', 'm', 'n', 'pure', ?3, ?3,
                    'settled', ?3, ?3, ?4)", params![format!("old-{n:05}"),
                    if same_peer { "peer".into() } else { format!("peer-{n}") }, sql_integer(NOW + n)?,
                    vec![0_u8; bytes]])?;
            }
            Ok(())
        }).unwrap();
    }

    #[test]
    fn deferred_audit_prune_stack_age_and_protected_rows() {
        let f = Fixture::new();
        retention_seed(&f.store, 4100, false, 0);
        f.store.store.with_conn(|c| {
            c.execute("UPDATE deferred_calls SET outbox_pending = 1 WHERE request_id = 'old-00000'", [])?;
            c.execute("UPDATE deferred_calls SET terminal_ms = ?1 WHERE request_id = 'old-00001'", [sql_integer(NOW + 2 * DEFERRED_YOUNG_TERMINAL_MS)?])?;
            c.execute("UPDATE deferred_calls SET state = 'queued', terminal_ms = NULL, deadline_ms = ?1 WHERE request_id = 'old-00002'", [sql_integer(NOW + 9 * DEFERRED_YOUNG_TERMINAL_MS)?])?;
            Ok(())
        }).unwrap();
        f.store
            .deferred_expiry_sweep(NOW + 2 * DEFERRED_YOUNG_TERMINAL_MS)
            .unwrap();
        assert!(f
            .store
            .deferred_status("old-00003", None)
            .unwrap()
            .is_none());
        assert!(f
            .store
            .deferred_status("old-00000", None)
            .unwrap()
            .is_some());
        assert_eq!(state(&f.store, "old-00002"), "queued");
        assert!(f
            .store
            .deferred_status("old-00001", None)
            .unwrap()
            .is_some());
        assert!(f
            .store
            .deferred_status("old-00002", None)
            .unwrap()
            .is_some());
        f.store
            .deferred_expiry_sweep(NOW + 8 * DEFERRED_YOUNG_TERMINAL_MS)
            .unwrap();
        assert!(f
            .store
            .deferred_status("old-04099", None)
            .unwrap()
            .is_none());
        assert!(f
            .store
            .deferred_status("old-00000", None)
            .unwrap()
            .is_some());
    }

    #[test]
    fn deferred_audit_prune_recovers_bytes_before_new_result() {
        let f = Fixture::new();
        let row = activation_row(&f, false);
        let attempt = activate(&f.store, &row, 1, NOW);
        retention_seed(&f.store, 64, false, 1_048_576);
        let observation = response_observation();
        f.store.deferred_observe(&attempt, &observation).unwrap();
        reduce(&f.store, false, NOW + 2 * DEFERRED_YOUNG_TERMINAL_MS);
        let status = f
            .store
            .deferred_status(&row.request_id, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            status.result_body.as_deref(),
            Some(b"{\"ok\":true}".as_slice())
        );
        assert_eq!(counts(&f.store).0, 64);
        let usage: (u64, u64) = f
            .store
            .store
            .with_conn(|c| {
                c.query_row(
                    "SELECT row_count, body_bytes FROM deferred_terminal_stack",
                    [],
                    |r| Ok((sql_unsigned(r, 0)?, sql_unsigned(r, 1)?)),
                )
            })
            .unwrap();
        assert_eq!(usage, (64, 63 * 1_048_576 + 11));
    }

    #[test]
    fn deferred_audit_concurrent_completions_respect_ring() {
        let f = Fixture::new();
        retention_seed(&f.store, 256, true, 0);
        let now = NOW + 2 * DEFERRED_YOUNG_TERMINAL_MS;
        for n in 0..8 {
            admitted(admit(&f.store, &admission(now, n), now));
        }
        std::thread::scope(|scope| {
            for n in 0..8 {
                let store = &f.store;
                scope.spawn(move || {
                    store
                        .deferred_end_queued(&format!("request-{n}"), "cancelled", "cancelled", now)
                        .unwrap();
                    store
                        .deferred_delivery_ack(&format!("request-{n}"))
                        .unwrap();
                    store.deferred_expiry_sweep(now).unwrap();
                });
            }
        });
        assert_eq!(counts(&f.store).0, 256);
        assert!(f
            .store
            .deferred_status("old-00007", None)
            .unwrap()
            .is_none());
        assert!(f
            .store
            .deferred_status("old-00008", None)
            .unwrap()
            .is_some());
    }

    #[test]
    fn deferred_audit_old_pinned_terminals_reserve_admission_room() {
        let f = Fixture::new();
        retention_seed(&f.store, 256, true, 0);
        f.store
            .store
            .with_conn(|c| {
                c.execute("UPDATE deferred_calls SET outbox_pending = 1", [])?;
                Ok(())
            })
            .unwrap();
        let now = NOW + 2 * DEFERRED_YOUNG_TERMINAL_MS;
        refused(
            admit(&f.store, &admission(now, 1), now),
            DeferredSubmitRefusal::CapacityFull,
        );
        f.store.deferred_delivery_ack("old-00000").unwrap();
        f.store.deferred_expiry_sweep(now).unwrap();
        admitted(admit(&f.store, &admission(now, 1), now));
    }

    #[test]
    fn deferred_audit_suspension_preserves_pairing_and_unsettled_mutation() {
        let f = Fixture::new();
        let row = activation_row(&f, true);
        let attempt = activate(&f.store, &row, 1, NOW);
        let peer = f.store.roster_entries().unwrap().remove(0).0;
        let mut queued = admission(NOW, 2);
        queued.target_fingerprint = row.target_fingerprint.clone();
        queued.pairing_id = row.pairing_id.clone();
        admitted(admit(&f.store, &queued, NOW));
        let queued = f.store.deferred_queued(NOW).unwrap().remove(0);
        let mut entry = f.store.paired_device_snapshot(peer).unwrap().unwrap().entry;
        entry.provenance =
            crate::roster::Provenance::OrgGrant(crate::roster::OrgMembership::Suspended);
        f.store.roster_upsert(peer, entry.clone()).unwrap();
        reduce(&f.store, false, NOW + 1);
        assert_eq!(state(&f.store, &queued.request_id), "queued");
        assert_eq!(
            f.store
                .send_log_get(&attempt.effect)
                .unwrap()
                .unwrap()
                .state,
            "intent"
        );
        assert!(f
            .store
            .deferred_activate(
                &queued,
                &activation_facts(true),
                activation_effect(2),
                NOW + 2
            )
            .unwrap()
            .is_none());
        assert_eq!(state(&f.store, &queued.request_id), "queued");
        entry.provenance =
            crate::roster::Provenance::OrgGrant(crate::roster::OrgMembership::Member);
        f.store.roster_upsert(peer, entry).unwrap();
        assert_eq!(
            format!(
                "{}:{}",
                f.store.incarnation(),
                f.store
                    .paired_device_snapshot(peer)
                    .unwrap()
                    .unwrap()
                    .ceremony_counter
            ),
            row.pairing_id
        );
        activate(&f.store, &queued, 2, NOW + 3);
        f.store
            .send_log_settle(&attempt.effect, "response", b"{}")
            .unwrap();
        reduce(&f.store, false, NOW + 4);
        assert_eq!(state(&f.store, &row.request_id), "settled");
    }

    #[test]
    fn deferred_audit_snapshot_pairing_survives_first_reduce_and_activation() {
        let f = Fixture::new();
        let mut row = activation_row(&f, false);
        let peer = f.store.roster_entries().unwrap().remove(0).0;
        let snapshot = f.store.paired_device_snapshot(peer).unwrap().unwrap();
        assert_eq!(
            snapshot.ceremony_counter,
            u64::try_from(f.store.roster_ceremony_counter(peer).unwrap().unwrap()).unwrap()
        );
        row.pairing_id = format!("{}:{}", f.store.incarnation(), snapshot.ceremony_counter);
        reduce(&f.store, false, NOW);
        assert_eq!(state(&f.store, &row.request_id), "queued");
        activate(&f.store, &row, 1, NOW);
        assert_eq!(state(&f.store, &row.request_id), "dispatching");
    }

    #[test]
    fn deferred_reducer_pure_outcome_table_and_provenance() {
        for initial in ["dispatching", "sent", "outcome_pending"] {
            for (code, expected) in [
                ("consent_denied", "settled"),
                ("consent_required", "settled"),
                ("fed_seq_fenced", "outcome_unknown"),
                ("fed_future_unknown", "outcome_unknown"),
                ("fed_deadline", "outcome_unknown"),
                ("fed_cancelled", "outcome_unknown"),
                ("fed_not_deferrable", "refused_before_send"),
                ("fed_target_unavailable", "queued"),
                ("fed_busy", "queued"),
                ("fed_deferred_quota_full", "queued"),
                ("fed_ledger_full", "queued"),
            ] {
                let f = Fixture::new();
                let row = activation_row(&f, false);
                let attempt = activate(&f.store, &row, 1, NOW);
                f.store
                    .store
                    .with_conn(|tx| {
                        tx.execute("UPDATE deferred_calls SET state = ?1", [initial])?;
                        Ok(())
                    })
                    .unwrap();
                f.store
                    .deferred_observe(&attempt, &error_observation(code))
                    .unwrap();
                reduce(&f.store, false, NOW + 1);
                assert_eq!(
                    state(&f.store, &row.request_id),
                    expected,
                    "{initial} / {code}"
                );
                if expected != "queued" {
                    assert_eq!(
                        f.store
                            .deferred_status(&row.request_id, None)
                            .unwrap()
                            .unwrap()
                            .outcome_code
                            .as_deref(),
                        Some(code)
                    );
                }
            }
        }
        for observation in [
            DeferredObservation::TransportLost,
            DeferredObservation::PurePostDispatchError,
            DeferredObservation::Received {
                binary: false,
                kind: fed_core::frame::CallFrameKind::Error,
                body: br#"{"code":"fed_busy","message":"omitted"}"#.to_vec(),
                omitted: true,
            },
        ] {
            let f = Fixture::new();
            let row = activation_row(&f, false);
            let attempt = activate(&f.store, &row, 1, NOW);
            f.store.deferred_observe(&attempt, &observation).unwrap();
            reduce(&f.store, false, NOW);
            assert_eq!(state(&f.store, &row.request_id), "outcome_unknown");
            assert_eq!(retry_counters(&f.store, &row.request_id).0, 0);
        }
    }

    #[test]
    fn deferred_reducer_durable_mutation_winner_name_and_atomic_outbox() {
        let f = Fixture::new();
        let row = activation_row(&f, true);
        let attempt = activate(&f.store, &row, 1, NOW);
        let peer = f.store.roster_entries().unwrap()[0].0;
        f.store
            .store
            .with_conn(|tx| {
                tx.execute(
                    "INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms, registry_name)
                     VALUES (?1, 'computer', ?2, 'Registry computer')",
                    params![peer.to_hex(), sql_integer(NOW)?],
                )?;
                Ok(())
            })
            .unwrap();
        let body = br#"{"code":"consent_denied","message":"no grant"}"#;
        f.store
            .send_log_settle(&attempt.effect, "error", body)
            .unwrap();
        f.store
            .deferred_observe(&attempt, &error_observation("fed_busy"))
            .unwrap();
        reduce(&f.store, false, NOW);
        let status = f
            .store
            .deferred_status(&row.request_id, None)
            .unwrap()
            .unwrap();
        assert_eq!(status.state, "settled");
        assert_eq!(status.outcome_kind.as_deref(), Some("recorded"));
        assert_eq!(status.outcome_code.as_deref(), Some("consent_denied"));
        assert_eq!(status.result_body.as_deref(), Some(body.as_slice()));
        assert_eq!(status.result_size, Some(body.len() as u64));
        assert!(f
            .store
            .send_log_get(&attempt.effect)
            .unwrap()
            .unwrap()
            .deferred_request_id
            .is_none());
        f.store
            .store
            .with_conn(|tx| {
                let saved: (String, bool, bool, u32) = tx.query_row(
                    "SELECT machine_name, request_body IS NULL,
                outbox_pending, (SELECT COUNT(*) FROM deferred_outbox) FROM deferred_calls",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?;
                assert_eq!(saved, ("Study computer".into(), true, true, 1));
                tx.execute(
                    "UPDATE rdv_registry_platform SET registry_name = 'Renamed'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        reduce(&f.store, true, NOW + 1);
        let saved: String = f
            .store
            .store
            .with_conn(|tx| {
                tx.query_row("SELECT machine_name FROM deferred_calls", [], |r| r.get(0))
            })
            .unwrap();
        assert_eq!(saved, "Study computer");
    }

    #[test]
    fn deferred_admission_name_survives_terminal_paths_and_reopen_without_registry() {
        for outcome in [
            "settled",
            "cancelled",
            "expired",
            "source_gone",
            "target_gone",
        ] {
            let f = Fixture::new();
            let row = activation_row(&f, true);
            let f = f.reopen();
            let registry_rows: u64 = f
                .store
                .store
                .with_conn(|tx| {
                    tx.query_row("SELECT count(*) FROM rdv_registry_platform", [], |r| {
                        sql_unsigned(r, 0)
                    })
                })
                .unwrap();
            assert_eq!(registry_rows, 0);
            let now = match outcome {
                "settled" => {
                    let attempt = activate(&f.store, &row, 1, NOW);
                    f.store
                        .send_log_settle(&attempt.effect, "response", br#"{"ok":true}"#)
                        .unwrap();
                    reduce(&f.store, false, NOW);
                    NOW
                }
                "cancelled" => {
                    f.store.deferred_cancel(&row.request_id, None).unwrap();
                    now_unix_ms()
                }
                "expired" => {
                    let now = NOW + 3_600_000;
                    f.store.deferred_expiry_sweep(now).unwrap();
                    now
                }
                "source_gone" => {
                    f.store
                        .deferred_end_queued(&row.request_id, outcome, outcome, NOW)
                        .unwrap();
                    NOW
                }
                "target_gone" => {
                    retire(&f);
                    reduce(&f.store, false, NOW);
                    NOW
                }
                _ => unreachable!(),
            };
            let f = f.reopen();
            assert_eq!(state(&f.store, &row.request_id), outcome);
            let delivery = f.store.deferred_delivery_next(now).unwrap().unwrap();
            assert_eq!(delivery.machine_name, "Study computer", "{outcome}");
        }
    }

    #[test]
    fn deferred_reducer_capacity_doubling_cap_reopen_and_no_charge() {
        for mutating in [false, true] {
            let mut f = Fixture::new();
            let row = activation_row(&f, mutating);
            let mut now = NOW;
            for (index, delay) in [60_000, 120_000, 240_000, 480_000, 600_000, 600_000]
                .into_iter()
                .enumerate()
            {
                let attempt = activate(&f.store, &row, index as u64 + 1, now);
                f.store
                    .deferred_observe(&attempt, &error_observation("fed_busy"))
                    .unwrap();
                if mutating {
                    // Observation publication can wake the reducer before the
                    // ordinary send-log settlement commits its durable winner.
                    reduce(&f.store, false, now);
                    assert_eq!(state(&f.store, &row.request_id), "outcome_pending");
                    assert_eq!(retry_counters(&f.store, &row.request_id).1, index as u32);
                    f.store
                        .deferred_settle_not_sent(&attempt.effect, Some("fed_busy"))
                        .unwrap();
                }
                reduce(&f.store, false, now);
                f = f.reopen();
                assert_eq!(state(&f.store, &row.request_id), "queued");
                assert_eq!(
                    retry_counters(&f.store, &row.request_id),
                    (0, index as u32 + 1, now + delay)
                );
                assert!(f.store.deferred_queued(now + delay - 1).unwrap().is_empty());
                now += delay;
            }
            let attempt = activate(&f.store, &row, 7, now);
            f.store
                .deferred_observe(&attempt, &error_observation("fed_target_unavailable"))
                .unwrap();
            if mutating {
                f.store
                    .deferred_settle_not_sent(&attempt.effect, None)
                    .unwrap();
            }
            reduce(&f.store, false, now);
            assert_eq!(
                retry_counters(&f.store, &row.request_id),
                (1, 0, now + 60_000)
            );
        }
    }

    #[test]
    fn deferred_reducer_not_sent_new_identity_budget_cutoff_and_stale_event() {
        let f = Fixture::new();
        let row = activation_row(&f, false);
        let old = activate(&f.store, &row, 1, NOW);
        let mut current = old.clone();
        let mut now = NOW;
        for count in 1..=3 {
            f.store
                .deferred_observe(&current, &error_observation("fed_target_unavailable"))
                .unwrap();
            reduce(&f.store, false, now);
            assert_eq!(state(&f.store, &row.request_id), "queued");
            let delay = 30_000 << count;
            assert_eq!(
                retry_counters(&f.store, &row.request_id),
                (count, 0, now + delay)
            );
            reduce(&f.store, true, now);
            assert_eq!(
                retry_counters(&f.store, &row.request_id),
                (count, 0, now + delay)
            );
            now += delay;
            let next = activate(&f.store, &row, count as u64 + 1, now);
            assert_ne!(current.attempt_id, next.attempt_id);
            assert_ne!(current.effect, next.effect);
            current = next;
            f.store
                .deferred_observe(&old, &response_observation())
                .unwrap();
            f.store.deferred_mark_sent(&old).unwrap();
            assert_eq!(state(&f.store, &row.request_id), "dispatching");
        }
        f.store
            .deferred_observe(&current, &error_observation("fed_target_unavailable"))
            .unwrap();
        reduce(&f.store, false, now);
        assert_eq!(state(&f.store, &row.request_id), "never_ran");
        for code in ["fed_busy", "fed_target_unavailable"] {
            let f = Fixture::new();
            let row = activation_row(&f, false);
            let attempt = activate(&f.store, &row, 1, NOW);
            f.store
                .deferred_observe(&attempt, &error_observation(code))
                .unwrap();
            reduce(&f.store, false, row.deadline_ms - 60_000);
            assert_eq!(state(&f.store, &row.request_id), "expired");
        }
    }

    #[test]
    fn deferred_cancel_in_flight_keeps_state_and_attempt_outcome() {
        for initial in ["dispatching", "sent", "outcome_pending"] {
            for mutating in [false, true] {
                for success in [false, true] {
                    let f = Fixture::new();
                    let row = activation_row(&f, mutating);
                    let attempt = activate(&f.store, &row, 1, NOW);
                    f.store
                        .store
                        .with_conn(|tx| {
                            tx.execute("UPDATE deferred_calls SET state = ?1", [initial])?;
                            Ok(())
                        })
                        .unwrap();
                    let cancelled = f
                        .store
                        .deferred_cancel(&row.request_id, None)
                        .unwrap()
                        .unwrap();
                    assert_eq!(cancelled.state, initial);
                    assert!(cancelled.stop_requested);
                    assert!(f.store.deferred_stop_requested(&attempt).unwrap());
                    let observation = if success {
                        response_observation()
                    } else {
                        error_observation("fed_busy")
                    };
                    f.store.deferred_observe(&attempt, &observation).unwrap();
                    if mutating {
                        if success {
                            f.store
                                .send_log_settle(&attempt.effect, "response", b"{\"ok\":true}")
                                .unwrap();
                        } else {
                            f.store
                                .deferred_settle_not_sent(&attempt.effect, Some("fed_busy"))
                                .unwrap();
                        }
                    }
                    reduce(&f.store, false, NOW);
                    assert_eq!(
                        state(&f.store, &row.request_id),
                        if success { "settled" } else { "cancelled" }
                    );
                    assert!(f.store.deferred_queued(NOW + 1_000_000).unwrap().is_empty());
                    assert!(f
                        .store
                        .deferred_activate(
                            &row,
                            &activation_facts(mutating),
                            activation_effect(2),
                            NOW + 1
                        )
                        .unwrap()
                        .is_none());
                }
            }
        }
    }

    #[test]
    fn deferred_cancel_first_stop_reason_wins_and_ambiguity_is_not_cancelled() {
        for ambiguous in [false, true] {
            let f = Fixture::new();
            let row = activation_row(&f, true);
            let attempt = activate(&f.store, &row, 1, NOW);
            f.store
                .store
                .with_conn(|tx| {
                    tx.execute(
                        "UPDATE deferred_calls SET stop_requested = 1, stop_reason = 'source_gone'",
                        [],
                    )?;
                    Ok(())
                })
                .unwrap();
            f.store.deferred_cancel(&row.request_id, None).unwrap();
            f.store
                .send_log_settle_state(
                    &attempt.effect,
                    if ambiguous { "ambiguous" } else { "not_sent" },
                )
                .unwrap();
            reduce(&f.store, false, NOW);
            assert_eq!(
                state(&f.store, &row.request_id),
                if ambiguous {
                    "outcome_unknown"
                } else {
                    "source_gone"
                }
            );
        }
    }

    fn retire(f: &Fixture) {
        let peer = f.store.roster_entries().unwrap()[0].0;
        let version: u64 = f
            .store
            .store
            .with_conn(|tx| {
                tx.query_row(
                    "SELECT roster_version FROM roster
            WHERE peer_pubkey_hex = ?1",
                    [peer.to_hex()],
                    |r| sql_unsigned(r, 0),
                )
            })
            .unwrap();
        assert_eq!(
            rdv_cli_retire_roster_entry(&f.root.join("store.db"), &peer.to_hex(), version, false)
                .unwrap(),
            RosterRetirementOutcome::Retired
        );
        assert!(f.store.roster_get(peer).unwrap().is_none());
    }

    #[test]
    fn deferred_unpair_two_step_crash_sweep_preserves_durable_winner() {
        for winner in ["intent", "recorded", "not_sent"] {
            let f = Fixture::new();
            let row = activation_row(&f, true);
            let attempt = activate(&f.store, &row, 1, NOW);
            match winner {
                "recorded" => {
                    f.store
                        .send_log_settle(&attempt.effect, "response", b"done")
                        .unwrap();
                }
                "not_sent" => {
                    f.store
                        .deferred_settle_not_sent(&attempt.effect, Some("fed_busy"))
                        .unwrap();
                }
                _ => {}
            }
            retire(&f);
            DEFERRED_FAULT.with(|hook| hook.set(Some(DeferredFault::Retirement)));
            assert!(f
                .store
                .deferred_reduce(false, NOW, crate::runtime::deferred_reducer::decide)
                .is_err());
            assert!(f.store.roster_entries().unwrap().is_empty());
            assert_eq!(
                f.store
                    .send_log_get(&attempt.effect)
                    .unwrap()
                    .unwrap()
                    .state,
                winner
            );
            assert_eq!(state(&f.store, &row.request_id), "dispatching");
            let f = f.reopen();
            reduce(&f.store, true, NOW + 1);
            assert_eq!(
                state(&f.store, &row.request_id),
                match winner {
                    "recorded" => "settled",
                    "not_sent" => "target_gone",
                    _ => "outcome_unknown",
                }
            );
            let send = f.store.send_log_get(&attempt.effect).unwrap().unwrap();
            assert_eq!(
                send.state,
                if winner == "intent" {
                    "ambiguous"
                } else {
                    winner
                }
            );
            assert!(send.deferred_request_id.is_none());
            assert!(f
                .store
                .send_log_unsettled_for_peer(&row.target_fingerprint)
                .unwrap()
                .is_empty());
            reduce(&f.store, true, NOW + 2);
            assert!(f.store.deferred_queued(NOW + 1_000_000).unwrap().is_empty());
        }
    }

    #[test]
    fn deferred_unpair_queued_pure_and_tombstoned() {
        for sent in [false, true] {
            let f = Fixture::new();
            let row = activation_row(&f, false);
            if sent {
                activate(&f.store, &row, 1, NOW);
            }
            retire(&f);
            let f = f.reopen();
            reduce(&f.store, true, NOW);
            assert_eq!(
                state(&f.store, &row.request_id),
                if sent {
                    "outcome_unknown"
                } else {
                    "target_gone"
                }
            );
        }
        let f = Fixture::new();
        let row = activation_row(&f, true);
        let attempt = activate(&f.store, &row, 1, NOW);
        let peer = f.store.roster_entries().unwrap()[0].0;
        f.store
            .rdv_append_tombstone(&fed_core::rdv::LocalTombstoneRecord {
                x25519_pubkey_hex: peer.to_hex(),
                enrollment_id: "enrollment".into(),
                generation: fed_core::rdv::DecimalString::new("1").unwrap(),
                supersession_generation: None,
                issued_at_ms: fed_core::rdv::DecimalString::new(NOW.to_string()).unwrap(),
            })
            .unwrap();
        reduce(&f.store, false, NOW);
        assert_eq!(state(&f.store, &row.request_id), "outcome_unknown");
        assert_eq!(
            f.store
                .send_log_get(&attempt.effect)
                .unwrap()
                .unwrap()
                .state,
            "ambiguous"
        );
    }

    #[test]
    fn deferred_crash_after_activation_never_double_executes() {
        for mutating in [false, true] {
            let f = Fixture::new();
            let row = activation_row(&f, mutating);
            DEFERRED_FAULT.with(|hook| hook.set(Some(DeferredFault::Activation)));
            assert!(f
                .store
                .deferred_activate(&row, &activation_facts(mutating), activation_effect(1), NOW)
                .is_err());
            let f = f.reopen();
            reduce(&f.store, true, NOW);
            assert_eq!(
                state(&f.store, &row.request_id),
                if mutating {
                    "outcome_pending"
                } else {
                    "outcome_unknown"
                }
            );
            assert!(f.store.deferred_queued(NOW + 100_000).unwrap().is_empty());
            assert!(f
                .store
                .deferred_activate(
                    &row,
                    &activation_facts(mutating),
                    activation_effect(2),
                    NOW + 1
                )
                .unwrap()
                .is_none());
            if mutating {
                f.store
                    .send_log_settle(&activation_effect(1), "response", b"done")
                    .unwrap();
                reduce(&f.store, false, NOW + 1);
                assert_eq!(state(&f.store, &row.request_id), "settled");
            }
            let count: u32 = f
                .store
                .store
                .with_conn(|tx| tx.query_row("SELECT COUNT(*) FROM send_log", [], |r| r.get(0)))
                .unwrap();
            assert_eq!(count, u32::from(mutating));
        }
    }

    #[test]
    fn deferred_crash_after_settlement_and_terminalization_keeps_outcome_once() {
        for recorded in [false, true] {
            let f = Fixture::new();
            let row = activation_row(&f, true);
            let attempt = activate(&f.store, &row, 1, NOW);
            DEFERRED_FAULT.with(|hook| hook.set(Some(DeferredFault::Settlement)));
            let result = if recorded {
                f.store
                    .send_log_settle(&attempt.effect, "response", b"done")
            } else {
                f.store
                    .deferred_settle_not_sent(&attempt.effect, Some("fed_not_deferrable"))
            };
            assert!(result.is_err());
            let f = f.reopen();
            DEFERRED_FAULT.with(|hook| hook.set(Some(DeferredFault::Terminalization)));
            assert!(f
                .store
                .deferred_reduce(true, NOW, crate::runtime::deferred_reducer::decide)
                .is_err());
            let f = f.reopen();
            reduce(&f.store, true, NOW + 1);
            let status = f
                .store
                .deferred_status(&row.request_id, None)
                .unwrap()
                .unwrap();
            assert_eq!(
                status.state,
                if recorded {
                    "settled"
                } else {
                    "refused_before_send"
                }
            );
            if recorded {
                assert_eq!(status.result_body.as_deref(), Some(b"done".as_slice()));
            } else {
                assert_eq!(status.outcome_code.as_deref(), Some("fed_not_deferrable"));
            }
            assert!(f
                .store
                .send_log_get(&attempt.effect)
                .unwrap()
                .unwrap()
                .deferred_request_id
                .is_none());
            let count: u32 = f
                .store
                .store
                .with_conn(|tx| {
                    tx.query_row("SELECT COUNT(*) FROM deferred_outbox", [], |r| r.get(0))
                })
                .unwrap();
            assert_eq!(count, 1);
        }
    }

    #[test]
    fn deferred_crash_compaction_cannot_touch_linked_body() {
        let f = Fixture::new();
        let row = activation_row(&f, true);
        let attempt = activate(&f.store, &row, 1, NOW);
        f.store
            .send_log_settle(&attempt.effect, "response", b"retained")
            .unwrap();
        f.store
            .age_send_log_settlement_for_test(&attempt.effect, BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        assert!(f
            .store
            .send_log_compaction_epochs(&row.target_fingerprint)
            .unwrap()
            .is_empty());
        assert_eq!(
            f.store
                .send_log_compact(&row.target_fingerprint, "epoch", 1)
                .unwrap()
                .rows,
            0
        );
        assert_eq!(
            f.store
                .send_log_get(&attempt.effect)
                .unwrap()
                .unwrap()
                .outcome_body
                .as_deref(),
            Some(b"retained".as_slice())
        );
        reduce(&f.store, true, NOW);
        assert_eq!(
            f.store
                .send_log_compaction_epochs(&row.target_fingerprint)
                .unwrap(),
            vec!["epoch"]
        );
        assert_eq!(
            f.store
                .send_log_compact(&row.target_fingerprint, "epoch", 1)
                .unwrap()
                .rows,
            1
        );
        assert_eq!(
            f.store
                .deferred_status(&row.request_id, None)
                .unwrap()
                .unwrap()
                .result_body
                .as_deref(),
            Some(b"retained".as_slice())
        );
    }

    #[test]
    fn deferred_crash_legacy_compacted_winner_never_resends() {
        let f = Fixture::new();
        let row = activation_row(&f, true);
        let attempt = activate(&f.store, &row, 1, NOW);
        f.store
            .send_log_settle(&attempt.effect, "response", b"old body")
            .unwrap();
        f.store
            .store
            .with_conn(|tx| {
                tx.execute(
                    "UPDATE send_log SET outcome_body = NULL, body_compacted = 1",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        let f = f.reopen();
        reduce(&f.store, true, NOW);
        let status = f
            .store
            .deferred_status(&row.request_id, None)
            .unwrap()
            .unwrap();
        assert_eq!(status.state, "settled");
        assert_eq!(status.outcome_kind.as_deref(), Some("result_unavailable"));
        assert!(status.result_body.is_none());
        assert!(f.store.deferred_queued(NOW + 1_000_000).unwrap().is_empty());
    }

    #[test]
    fn deferred_reducer_live_pure_and_unsettled_mutation_never_retry_from_observation() {
        let f = Fixture::new();
        let row = activation_row(&f, false);
        activate(&f.store, &row, 1, NOW);
        reduce(&f.store, false, NOW);
        assert_eq!(state(&f.store, &row.request_id), "dispatching");
        for observation in [
            error_observation("fed_busy"),
            response_observation(),
            DeferredObservation::TransportLost,
        ] {
            let f = Fixture::new();
            let row = activation_row(&f, true);
            let attempt = activate(&f.store, &row, 1, NOW);
            f.store.deferred_observe(&attempt, &observation).unwrap();
            reduce(&f.store, false, NOW);
            assert_eq!(state(&f.store, &row.request_id), "outcome_pending");
            assert_eq!(retry_counters(&f.store, &row.request_id).0, 0);
            assert!(f.store.deferred_queued(NOW + 1_000_000).unwrap().is_empty());
            assert_eq!(
                f.store
                    .send_log_get(&attempt.effect)
                    .unwrap()
                    .unwrap()
                    .deferred_request_id
                    .as_deref(),
                Some(row.request_id.as_str())
            );
            f.store
                .send_log_settle_state(&attempt.effect, "not_sent")
                .unwrap();
            reduce(&f.store, false, NOW);
            assert_eq!(
                retry_counters(&f.store, &row.request_id),
                (1, 0, NOW + 60_000)
            );
        }
    }

    #[test]
    fn deferred_reducer_outbox_failure_rolls_back_entire_terminalization() {
        let f = Fixture::new();
        let row = activation_row(&f, true);
        let attempt = activate(&f.store, &row, 1, NOW);
        f.store
            .send_log_settle(&attempt.effect, "response", b"done")
            .unwrap();
        f.store
            .store
            .with_conn(|tx| {
                tx.execute_batch(
                    "CREATE TRIGGER reject_outbox BEFORE INSERT ON deferred_outbox
            BEGIN SELECT RAISE(ABORT, 'outbox fault'); END;",
                )
            })
            .unwrap();
        assert!(f
            .store
            .deferred_reduce(false, NOW, crate::runtime::deferred_reducer::decide)
            .is_err());
        assert_eq!(state(&f.store, &row.request_id), "dispatching");
        assert_eq!(
            f.store
                .send_log_get(&attempt.effect)
                .unwrap()
                .unwrap()
                .deferred_request_id
                .as_deref(),
            Some(row.request_id.as_str())
        );
        let kept: bool = f.store.store.with_conn(|tx| tx.query_row("SELECT request_body IS NOT NULL
            AND machine_name = 'Study computer' AND terminal_ms IS NULL AND outbox_pending = 0 FROM deferred_calls", [], |r| r.get(0))).unwrap();
        assert!(kept);
        f.store
            .store
            .with_conn(|tx| tx.execute_batch("DROP TRIGGER reject_outbox;"))
            .unwrap();
        reduce(&f.store, false, NOW);
        assert_eq!(state(&f.store, &row.request_id), "settled");
    }

    #[test]
    fn deferred_reducer_result_caps_preserve_size_and_outcome() {
        for oversized in [false, true] {
            let f = Fixture::new();
            let row = activation_row(&f, true);
            let attempt = activate(&f.store, &row, 1, NOW);
            if !oversized {
                // Seed the byte-accounting boundary directly, independently of
                // the result reservation logic being exercised.
                fill_calls(&f.store, 1, true, false, false);
                f.store
                    .store
                    .with_conn(|tx| {
                        tx.execute(
                            "UPDATE deferred_calls SET result_body = zeroblob(67108864)
                    WHERE request_id = 'seed-0'",
                            [],
                        )?;
                        Ok(())
                    })
                    .unwrap();
            }
            let body = vec![42; if oversized { 1_048_577 } else { 5 }];
            f.store
                .send_log_settle(&attempt.effect, "response", &body)
                .unwrap();
            reduce(&f.store, false, NOW);
            let status = f
                .store
                .deferred_status(&row.request_id, None)
                .unwrap()
                .unwrap();
            assert_eq!(status.state, "settled");
            assert_eq!(status.outcome_kind.as_deref(), Some("recorded"));
            assert!(status.result_body.is_none());
            assert_eq!(status.result_size, Some(body.len() as u64));
        }
    }

    #[tokio::test]
    async fn deferred_crash_worker_reconciles_startup_and_settlement_wake() {
        use crate::runtime::deferred_activation::{Activation, Authorizer};
        use std::sync::Arc;
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;

        struct NoAuthorization;
        #[async_trait::async_trait]
        impl Authorizer for NoAuthorization {
            async fn authorize(
                &self,
                _: &crate::runtime::deferred_activation::Source,
            ) -> Result<subc_protocol::scope::RouteAuthorizeResponse, String> {
                panic!("no endpoint was registered for authorization")
            }
        }

        async fn wait_for(store: &FedStore, id: &str, expected: &str) {
            tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    if state(store, id) == expected {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        }

        for retired in [false, true] {
            let f = Fixture::new();
            let row = activation_row(&f, false);
            activate(&f.store, &row, 1, NOW);
            if retired {
                let mut request = admission(NOW, 2);
                request.target_fingerprint = row.target_fingerprint.clone();
                request.pairing_id = row.pairing_id.clone();
                request.deadline_ms = 1;
                admitted(admit(&f.store, &request, NOW));
                retire(&f);
            }
            let Fixture {
                store,
                root: _,
                _cleanup,
            } = f;
            let store = Arc::new(store);
            let worker = Arc::new(Activation::default());
            let shutdown = CancellationToken::new();
            let task = tokio::spawn(Arc::clone(&worker).run(
                Arc::clone(&store),
                Arc::new(NoAuthorization),
                shutdown.clone(),
            ));
            wait_for(&store, &row.request_id, "outcome_unknown").await;
            if retired {
                assert_eq!(state(&store, "request-2"), "target_gone");
            } else {
                let mut request = admission(NOW, 2);
                request.target_fingerprint = row.target_fingerprint;
                request.pairing_id = row.pairing_id;
                admitted(admit(&store, &request, NOW));
                let row = store.deferred_queued(NOW).unwrap().remove(0);
                let attempt = activate(&store, &row, 2, NOW);
                store
                    .send_log_settle(&attempt.effect, "response", b"done")
                    .unwrap();
                worker.wake.notify_one();
                wait_for(&store, &row.request_id, "settled").await;
                assert_eq!(
                    store
                        .deferred_status(&row.request_id, None)
                        .unwrap()
                        .unwrap()
                        .result_body
                        .as_deref(),
                    Some(b"done".as_slice())
                );
            }
            shutdown.cancel();
            tokio::time::timeout(Duration::from_secs(30), task)
                .await
                .unwrap()
                .unwrap();
            drop(store);
            drop(_cleanup);
        }
    }

    #[test]
    fn deferred_activation_leading_zero_version_and_atomic_intent() {
        let f = Fixture::new();
        let row = activation_row(&f, true);
        let facts = activation_facts(true);
        let attempt = f
            .store
            .deferred_activate(&row, &facts, activation_effect(1), NOW)
            .unwrap()
            .unwrap();
        let (version, affinity, effect): (String, String, String) = f.store.store.with_conn(|conn| conn.query_row(
            "SELECT content_version, typeof(content_version), current_effect_id FROM deferred_calls WHERE request_id = ?1",
            [&row.request_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))).unwrap();
        assert_eq!(version, "0012");
        assert_eq!(affinity, "text");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&effect).unwrap(),
            serde_json::json!({"incarnation":"origin","seq":"1"})
        );
        let intent = f.store.send_log_get(&attempt.effect).unwrap().unwrap();
        assert_eq!(intent.state, "intent");
        assert_eq!(
            intent.deferred_request_id.as_deref(),
            Some(row.request_id.as_str())
        );
        assert_eq!(intent.peer_incarnation.as_deref(), Some("remote"));
        assert!(f
            .store
            .deferred_activate(&row, &facts, activation_effect(2), NOW)
            .unwrap()
            .is_none());
        assert!(f
            .store
            .send_log_get(&activation_effect(2))
            .unwrap()
            .is_none());
        let stale = DeferredAttempt {
            attempt_id: "old".into(),
            ..attempt.clone()
        };
        f.store.deferred_mark_sent(&stale).unwrap();
        assert_eq!(
            f.store
                .deferred_status(&row.request_id, None)
                .unwrap()
                .unwrap()
                .state,
            "dispatching"
        );
        f.store.deferred_mark_sent(&attempt).unwrap();
        assert_eq!(
            f.store
                .deferred_status(&row.request_id, None)
                .unwrap()
                .unwrap()
                .state,
            "sent"
        );
    }

    #[test]
    fn deferred_activation_transaction_definitive_and_transient_checks() {
        for case in [
            "cutoff",
            "pairing",
            "mark",
            "mutability",
            "body",
            "session",
            "absent",
            "cancel",
        ] {
            let f = Fixture::new();
            let mut row = activation_row(&f, true);
            let mut facts = activation_facts(true);
            let mut now = NOW;
            let expected = match case {
                "cutoff" => {
                    now = row.deadline_ms - 60_000;
                    "expired"
                }
                "pairing" => {
                    row.pairing_id = "old pairing".into();
                    "target_gone"
                }
                "mark" => {
                    facts.operation = Some((false, true));
                    "refused_before_send"
                }
                "mutability" => {
                    facts.operation = Some((true, false));
                    "refused_before_send"
                }
                "body" => {
                    facts.max_body = 0;
                    "refused_before_send"
                }
                "session" => {
                    facts.live = false;
                    "queued"
                }
                "absent" => {
                    facts.operation = None;
                    "queued"
                }
                "cancel" => {
                    f.store.deferred_cancel(&row.request_id, None).unwrap();
                    "cancelled"
                }
                _ => unreachable!(),
            };
            assert!(
                f.store
                    .deferred_activate(&row, &facts, activation_effect(1), now)
                    .unwrap()
                    .is_none(),
                "{case}"
            );
            assert_eq!(
                f.store
                    .deferred_status(&row.request_id, None)
                    .unwrap()
                    .unwrap()
                    .state,
                expected,
                "{case}"
            );
            assert!(
                f.store
                    .send_log_get(&activation_effect(1))
                    .unwrap()
                    .is_none(),
                "{case}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn deferred_activation_sweep_includes_offline_and_holds_and_preserves_cancel() {
        let f = Fixture::new();
        let row = activation_row(&f, true);
        let clock = tokio::time::Instant::now();
        f.store
            .deferred_hold(&row.request_id, "target_absent", NOW + 120_000)
            .unwrap();
        assert!(f.store.deferred_queued(NOW).unwrap().is_empty());
        assert_eq!(
            f.store.deferred_next_activation(NOW).unwrap(),
            Some(NOW + 120_000)
        );
        tokio::time::advance(std::time::Duration::from_millis(
            row.deadline_ms - 60_000 - NOW - 1,
        ))
        .await;
        f.store
            .deferred_expiry_sweep(NOW + clock.elapsed().as_millis() as u64)
            .unwrap();
        assert_eq!(
            f.store
                .deferred_status(&row.request_id, None)
                .unwrap()
                .unwrap()
                .state,
            "queued"
        );
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        f.store
            .deferred_expiry_sweep(NOW + clock.elapsed().as_millis() as u64)
            .unwrap();
        let status = f
            .store
            .deferred_status(&row.request_id, None)
            .unwrap()
            .unwrap();
        assert_eq!(status.state, "expired");
        assert_eq!(status.outcome_code.as_deref(), Some("target_absent"));
        f.store.deferred_cancel(&row.request_id, None).unwrap();
        assert_eq!(
            f.store
                .deferred_status(&row.request_id, None)
                .unwrap()
                .unwrap()
                .state,
            "expired"
        );
    }

    #[test]
    fn deferred_capacity_observation_is_durable_and_attempt_fenced() {
        for mutating in [true, false] {
            let f = Fixture::new();
            let row = activation_row(&f, mutating);
            let attempt = f
                .store
                .deferred_activate(&row, &activation_facts(mutating), activation_effect(1), NOW)
                .unwrap()
                .unwrap();
            let observation = DeferredObservation::Received {
                binary: false,
                kind: fed_core::frame::CallFrameKind::Error,
                body: br#"{"code":"fed_deferred_quota_full","message":"full"}"#.to_vec(),
                omitted: false,
            };
            let stale = DeferredAttempt {
                attempt_id: "old".into(),
                ..attempt.clone()
            };
            f.store.deferred_observe(&stale, &observation).unwrap();
            assert!(f
                .store
                .deferred_status(&row.request_id, None)
                .unwrap()
                .unwrap()
                .outcome_code
                .is_none());
            if mutating {
                f.store
                    .deferred_settle_not_sent(&attempt.effect, Some("fed_deferred_quota_full"))
                    .unwrap();
                assert_eq!(
                    f.store
                        .send_log_get(&attempt.effect)
                        .unwrap()
                        .unwrap()
                        .outcome_code
                        .as_deref(),
                    Some("fed_deferred_quota_full")
                );
            }
            f.store.deferred_observe(&attempt, &observation).unwrap();
            f.store
                .deferred_observe(&attempt, &DeferredObservation::TransportLost)
                .unwrap();
            let status = f
                .store
                .deferred_status(&row.request_id, None)
                .unwrap()
                .unwrap();
            assert_eq!(
                status.outcome_code.as_deref(),
                Some("fed_deferred_quota_full")
            );
            assert_eq!(status.state, "dispatching");
            f.store.deferred_cancel(&row.request_id, None).unwrap();
            assert!(f.store.deferred_stop_requested(&attempt).unwrap());
            f.store
                .store
                .with_conn(|conn| {
                    let charged: u64 = conn.query_row(
                        "SELECT charged_attempts FROM deferred_calls WHERE request_id = ?1",
                        [&row.request_id],
                        |r| sql_unsigned(r, 0),
                    )?;
                    assert_eq!(charged, 0);
                    Ok(())
                })
                .unwrap();
        }
    }

    #[test]
    fn deferred_receipts_reservation_peer_and_namespace_boundaries() {
        for (young, active, expected) in [(255, 0, true), (256, 0, false), (255, 1, false)] {
            let f = Fixture::new();
            fill_calls(&f.store, young, true, true, false);
            if active == 1 {
                let mut first = admission(NOW, 1);
                first.namespace = "another-namespace".into();
                admitted(admit(&f.store, &first, NOW));
            }
            let outcome = admit(&f.store, &admission(NOW, 2), NOW);
            if expected {
                admitted(outcome);
            } else {
                refused(outcome, DeferredSubmitRefusal::CapacityFull);
            }
        }
        let f = Fixture::new();
        fill_calls(&f.store, 63, true, false, true);
        admitted(admit(&f.store, &admission(NOW, 1), NOW));
        refused(
            admit(&f.store, &admission(NOW, 2), NOW),
            DeferredSubmitRefusal::CapacityFull,
        );
    }

    #[test]
    fn deferred_receipts_reservation_stack_and_independent_active_boundaries() {
        let f = Fixture::new();
        fill_calls(&f.store, 4095, true, false, false);
        admitted(admit(&f.store, &admission(NOW, 1), NOW));
        refused(
            admit(&f.store, &admission(NOW, 2), NOW),
            DeferredSubmitRefusal::CapacityFull,
        );

        let f = Fixture::new();
        fill_calls(&f.store, 1023, false, false, false);
        admitted(admit(&f.store, &admission(NOW, 1), NOW));
        refused(
            admit(&f.store, &admission(NOW, 2), NOW),
            DeferredSubmitRefusal::CapacityFull,
        );
    }

    #[test]
    fn deferred_receipts_active_body_caps_and_old_terminal_slots() {
        let f = Fixture::new();
        let mut request = admission(NOW, 1);
        request.request_body = vec![0; 16 * 1024 * 1024];
        admitted(admit(&f.store, &request, NOW));
        refused(
            admit(&f.store, &admission(NOW, 2), NOW),
            DeferredSubmitRefusal::CapacityFull,
        );
        terminal(&f.store, &request.request_id, NOW);
        admitted(admit(&f.store, &admission(NOW, 2), NOW));

        let f = Fixture::new();
        fill_calls(&f.store, 256, true, true, false);
        refused(
            admit(&f.store, &admission(NOW, 1), NOW),
            DeferredSubmitRefusal::CapacityFull,
        );
        admitted(admit(
            &f.store,
            &admission(NOW + DEFERRED_YOUNG_TERMINAL_MS, 1),
            NOW + DEFERRED_YOUNG_TERMINAL_MS,
        ));

        let f = Fixture::new();
        for i in 0..4 {
            let mut request = admission(NOW, i);
            request.target_fingerprint = format!("body-peer-{i}");
            request.request_body = vec![0; 16 * 1024 * 1024];
            admitted(admit(&f.store, &request, NOW));
        }
        refused(
            admit(&f.store, &admission(NOW, 5), NOW),
            DeferredSubmitRefusal::CapacityFull,
        );
    }

    #[test]
    fn deferred_receipts_repeat_lookup_and_caps_in_admitting_transaction() {
        let f = Fixture::new();
        let request = admission(NOW, 1);
        let lookup = || {
            f.store
                .deferred_receipt_lookup_at(
                    &request.namespace,
                    request.client_request_id,
                    &request.digest,
                    NOW,
                )
                .unwrap()
        };
        assert_eq!(lookup(), DeferredReceiptLookup::Miss);
        assert_eq!(lookup(), DeferredReceiptLookup::Miss);
        admitted(admit(&f.store, &request, NOW));
        let mut raced = request.clone();
        raced.request_id = "losing-request".into();
        assert_eq!(
            admit(&f.store, &raced, NOW),
            DeferredAdmitOutcome::Existing(DeferredReceipt {
                request_id: request.request_id.clone(),
                state: "queued".into()
            })
        );
        raced.digest = [8; 32];
        refused(
            admit(&f.store, &raced, NOW),
            DeferredSubmitRefusal::RequestIdConflict,
        );
        assert_eq!(counts(&f.store), (1, 1));

        let f = Fixture::new();
        assert_eq!(
            f.store
                .deferred_receipt_lookup_at("agent:sage", id(NOW, 2), &[7; 32], NOW)
                .unwrap(),
            DeferredReceiptLookup::Miss
        );
        fill_calls(&f.store, 64, false, false, true);
        refused(
            admit(&f.store, &admission(NOW, 2), NOW),
            DeferredSubmitRefusal::CapacityFull,
        );
        assert_eq!(counts(&f.store), (64, 0));
    }

    #[test]
    fn deferred_receipts_row_and_receipt_rollback_together() {
        let f = Fixture::new();
        f.store.store.with_conn(|conn| conn.execute_batch(
            "CREATE TRIGGER fail_receipt BEFORE INSERT ON deferred_receipts BEGIN SELECT RAISE(ABORT, 'receipt fault'); END;"
        )).unwrap();
        assert!(f.store.deferred_admit_at(&admission(NOW, 1), NOW).is_err());
        assert_eq!(counts(&f.store), (0, 0));
    }

    #[test]
    fn deferred_receipts_retirement_age_terminal_pruned_and_backward_clock() {
        let f = Fixture::new();
        // The UUID is a day older than insertion; insertion age alone retires it.
        let first = admission(NOW - DEFERRED_YOUNG_TERMINAL_MS, 1);
        let active = admission(NOW, 2);
        admitted(admit(&f.store, &first, NOW));
        admitted(admit(&f.store, &active, NOW));
        terminal(&f.store, &first.request_id, NOW);
        let lookup = |request: &DeferredAdmission, now| {
            f.store
                .deferred_receipt_lookup_at(
                    &request.namespace,
                    request.client_request_id,
                    &request.digest,
                    now,
                )
                .unwrap()
        };
        assert!(matches!(
            lookup(&first, NOW + DEFERRED_RECEIPT_RETENTION_MS),
            DeferredReceiptLookup::Hit(_)
        ));
        f.store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "DELETE FROM deferred_calls WHERE request_id = ?1",
                    [&first.request_id],
                )?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            lookup(&first, NOW),
            DeferredReceiptLookup::Hit(DeferredReceipt {
                request_id: first.request_id.clone(),
                state: "pruned".into(),
            })
        );
        let retired_at = NOW + DEFERRED_RECEIPT_RETENTION_MS + 1;
        assert_eq!(
            lookup(&first, retired_at),
            DeferredReceiptLookup::Refused(DeferredSubmitRefusal::RequestIdExpired)
        );
        assert_eq!(counts(&f.store), (1, 1), "active receipt is never retired");
        assert_eq!(
            lookup(&first, NOW - 1),
            DeferredReceiptLookup::Refused(DeferredSubmitRefusal::RequestIdExpired)
        );
        assert!(matches!(
            lookup(&active, retired_at),
            DeferredReceiptLookup::Hit(_)
        ));

        // A later retirement with an older UUID must not move the boundary back.
        let lower = admission(NOW - 1000, 3);
        admitted(admit(&f.store, &lower, NOW));
        terminal(&f.store, &active.request_id, retired_at);
        assert_eq!(
            core::with_write_transaction(&f.store, |tx| retire_receipts_conn(tx, retired_at))
                .unwrap(),
            1
        );
        terminal(&f.store, &lower.request_id, retired_at + 1);
        assert_eq!(
            core::with_write_transaction(&f.store, |tx| retire_receipts_conn(tx, retired_at + 1))
                .unwrap(),
            1
        );
        let boundary: u64 = f
            .store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT retired_through_ms FROM deferred_retirement_boundary",
                    [],
                    |row| sql_unsigned(row, 0),
                )
            })
            .unwrap();
        assert_eq!(boundary, NOW);
        assert_eq!(
            lookup(&lower, NOW - 10_000),
            DeferredReceiptLookup::Refused(DeferredSubmitRefusal::RequestIdExpired)
        );
    }

    #[test]
    fn deferred_receipts_retirement_boundary_and_deletion_are_atomic() {
        let f = Fixture::new();
        let request = admission(NOW, 1);
        admitted(admit(&f.store, &request, NOW));
        terminal(&f.store, &request.request_id, NOW);
        f.store.store.with_conn(|conn| conn.execute_batch(
            "CREATE TRIGGER fail_retirement BEFORE DELETE ON deferred_receipts BEGIN SELECT RAISE(ABORT, 'retirement fault'); END;"
        )).unwrap();
        let retire = || {
            core::with_write_transaction(&f.store, |tx| {
                retire_receipts_conn(tx, NOW + DEFERRED_RECEIPT_RETENTION_MS + 1)
            })
        };
        assert!(retire().is_err());
        assert_eq!(counts(&f.store), (1, 1));
        f.store
            .store
            .with_conn(|conn| {
                let boundary_rows: u64 = conn.query_row(
                    "SELECT COUNT(*) FROM deferred_retirement_boundary",
                    [],
                    |row| sql_unsigned(row, 0),
                )?;
                assert_eq!(
                    boundary_rows, 0,
                    "failed receipt deletion must roll back boundary advancement"
                );
                conn.execute_batch("DROP TRIGGER fail_retirement")
            })
            .unwrap();
        assert_eq!(retire().unwrap(), 1);
    }

    fn fill_receipts(store: &FedStore, count: u64, same_namespace: bool) {
        core::with_write_transaction(store, |tx| {
            for i in 0..count {
                tx.execute(
                    "INSERT INTO deferred_receipts (namespace, client_request_id, request_id, digest, client_timestamp_ms, inserted_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                    params![if same_namespace { "agent:sage".into() } else { format!("namespace-{i}") },
                        id(NOW, i).to_string(), format!("old-{i}"), [7_u8; 32].as_slice(), sql_integer(NOW)?],
                )?;
            }
            Ok(())
        }).unwrap();
    }

    #[test]
    fn deferred_receipts_caps_namespace_and_stack_and_hit_precedence() {
        for (cap, same_namespace) in [(1024, true), (16384, false)] {
            let f = Fixture::new();
            fill_receipts(&f.store, cap - 1, same_namespace);
            let request = admission(NOW, 20_000);
            admitted(admit(&f.store, &request, NOW));
            refused(
                admit(&f.store, &admission(NOW, 20_001), NOW),
                DeferredSubmitRefusal::ReceiptsFull,
            );
            assert!(matches!(
                admit(&f.store, &request, NOW),
                DeferredAdmitOutcome::Existing(_)
            ));
            let mut conflict = request.clone();
            conflict.digest = [8; 32];
            refused(
                admit(&f.store, &conflict, NOW),
                DeferredSubmitRefusal::RequestIdConflict,
            );
            // Retirement frees receipt space without discarding active receipts.
            admitted(admit(
                &f.store,
                &admission(NOW + DEFERRED_RECEIPT_RETENTION_MS + 1, 20_002),
                NOW + DEFERRED_RECEIPT_RETENTION_MS + 1,
            ));
        }
    }

    #[test]
    fn deferred_receipts_id_time_validation_and_receipt_precedence() {
        let f = Fixture::new();
        let future = admission(NOW + 300_000, 1);
        admitted(admit(&f.store, &future, NOW));
        refused(
            admit(&f.store, &admission(NOW + 300_001, 2), NOW),
            DeferredSubmitRefusal::RequestIdExpired,
        );
        assert!(
            matches!(
                admit(&f.store, &future, NOW - 60_000),
                DeferredAdmitOutcome::Existing(_)
            ),
            "receipt hit precedes clock checks"
        );
        let mut malformed = admission(NOW, 3);
        malformed.client_request_id = uuid::Uuid::new_v4();
        refused(
            admit(&f.store, &malformed, NOW),
            DeferredSubmitRefusal::InvalidRequestId,
        );
        assert_eq!(counts(&f.store), (1, 1));
    }

    #[test]
    fn deferred_import_migration_66_is_empty_and_import_succeeds() {
        let f = Fixture::new();
        drop(f.store);
        let source = export_trust_document(&f.root.join("store.db")).unwrap();
        let target = f.root.join("imported");
        fs::create_dir_all(&target).unwrap();
        drop(FedStore::open(&descriptor(&target)).unwrap());
        import_trust_document(&source.bytes, &target, None).unwrap();
        let store = FedStore::open(&descriptor(&target)).unwrap();
        store
            .store
            .with_conn(|conn| {
                for table in [
                    "deferred_calls",
                    "deferred_receipts",
                    "deferred_retirement_boundary",
                    "deferred_outbox",
                ] {
                    assert!(NEVER_RESTORE_TABLES.contains(&table));
                    assert!(!EPHEMERAL_TABLES.contains(&table));
                    let rows: u64 =
                        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                            sql_unsigned(row, 0)
                        })?;
                    assert_eq!(
                        rows, 0,
                        "{table} must never be seeded by migration/open/import"
                    );
                }
                conn.prepare("SELECT outcome_code, deferred_request_id FROM send_log")?;
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn deferred_access_imported_store_answers_unknown_for_old_request() {
        let f = Fixture::new();
        let admitted = admission(now_unix_ms(), 7);
        assert!(matches!(
            f.store.deferred_admit(&admitted).unwrap(),
            DeferredAdmitOutcome::Admitted(_)
        ));
        assert!(f
            .store
            .deferred_status(&admitted.request_id, Some(&admitted.namespace))
            .unwrap()
            .is_some());
        drop(f.store);
        let document = export_trust_document(&f.root.join("store.db")).unwrap();
        let target = f.root.join("imported");
        fs::create_dir_all(&target).unwrap();
        import_trust_document(&document.bytes, &target, None).unwrap();
        let store = FedStore::open(&descriptor(&target)).unwrap();
        assert!(store
            .deferred_status(&admitted.request_id, None)
            .unwrap()
            .is_none());
        assert!(store
            .deferred_cancel(&admitted.request_id, Some(&admitted.namespace))
            .unwrap()
            .is_none());
    }

    #[test]
    fn deferred_import_each_deferred_table_refuses_without_clearing() {
        let source = Fixture::new();
        drop(source.store);
        let document = export_trust_document(&source.root.join("store.db")).unwrap();
        for table in [
            "deferred_calls",
            "deferred_receipts",
            "deferred_retirement_boundary",
            "deferred_outbox",
        ] {
            let target = source.root.join(table);
            fs::create_dir_all(&target).unwrap();
            let store = FedStore::open(&descriptor(&target)).unwrap();
            admitted(admit(&store, &admission(NOW, 1), NOW));
            drop(store);
            let conn = Connection::open(target.join("store.db")).unwrap();
            // An orphan outbox fixture isolates that table's import gate from
            // the call-row gate; production writes both in one transaction.
            conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
            if table != "deferred_calls" {
                conn.execute("DELETE FROM deferred_calls", []).unwrap();
            }
            if table != "deferred_receipts" {
                conn.execute("DELETE FROM deferred_receipts", []).unwrap();
            }
            if table == "deferred_retirement_boundary" {
                conn.execute(
                    "INSERT INTO deferred_retirement_boundary VALUES (1, ?1)",
                    [sql_integer(NOW).unwrap()],
                )
                .unwrap();
            }
            if table == "deferred_outbox" {
                conn.execute("INSERT INTO deferred_outbox (request_id, created_ms, not_before_ms) VALUES ('request-1', ?1, ?1)", [sql_integer(NOW).unwrap()]).unwrap();
            }
            drop(conn);
            let error = import_trust_document(&document.bytes, &target, None)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(table) && error.contains("not empty"),
                "{error}"
            );
            let conn = Connection::open(target.join("store.db")).unwrap();
            let rows: u64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    sql_unsigned(row, 0)
                })
                .unwrap();
            assert_eq!(rows, 1);
        }
    }

    #[test]
    fn deferred_import_fences_future_old_id_with_ten_minute_margin() {
        let old = Fixture::new();
        let old_request = admission(NOW + 5 * 60_000, 1);
        admitted(admit(&old.store, &old_request, NOW));
        drop(old.store);
        let document = export_trust_document(&old.root.join("store.db")).unwrap();
        let target = old.root.join("restored");
        let imported_at = NOW - 60_000;
        trust::import_trust_document_with_clock(&document.bytes, &target, None, || imported_at)
            .unwrap();
        let store = FedStore::open(&descriptor(&target)).unwrap();
        let boundary = imported_at + 10 * 60_000;
        refused(
            admit(&store, &old_request, NOW),
            DeferredSubmitRefusal::RequestIdExpired,
        );
        for (i, timestamp) in [imported_at - 1, imported_at, boundary - 1, boundary]
            .into_iter()
            .enumerate()
        {
            refused(
                admit(&store, &admission(timestamp, 10 + i as u64), boundary),
                DeferredSubmitRefusal::RequestIdExpired,
            );
        }
        admitted(admit(&store, &admission(boundary + 1, 20), boundary + 1));
        assert_eq!(counts(&store), (1, 1));
        let lost_exists: bool = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM deferred_calls WHERE request_id = ?1)",
                    [&old_request.request_id],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert!(
            !lost_exists,
            "a lost request has no status row after trust import"
        );
    }

    #[test]
    fn deferred_import_migration_66_preserves_existing_send_log_and_projects_new_fields() {
        let root = std::env::temp_dir().join(format!("deferred-upgrade-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let old = open_sqlite(&descriptor(&root)).unwrap();
        let boundary = MIGRATIONS
            .iter()
            .position(|migration| migration.version == 66)
            .unwrap();
        assert_eq!(MIGRATIONS[boundary - 1].version, 65);
        old.migrate("fed", &MIGRATIONS[..boundary]).unwrap();
        old.with_conn(|conn| {
            conn.execute(
                "INSERT INTO send_log (incarnation, seq, peer_fp, state, module, name, mutating, created_ms)
                 VALUES ('origin', 1, 'peer', 'intent', 'module', 'name', 1, ?1)", [sql_integer(NOW)?],
            )?;
            Ok(())
        }).unwrap();
        drop(old);
        let store = FedStore::open(&descriptor(&root)).unwrap();
        let effect = EffectRef {
            incarnation: "origin".into(),
            seq: 1,
        };
        let legacy = store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(legacy.state, "intent");
        assert_eq!(legacy.outcome_code, None);
        assert_eq!(legacy.deferred_request_id, None);
        store.store.with_conn(|conn| {
            conn.execute("UPDATE send_log SET outcome_code = 'fed_busy', deferred_request_id = 'request-1'", [])?;
            for table in ["deferred_calls", "deferred_receipts", "deferred_retirement_boundary", "deferred_outbox"] {
                let rows: u64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| sql_unsigned(row, 0))?;
                assert_eq!(rows, 0);
            }
            Ok(())
        }).unwrap();
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.outcome_code.as_deref(), Some("fed_busy"));
        assert_eq!(row.deferred_request_id.as_deref(), Some("request-1"));
        let outstanding = store.send_log_unsettled().unwrap();
        assert_eq!(outstanding, vec![row]);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
}
