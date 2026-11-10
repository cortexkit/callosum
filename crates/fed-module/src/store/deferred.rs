//! Origin-side deferred admission and submission replay protection.

use super::*;
use rusqlite::{params, Connection};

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

fn queued_terminal_conn(
    tx: &Connection,
    id: &str,
    state: &str,
    code: &str,
    now: u64,
) -> rusqlite::Result<()> {
    let Some(fingerprint): Option<String> = tx
        .query_row(
            "SELECT target_fingerprint FROM deferred_calls WHERE request_id = ?1",
            [id],
            |r| r.get(0),
        )
        .optional()?
    else {
        return Ok(());
    };
    let mut machine_name = fingerprint.clone();
    for (peer, _) in super::roster::roster_entries_conn(tx)? {
        if peer.fingerprint() == fingerprint {
            machine_name = tx
                .query_row(
                    "SELECT registry_name FROM rdv_registry_platform WHERE peer_pubkey_hex = ?1",
                    [peer.to_hex()],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()?
                .flatten()
                .unwrap_or(fingerprint);
            break;
        }
    }
    let changed = tx.execute(
        "UPDATE deferred_calls SET state = ?2, outcome_kind = 'never_ran',
         outcome_code = ?3, terminal_ms = ?4, request_body = NULL, result_size = 0,
         machine_name = ?5, outbox_pending = 1
         WHERE request_id = ?1 AND state = 'queued'",
        params![
            id,
            state,
            code,
            sql_seq(now, "terminal time")?,
            machine_name
        ],
    )?;
    if changed != 0 {
        tx.execute(
            "INSERT OR IGNORE INTO deferred_outbox (request_id, created_ms, not_before_ms)
            VALUES (?1, ?2, ?2)",
            params![id, sql_seq(now, "outbox time")?],
        )?;
    }
    Ok(())
}

impl FedStore {
    pub(crate) fn deferred_next_activation(&self, now: u64) -> Result<Option<u64>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT MIN(not_before_ms) FROM deferred_calls WHERE state = 'queued'
                AND stop_requested = 0 AND not_before_ms > ?1",
                [sql_seq(now, "activation time")?],
                |r| r.get(0),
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
                mutating: r.get(7)?, body: r.get(8)?, deadline_ms: r.get(9)?,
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
        core::with_write_transaction(self, |tx| {
            let eligible: Option<(bool, u64, u64)> = tx
                .query_row(
                    "SELECT stop_requested, deadline_ms, not_before_ms FROM deferred_calls
                 WHERE request_id = ?1 AND state = 'queued'",
                    [&row.request_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((stop, deadline, not_before)) = eligible else {
                return Ok(None);
            };
            let mut pairing_id = None;
            for (peer, entry) in super::roster::roster_entries_conn(tx)? {
                if peer.fingerprint() == row.target_fingerprint
                    && entry.effective_verified()
                    && !rdv_is_tombstoned_conn(tx, &peer.to_hex())?
                {
                    let counter: u64 = tx.query_row(
                        "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
                        [peer.to_hex()],
                        |r| r.get(0),
                    )?;
                    pairing_id = Some(format!("{}:{}", self.incarnation(), counter));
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
                result_body = NULL, result_size = NULL WHERE request_id = ?1",
                params![
                    row.request_id,
                    attempt.attempt_id,
                    deferred_effect_id(&attempt.effect),
                    facts.content_version
                ],
            )?;
            Ok(Some(attempt))
        })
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
            let (kind, body, code) = match observation {
                DeferredObservation::Received {
                    kind,
                    body,
                    omitted,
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
                    (kind, Some(body.as_slice()), code)
                }
                DeferredObservation::TransportLost => ("transport_lost", None, None),
                DeferredObservation::PurePostDispatchError => {
                    ("pure_post_dispatch_error", None, None)
                }
            };
            tx.execute("UPDATE deferred_calls SET outcome_kind = ?4, outcome_code = ?5,
                result_body = ?6, result_size = ?7 WHERE request_id = ?1 AND current_attempt_id = ?2
                AND current_effect_id = ?3 AND state IN ('dispatching', 'sent', 'outcome_pending')
                AND (outcome_kind IS NULL OR outcome_kind IN ('transport_lost', 'received_advisory', 'pure_post_dispatch_error'))",
                params![attempt.request_id, attempt.attempt_id, deferred_effect_id(&attempt.effect),
                    kind, code, body.filter(|body| body.len() <= 1_048_576), body.map(|body| body.len() as u64)])?;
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
                result_size: row.get(7)?,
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
                let fingerprint: String = tx.query_row(
                    "SELECT target_fingerprint FROM deferred_calls WHERE request_id = ?1",
                    [request_id],
                    |row| row.get(0),
                )?;
                let mut machine_name = fingerprint.clone();
                for (peer, _) in super::roster::roster_entries_conn(tx)? {
                    if peer.fingerprint() == fingerprint {
                        machine_name = tx.query_row("SELECT registry_name FROM rdv_registry_platform WHERE peer_pubkey_hex = ?1", [peer.to_hex()], |row| row.get::<_, Option<String>>(0)).optional()?.flatten().unwrap_or(fingerprint);
                        break;
                    }
                }
                tx.execute(
                    "UPDATE deferred_calls SET state = 'cancelled', stop_requested = 1,
                    stop_reason = 'cancelled', terminal_ms = ?2, request_body = NULL,
                    outcome_kind = 'never_ran', outcome_code = 'cancelled', result_size = 0,
                    machine_name = ?3, outbox_pending = 1
                    WHERE request_id = ?1 AND state = 'queued'",
                    params![
                        request_id,
                        sql_seq(now_unix_ms(), "terminal_ms")?,
                        machine_name
                    ],
                )?;
                tx.execute(
                    "INSERT OR IGNORE INTO deferred_outbox (request_id, created_ms, not_before_ms)
                    VALUES (?1, ?2, ?2)",
                    params![request_id, sql_seq(now_unix_ms(), "outbox time")?],
                )?;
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
                  request_body, admitted_ms, deadline_ms, state, not_before_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'queued', ?12)",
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
            |row| row.get(0),
        )
        .optional()?;
    let imported: Option<u64> = conn
        .query_row(
            "SELECT applied_ms FROM fed_migration_markers WHERE name = ?1",
            [TRUST_IMPORT_MARKER],
            |row| row.get(0),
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
                row.get::<_, u64>(2)?,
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
            DEFERRED_RECEIPTS_PER_NAMESPACE,
            DEFERRED_RECEIPTS_PER_STACK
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
            SUM(CASE WHEN target_fingerprint = ?1 AND (state IN ({ACTIVE_STATES}) OR terminal_ms IS NULL OR terminal_ms > ?3) THEN 1 ELSE 0 END) >= 256
         OR SUM(CASE WHEN namespace = ?2 AND (state IN ({ACTIVE_STATES}) OR terminal_ms IS NULL OR terminal_ms > ?3) THEN 1 ELSE 0 END) >= 64
         OR SUM(CASE WHEN state IN ({ACTIVE_STATES}) OR terminal_ms IS NULL OR terminal_ms > ?3 THEN 1 ELSE 0 END) >= 4096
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
            [], |row| Ok((row.get(0)?, row.get(1)?)),
        )).unwrap()
    }

    fn terminal(store: &FedStore, request: &str, at: u64) {
        store.store.with_conn(|conn| {
            conn.execute("UPDATE deferred_calls SET state = 'settled', terminal_ms = ?2, request_body = NULL WHERE request_id = ?1", params![request, at])?;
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
                        if same_peer { "peer".into() } else { format!("peer-{i}") }, NOW,
                        if young_terminal { "settled" } else { "queued" }, young_terminal.then_some(NOW)],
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
                        |r| r.get(0),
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
                    |row| row.get(0),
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
                    |row| row.get(0),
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
                        id(NOW, i).to_string(), format!("old-{i}"), [7_u8; 32].as_slice(), NOW],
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
        assert_eq!(STORE_SCHEMA_VERSION, 66);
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
                            row.get(0)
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
                    [NOW],
                )
                .unwrap();
            }
            if table == "deferred_outbox" {
                conn.execute("INSERT INTO deferred_outbox (request_id, created_ms, not_before_ms) VALUES ('request-1', ?1, ?1)", [NOW]).unwrap();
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
                    row.get(0)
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
                 VALUES ('origin', 1, 'peer', 'intent', 'module', 'name', 1, ?1)", [NOW],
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
                let rows: u64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0))?;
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
