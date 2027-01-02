//! Repair policy for the Connected Devices store.

use super::{
    audit::append_audit_rows_tx, core::with_write_transaction, ledger::retire_serving_ledger_conn,
    migrations::CHAIN, now_unix_ms, trust::trust_store_descriptor, AuditEvent, FedStore,
};
use cortexkit_store::{
    repair::{
        acknowledge_repair, refusal, repair_sqlite, Missing, RepairEnd, RepairRefusal, RepairRules,
        RepairStep, Repaired, Settled, TableKind, TableRule,
    },
    StoreError,
};
use fed_core::{identity::PublicKey, share::SHARE_ID_WINDOW};
use rusqlite::{params, types::Value, Connection, Transaction};
use std::{collections::BTreeSet, path::Path};

macro_rules! table_rules {
    ($($kind:ident: [$($name:literal),* $(,)?]),* $(,)?) => {
        &[$($(TableRule { name: $name, kind: TableKind::$kind },)*)*]
    };
}

const TABLES: &[TableRule] = table_rules! {
    Rebuilt: [
        "android_key_list", // Fetched when Android proof verification needs Google's key list.
        "app_versions", // The app names its version in its hello.
        "peer_catalogs", // The peer sends its catalog again on reconnect.
        "rdv_candidates", // The rendezvous registry supplies candidates again on refresh.
        "wan_reachability_verdicts", // The controller repeats the probe for the current network.
    ],
    Judged: [
        "dedup_ledger", // Expire past effects whose answers may have been lost.
        "fed_audit", // Leave the gap for the audit chain's normal break handling.
        "ledger_confirmed_ranges", // Expire uncertain confirmations before forgetting the ranges.
        "ledger_meta", // Settlement raises floors here; any doubt about an original row is fatal.
        "ledger_peer_usage", // Expire affected effects and recount surviving reservations.
        "rdv_relay_attempts", // Notes on past connections for a search for faults; nothing is decided by them.
        "send_log", // Count uncertain outcomes; the origin's sequence counter is separate.
        "share_calls", // Advance the UUID boundary so a missing call cannot be admitted again.
        "share_prune_boundary", // Replace uncertain share boundaries conservatively.
    ],
    Promise: [
        "account_standing",
        "android_proofs",
        "approval_key_removals",
        "ceremony_sequence",
        "computer_add_introduced",
        "computer_add_journal",
        "computer_add_runs",
        "computer_approvals",
        "consent_keys",
        "cpair_peer_evidence",
        "cpair_windows",
        "device_access_choices",
        "device_access_replays",
        "device_access_revisions",
        "device_binding",
        "device_configuration_state",
        "device_removal_other_operations",
        "device_removed_outbox",
        "direct_phone_pairings",
        "exposure_set",
        "fed_audit_age_cutoff",
        "fed_audit_breaks",
        "fed_audit_checkpoint",
        "fed_counters",
        "fed_enrollment_previous_seal",
        "fed_enrollment_seal_intent",
        "fed_enrollment_state",
        "fed_exposure",
        "fed_identity",
        "fed_migration_markers",
        "fed_roster_revision",
        "federated_scope_epochs",
        "fleet_answers",
        "fleet_containers_seen",
        "fleet_outbox",
        "fleet_record_keys_seen",
        "fleet_removals",
        "fleet_settings_kept",
        "hub",
        "hub_detachment",
        "hub_joined",
        "hub_leave_intent",
        "hub_local_pin",
        "hub_local_state",
        "hub_move_binding",
        "hub_move_pending",
        "hub_peer_choices",
        "introduced_computers",
        "introduction_marks",
        "introduction_questions",
        "introductions_made",
        "introductions_received",
        "ledger_incarnation_generation",
        "legacy_unattributed_fence",
        "local_org_authority",
        "new_computer_guesses",
        "org_authority_floor",
        "org_authority_regression",
        "own_app_keys",
        "paired_devices",
        "peer_epoch_poison",
        "peer_facts",
        "peer_keys",
        "peer_sharing",
        "permission_groups",
        "permission_recovery_acks",
        "permission_recovery_conflict_overflow",
        "permission_recovery_conflicts",
        "permission_recovery_containers",
        "permission_recovery_debts",
        "permission_recovery_done",
        "permission_recovery_guards",
        "permission_recovery_holds",
        "permission_recovery_incidents",
        "permission_recovery_intents",
        "permission_recovery_overrides",
        "permission_recovery_pages",
        "permission_recovery_questions",
        "permission_recovery_receipts",
        "permission_recovery_schema",
        "permission_recovery_skip_overflow",
        "permission_recovery_skips",
        "permission_recovery_starts",
        "presence_opt_ins",
        "qr_account_devices",
        "qr_account_snapshot",
        "qr_credential_selector",
        "qr_foreign_attempts",
        "qr_pairing_windows",
        "rdv_ack_outbox",
        "rdv_device_notice_seen",
        "rdv_join_notices",
        "rdv_own_registry_name",
        "rdv_pairing_ceremonies",
        "rdv_pairing_windows",
        "rdv_peer_accounts",
        "rdv_registry_approval_keys",
        "rdv_registry_platform",
        "rdv_supersession",
        "rdv_tombstone_revision",
        "rdv_tombstone_summary",
        "rdv_tombstones",
        "remote_pair_grants",
        "remote_pair_groups",
        "remote_pair_opens",
        "remote_pair_permissions",
        "remote_pair_profile_commits",
        "remote_pair_receipts",
        "remote_pair_windows",
        "replacements",
        "roster",
        "tap_key_removals",
        "trust_restore_unconfirmed",
        "unpaired_computers",
        "unpaired_devices",
        "waiting_cards",
    ],
};

struct Rules<F> {
    now_ms: F,
}

impl<F: Fn() -> u64> RepairRules for Rules<F> {
    fn tables(&self) -> &[TableRule] {
        TABLES
    }

    fn accept(&self, new: &Connection) -> Result<(), RepairRefusal> {
        let version = CHAIN.check(new, "fed").map_err(|error| {
            RepairRefusal::new("schema_version_unreadable", None, error.to_string())
        })?;
        // A harmless step can be served but may have changed what repair must preserve.
        if version.migrated.store_ahead() {
            return Err(RepairRefusal::new(
                "database_newer",
                None,
                format!(
                    "schema version {} exceeds chain maximum {}",
                    version.migrated.recorded, version.migrated.chain_max
                ),
            ));
        }
        Ok(())
    }

    fn settle(&self, tx: &Transaction<'_>, missing: &[Missing]) -> Result<Settled, RepairRefusal> {
        settle(tx, missing, (self.now_ms)())
    }
}

fn settle(
    tx: &Transaction<'_>,
    missing: &[Missing],
    now_ms: u64,
) -> Result<Settled, RepairRefusal> {
    let damaged = |table| missing.iter().any(|entry| entry.table == table);
    if damaged("ledger_meta") {
        return Err(RepairRefusal::new(
            "ledger_meta_missing",
            Some("ledger_meta"),
            "the original serving high-water marks and expired floors must be intact",
        ));
    }
    let usage_lost = damaged("ledger_peer_usage");
    let ranges_lost = damaged("ledger_confirmed_ranges");
    let ledger_lost = missing.iter().find(|entry| entry.table == "dedup_ledger");
    if usage_lost || ranges_lost || ledger_lost.is_some() {
        let peers = if usage_lost || ranges_lost {
            None
        } else {
            ledger_lost.and_then(known_peers)
        };
        settle_ledger(tx, peers, usage_lost)
            .map_err(|error| settle_error("dedup_ledger", error))?;
    }
    if damaged("share_calls") || damaged("share_prune_boundary") {
        settle_shares(tx, now_ms).map_err(|error| settle_error("share_prune_boundary", error))?;
    }
    Ok(Settled::default())
}

fn settle_error(table: &str, error: rusqlite::Error) -> RepairRefusal {
    RepairRefusal::new(refusal::CHECK_FAILED, Some(table), error.to_string())
}

fn known_peers(missing: &Missing) -> Option<BTreeSet<String>> {
    // When the evidence does not account for every row, a surviving neighbor's
    // peer does not tell us who owned the missing rows in between.
    if !missing.exact || missing.unconfirmed.is_some() {
        return None;
    }
    let mut peers = BTreeSet::new();
    let mut add = |value: Option<&Value>| {
        if let Some(Value::Text(peer)) = value {
            peers.insert(peer.clone());
            Some(())
        } else {
            None
        }
    };
    for row in &missing.rows {
        add(row.column("peer_fp"))?;
    }
    for row in &missing.disputed {
        for columns in std::iter::once(&row.table)
            .chain(row.index.as_ref())
            .chain(row.unreferenced.as_ref())
        {
            add(columns
                .iter()
                .find_map(|(name, value)| name.eq_ignore_ascii_case("peer_fp").then_some(value)))?;
        }
    }
    (!peers.is_empty()).then_some(peers)
}

fn settle_ledger(
    tx: &Transaction<'_>,
    peers: Option<BTreeSet<String>>,
    usage_lost: bool,
) -> rusqlite::Result<()> {
    let peers = match peers {
        Some(peers) => peers,
        // Metadata outlives both the roster and a peer's answer rows.
        None => tx
            .prepare("SELECT DISTINCT peer_fp FROM ledger_meta")?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?,
    };
    for peer in peers {
        if usage_lost {
            // An untrusted generation must not exempt rows from quota. The
            // retirement helper recounts admitted rows into the replacement.
            tx.execute(
                "INSERT INTO ledger_peer_usage
                    (peer_fp, row_count, reserved_bytes, settled_bytes, superseded_through_generation)
                 VALUES (?1, 0, 0, 0, '0')
                 ON CONFLICT(peer_fp) DO UPDATE SET superseded_through_generation = '0'",
                [&peer],
            )?;
        }
        retire_serving_ledger_conn(tx, &peer)?;
    }
    Ok(())
}

// Cover ordinary clock skew even if every surviving share was from a clock
// that did not run ahead. Losing a row must not make its ID look unused.
const MIN_SHARE_LEAD_MS: u64 = 120_000;

fn settle_shares(tx: &Transaction<'_>, now_ms: u64) -> rusqlite::Result<()> {
    let now = super::core::sql_integer(now_ms)?;
    let min_lead = super::core::sql_integer(MIN_SHARE_LEAD_MS)?;
    let max_lead = super::core::sql_integer(SHARE_ID_WINDOW.as_millis())?;
    // Of every class: the boundary does nothing to a device that never shares.
    let mut devices = tx.prepare("SELECT peer_pubkey_hex FROM roster")?;
    let mut mark_device = tx.prepare(
        "INSERT INTO share_prune_boundary (peer_fp, through_uuid_ms) VALUES (?1, ?2)
         ON CONFLICT(peer_fp) DO UPDATE SET
            through_uuid_ms = MAX(through_uuid_ms, excluded.through_uuid_ms)",
    )?;
    for device in devices.query_map([], |row| row.get::<_, String>(0))? {
        let key = PublicKey::from_hex(&device?).map_err(|error| {
            rusqlite::Error::InvalidParameterName(format!("roster key: {error}"))
        })?;
        mark_device.execute(params![key.fingerprint(), now + min_lead.min(max_lead)])?;
    }
    tx.execute(
        "WITH peers AS (
            SELECT peer_fp FROM share_calls
            UNION SELECT peer_fp FROM share_prune_boundary
         ), times AS (
            SELECT peer_fp, MAX(uuid_ms) AS newest, MAX(uuid_ms - created_ms) AS lead
              FROM share_calls GROUP BY peer_fp
         )
         INSERT INTO share_prune_boundary (peer_fp, through_uuid_ms)
         SELECT peers.peer_fp,
                MAX(COALESCE(times.newest, 0), ?1 + MIN(?3, MAX(?2, COALESCE(times.lead, 0))))
         FROM peers LEFT JOIN times USING (peer_fp) WHERE true
         ON CONFLICT(peer_fp) DO UPDATE SET
            through_uuid_ms = MAX(through_uuid_ms, excluded.through_uuid_ms)",
        params![now, min_lead, max_lead],
    )?;
    Ok(())
}

/// Summary of the data that the repair could not verify or recover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreRepairSummary {
    pub audit_gap: bool,
    pub unknown_send_outcomes: u64,
    pub send_outcome_bound_exceeds_capacity: bool,
}

impl From<&Repaired> for StoreRepairSummary {
    fn from(report: &Repaired) -> Self {
        let unknown_send_outcomes = report
            .missing
            .iter()
            .find(|entry| entry.table == "send_log")
            .map_or(0, |entry| send_outcome_bound(entry, report.kept.bytes));
        Self {
            audit_gap: report
                .missing
                .iter()
                .any(|entry| entry.table == "fed_audit"),
            unknown_send_outcomes,
            // Even the smallest send_log row needs more than 16 bytes: the
            // SQLite record header for 11 columns and at least five bytes of
            // text for its state. Allow the entire kept copy for those rows.
            send_outcome_bound_exceeds_capacity: unknown_send_outcomes > report.kept.bytes / 16,
        }
    }
}

fn send_outcome_bound(entry: &Missing, kept_bytes: u64) -> u64 {
    let lost = if entry.exact {
        entry.rows.len() as u64
    } else {
        range_bound(&entry.ranges, kept_bytes).max(entry.rows.len() as u64)
    };
    let unconfirmed = entry
        .unconfirmed
        .as_ref()
        .map_or(0, |rows| range_bound(&rows.ranges, kept_bytes));
    lost.saturating_add(unconfirmed)
        .saturating_add(entry.disputed.len() as u64)
}

fn range_bound(ranges: &[cortexkit_store::repair::RowRange], kept_bytes: u64) -> u64 {
    // A row needs at least one byte in the source files. This is a conservative
    // bound when damage leaves no readable end to a range of row IDs.
    ranges.iter().fold(0_u64, |total, range| {
        let count = range
            .first
            .zip(range.last)
            .map_or(kept_bytes, |(first, last)| {
                last.abs_diff(first).saturating_add(1).min(kept_bytes)
            });
        total.saturating_add(count).min(kept_bytes)
    })
}

/// The result of attempting to repair a store that is not open.
#[derive(Debug, PartialEq, Eq)]
pub enum StoreRepairOutcome {
    Repaired(StoreRepairSummary),
    NotRepairable(RepairRefusal),
    NoSpace { needed_bytes: u64, free_bytes: u64 },
    InUse,
    NotDamaged,
}

/// Repair an offline Connected Devices store without migrating it.
pub fn repair_store(
    path: &Path,
    progress: &mut dyn FnMut(RepairStep),
) -> Result<StoreRepairOutcome, StoreError> {
    repair_with_clock(path, now_unix_ms, progress)
}

fn repair_with_clock(
    path: &Path,
    now_ms: impl Fn() -> u64,
    progress: &mut dyn FnMut(RepairStep),
) -> Result<StoreRepairOutcome, StoreError> {
    let descriptor = trust_store_descriptor(path);
    let result = repair_sqlite(&descriptor, &Rules { now_ms }, progress)?;
    match result {
        RepairEnd::Repaired(report) => Ok(StoreRepairOutcome::Repaired((&report).into())),
        RepairEnd::NotDamaged => Ok(StoreRepairOutcome::NotDamaged),
        RepairEnd::NotRepairable(reason) if reason.code == refusal::FILES_IN_USE => {
            Ok(StoreRepairOutcome::InUse)
        }
        RepairEnd::NotRepairable(reason) => Ok(StoreRepairOutcome::NotRepairable(reason)),
        RepairEnd::NoSpace {
            needed_bytes,
            free_bytes,
            ..
        } => Ok(StoreRepairOutcome::NoSpace {
            needed_bytes,
            free_bytes,
        }),
        _ => Err(StoreError::Backend(
            "unrecognized store repair result".into(),
        )),
    }
}

impl FedStore {
    /// Record a finished repair before acknowledging it, so a failed audit write is retried.
    pub fn acknowledge_finished_repair(&self) -> Result<Option<StoreRepairSummary>, StoreError> {
        let Some(report) = self.store.finished_repair()? else {
            return Ok(None);
        };
        let summary = StoreRepairSummary::from(&report);
        let written = with_write_transaction(self, |tx| {
            // The kept copy's name identifies the repair even across a crash
            // between the durable audit write and the filesystem acknowledgement.
            let exists = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fed_audit
                  WHERE module = 'callosum' AND tool = 'store_repair' AND incarnation = ?1
                    AND decision = 'store_repaired')",
                [&report.kept.name],
                |row| row.get::<_, bool>(0),
            )?;
            if exists {
                return Ok(false);
            }
            append_audit_rows_tx(
                tx,
                &[AuditEvent {
                    ts_unix_ms: now_unix_ms(),
                    peer_fingerprint: String::new(),
                    incarnation: report.kept.name.clone(),
                    seq: 0,
                    module: "callosum".into(),
                    tool: "store_repair".into(),
                    decision: "store_repaired".into(),
                    outcome: None,
                    duration_ms: None,
                    detail: Some(format!(
                        "audit_gap={};unknown_send_outcomes={}",
                        summary.audit_gap, summary.unknown_send_outcomes
                    )),
                }],
            )?;
            Ok(true)
        })?;
        if written {
            self.notify_audit_append(1);
        }
        acknowledge_repair(
            &trust_store_descriptor(&self.database_path),
            &report.kept.name,
        )?;
        Ok(Some(summary))
    }
}

#[cfg(test)]
#[path = "repair_tests.rs"]
mod tests;
