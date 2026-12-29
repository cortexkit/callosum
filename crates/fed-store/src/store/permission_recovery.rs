//! Local recovery state is not a source of permission authority. The schema
//! keeps incident scope, immutable evidence, and fleet-scoped delivery fences
//! separate so callers can commit each transition in one write transaction.
//!
//! Insert the incident and optional first start together; compare a retry with
//! the stored scope and witnesses rather than replacing either row. When the
//! current fleet's active set changes, record its token and renew membership in
//! the same transaction. The hold row links the token to the membership value
//! in the fleet key book sent to guards. Changes to other fleets cannot update
//! the current fleet's membership. An acknowledgment must match the token,
//! live registration and this carrier process's lifetime, not just the module ID.
//!
//! Freeze the local pages, receipt body and exact container bytes together
//! after validating a stable guard inventory and the publication bounds.
//! Retained bytes can refill a missing bucket key, but cannot prove what the
//! bucket currently holds or replace signature verification. Store writers
//! append evidence, never replace or age it out.
//! Terminal transitions commit with the corresponding done intent or override
//! and, on final release, the new membership and per-guard catch-up debts.
//! The question positions are reusable slots for the last 64 excluded names;
//! keep the newest post-book question with its registration on the debt row.

use super::*;

#[path = "permission_recovery_debt.rs"]
mod permission_recovery_debt;
pub(super) use permission_recovery_debt::invalidate_debt_books;
pub use permission_recovery_debt::{DebtGuard, DebtQuestion, DebtQuestions, DebtResync};

#[path = "permission_recovery_hold.rs"]
mod hold;
pub use hold::{
    FleetBookPermissions, RecoveryGuardAck, RecoveryGuardAckWrite, RecoveryHoldWrite,
    RecoveryIncidentScope,
};

#[path = "permission_recovery_status.rs"]
mod status;
pub use status::{
    RecoveryStoredDone, RecoveryStoredPhase, RecoveryStoredStart, RecoveryStoredStatus,
};

#[cfg(test)]
#[path = "permission_recovery_tests.rs"]
mod tests;

// Used with a fleet row aliased as `f`. Terminal incidents still need those
// removals to supply other witnesses, including removals made after the freeze.
pub(super) const FLEET_HAS_RECOVERY: &str = "EXISTS (
    SELECT 1 FROM permission_recovery_incidents i WHERE i.fleet_id = f.fleet_id
)";

pub(super) const QUEUED_REMOVAL: &str = "f.kind IN ('revoke', 'deny')";

const MAX_SKIPPED_REMOVALS: i64 = 256;

/// Fleet-scoped removal evidence that still blocks recovery. Overflow cannot
/// be cleared by verification because the store no longer knows what it lost.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoverySkippedRemovals {
    pub bucket_keys: Vec<String>,
    pub overflow: bool,
}

impl RecoverySkippedRemovals {
    pub fn blocks_recovery(&self) -> bool {
        self.overflow || !self.bucket_keys.is_empty()
    }
}

/// Read inside the transaction that freezes a receipt or commits a release.
/// Do not use a status read as proof that the commit is safe.
pub(super) fn skipped_removal_blockers(
    conn: &rusqlite::Connection,
    fleet: &str,
) -> rusqlite::Result<RecoverySkippedRemovals> {
    let mut query = conn.prepare_cached(
        "SELECT DISTINCT bucket_key FROM permission_recovery_skips WHERE fleet_id = ?1
         UNION ALL SELECT NULL FROM permission_recovery_skip_overflow WHERE fleet_id = ?1
         ORDER BY 1",
    )?;
    let mut rows = query.query([fleet])?;
    let mut blockers = RecoverySkippedRemovals::default();
    while let Some(row) = rows.next()? {
        match row.get::<_, Option<String>>(0)? {
            Some(key) => blockers.bucket_keys.push(key),
            None => blockers.overflow = true,
        }
    }
    Ok(blockers)
}

pub(super) fn remember_removal_skip(
    tx: &rusqlite::Transaction<'_>,
    fleet: &str,
    key: &str,
    hash: &str,
    digest: Option<&str>,
) -> rusqlite::Result<()> {
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO permission_recovery_skips
             (fleet_id, bucket_key, container_digest, record_digest)
         SELECT ?1, ?2, ?3, ?4 WHERE (
             SELECT COUNT(*) FROM permission_recovery_skips WHERE fleet_id = ?1) < ?5",
        rusqlite::params![fleet, key, hash, digest, MAX_SKIPPED_REMOVALS],
    )?;
    if inserted == 0 {
        // A replay of an already remembered skip does not exhaust the ledger.
        tx.execute(
            "INSERT OR IGNORE INTO permission_recovery_skip_overflow (fleet_id)
             SELECT ?1 WHERE NOT EXISTS (
                 SELECT 1 FROM permission_recovery_skips
                 WHERE fleet_id = ?1 AND bucket_key = ?2 AND container_digest = ?3)",
            rusqlite::params![fleet, key, hash],
        )?;
    }
    Ok(())
}

/// An exact rejection supplies no proof about any *other* container.
pub(super) fn resolve_removal_skips(
    tx: &rusqlite::Transaction<'_>,
    fleet: &str,
    key: &str,
    hash: &str,
    verified_digest: Option<&str>,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM permission_recovery_skips WHERE fleet_id = ?1 AND (
            (bucket_key = ?2 AND container_digest = ?3) OR record_digest = ?4)",
        rusqlite::params![fleet, key, hash, verified_digest],
    )?;
    Ok(())
}

pub(super) fn migrate(store: &SqliteStore) -> Result<MarkedOutcome, StoreError> {
    // The managed store already holds its exclusive lease. Read the prior
    // schema before the migrator writes any steps, and put the marker in the
    // same transaction as the hold schema. A failed open cannot cause the
    // next program to claim it ran an already committed step.
    let before = store.with_conn(current_schema_version)?;
    if before == 0 || before >= PERMISSION_RECOVERY_SCHEMA {
        return store.migrate_marked("fed", CHAIN);
    }

    let mut migrations = MIGRATIONS.to_vec();
    let step = migrations
        .iter_mut()
        .find(|migration| migration.version == PERMISSION_RECOVERY_SCHEMA)
        .ok_or_else(|| {
            StoreError::Migration("permission recovery schema step is missing".into())
        })?;
    *step = PERMISSION_RECOVERY_EXISTING_STEP;
    store.migrate_marked("fed", MarkedChain::new(&migrations, HARMLESS))
}

impl FedStore {
    /// Record the latest proven catalog registrations and return the durable guard set.
    /// `None` means the registration no longer declares the guard role. It can
    /// mark a known guard incompatible, but must not enroll an unrelated module.
    /// IDs absent from the catalog keep their last proven capability.
    pub fn record_permission_recovery_guards(
        &self,
        registrations: &BTreeMap<String, Option<bool>>,
    ) -> Result<BTreeMap<String, bool>, StoreError> {
        if registrations.is_empty() {
            return self.store.with_read(recovery_guards);
        }
        with_write_transaction(self, |tx| {
            let mut upsert = tx.prepare_cached(
                "INSERT INTO permission_recovery_guards (module_id, record_hold) VALUES (?1, ?2)
                 ON CONFLICT (module_id) DO UPDATE SET record_hold = excluded.record_hold
                 WHERE record_hold != excluded.record_hold",
            )?;
            let mut invalidate = tx.prepare_cached(
                "UPDATE permission_recovery_guards SET record_hold = 0
                 WHERE module_id = ?1 AND record_hold = 1",
            )?;
            for (module, capability) in registrations {
                match capability {
                    Some(record_hold) => upsert.execute(rusqlite::params![module, record_hold])?,
                    None => invalidate.execute([module])?,
                };
            }
            recovery_guards(tx)
        })
    }

    /// Latest durable skip blockers for local status. A receipt or release
    /// must check them again inside its own write transaction.
    pub fn permission_recovery_skipped_removals(
        &self,
        fleet: &str,
    ) -> Result<RecoverySkippedRemovals, StoreError> {
        self.store
            .with_read(|conn| skipped_removal_blockers(conn, fleet))
    }

    /// True if this program installed the hold schema over a prior store.
    /// An activating build uses this restriction in addition to its build's
    /// activation policy; a reader-only build never activates on any store.
    pub fn permission_recovery_reader_mode(&self) -> Result<bool, StoreError> {
        self.store
            .with_conn(|conn| reader_mode_for(conn, env!("CARGO_PKG_VERSION")))
    }
}

fn recovery_guards(conn: &rusqlite::Connection) -> rusqlite::Result<BTreeMap<String, bool>> {
    let mut query =
        conn.prepare_cached("SELECT module_id, record_hold FROM permission_recovery_guards")?;
    let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    rows.collect()
}

fn reader_mode_for(conn: &rusqlite::Connection, running_version: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT existing_store = 1 AND program_version = ?1
         FROM permission_recovery_schema WHERE id = 0",
        [running_version],
        |row| row.get(0),
    )
}

pub(super) fn check_trust_import(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    let blocked: bool = conn.query_row(
        &format!(
            "SELECT EXISTS (SELECT 1 FROM permission_recovery_incidents WHERE phase = 'active')
                 OR EXISTS (SELECT 1 FROM permission_recovery_holds)
                 OR EXISTS (SELECT 1 FROM permission_recovery_debts WHERE state = 'open')
                 OR EXISTS (SELECT 1 FROM fleet_outbox f WHERE {QUEUED_REMOVAL} AND {FLEET_HAS_RECOVERY})
                 OR EXISTS (SELECT 1 FROM fleet_removals f WHERE {FLEET_HAS_RECOVERY})"
        ),
        [],
        |row| row.get(0),
    )?;
    if blocked {
        return Err(rusqlite::Error::InvalidParameterName(
            "trust import would discard local permission recovery evidence or interrupt a hold or catch-up; import into a fresh store instead"
                .into(),
        ));
    }
    Ok(())
}
