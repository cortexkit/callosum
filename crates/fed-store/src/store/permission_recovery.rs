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

#[cfg(test)]
#[path = "permission_recovery_tests.rs"]
mod tests;

// Used with a fleet row aliased as `f`. Terminal incidents still need those
// removals to supply other witnesses, including removals made after the freeze.
pub(super) const FLEET_HAS_RECOVERY: &str = "EXISTS (
    SELECT 1 FROM permission_recovery_incidents i WHERE i.fleet_id = f.fleet_id
)";

pub(super) const QUEUED_REMOVAL: &str = "f.kind IN ('revoke', 'deny')";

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
    /// True if this program installed the hold schema over a prior store.
    /// An activating build uses this restriction in addition to its build's
    /// activation policy; a reader-only build never activates on any store.
    pub fn permission_recovery_reader_mode(&self) -> Result<bool, StoreError> {
        self.store
            .with_conn(|conn| reader_mode_for(conn, env!("CARGO_PKG_VERSION")))
    }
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
