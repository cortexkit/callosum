use super::{skipped_removal_blockers, RecoverySkippedRemovals};
use crate::store::{
    fleet_carrier::UNVERIFIED_REMOVALS,
    shared_permissions::{is_outside, read_membership},
    *,
};

#[derive(Debug, PartialEq, Eq)]
pub enum RecoveryStoredPhase {
    Active,
    Complete,
    Overridden,
}

#[derive(Debug)]
pub struct RecoveryStoredStart {
    pub recovery_id: String,
    /// The immutable, sorted witness ID array encoded as JSON by the start writer.
    pub witnesses_json: Vec<u8>,
}

#[derive(Debug)]
pub struct RecoveryStoredDone {
    pub acknowledged: bool,
    pub capacity_blocked: bool,
}

/// Local display metadata. No retained containers or signed bodies leave the store.
#[derive(Debug)]
pub struct RecoveryStoredStatus {
    pub fleet: String,
    pub hub: String,
    pub origin: String,
    pub phase: RecoveryStoredPhase,
    pub start: Option<RecoveryStoredStart>,
    pub done: Option<RecoveryStoredDone>,
    pub outside: bool,
    pub hold: Option<String>,
    pub membership: Option<String>,
    pub skips: RecoverySkippedRemovals,
    pub conflicts: Vec<String>,
    pub active_capacity_blocked: bool,
}

impl FedStore {
    /// Read one consistent view without initializing a membership value or
    /// treating local publication rows as counted receipts.
    pub fn permission_recovery_stored_status(
        &self,
        incident_id: &str,
    ) -> Result<Option<RecoveryStoredStatus>, StoreError> {
        self.store.with_read(|conn| read_status(conn, incident_id))
    }
}

fn read_status(
    conn: &rusqlite::Connection,
    incident_id: &str,
) -> rusqlite::Result<Option<RecoveryStoredStatus>> {
    let Some(mut status) = conn
        .query_row(
            "SELECT i.fleet_id, i.hub_id, i.origin, i.phase, s.recovery_id, s.witnesses,
                d.acknowledged, d.capacity_blocked, h.token, h.membership
           FROM permission_recovery_incidents i
           LEFT JOIN permission_recovery_starts s USING (incident_id)
           LEFT JOIN permission_recovery_done d USING (incident_id)
           LEFT JOIN permission_recovery_holds h USING (fleet_id)
          WHERE i.incident_id = ?1",
            [incident_id],
            |row| {
                let phase = match row.get::<_, String>(3)?.as_str() {
                    "active" => RecoveryStoredPhase::Active,
                    "complete" => RecoveryStoredPhase::Complete,
                    "overridden" => RecoveryStoredPhase::Overridden,
                    _ => return Err(rusqlite::Error::InvalidQuery),
                };
                let start = match row.get(4)? {
                    Some(recovery_id) => Some(RecoveryStoredStart {
                        recovery_id,
                        witnesses_json: row.get(5)?,
                    }),
                    None => None,
                };
                let done = match row.get(6)? {
                    Some(acknowledged) => Some(RecoveryStoredDone {
                        acknowledged,
                        capacity_blocked: row.get(7)?,
                    }),
                    None => None,
                };
                Ok(RecoveryStoredStatus {
                    fleet: row.get(0)?,
                    hub: row.get(1)?,
                    origin: row.get(2)?,
                    phase,
                    start,
                    done,
                    outside: false,
                    hold: row.get(8)?,
                    membership: row.get(9)?,
                    skips: RecoverySkippedRemovals::default(),
                    conflicts: Vec::new(),
                    active_capacity_blocked: false,
                })
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    if status.phase == RecoveryStoredPhase::Active {
        status.outside = is_outside(conn)?;
        if status.membership != read_membership(conn)? {
            status.membership = None;
        }
        status.skips = skipped_removal_blockers(conn, &status.fleet)?;
        status.conflicts = conn
            .prepare_cached(
                "SELECT bucket_key FROM permission_recovery_conflicts WHERE incident_id = ?1",
            )?
            .query_map([incident_id], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        status.active_capacity_blocked = status.skips.overflow || conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM permission_recovery_conflict_overflow WHERE incident_id = ?1)
                 OR EXISTS (SELECT 1 FROM fleet_removals WHERE fleet_id = ?2 AND verified = 0
                               LIMIT 1 OFFSET ?3)",
            rusqlite::params![incident_id, status.fleet, UNVERIFIED_REMOVALS - 1],
            |row| row.get(0),
        )?;
    }
    Ok(Some(status))
}
