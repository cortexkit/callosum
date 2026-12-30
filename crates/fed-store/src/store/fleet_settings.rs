use cortexkit_fleet_records::MAX_CONTAINER_BYTES;
use rusqlite::{params, OptionalExtension, TransactionBehavior};

use super::{
    fleet_carrier::UNVERIFIED_REMOVALS, shared_permissions::is_outside, FedStore, StoreError,
};

#[cfg(test)]
#[path = "fleet_settings_tests.rs"]
mod tests;

/// Match the service's settlement order so two computers choose the same record
/// even if they saw the containers in different orders. IDs compare by UTF-8 bytes;
/// times and container digests don't decide which setting wins.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FleetSettingRank(pub u64, pub String, pub [u8; 32]);

pub struct FleetSetting {
    pub key: String,
    pub rank: FleetSettingRank,
    pub signature_verified: bool,
    pub container: Vec<u8>,
}

fn rank(row: &rusqlite::Row<'_>, offset: usize) -> rusqlite::Result<FleetSettingRank> {
    // SQLite integers hold the bits of a u64 but only Rust compares generations.
    Ok(FleetSettingRank(
        row.get::<_, i64>(offset)? as u64,
        row.get(offset + 1)?,
        row.get(offset + 2)?,
    ))
}

impl FedStore {
    pub fn fleet_kept_settings(
        &self,
        fleet: &str,
        unverified_only: bool,
    ) -> Result<Vec<FleetSetting>, StoreError> {
        self.store.with_conn(|conn| {
            let mut query = conn.prepare_cached(
                "SELECT bucket_key, generation, record_id, record_digest, signature_verified, container
                 FROM fleet_settings_kept WHERE fleet_id = ?1 AND (NOT ?2 OR NOT signature_verified)
                 ORDER BY bucket_key",
            )?;
            let rows = query.query_map(params![fleet, unverified_only], |row| {
                Ok(FleetSetting {
                    key: row.get(0)?,
                    rank: rank(row, 1)?,
                    signature_verified: row.get(4)?,
                    container: row.get(5)?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn fleet_keep_settings(
        &self,
        fleet: &str,
        seen: &[FleetSetting],
        rejected: &[FleetSetting],
    ) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if is_outside(&tx)? {
                return Ok(false);
            }
            let mut changed = false;
            for row in rejected {
                changed |= tx.execute(
                    "DELETE FROM fleet_settings_kept
                     WHERE fleet_id = ?1 AND bucket_key = ?2 AND NOT signature_verified AND container = ?3",
                    params![fleet, row.key, row.container],
                )? != 0;
            }
            {
                let mut existing = tx.prepare_cached(
                    "SELECT signature_verified, generation, record_id, record_digest
                     FROM fleet_settings_kept WHERE fleet_id = ?1 AND bucket_key = ?2",
                )?;
                let mut upsert = tx.prepare_cached(
                    "INSERT INTO fleet_settings_kept
                     (fleet_id, bucket_key, generation, record_id, record_digest, signature_verified, container)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(fleet_id, bucket_key) DO UPDATE SET
                     generation = excluded.generation, record_id = excluded.record_id,
                     record_digest = excluded.record_digest, signature_verified = excluded.signature_verified,
                     container = excluded.container",
                )?;
                // Proofs make room before any new unverified keys are considered.
                for row in seen.iter().filter(|row| row.signature_verified).chain(seen.iter().filter(|row| !row.signature_verified)) {
                    if row.container.len() > MAX_CONTAINER_BYTES {
                        continue;
                    }
                    let old = existing
                        .query_row(params![fleet, row.key], |old| {
                            Ok((old.get::<_, bool>(0)?, rank(old, 1)?))
                        })
                        .optional()?;
                    if old.as_ref().is_some_and(|(verified, rank)| (*verified, rank) >= (row.signature_verified, &row.rank)) {
                        continue;
                    }
                    if !row.signature_verified && old.is_none() {
                        let held: i64 = tx.query_row(
                            "SELECT COUNT(*) FROM fleet_settings_kept WHERE fleet_id = ?1 AND NOT signature_verified",
                            [fleet],
                            |count| count.get(0),
                        )?;
                        if held >= UNVERIFIED_REMOVALS {
                            continue;
                        }
                    }
                    upsert.execute(params![fleet, row.key, row.rank.0 as i64, row.rank.1, row.rank.2, row.signature_verified, row.container])?;
                    changed = true;
                }
            }
            tx.commit()?;
            Ok(changed)
        })
    }
}
