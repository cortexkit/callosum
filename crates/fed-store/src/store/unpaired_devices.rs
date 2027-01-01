//! Local hints for a goodbye, never a source of pairing authority.

use super::*;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

const MAX_DEVICES: u32 = 64;
const RETENTION_MS: u64 = 90 * 24 * 60 * 60 * 1000;

fn cutoff(now: u64) -> rusqlite::Result<i64> {
    sql_integer(now.saturating_sub(RETENTION_MS))
}

/// The roster value of a device paired with this computer. Only compared here,
/// never written: the test that lists who may grant trust looks for its text.
fn paired_here() -> &'static str {
    super::roster::encode_provenance(Provenance::Local(LocalTrust::Verified))
}

fn prune(conn: &rusqlite::Connection, now: u64) -> rusqlite::Result<usize> {
    conn.execute(
        "DELETE FROM unpaired_devices WHERE unpaired_at_ms < ?1",
        [cutoff(now)?],
    )
}

/// Copy the class decision before deleting the roster row. A saved configuration
/// without a roster row doesn't prove a device class.
pub(super) fn remember_tx(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    retired_at: u64,
    now: u64,
) -> rusqlite::Result<()> {
    if !table_exists(conn, "unpaired_devices")? {
        return Ok(()); // A CLI can still operate on an older daemon's store.
    }
    conn.execute(
        "INSERT OR REPLACE INTO unpaired_devices (peer_pubkey_hex, unpaired_at_ms)
         SELECT peer_pubkey_hex, ?2 FROM roster WHERE peer_pubkey_hex = ?1
           AND device_class IN ('computer', 'phone', 'sim', 'app') AND provenance = ?3
           AND NOT EXISTS (SELECT 1 FROM rdv_tombstones WHERE x25519_pubkey_hex = ?1)",
        rusqlite::params![peer_hex, sql_integer(retired_at)?, paired_here()],
    )?;
    prune(conn, now)?;
    conn.execute(
        "DELETE FROM unpaired_devices WHERE id IN (
            SELECT id FROM unpaired_devices ORDER BY unpaired_at_ms DESC, id DESC
            LIMIT -1 OFFSET ?1
         )",
        [MAX_DEVICES],
    )?;
    Ok(())
}

pub(super) fn forget_tx(conn: &rusqlite::Connection, peer_hex: &str) -> rusqlite::Result<()> {
    if table_exists(conn, "unpaired_devices")? {
        conn.execute(
            "DELETE FROM unpaired_devices WHERE peer_pubkey_hex = ?1",
            [peer_hex],
        )?;
        prune(conn, now_unix_ms())?;
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Snapshot(Mutex<SnapshotState>);

#[derive(Default)]
struct SnapshotState {
    next: u64,
    published: u64,
    keys: Arc<HashSet<PublicKey>>,
}

impl Snapshot {
    fn lock(&self) -> std::sync::MutexGuard<'_, SnapshotState> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }
}

impl FedStore {
    /// An inexpensive candidate check for the listener, not a pin set.
    pub fn unpaired_device_candidates(&self) -> Arc<HashSet<PublicKey>> {
        self.unpaired_devices.lock().keys.clone()
    }

    /// Publish at startup and when roster/configuration maintenance picks up
    /// a change. Never hold the snapshot lock while asking SQLite.
    pub fn refresh_unpaired_devices(&self, now: u64) -> Result<(), StoreError> {
        let sequence = {
            let mut state = self.unpaired_devices.lock();
            state.next += 1;
            state.next
        };
        let keys = with_maybe_write_transaction(self, |conn| {
            let pruned = prune(conn, now)? != 0;
            let keys = conn
                .prepare_cached(
                    "SELECT peer_pubkey_hex FROM unpaired_devices
                 UNION
                 SELECT peer_pubkey_hex FROM roster WHERE gone_from_account = 1
                    AND device_class IN ('computer', 'phone', 'sim', 'app') AND provenance = ?1",
                )?
                .query_map([paired_here()], |row| {
                    PublicKey::from_hex(&row.get::<_, String>(0)?)
                        .map_err(|error| rusqlite::Error::InvalidParameterName(error.to_string()))
                })?
                .collect::<rusqlite::Result<HashSet<_>>>()?;
            Ok((keys, pruned))
        })?;
        let mut state = self.unpaired_devices.lock();
        if sequence > state.published {
            state.published = sequence;
            state.keys = Arc::new(keys);
        }
        Ok(())
    }

    /// Recheck a candidate against one current SQLite snapshot, without writing. A device
    /// that is about to be paired again, also by a saved approval, doesn't hear a goodbye:
    /// it would stop trying for a while.
    pub fn may_send_unpaired_goodbye(&self, peer: PublicKey, now: u64) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT NOT EXISTS (SELECT 1 FROM rdv_tombstones WHERE x25519_pubkey_hex = ?1)
                  AND NOT EXISTS (SELECT 1 FROM qr_pairing_windows WHERE
                      (attest_target_pubkey = ?1 AND state = 'open' AND expires_at_ms > ?3)
                      OR (peer_pubkey_hex = ?1 AND state IN ('claimed', 'pending')
                          AND claimed_at_ms + ?4 > ?3))
                  AND NOT EXISTS (SELECT 1 FROM remote_pair_windows WHERE device = ?1
                      AND dead = 0 AND consumed = 0 AND deadline_ms > ?3)
                  AND NOT EXISTS (SELECT 1 FROM computer_approvals WHERE device_key = ?1
                      AND state = 'waiting' AND expires_ms > ?3)
                  AND (EXISTS (SELECT 1 FROM roster WHERE peer_pubkey_hex = ?1
                           AND gone_from_account = 1 AND device_class IN ('computer', 'phone', 'sim', 'app')
                          AND provenance = ?5)
                       OR (EXISTS (SELECT 1 FROM unpaired_devices WHERE peer_pubkey_hex = ?1
                                      AND unpaired_at_ms >= ?2)
                           AND NOT EXISTS (SELECT 1 FROM roster WHERE peer_pubkey_hex = ?1
                                              AND provenance = ?5)
                           AND NOT EXISTS (SELECT 1 FROM paired_devices WHERE public_key_hex = ?1)))",
                rusqlite::params![peer.to_hex(), cutoff(now)?, sql_integer(now)?, sql_integer(pairing::QR_PENDING_MS)?, paired_here()],
                |row| row.get(0),
            )
        })
    }
}
