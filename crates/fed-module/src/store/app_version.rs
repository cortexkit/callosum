//! The version that a paired phone or app named in its last hello (fed-wire
//! §6, `app_version`). It is shown to a person and never decides anything.
use super::*;
use fed_core::app_version::AppVersion;

/// How old the stored time may get before a hello with the same version writes
/// it again. A phone can reconnect many times an hour.
const SEEN_REFRESH_MS: u64 = 3_600_000;

/// The row as `callosum.devices_read` shows it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct SeenAppVersion {
    pub(crate) version: String,
    pub(crate) build: String,
    pub(crate) seen_ms: u64,
}

pub(super) fn seen_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<Option<SeenAppVersion>> {
    conn.prepare_cached(
        "SELECT version, build, seen_ms FROM app_versions WHERE peer_pubkey_hex = ?1",
    )?
    .query_row([peer_hex], |row| {
        Ok(SeenAppVersion {
            version: row.get(0)?,
            build: row.get(1)?,
            seen_ms: sql_unsigned(row, 2)?,
        })
    })
    .optional()
}

impl FedStore {
    /// Store what a phone or an app named, if it is new or the stored time is
    /// older than an hour. Returns whether it wrote.
    ///
    /// Nothing is written unless the device is paired, trusted and no
    /// computer, and still in the pairing whose `ceremony_counter` the session
    /// captured before it read the hello.
    pub(crate) fn record_app_version(
        &self,
        peer: PublicKey,
        captured_ceremony_counter: i64,
        named: &AppVersion,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let peer_hex = peer.to_hex();
        with_write_transaction(self, |tx| {
            let named_by_app =
                super::roster::roster_entry_conn(tx, &peer_hex)?.is_some_and(|entry| {
                    entry.effective_verified()
                        && entry
                            .device_class
                            .is_some_and(DeviceClass::names_app_version)
                });
            if !named_by_app || rdv_is_tombstoned_conn(tx, &peer_hex)? {
                return Ok(false);
            }
            let ceremony_counter: i64 = tx.query_row(
                "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
                [&peer_hex],
                |row| row.get(0),
            )?;
            if ceremony_counter != captured_ceremony_counter {
                return Ok(false);
            }
            // A stored time in the future comes from a clock that was wrong
            // then, so it counts by its distance, too.
            if seen_conn(tx, &peer_hex)?.is_some_and(|seen| {
                seen.version == named.version()
                    && seen.build == named.build()
                    && seen.seen_ms.abs_diff(now_ms) <= SEEN_REFRESH_MS
            }) {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO app_versions (peer_pubkey_hex, version, build, seen_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                    version = excluded.version,
                    build = excluded.build,
                    seen_ms = excluded.seen_ms",
                rusqlite::params![
                    peer_hex,
                    named.version(),
                    named.build(),
                    sql_integer(now_ms)?
                ],
            )?;
            Ok(true)
        })
    }
}
