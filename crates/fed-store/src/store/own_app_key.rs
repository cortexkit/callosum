//! Record-only approval keys vouched for by their own computers.

use super::{now_unix_ms, sql_integer, FedStore, OptionalExtension, PublicKey, StoreError};
use crate::approval_public_key::ApprovalKey;
use fed_core::approval_key::{OwnAppOutcome, OwnAppRefusal};
use rusqlite::{Connection, TransactionBehavior};

#[derive(Debug, Clone)]
pub struct OwnAppKey {
    pub computer: PublicKey,
    pub box_id: String,
    pub pairing_id: String,
    pub key: ApprovalKey,
    pub fleet_since_ms: u64,
    pub ended_ms: Option<u64>,
}

pub struct OwnAppAnnouncements {
    pub current: Option<ApprovalKey>,
    pub changes: tokio::sync::broadcast::Receiver<Option<ApprovalKey>>,
}

fn eligible(conn: &Connection, computer: PublicKey, generation: u64) -> rusqlite::Result<bool> {
    Ok(
        super::remote_pair::verified_generation(conn, computer, "computer")? == Some(generation)
            && super::remote_pair::permission_conn(conn, &computer.to_hex(), generation)?.app,
    )
}

/// A computer can leave the account without losing its permission row, for
/// example when the account sends a tombstone. End its key in the same commit.
pub(super) fn end_after_standing_change(
    tx: &rusqlite::Transaction<'_>,
    hex: &str,
) -> rusqlite::Result<()> {
    if !super::table_exists(tx, "own_app_keys")? {
        return Ok(());
    }
    let active = tx
        .query_row(
            "SELECT k.pairing_id, (SELECT incarnation FROM fed_identity WHERE id = 0)
         FROM own_app_keys k
         WHERE k.computer = ?1 AND k.ended_ms IS NULL",
            [hex],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    let Some((pairing, incarnation)) = active else {
        return Ok(());
    };
    let computer = PublicKey::from_hex(hex).map_err(|_| rusqlite::Error::InvalidQuery)?;
    if let Some(generation) = super::remote_pair::verified_generation(tx, computer, "computer")? {
        if pairing == super::consent_key::pairing_id(&incarnation, generation)
            && super::remote_pair::permission_conn(tx, hex, generation)?.app
        {
            return Ok(());
        }
    }
    tx.execute(
        "UPDATE own_app_keys SET ended_ms = ?2 WHERE computer = ?1 AND ended_ms IS NULL",
        rusqlite::params![hex, sql_integer(now_unix_ms())?],
    )?;
    Ok(())
}

pub(super) fn read_keys(
    conn: &Connection,
    incarnation: &str,
    include_ended: bool,
) -> rusqlite::Result<Vec<OwnAppKey>> {
    let mut statement = conn.prepare_cached(
        "SELECT k.computer, k.pairing_id, k.box_id, k.public_key, k.fingerprint,
                k.fleet_since_ms, k.ended_ms, r.ceremony_counter
         FROM own_app_keys k LEFT JOIN roster r ON r.peer_pubkey_hex = k.computer
         WHERE (?1 OR k.ended_ms IS NULL) ORDER BY k.computer, k.fingerprint",
    )?;
    let mut rows = statement.query([include_ended])?;
    let mut keys = Vec::new();
    while let Some(row) = rows.next()? {
        let computer = PublicKey::from_hex(&row.get::<_, String>(0)?)
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        let pairing_id: String = row.get(1)?;
        let box_id: String = row.get(2)?;
        let ended_ms: Option<i64> = row.get(6)?;
        if ended_ms.is_none() {
            let Some(generation) = row.get::<_, Option<i64>>(7)? else {
                continue;
            };
            let generation = super::nonnegative_i64(generation, "ceremony_counter")?;
            if pairing_id != super::consent_key::pairing_id(incarnation, generation)
                || !eligible(conn, computer, generation)?
            {
                continue;
            }
        }
        let bytes: Vec<u8> = row.get(3)?;
        let Some(key) = ApprovalKey::parse(&bytes) else {
            continue;
        };
        // An older binary can register a second key without checking this table.
        if key.fingerprint() != row.get::<_, String>(4)?
            || super::tap_key::is_or_was_tap(conn, &bytes)?
        {
            continue;
        }
        keys.push(OwnAppKey {
            computer,
            box_id,
            pairing_id,
            key,
            fleet_since_ms: super::sql_unsigned(row, 5)?,
            ended_ms: ended_ms
                .map(|ms| super::nonnegative_i64(ms, "ended_ms"))
                .transpose()?,
        });
    }
    Ok(keys)
}

impl FedStore {
    pub fn own_app_key_announcements(&self) -> Result<OwnAppAnnouncements, StoreError> {
        let changes = crate::lock_poison::lock(&self.management_signals.local_approval_changes.0);
        Ok(OwnAppAnnouncements {
            current: self.local_approval_key()?.map(|record| record.key),
            changes: changes.subscribe(),
        })
    }

    /// Save a computer's current record signer without giving it any answer route.
    /// An error in the key can be refused, but cannot end the current signer.
    pub fn own_app_key_receive(
        &self,
        computer: PublicKey,
        generation: u64,
        key: Result<Option<&ApprovalKey>, OwnAppRefusal>,
        live: impl Fn() -> bool,
    ) -> Result<Option<OwnAppOutcome>, StoreError> {
        let (outcome, changed) = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if !live() || super::remote_pair::verified_generation(&tx, computer, "computer")? != Some(generation) {
                return Ok((None, false));
            }
            let hex = computer.to_hex();
            let refused = |why| Ok((Some(OwnAppOutcome::Refused(why)), false));
            if !super::remote_pair::permission_conn(&tx, &hex, generation)?.app {
                return refused(OwnAppRefusal::NotAllowed);
            }
            let key = match key {
                Ok(key) => key,
                Err(reason) => return refused(reason),
            };
            let pairing = super::consent_key::pairing_id(self.incarnation(), generation);
            let now = sql_integer(now_unix_ms())?;
            let mut changed = false;
            if let Some(key) = key {
                let (_, box_id) = super::roster::pairing_roster_identity(&tx, computer)?;
                let Some(box_id) = box_id else { return refused(OwnAppRefusal::NotAllowed) };
                let fingerprint = key.fingerprint();
                let bytes = key.as_bytes();
                if super::tap_key::is_or_was_tap(&tx, bytes)? {
                    return refused(OwnAppRefusal::BadKey);
                }
                changed |= tx.execute(
                    "UPDATE own_app_keys SET ended_ms = ?2 WHERE computer = ?1 AND ended_ms IS NULL
                     AND (fingerprint != ?3 OR pairing_id != ?4 OR box_id != ?5)",
                    rusqlite::params![hex, now, fingerprint, pairing, box_id],
                )? != 0;
                let since = super::consent_key::fleet_restart_ms(&tx, bytes, 0)?;
                changed |= tx.execute(
                    "INSERT INTO own_app_keys
                        (computer, fingerprint, pairing_id, box_id, public_key, fleet_since_ms, registered_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(computer, fingerprint) DO UPDATE SET
                        pairing_id = excluded.pairing_id, box_id = excluded.box_id,
                        fleet_since_ms = excluded.fleet_since_ms, registered_ms = excluded.registered_ms,
                        ended_ms = NULL
                     WHERE own_app_keys.ended_ms IS NOT NULL",
                    rusqlite::params![hex, fingerprint, pairing, box_id, bytes, since, now],
                )? != 0;
            } else {
                changed = tx.execute(
                    "UPDATE own_app_keys SET ended_ms = ?2 WHERE computer = ?1 AND ended_ms IS NULL",
                    rusqlite::params![hex, now],
                )? != 0;
            }
            if !live() {
                return Ok((None, false));
            }
            tx.commit()?;
            Ok((Some(if key.is_some() { OwnAppOutcome::Kept } else { OwnAppOutcome::None }), changed))
        })?;
        if changed {
            self.management_signals.pairing_changed();
        }
        Ok(outcome)
    }

    pub fn own_app_keys(&self) -> Result<Vec<OwnAppKey>, StoreError> {
        self.store
            .with_read(|conn| read_keys(conn, self.incarnation(), false))
    }
}
