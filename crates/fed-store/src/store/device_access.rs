use super::*;
use crate::device_access::Choice;

const REPLAY_TTL_MS: u64 = 24 * 60 * 60 * 1000;
const REPLAY_LIMIT: i64 = 64;

pub(super) const PAIRING_TABLES: &[&str] = &[
    // The pairing CLI can still encounter a store not yet opened by the daemon.
    "declared_operation_off",
    "device_access_choices",
    "device_access_replays",
];

#[derive(Clone, Debug)]
pub struct DeviceAccessChoices {
    pub pairing_id: String,
    pub revision: u64,
    pub choices: Vec<Choice>,
}

pub enum DeviceAccessEdit {
    #[cfg(any(test, feature = "fault-hooks"))]
    Append(Vec<Choice>),
    ReplaceTail {
        keep: usize,
        choices: Vec<Choice>,
    },
    Reset,
    Unchanged,
}

fn append_choices(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    pairing_id: &str,
    existing: &mut Vec<Choice>,
    choices: Vec<Choice>,
) -> rusqlite::Result<()> {
    for (position, choice) in ((existing.len() + 1)..).zip(&choices) {
        let position = sql_seq(position as u64, "device access choice position")?;
        let json = serde_json::to_string(choice)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        conn.execute(
            "INSERT INTO device_access_choices (peer_pubkey_hex, pairing_id, position, choice)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![peer_hex, pairing_id, position, json],
        )?;
    }
    existing.extend(choices);
    Ok(())
}

pub enum DeviceAccessWrite {
    NoPairing,
    Conflict,
    Refused,
    Replay(Vec<u8>),
    Saved {
        body: Vec<u8>,
        choices: DeviceAccessChoices,
    },
}

pub(super) fn bump_revision_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO device_access_revisions (peer_pubkey_hex, revision) VALUES (?1, 1)
         ON CONFLICT (peer_pubkey_hex) DO UPDATE SET revision = revision + 1",
        [peer_hex],
    )?;
    Ok(())
}

pub(super) fn clear_on_repair_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<()> {
    for table in PAIRING_TABLES {
        if table_exists(conn, table)? {
            conn.execute(
                &format!("DELETE FROM {table} WHERE peer_pubkey_hex = ?1"),
                [peer_hex],
            )?;
        }
    }
    if table_exists(conn, "device_access_revisions")? {
        bump_revision_conn(conn, peer_hex)?;
    }
    Ok(())
}

/// What a person set on this computer for a device that is paired with it now.
/// Another computer that may add devices to this one can pair the device again
/// without a question to anybody, so the new pairing takes the settings over.
/// Otherwise the device and that other computer could together lift what the
/// person had switched off.
pub(super) struct KeptAccess {
    choices: Vec<(i64, String)>,
    /// The device's permission group, if the device is in the list of paired devices.
    pub(super) group: Option<Option<String>>,
}

impl KeptAccess {
    /// Read it before the new pairing is written, which deletes the choices.
    pub(super) fn read(
        conn: &rusqlite::Connection,
        peer_hex: &str,
        incarnation: &str,
    ) -> rusqlite::Result<Self> {
        let choices = conn
            .prepare_cached(
                "SELECT c.position, c.choice FROM device_access_choices c
                 JOIN roster r USING (peer_pubkey_hex)
                 WHERE c.peer_pubkey_hex = ?1 AND c.pairing_id = ?2 || ':' || r.ceremony_counter
                 ORDER BY c.position",
            )?
            .query_map([peer_hex, incarnation], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let group = conn
            .query_row(
                "SELECT permission_group FROM paired_devices WHERE public_key_hex = ?1",
                [peer_hex],
                |row| row.get(0),
            )
            .optional()?;
        Ok(Self { choices, group })
    }

    /// Write the choices for the new pairing.
    pub(super) fn write_choices(
        &self,
        tx: &rusqlite::Transaction<'_>,
        peer_hex: &str,
        pairing_id: &str,
    ) -> rusqlite::Result<()> {
        for (position, choice) in &self.choices {
            tx.execute(
                "INSERT INTO device_access_choices (peer_pubkey_hex, pairing_id, position, choice)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![peer_hex, pairing_id, position, choice],
            )?;
        }
        Ok(())
    }
}

fn load_choices(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    incarnation: &str,
) -> rusqlite::Result<Option<DeviceAccessChoices>> {
    let Some((counter, revision)) = conn
        .query_row(
            "SELECT roster.ceremony_counter, COALESCE(revision, 0)
               FROM roster LEFT JOIN device_access_revisions USING (peer_pubkey_hex)
              WHERE roster.peer_pubkey_hex = ?1",
            [peer_hex],
            |row| {
                Ok((
                    nonnegative_i64(row.get(0)?, "ceremony_counter")?,
                    nonnegative_i64(row.get(1)?, "device_access_revision")?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    let pairing_id = consent_key::pairing_id(incarnation, counter);
    let mut statement = conn.prepare_cached(
        "SELECT choice FROM device_access_choices WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2
         ORDER BY position",
    )?;
    let choices = statement
        .query_map(rusqlite::params![peer_hex, pairing_id], |row| {
            let json: String = row.get(0)?;
            serde_json::from_str(&json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(DeviceAccessChoices {
        pairing_id,
        revision,
        choices,
    }))
}

fn load_replay(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    pairing_id: &str,
    request_id: &str,
    expires_at: i64,
) -> rusqlite::Result<Option<Vec<u8>>> {
    conn.query_row(
        "SELECT body FROM device_access_replays
         WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2 AND request_id = ?3 AND saved_ms >= ?4",
        rusqlite::params![peer_hex, pairing_id, request_id, expires_at],
        |row| row.get(0),
    )
    .optional()
}

impl FedStore {
    /// Save the same choices with longer lists of what was switched off with a group.
    /// `false` if the stored choices aren't `before` any more. The revision stays,
    /// because the lists change nothing that a person has seen or that a device may do.
    pub fn device_access_record_members(
        &self,
        peer: PublicKey,
        before: &[Choice],
        after: &[Choice],
    ) -> Result<bool, StoreError> {
        let peer_hex = peer.to_hex();
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let Some(loaded) = load_choices(&tx, &peer_hex, self.incarnation())? else {
                return Ok(false);
            };
            if loaded.choices != before {
                return Ok(false);
            }
            tx.execute(
                "DELETE FROM device_access_choices WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
                rusqlite::params![peer_hex, loaded.pairing_id],
            )?;
            append_choices(
                &tx,
                &peer_hex,
                &loaded.pairing_id,
                &mut Vec::new(),
                after.to_vec(),
            )?;
            tx.commit()?;
            Ok(true)
        })
    }

    pub fn device_access_choices(
        &self,
        peer: PublicKey,
    ) -> Result<Option<DeviceAccessChoices>, StoreError> {
        self.store
            .with_conn(|conn| load_choices(conn, &peer.to_hex(), self.incarnation()))
    }

    pub fn device_access_replay(
        &self,
        peer: PublicKey,
        pairing_id: &str,
        request_id: &str,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.store.with_conn(|conn| {
            let expires_at = sql_seq(
                now_ms.saturating_sub(REPLAY_TTL_MS),
                "device access expiration",
            )?;
            load_replay(conn, &peer.to_hex(), pairing_id, request_id, expires_at)
        })
    }

    pub fn device_access_edit(
        &self,
        peer: PublicKey,
        pairing_id: &str,
        revision: u64,
        request_id: &str,
        now_ms: u64,
        prepare: impl FnOnce(&[Choice]) -> Option<(DeviceAccessEdit, Vec<u8>)>,
    ) -> Result<DeviceAccessWrite, StoreError> {
        let peer_hex = peer.to_hex();
        self.store.with_conn(|conn| {
            let expires_at = sql_seq(now_ms.saturating_sub(REPLAY_TTL_MS), "device access expiration")?;
            let now_ms = sql_seq(now_ms, "device access write time")?;
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let Some(mut loaded) = load_choices(&tx, &peer_hex, self.incarnation())? else {
                return Ok(DeviceAccessWrite::NoPairing);
            };
            if loaded.pairing_id != pairing_id {
                return Ok(DeviceAccessWrite::Conflict);
            }
            if let Some(body) = load_replay(&tx, &peer_hex, pairing_id, request_id, expires_at)? {
                return Ok(DeviceAccessWrite::Replay(body));
            }
            if loaded.revision != revision {
                return Ok(DeviceAccessWrite::Conflict);
            }
            let Some((edit, body)) = prepare(&loaded.choices) else {
                return Ok(DeviceAccessWrite::Refused);
            };
            if !matches!(edit, DeviceAccessEdit::Unchanged) {
                bump_revision_conn(&tx, &peer_hex)?;
                loaded.revision += 1;
            }
            match edit {
                #[cfg(any(test, feature = "fault-hooks"))]
                DeviceAccessEdit::Append(choices) => append_choices(&tx, &peer_hex, pairing_id, &mut loaded.choices, choices)?,
                DeviceAccessEdit::ReplaceTail { keep, choices } => {
                    if keep < loaded.choices.len() {
                        tx.execute(
                            "DELETE FROM device_access_choices WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2 AND position > ?3",
                            rusqlite::params![peer_hex, pairing_id, sql_seq(keep as u64, "device access choice position")?],
                        )?;
                        loaded.choices.truncate(keep);
                    }
                    append_choices(&tx, &peer_hex, pairing_id, &mut loaded.choices, choices)?;
                }
                DeviceAccessEdit::Reset => {
                    tx.execute(
                        "DELETE FROM device_access_choices WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
                        rusqlite::params![peer_hex, pairing_id],
                    )?;
                    loaded.choices.clear();
                }
                DeviceAccessEdit::Unchanged => {}
            }
            tx.execute(
                "DELETE FROM device_access_replays WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2 AND saved_ms < ?3",
                rusqlite::params![peer_hex, pairing_id, expires_at],
            )?;
            tx.execute(
                "INSERT INTO device_access_replays (peer_pubkey_hex, pairing_id, request_id, position, saved_ms, body)
                 SELECT ?1, ?2, ?3, COALESCE(MAX(position), 0) + 1, ?4, ?5
                   FROM device_access_replays WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
                rusqlite::params![peer_hex, pairing_id, request_id, now_ms, body],
            )?;
            tx.execute(
                "DELETE FROM device_access_replays WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2
                       AND position <= (SELECT MAX(position) - ?3 FROM device_access_replays
                                         WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2)",
                rusqlite::params![peer_hex, pairing_id, REPLAY_LIMIT],
            )?;
            tx.commit()?;
            Ok(DeviceAccessWrite::Saved { body, choices: loaded })
        })
    }
}
