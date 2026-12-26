//! What this computer knows about having been replaced by another computer of
//! its account. Kept outside the sign-out record so that a new sign-in, a
//! pairing or a change of account leaves it alone, and outside the trust
//! tables so a backup neither carries it nor clears it.

use super::*;

/// Where a replacement stands: this computer's Fonsos belong to the other
/// computer now, or the person chose to keep this computer as a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplacementState {
    Replaced,
    Kept,
}

impl ReplacementState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Replaced => "replaced",
            Self::Kept => "kept",
        }
    }
}

/// The newest replacement this computer has learned, in the form
/// `replacement/v1` serves. `by` is omitted when the account named no computer.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Replacement {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    pub at_ms: u64,
    pub state: ReplacementState,
}

/// A replacement heard in a `device_removed` refusal, before it is stored.
pub struct NewReplacement {
    pub own_x25519_hex: String,
    pub by: Option<String>,
    pub at_ms: u64,
}

/// What `keep_replacement` did with the row the caller named.
#[derive(Debug, PartialEq, Eq)]
pub enum KeepReplacement {
    /// This call turned the present row from `replaced` to `kept`.
    Kept(Replacement),
    /// The present row was already `kept`; nothing was written.
    AlreadyKept(Replacement),
    /// The caller's `id` does not name the present (newest) row.
    NotCurrent,
}

/// The id of a replacement on this computer: the first 32 lowercase hex
/// characters of SHA-256 over `ck-replacement|v1|<x25519_pubkey_hex>|<at_ms>`.
/// Derived rather than random so that hearing the same replacement again, or
/// hearing it after a restore of the store, names the same row. Readers treat
/// it as an opaque string.
pub fn replacement_id(own_x25519_hex: &str, at_ms: u64) -> String {
    use sha2::Digest;
    let input = format!("ck-replacement|v1|{own_x25519_hex}|{at_ms}");
    hex::encode(sha2::Sha256::digest(input.as_bytes()))[..32].to_owned()
}

fn row_to_replacement(row: &rusqlite::Row<'_>) -> rusqlite::Result<Replacement> {
    let at_ms: i64 = row.get(2)?;
    let state: String = row.get(3)?;
    let state = match state.as_str() {
        "replaced" => ReplacementState::Replaced,
        "kept" => ReplacementState::Kept,
        other => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Text,
                format!("unknown replacement state '{other}'").into(),
            ))
        }
    };
    Ok(Replacement {
        id: row.get(0)?,
        by: row.get(1)?,
        at_ms: u64::try_from(at_ms)
            .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(2, at_ms))?,
        state,
    })
}

fn latest_replacement(conn: &rusqlite::Connection) -> rusqlite::Result<Option<Replacement>> {
    conn.query_row(
        "SELECT id, by_name, at_ms, state FROM replacements ORDER BY at_ms DESC LIMIT 1",
        [],
        row_to_replacement,
    )
    .optional()
}

/// Insert a replacement unless the table already holds one with the same or a
/// later service time. Runs inside the caller's write transaction so the row
/// and the sign-out commit together or not at all.
pub(super) fn insert_replacement_tx(
    tx: &rusqlite::Transaction<'_>,
    new: &NewReplacement,
) -> rusqlite::Result<bool> {
    let latest: Option<i64> = tx
        .query_row(
            "SELECT at_ms FROM replacements ORDER BY at_ms DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(stored) = latest {
        if sql_integer(new.at_ms)? <= stored {
            return Ok(false);
        }
    }
    let id = replacement_id(&new.own_x25519_hex, new.at_ms);
    tx.execute(
        "INSERT INTO replacements (id, by_name, at_ms, state) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![
            id,
            new.by,
            sql_integer(new.at_ms)?,
            ReplacementState::Replaced.as_str()
        ],
    )?;
    Ok(true)
}

impl FedStore {
    /// The newest replacement this computer knows, or `None` when it never
    /// learned one. Rows are ordered by the account service's `at_ms`.
    pub fn replacement(&self) -> Result<Option<Replacement>, StoreError> {
        self.store.with_conn(latest_replacement)
    }

    /// Turn the present row `id` from `replaced` to `kept`. A row already
    /// `kept` answers `AlreadyKept` without another write or signal.
    pub fn keep_replacement(&self, id: &str) -> Result<KeepReplacement, StoreError> {
        let outcome = with_write_transaction(self, |tx| {
            let Some(current) = latest_replacement(tx)? else {
                return Ok(KeepReplacement::NotCurrent);
            };
            if current.id != id {
                return Ok(KeepReplacement::NotCurrent);
            }
            if current.state == ReplacementState::Kept {
                return Ok(KeepReplacement::AlreadyKept(current));
            }
            tx.execute(
                "UPDATE replacements SET state = ?1 WHERE id = ?2",
                rusqlite::params![ReplacementState::Kept.as_str(), id],
            )?;
            Ok(KeepReplacement::Kept(Replacement {
                state: ReplacementState::Kept,
                ..current
            }))
        })?;
        if matches!(outcome, KeepReplacement::Kept(_)) {
            self.management_signals.replacement_changed();
        }
        Ok(outcome)
    }
}
