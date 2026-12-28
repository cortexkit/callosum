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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub same_key: bool,
}

/// A replacement heard in a service refusal, before it is stored.
pub struct NewReplacement {
    pub own_x25519_hex: String,
    pub by: Option<String>,
    pub at_ms: u64,
    pub same_key: bool,
    pub own_counts_since_ms: Option<u64>,
}

/// Kept in the enrollment state table from the moment a copy took over until the account has
/// let this computer in again. A new sign-in alone doesn't clear it.
pub(super) const COPY_NOT_TOLD: &str = "copy_not_told";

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
        same_key: row.get(4)?,
    })
}

fn latest_replacement(conn: &rusqlite::Connection) -> rusqlite::Result<Option<Replacement>> {
    conn.query_row(
        "SELECT id, by_name, at_ms, state, same_key FROM replacements ORDER BY at_ms DESC LIMIT 1",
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
        "INSERT INTO replacements (id, by_name, at_ms, state, same_key, own_counts_since_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            id,
            new.by,
            sql_integer(new.at_ms)?,
            ReplacementState::Replaced.as_str(),
            new.same_key,
            new.own_counts_since_ms.map(sql_integer).transpose()?,
        ],
    )?;
    if new.same_key {
        super::enrollment::write_fields(tx, &[(COPY_NOT_TOLD, serde_json::json!(new.at_ms))])?;
    }
    Ok(true)
}

impl FedStore {
    /// Whether a copy of this computer took over and the account hasn't heard from this one
    /// since. Until it has, the copy goes on with the same device key.
    pub fn copy_not_told(&self) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            super::enrollment::read_field(conn, COPY_NOT_TOLD).map(|field| field.is_some())
        })
    }

    /// The account has let this computer in again, so it has told the copy.
    pub fn copy_told(&self) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM fed_enrollment_state WHERE name = ?1",
                [COPY_NOT_TOLD],
            )
            .map(drop)
        })
    }

    /// The newest replacement this computer knows, or `None` when it never
    /// learned one. Rows are ordered by the account service's `at_ms`.
    pub fn replacement(&self) -> Result<Option<Replacement>, StoreError> {
        self.store.with_conn(latest_replacement)
    }

    /// Remember a refusal heard when there is no sign-in to end.
    pub fn record_replacement(&self, new: &NewReplacement) -> Result<bool, StoreError> {
        let inserted = with_write_transaction(self, |tx| insert_replacement_tx(tx, new))?;
        if inserted {
            self.management_signals.replacement_changed();
        }
        Ok(inserted)
    }

    /// Honor an answer made after this computer learned it was replaced. An
    /// older row has no baseline, so its first start with facts establishes one.
    pub fn reconcile_replacement_at_start(&self, counts_since_ms: u64) -> Result<(), StoreError> {
        let changed = with_write_transaction(self, |tx| {
            let counts = sql_integer(counts_since_ms)?;
            let changed = tx.execute(
                "UPDATE replacements SET state = 'kept'
                 WHERE id = (SELECT id FROM replacements ORDER BY at_ms DESC LIMIT 1)
                   AND state = 'replaced' AND own_counts_since_ms < ?1",
                [counts],
            )? != 0;
            if changed {
                // Version 0.1.9 wrote the row without this mark.
                if latest_replacement(tx)?.is_some_and(|row| row.same_key) {
                    super::enrollment::write_fields(
                        tx,
                        &[(COPY_NOT_TOLD, serde_json::json!(counts_since_ms))],
                    )?;
                }
            } else {
                tx.execute(
                    "UPDATE replacements SET own_counts_since_ms = ?1
                     WHERE id = (SELECT id FROM replacements ORDER BY at_ms DESC LIMIT 1)
                       AND state = 'replaced' AND own_counts_since_ms IS NULL",
                    [counts],
                )?;
            }
            Ok(changed)
        })?;
        if changed {
            self.management_signals.replacement_changed();
        }
        Ok(())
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
