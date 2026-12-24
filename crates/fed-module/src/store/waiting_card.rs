//! The cards of settings requests that may wait for days, one row for each plan.
//!
//! The row is written before the card is filed and holds what makes a repeated
//! filing the same one. That's how a request finds its card again after either
//! side was restarted. The plan itself is never stored here.

use super::*;

/// It has no `Debug`, so that no digest or key of it can end up in a log line.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct WaitingCard {
    pub plan_digest: String,
    /// The private value in the card's binding, which only Callosum gets back.
    pub correlation: String,
    /// Approvals keeps one open card for each of these keys.
    pub dedup_key: String,
    /// Just before the card was filed for the first time.
    pub filed_ms: u64,
    /// `None` until Approvals has confirmed the card.
    pub elicitation_id: Option<String>,
    /// When a person's answer was accepted.
    pub settled_ms: Option<u64>,
}

const COLUMNS: &str = "plan_digest, correlation, dedup_key, filed_ms, elicitation_id, settled_ms";

fn read_card(row: &rusqlite::Row<'_>) -> rusqlite::Result<WaitingCard> {
    Ok(WaitingCard {
        plan_digest: row.get(0)?,
        correlation: row.get(1)?,
        dedup_key: row.get(2)?,
        filed_ms: nonnegative_i64(row.get(3)?, "waiting card filing time")?,
        elicitation_id: row.get(4)?,
        settled_ms: row
            .get::<_, Option<i64>>(5)?
            .map(|ms| nonnegative_i64(ms, "waiting card answer time"))
            .transpose()?,
    })
}

impl FedStore {
    pub(crate) fn waiting_card(
        &self,
        plan_digest: &str,
    ) -> Result<Option<WaitingCard>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                &format!("SELECT {COLUMNS} FROM waiting_cards WHERE plan_digest = ?1"),
                [plan_digest],
                read_card,
            )
            .optional()
        })
    }

    pub(crate) fn waiting_cards(&self) -> Result<Vec<WaitingCard>, StoreError> {
        self.store.with_conn(|conn| {
            conn.prepare(&format!(
                "SELECT {COLUMNS} FROM waiting_cards ORDER BY filed_ms, plan_digest"
            ))?
            .query_map([], read_card)?
            .collect()
        })
    }

    /// Write the plan's row, in place of an earlier one.
    pub(crate) fn waiting_card_save(&self, card: &WaitingCard) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                &format!(
                    "INSERT OR REPLACE INTO waiting_cards ({COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
                ),
                rusqlite::params![
                    card.plan_digest,
                    card.correlation,
                    card.dedup_key,
                    sql_seq(card.filed_ms, "waiting card filing time")?,
                    card.elicitation_id,
                    card.settled_ms
                        .map(|ms| sql_seq(ms, "waiting card answer time"))
                        .transpose()?,
                ],
            )?;
            Ok(())
        })
    }

    /// Delete this card's row. A row that a later filing wrote for the same plan
    /// stays.
    pub(crate) fn waiting_card_delete(&self, card: &WaitingCard) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM waiting_cards WHERE plan_digest = ?1 AND correlation = ?2",
                [&card.plan_digest, &card.correlation],
            )?;
            Ok(())
        })
    }

    /// Delete the rows filed before `filed_before_ms` whose card was never
    /// confirmed.
    pub(crate) fn waiting_cards_delete_unconfirmed(
        &self,
        filed_before_ms: u64,
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM waiting_cards WHERE elicitation_id IS NULL AND filed_ms < ?1",
                [sql_seq(filed_before_ms, "waiting card age limit")?],
            )?;
            Ok(())
        })
    }
}
