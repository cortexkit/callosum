use super::{hold::has_hold, *};
use crate::store::shared_permissions::{is_outside, read_membership};
use rusqlite::params;

const HISTORY_LIMIT: i64 = 64;

pub struct DebtGuard<'a> {
    pub module: &'a str,
    pub incarnation: &'a str,
    pub spawn: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebtQuestion {
    pub incarnation: String,
    pub spawn: String,
    pub name: String,
}

impl DebtQuestion {
    pub fn matches(&self, guard: &DebtGuard<'_>) -> bool {
        self.incarnation == guard.incarnation && self.spawn == guard.spawn.to_string()
    }
}

pub enum DebtResync {
    Ordinary,
    NewQuestion,
    Repeat,
    Refused,
    /// An unnamed request cannot be answered, but supersedes the older question.
    Unnamed,
}

type DebtBook = (Option<String>, Option<String>, Option<String>);
pub type DebtQuestions = BTreeMap<String, Option<DebtQuestion>>;

impl FedStore {
    /// Also used on the first vault answer after a restart. A saved question
    /// can resume only for the fleet that is still current.
    pub fn permission_recovery_retire_other_books(
        &self,
        current: Option<&str>,
    ) -> Result<(), StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let changed = tx.execute(
                "UPDATE permission_recovery_debts
                    SET book_incarnation = NULL, book_spawn = NULL, newest_question = NULL
                  WHERE book_incarnation IS NOT NULL AND (?1 IS NULL OR fleet_id <> ?1)",
                [current],
            )? != 0;
            Ok(((), changed))
        })
    }

    /// Record the live registration that was just sent the current book without a hold.
    pub fn permission_recovery_debt_book(
        &self,
        fleet: &str,
        membership: &str,
        guard: &DebtGuard<'_>,
    ) -> Result<bool, StoreError> {
        with_maybe_write_transaction(self, |tx| {
            if has_hold(tx, fleet)?
                || is_outside(tx)?
                || read_membership(tx)?.as_deref() != Some(membership)
            {
                return Ok((false, false));
            }
            let changed = tx.execute(
                "UPDATE permission_recovery_debts
                    SET book_incarnation = ?3, book_spawn = ?4, newest_question = NULL
                  WHERE fleet_id = ?1 AND module_id = ?2
                    AND NOT (book_incarnation IS ?3 AND book_spawn IS ?4)",
                params![
                    fleet,
                    guard.module,
                    guard.incarnation,
                    guard.spawn.to_string()
                ],
            )? != 0;
            Ok((true, changed))
        })
    }

    /// Save pre-book names even when refusing the resync. A rejected request
    /// must not become eligible if a delayed retry arrives after the book.
    pub fn permission_recovery_debt_resync(
        &self,
        fleet: &str,
        guard: &DebtGuard<'_>,
        request: Option<&str>,
        acknowledges_hold: bool,
    ) -> Result<DebtResync, StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let held = has_hold(tx, fleet)?;
            let debt = read_book(tx, fleet, guard.module)?;
            let spawn = guard.spawn.to_string();
            let book_matches = !held
                && !is_outside(tx)?
                && debt.as_ref().is_some_and(|book| {
                    book.0.as_deref() == Some(guard.incarnation)
                        && book.1.as_deref() == Some(&spawn)
                });
            if !book_matches {
                let changed = if let Some(name) = request.filter(|_| held || debt.is_some()) {
                    if acknowledges_hold && excluded(tx, fleet, guard.module, name)? {
                        false
                    } else {
                        remember_question(tx, fleet, guard.module, name)?;
                        true
                    }
                } else {
                    false
                };
                return Ok((
                    if !acknowledges_hold && debt.is_none() {
                        DebtResync::Ordinary
                    } else {
                        DebtResync::Refused
                    },
                    changed,
                ));
            }
            if acknowledges_hold {
                return Ok((DebtResync::Refused, false));
            }
            if let Some(name) = request {
                if excluded(tx, fleet, guard.module, name)? {
                    return Ok((DebtResync::Refused, false));
                }
            }
            let newest = debt.as_ref().and_then(|book| book.2.as_deref());
            if newest == request {
                return Ok((
                    if request.is_some() {
                        DebtResync::Repeat
                    } else {
                        DebtResync::Refused
                    },
                    false,
                ));
            }
            tx.execute(
                "UPDATE permission_recovery_debts SET newest_question = ?3
                  WHERE fleet_id = ?1 AND module_id = ?2",
                params![fleet, guard.module, request],
            )?;
            if request.is_some() {
                fleet_carrier::resync_guard(tx, fleet, guard.module)?;
            }
            Ok((
                if request.is_some() {
                    DebtResync::NewQuestion
                } else {
                    DebtResync::Unnamed
                },
                true,
            ))
        })
    }

    /// Read before opening the bucket watch so its snapshot follows the question.
    /// Keep a reader's open debts in the map, but withhold their questions.
    pub fn permission_recovery_debt_questions(
        &self,
        fleet: &str,
        include_open: bool,
    ) -> Result<Option<DebtQuestions>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            if has_hold(&tx, fleet)? || is_outside(&tx)? {
                return Ok(None);
            }
            let questions = {
                let mut stmt = tx.prepare_cached(
                    "SELECT module_id, book_incarnation, book_spawn,
                            CASE WHEN ?2 OR state = 'settled' THEN newest_question END
                       FROM permission_recovery_debts WHERE fleet_id = ?1",
                )?;
                let rows = stmt.query_map(params![fleet, include_open], |row| {
                    let question = match row.get::<_, Option<String>>(3)? {
                        Some(name) => Some(DebtQuestion {
                            incarnation: row.get(1)?,
                            spawn: row.get(2)?,
                            name,
                        }),
                        None => None,
                    };
                    Ok((row.get(0)?, question))
                })?;
                rows.collect::<Result<_, _>>()?
            };
            tx.commit()?;
            Ok(Some(questions))
        })
    }

    /// Completion is conditional even after a successful RPC: the live guard
    /// may have asked a new question, left the account, or entered a new hold.
    pub fn permission_recovery_settle_debt(
        &self,
        fleet: &str,
        module: &str,
        question: &DebtQuestion,
    ) -> Result<bool, StoreError> {
        with_maybe_write_transaction(self, |tx| {
            if has_hold(tx, fleet)? || is_outside(tx)? {
                return Ok((false, false));
            }
            let Some((Some(incarnation), Some(spawn), Some(name))) = read_book(tx, fleet, module)?
            else {
                return Ok((false, false));
            };
            if incarnation != question.incarnation
                || spawn != question.spawn
                || name != question.name
            {
                return Ok((false, false));
            }
            let changed = tx.execute(
                "UPDATE permission_recovery_debts SET state = 'settled'
                  WHERE fleet_id = ?1 AND module_id = ?2 AND state = 'open'",
                params![fleet, module],
            )? != 0;
            Ok((true, changed))
        })
    }
}

fn read_book(
    conn: &rusqlite::Connection,
    fleet: &str,
    module: &str,
) -> rusqlite::Result<Option<DebtBook>> {
    conn.query_row(
        "SELECT book_incarnation, book_spawn, newest_question FROM permission_recovery_debts
          WHERE fleet_id = ?1 AND module_id = ?2",
        params![fleet, module],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .optional()
}

pub(super) fn begin_hold(tx: &rusqlite::Transaction<'_>, fleet: &str) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM permission_recovery_questions WHERE fleet_id = ?1",
        [fleet],
    )?;
    invalidate_debt_books(tx, Some(fleet))
}

/// A marker attests to an authoritative book. Retire it when its membership
/// or fleet stops being current, without changing whether the debt is settled.
pub(in crate::store) fn invalidate_debt_books(
    conn: &rusqlite::Connection,
    fleet: Option<&str>,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE permission_recovery_debts
            SET book_incarnation = NULL, book_spawn = NULL, newest_question = NULL
          WHERE book_incarnation IS NOT NULL AND (?1 IS NULL OR fleet_id = ?1)",
        [fleet],
    )?;
    Ok(())
}

fn remember_question(
    tx: &rusqlite::Transaction<'_>,
    fleet: &str,
    module: &str,
    name: &str,
) -> rusqlite::Result<()> {
    let len: i64 = tx.query_row(
        "SELECT count(*) FROM permission_recovery_questions WHERE fleet_id = ?1 AND module_id = ?2",
        params![fleet, module],
        |row| row.get(0),
    )?;
    let mut insert = tx.prepare_cached(
        "INSERT INTO permission_recovery_questions (fleet_id, module_id, position, question)
         VALUES (?1, ?2, ?3, ?4) ON CONFLICT(fleet_id, module_id, position) DO UPDATE
         SET question = excluded.question",
    )?;
    if len == HISTORY_LIMIT {
        // Read the bounded list before shifting it; each position has one name.
        let newer = {
            let mut select = tx.prepare_cached(
                "SELECT question FROM permission_recovery_questions WHERE fleet_id = ?1
                  AND module_id = ?2 AND position > 0 ORDER BY position",
            )?;
            let rows = select.query_map(params![fleet, module], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for (position, question) in (0_i64..).zip(newer) {
            insert.execute(params![fleet, module, position, question])?;
        }
    }
    insert.execute(params![fleet, module, len.min(HISTORY_LIMIT - 1), name])?;
    Ok(())
}

fn excluded(
    conn: &rusqlite::Connection,
    fleet: &str,
    module: &str,
    name: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM permission_recovery_questions
          WHERE fleet_id = ?1 AND module_id = ?2 AND question = ?3)",
        params![fleet, module, name],
        |row| row.get(0),
    )
}
