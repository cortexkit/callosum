use super::*;

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;
const RUN_RETENTION_MS: u64 = 30 * DAY_MS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComputerAddAttempt {
    Reserved,
    Repeated,
    Limited { retry_after_s: u64 },
}

/// A local addition, or a take-back started on this computer. The row carries only
/// confirmed public information and progress; no code or exchange state survives a restart.
pub struct ComputerAddJournal {
    pub request: String,
    pub account_binding: String,
    pub opened_ms: u64,
    pub ended_ms: Option<u64>,
    pub row: Vec<u8>,
    pub approval_body: Option<Vec<u8>>,
}

fn retry_after(conn: &rusqlite::Connection, now: u64) -> rusqlite::Result<Option<u64>> {
    let mut deadline = now;
    for (window, limit) in [(HOUR_MS, 10), (DAY_MS, 30)] {
        // The oldest of the most recent counted attempts has to age out.
        let excess = conn
            .query_row(
                "SELECT tried_ms FROM computer_add_runs
             WHERE answered = 0 AND tried_ms > ?1 ORDER BY tried_ms DESC LIMIT 1 OFFSET ?2",
                rusqlite::params![sql_integer(now)? - sql_integer(window)?, limit - 1],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        if let Some(tried) = excess {
            deadline = deadline.max((tried as u64).saturating_add(window));
        }
    }
    Ok((deadline > now).then(|| (deadline - now).div_ceil(1000)))
}

fn save_journal_tx(
    tx: &rusqlite::Transaction<'_>,
    entry: &ComputerAddJournal,
    now: u64,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM computer_add_journal WHERE ended_ms <= ?1",
        [sql_integer(now)? - sql_integer(HOUR_MS)?],
    )?;
    let changed = tx.execute(
        "INSERT INTO computer_add_journal (request, account_binding, opened_ms, ended_ms, row, approval_body)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(request) DO UPDATE SET
            ended_ms = excluded.ended_ms, row = excluded.row, approval_body = excluded.approval_body
         WHERE account_binding = excluded.account_binding",
        rusqlite::params![entry.request, entry.account_binding, sql_integer(entry.opened_ms)?,
            entry.ended_ms.map(sql_integer).transpose()?, entry.row, entry.approval_body],
    )?;
    if changed == 0 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(())
}

impl FedStore {
    pub fn computer_add_retry_after(&self, now: u64) -> Result<Option<u64>, StoreError> {
        self.store.with_conn(|conn| retry_after(conn, now))
    }

    /// Reserve the public run before the first message can go out. A successful answer
    /// stops counting towards the guess limits. A spent run outlives its request.
    pub fn computer_add_reserve_attempt(
        &self,
        run: [u8; 32],
        now: u64,
    ) -> Result<ComputerAddAttempt, StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let pruned = tx.execute(
                "DELETE FROM computer_add_runs WHERE tried_ms < ?1",
                [sql_integer(now)? - sql_integer(RUN_RETENTION_MS)?],
            )? != 0;
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM computer_add_runs WHERE run = ?1)",
                [&run[..]],
                |row| row.get::<_, bool>(0),
            )? {
                return Ok((ComputerAddAttempt::Repeated, pruned));
            }
            if let Some(retry_after_s) = retry_after(tx, now)? {
                return Ok((ComputerAddAttempt::Limited { retry_after_s }, pruned));
            }
            tx.execute(
                "INSERT INTO computer_add_runs (run, tried_ms) VALUES (?1, ?2)",
                rusqlite::params![&run[..], sql_integer(now)?],
            )?;
            Ok((ComputerAddAttempt::Reserved, true))
        })
    }

    pub fn computer_add_attempt_answered(&self, run: [u8; 32]) -> Result<(), StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let changed = tx.execute(
                "UPDATE computer_add_runs SET answered = 1 WHERE run = ?1 AND answered = 0",
                [&run[..]],
            )?;
            Ok(((), changed != 0))
        })
    }

    pub fn computer_add_journal(
        &self,
        account_binding: &str,
        now: u64,
    ) -> Result<Vec<ComputerAddJournal>, StoreError> {
        self.store.with_conn(|conn| {
            let cutoff = sql_integer(now)? - sql_integer(HOUR_MS)?;
            let mut rows = conn.prepare_cached(
                "SELECT request, opened_ms, ended_ms, row, approval_body FROM computer_add_journal
                 WHERE account_binding = ?1 AND (ended_ms IS NULL OR ended_ms > ?2)
                 ORDER BY opened_ms DESC, request DESC",
            )?;
            let rows = rows.query_map(rusqlite::params![account_binding, cutoff], |row| {
                Ok(ComputerAddJournal {
                    request: row.get(0)?,
                    account_binding: account_binding.to_owned(),
                    opened_ms: row.get::<_, i64>(1)? as u64,
                    ended_ms: row.get::<_, Option<i64>>(2)?.map(|end| end as u64),
                    row: row.get(3)?,
                    approval_body: row.get(4)?,
                })
            })?;
            rows.collect()
        })
    }

    /// Commit the next step before acting on it. A discarded exchange is retained only
    /// for display and to finish an outstanding decline or take-back.
    pub fn computer_add_save_journal(&self, entry: &ComputerAddJournal) -> Result<(), StoreError> {
        with_maybe_write_transaction(self, |tx| {
            save_journal_tx(tx, entry, now_unix_ms())?;
            Ok(((), true))
        })
    }

    /// End pending local trust and remember that the account service still needs to hear.
    pub fn computer_add_take_back_journal(
        &self,
        entry: &ComputerAddJournal,
        now: u64,
    ) -> Result<(), StoreError> {
        let ended = with_maybe_write_transaction(self, |tx| {
            let ended = computer_approvals::cancel_add_request_tx(
                tx,
                &entry.request,
                &entry.account_binding,
                now,
            )?;
            save_journal_tx(tx, entry, now)?;
            Ok((ended, true))
        })?;
        if ended != 0 {
            self.management_signals.introductions_changed();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computer_add_guess_limits_and_seen_runs_survive_a_store_reopen() {
        use ComputerAddAttempt::*;
        let mut fixture = crate::fixture::Fixture::new();
        let start = 48 * HOUR_MS;
        for i in 0..10 {
            assert_eq!(
                fixture
                    .store
                    .computer_add_reserve_attempt([i; 32], start)
                    .unwrap(),
                Reserved
            );
        }
        assert_eq!(
            fixture
                .store
                .computer_add_reserve_attempt([30; 32], start + 1)
                .unwrap(),
            Limited {
                retry_after_s: 3600
            }
        );
        fixture
            .store
            .computer_add_attempt_answered([0; 32])
            .unwrap();
        assert_eq!(
            fixture
                .store
                .computer_add_reserve_attempt([33; 32], start + 1)
                .unwrap(),
            Reserved
        );
        let old = std::mem::replace(
            &mut fixture.store,
            crate::fixture::Fixture::new().store.clone(),
        );
        drop(old);
        fixture.store = Arc::new(
            FedStore::open(&StorageDescriptor {
                module_id: "qr-test".into(),
                storage_namespace: "default".into(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: fixture.path.to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        assert_eq!(
            fixture
                .store
                .computer_add_reserve_attempt([0; 32], start)
                .unwrap(),
            Repeated
        );
        assert_eq!(
            fixture
                .store
                .computer_add_reserve_attempt([30; 32], start)
                .unwrap(),
            Limited {
                retry_after_s: 3600
            }
        );
        for i in 10..30 {
            let at = start + (1 + u64::from(i / 10)) * HOUR_MS;
            assert_eq!(
                fixture
                    .store
                    .computer_add_reserve_attempt([i; 32], at)
                    .unwrap(),
                Reserved
            );
        }
        let later = start + 4 * HOUR_MS;
        assert_eq!(
            fixture
                .store
                .computer_add_reserve_attempt([30; 32], later)
                .unwrap(),
            Limited {
                retry_after_s: 20 * 3600
            }
        );
        assert_eq!(
            fixture
                .store
                .computer_add_reserve_attempt([30; 32], start + DAY_MS)
                .unwrap(),
            Reserved
        );
        let cutoff = start + RUN_RETENTION_MS;
        assert_eq!(
            fixture
                .store
                .computer_add_reserve_attempt([0; 32], cutoff)
                .unwrap(),
            Repeated
        );
        assert_eq!(
            fixture
                .store
                .computer_add_reserve_attempt([0; 32], cutoff + 1)
                .unwrap(),
            Reserved
        );
        let expired: i64 = fixture
            .store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM computer_add_runs WHERE tried_ms <= ?1",
                    [sql_integer(start)?],
                    |row| row.get(0),
                )
            })
            .unwrap();
        assert_eq!(expired, 0);
    }

    #[test]
    fn computer_add_journal_read_does_not_take_a_write_lock() {
        let fixture = crate::fixture::Fixture::new();
        let writer = rusqlite::Connection::open(&fixture.path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let rows = fixture
            .store
            .computer_add_journal("test account", now_unix_ms())
            .unwrap();
        assert!(rows.is_empty());
        writer.execute_batch("ROLLBACK").unwrap();
    }
}
