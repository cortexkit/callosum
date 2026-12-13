use super::*;

pub(crate) struct SeenFleetContainer<'a> {
    pub hash: &'a str,
    pub key: &'a str,
    pub outcome: &'a str,
    pub record: Option<(&'a str, &'a str, &'a str, &'a [u8])>,
}

pub(crate) struct FleetReportWrite<'a> {
    pub answer: &'a cortexkit_fleet_records::result::ResultRecord,
    pub answer_bytes: &'a [u8],
    pub record: &'a [u8],
    pub seq: u64,
    pub incarnation: &'a str,
}

pub(crate) struct FleetAnswer {
    pub answer: Vec<u8>,
    pub record: Vec<u8>,
    pub incarnation: String,
    pub queued: bool,
}

impl FedStore {
    pub(crate) fn fleet_seen(
        &self,
        fleet: &str,
        seen: SeenFleetContainer<'_>,
    ) -> Result<bool, StoreError> {
        let (id, digest, issuer, record) = seen
            .record
            .map_or((None, None, None, None), |(id, digest, issuer, record)| {
                (Some(id), Some(digest), Some(issuer), Some(record))
            });
        self.store.with_conn(|conn| {
            let changed = conn.execute(
                "INSERT INTO fleet_containers_seen (fleet_id, container_hash, record_id, record_digest, issuer, record, bucket_key, outcome)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(fleet_id, container_hash) DO UPDATE SET
                    outcome = excluded.outcome, bucket_key = excluded.bucket_key,
                    record_id = COALESCE(record_id, excluded.record_id),
                    record_digest = COALESCE(record_digest, excluded.record_digest),
                    issuer = COALESCE(issuer, excluded.issuer), record = COALESCE(record, excluded.record)
                 WHERE (outcome != excluded.outcome OR bucket_key != excluded.bucket_key)
                     AND (excluded.outcome != 'wrong_slot' OR outcome = 'wrong_slot')",
                rusqlite::params![fleet, seen.hash, id, digest, issuer, record, seen.key, seen.outcome],
            )?;
            Ok(changed != 0)
        })
    }

    pub(crate) fn fleet_delivered(
        &self,
        fleet: &str,
        hash: &str,
        incarnation: &str,
        now: u64,
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "UPDATE fleet_containers_seen SET delivered_to = ?3, delivered_at_ms = ?4 WHERE fleet_id = ?1 AND container_hash = ?2",
                rusqlite::params![fleet, hash, incarnation, sql_integer(now)?],
            )?;
            Ok(())
        })
    }

    pub(crate) fn fleet_was_delivered(
        &self,
        fleet: &str,
        hash: &str,
        incarnation: &str,
    ) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM fleet_containers_seen WHERE fleet_id = ?1 AND container_hash = ?2 AND delivered_to = ?3)",
            rusqlite::params![fleet, hash, incarnation], |row| row.get(0),
        ))
    }

    pub(crate) fn fleet_record_for_report(
        &self,
        fleet: &str,
        id: &str,
        digest: &str,
        issuer: &str,
        incarnation: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT value FROM fleet_outbox WHERE fleet_id = ?1 AND kind = 'revoke' AND record_id = ?2 AND record_digest = ?3 AND issuer = ?4
                 UNION ALL SELECT record FROM fleet_containers_seen WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND issuer = ?4 AND delivered_to = ?5 LIMIT 1",
                rusqlite::params![fleet, id, digest, issuer, incarnation], |row| row.get(0),
            ).optional()
        })
    }

    pub(crate) fn fleet_record_from_bucket(
        &self,
        fleet: &str,
        id: &str,
        digest: &str,
    ) -> Result<Option<(Vec<u8>, String)>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT record, outcome FROM fleet_containers_seen
                 WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND (delivered_at_ms IS NOT NULL OR outcome IN ('deliver', 'signer_unknown', 'issued_in_future', 'not_addressed'))
                 ORDER BY (delivered_at_ms IS NOT NULL) DESC, (outcome = 'deliver') DESC, container_hash LIMIT 1",
                rusqlite::params![fleet, id, digest], |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional()
        })
    }

    pub(crate) fn fleet_local_revoke(
        &self,
        fleet: &str,
        id: &str,
        digest: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT value FROM fleet_outbox WHERE fleet_id = ?1 AND kind = 'revoke' AND record_id = ?2 AND record_digest = ?3",
                rusqlite::params![fleet, id, digest], |row| row.get(0),
            ).optional()
        })
    }

    pub(crate) fn fleet_queue_revoke(
        &self,
        fleet: &str,
        id: &str,
        digest: &str,
        issuer: &str,
        record: &[u8],
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO fleet_outbox (fleet_id, kind, record_id, record_digest, issuer, value) VALUES (?1, 'revoke', ?2, ?3, ?4, ?5)",
                rusqlite::params![fleet, id, digest, issuer, record],
            )?;
            Ok(())
        })
    }

    pub(crate) fn fleet_write_report(
        &self,
        report: FleetReportWrite<'_>,
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let answer = report.answer;
            // A big-endian blob preserves the full unsigned counter range and its ordering.
            let seq = report.seq.to_be_bytes();
            let changed = tx.execute(
                "INSERT INTO fleet_answers (fleet_id, record_id, record_digest, issuer, seq, answered_by, answer, record)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(fleet_id, record_id, record_digest) DO UPDATE SET
                    seq = excluded.seq, answered_by = excluded.answered_by, answer = excluded.answer
                 WHERE issuer = excluded.issuer AND (seq IS NULL OR seq < excluded.seq)",
                rusqlite::params![answer.fleet_id, answer.record_id, answer.record_digest, answer.guard, seq.as_slice(), report.incarnation, report.answer_bytes, report.record],
            )?;
            if changed != 0 {
                tx.execute(
                    "INSERT INTO fleet_outbox (fleet_id, kind, record_id, record_digest, issuer, value)
                     VALUES (?1, 'answer', ?2, ?3, ?4, ?5)
                     ON CONFLICT(fleet_id, kind, record_id, record_digest) DO UPDATE SET value = excluded.value",
                    rusqlite::params![answer.fleet_id, answer.record_id, answer.record_digest, answer.guard, report.answer_bytes],
                )?;
            } else {
                // A new guard spawn can replay its last accepted report. A
                // lower counter cannot catch that spawn up without a resync.
                tx.execute(
                    "UPDATE fleet_answers SET answered_by = ?5
                     WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND issuer = ?4 AND seq = ?6",
                    rusqlite::params![answer.fleet_id, answer.record_id, answer.record_digest, answer.guard, report.incarnation, seq.as_slice()],
                )?;
            }
            tx.commit()
        })
    }

    pub(crate) fn fleet_answer(
        &self,
        fleet: &str,
        id: &str,
        digest: &str,
    ) -> Result<Option<FleetAnswer>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT answer, record, answered_by, EXISTS(
                    SELECT 1 FROM fleet_outbox WHERE fleet_id = ?1 AND kind = 'answer' AND record_id = ?2 AND record_digest = ?3
                 ) FROM fleet_answers WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3",
                rusqlite::params![fleet, id, digest], |row| Ok(FleetAnswer { answer: row.get(0)?, record: row.get(1)?, incarnation: row.get(2)?, queued: row.get(3)? }),
            ).optional()
        })
    }

    pub(crate) fn fleet_resync_guard(&self, fleet: &str, issuer: &str) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "UPDATE fleet_answers SET seq = NULL, answered_by = '' WHERE fleet_id = ?1 AND issuer = ?2",
                rusqlite::params![fleet, issuer],
            )?;
            Ok(())
        })
    }

    pub(crate) fn fleet_drop_other_outboxes(&self, fleet: Option<&str>) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM fleet_outbox WHERE ?1 IS NULL OR fleet_id != ?1",
                [fleet],
            )?;
            Ok(())
        })
    }
}
