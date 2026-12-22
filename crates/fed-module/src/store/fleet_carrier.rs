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
    pub seq: Option<u64>,
    pub incarnation: &'a str,
}

pub(crate) struct FleetAnswer {
    pub answer: Vec<u8>,
    pub record: Vec<u8>,
    pub incarnation: String,
    pub queued: bool,
}

#[derive(Clone)]
pub(crate) struct FleetPublication {
    pub kind: String,
    pub id: String,
    pub digest: String,
    pub issuer: String,
    pub value: Vec<u8>,
    pub floor: u64,
    pub seq: Option<Vec<u8>>,
    pub incarnation: Option<String>,
}

impl FedStore {
    /// Occupy the store's writer while `hold` runs.
    #[cfg(test)]
    pub(crate) fn hold_writer_for_test(&self, hold: impl FnOnce()) -> Result<(), StoreError> {
        self.store.with_conn(|_| {
            hold();
            Ok(())
        })
    }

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
                 WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND (delivered_at_ms IS NOT NULL OR outcome IN ('deliver', 'signer_unknown', 'issued_in_future', 'not_addressed', 'published_local'))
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
    ) -> Result<bool, StoreError> {
        use cortexkit_fleet_records::Record;

        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let answer = report.answer;
            if report.seq.is_none() {
                // The daemon has no sequence number. Compare its verdict, not
                // the time or revision added by the carrier.
                let previous: Option<Vec<u8>> = tx.query_row(
                    "SELECT answer FROM fleet_answers WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND issuer = ?4",
                    rusqlite::params![answer.fleet_id, answer.record_id, answer.record_digest, answer.guard],
                    |row| row.get(0),
                ).optional()?;
                if matches!(previous.as_deref().map(Record::decode), Some(Ok(Record::Result(previous)))
                    if previous.state == answer.state && previous.reason == answer.reason
                        && previous.superseded_by == answer.superseded_by)
                {
                    return Ok(false);
                }
            }
            // A big-endian blob preserves the full unsigned counter range and its ordering.
            let seq = report.seq.map(u64::to_be_bytes);
            // A new guard spawn can start with a restored counter. Within one
            // spawn, a replay at or below the last counter changes nothing.
            let changed = tx.execute(
                "INSERT INTO fleet_answers (fleet_id, record_id, record_digest, issuer, seq, answered_by, answer, record)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(fleet_id, record_id, record_digest) DO UPDATE SET
                    seq = excluded.seq, answered_by = excluded.answered_by, answer = excluded.answer
                 WHERE issuer = excluded.issuer
                    AND (excluded.seq IS NULL OR answered_by != excluded.answered_by OR seq IS NULL OR seq < excluded.seq)",
                rusqlite::params![answer.fleet_id, answer.record_id, answer.record_digest, answer.guard, seq.as_ref().map(|seq| seq.as_slice()), report.incarnation, report.answer_bytes, report.record],
            )?;
            if changed != 0 {
                tx.execute(
                    "INSERT INTO fleet_outbox (fleet_id, kind, record_id, record_digest, issuer, value)
                     VALUES (?1, 'answer', ?2, ?3, ?4, ?5)
                     ON CONFLICT(fleet_id, kind, record_id, record_digest) DO UPDATE SET value = excluded.value",
                    rusqlite::params![answer.fleet_id, answer.record_id, answer.record_digest, answer.guard, report.answer_bytes],
                )?;
            }
            tx.commit()?;
            Ok(changed != 0)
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

    pub(crate) fn fleet_publications(
        &self,
        fleet: &str,
    ) -> Result<Vec<FleetPublication>, StoreError> {
        self.store.with_conn(|conn| {
            let mut query = conn.prepare(
                "SELECT o.kind, o.record_id, o.record_digest, o.issuer, o.value,
                        COALESCE(a.revision_floor, 0), a.seq, a.answered_by
                 FROM fleet_outbox o LEFT JOIN fleet_answers a
                    ON o.kind = 'answer' AND a.fleet_id = o.fleet_id
                       AND a.record_id = o.record_id AND a.record_digest = o.record_digest
                 WHERE o.fleet_id = ?1 ORDER BY o.kind, o.record_id, o.record_digest",
            )?;
            let rows = query.query_map([fleet], |row| {
                let floor: i64 = row.get(5)?;
                Ok(FleetPublication {
                    kind: row.get(0)?,
                    id: row.get(1)?,
                    digest: row.get(2)?,
                    issuer: row.get(3)?,
                    value: row.get(4)?,
                    floor: u64::try_from(floor)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(5, floor))?,
                    seq: row.get(6)?,
                    incarnation: row.get(7)?,
                })
            })?;
            rows.collect()
        })
    }

    pub(crate) fn fleet_answer_published(
        &self,
        fleet: &str,
        pending: &FleetPublication,
        revision: u64,
        canonical: &[u8],
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let revision = sql_integer(revision)?;
            // A superseded report still advanced the revision in the hub.
            // Keep that floor without acknowledging the newer guard report.
            tx.execute(
                "UPDATE fleet_answers SET revision_floor = MAX(revision_floor, ?4)
                 WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3",
                rusqlite::params![fleet, pending.id, pending.digest, revision],
            )?;
            let matched = tx.execute(
                "UPDATE fleet_answers SET published_version = ?4, answer = ?5
                 WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3
                   AND answer = ?6 AND seq IS ?7 AND answered_by IS ?8",
                rusqlite::params![
                    fleet,
                    pending.id,
                    pending.digest,
                    revision,
                    canonical,
                    pending.value,
                    pending.seq,
                    pending.incarnation
                ],
            )?;
            if matched != 0 {
                tx.execute(
                    "DELETE FROM fleet_outbox WHERE fleet_id = ?1 AND kind = 'answer'
                      AND record_id = ?2 AND record_digest = ?3 AND value = ?4",
                    rusqlite::params![fleet, pending.id, pending.digest, pending.value],
                )?;
            }
            tx.commit()
        })
    }

    pub(crate) fn fleet_revoke_published(
        &self,
        fleet: &str,
        pending: &FleetPublication,
        key: &str,
        hash: &str,
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let matched = tx.execute(
                "DELETE FROM fleet_outbox WHERE fleet_id = ?1 AND kind = 'revoke'
                   AND record_id = ?2 AND record_digest = ?3 AND value = ?4",
                rusqlite::params![fleet, pending.id, pending.digest, pending.value],
            )?;
            if matched != 0 {
                // Remember the record for status, without claiming it was delivered.
                tx.execute(
                    "INSERT OR IGNORE INTO fleet_containers_seen
                     (fleet_id, container_hash, record_id, record_digest, issuer, record, bucket_key, outcome)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'published_local')",
                    rusqlite::params![fleet, hash, pending.id, pending.digest, pending.issuer, pending.value, key],
                )?;
            }
            tx.commit()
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
