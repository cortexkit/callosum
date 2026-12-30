use super::*;

#[cfg(test)]
#[path = "fleet_carrier_tests.rs"]
mod tests;

pub struct SeenFleetContainer<'a> {
    pub hash: &'a str,
    pub key: &'a str,
    pub outcome: &'a str,
    pub record: Option<(&'a str, &'a str, &'a str, &'a [u8])>,
    pub signer_fingerprint: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SeenFleetRecord {
    pub record: Vec<u8>,
    pub outcome: String,
    pub signer_fingerprint: Option<String>,
}

/// A revoke, deny or lift that this computer has seen on a hub of its group.
pub struct FleetRemoval<'a> {
    pub key: &'a str,
    pub hash: &'a str,
    /// Canonical record digest, when the record could be decoded.
    pub record_digest: Option<&'a str>,
    pub container: &'a [u8],
    /// Whether its signature was checked here.
    pub is_checked: bool,
}

/// How many containers of one group are kept whose signature can't be checked here. Anyone who
/// can write the hub can make them.
pub(super) const UNVERIFIED_REMOVALS: i64 = 256;

pub struct FleetReportWrite<'a> {
    pub answer: &'a cortexkit_fleet_records::result::ResultRecord,
    pub answer_bytes: &'a [u8],
    pub record: &'a [u8],
    pub seq: Option<u64>,
    pub incarnation: &'a str,
}

pub struct FleetDenyWrite<'a> {
    pub fleet: &'a str,
    pub id: &'a str,
    pub digest: &'a str,
    pub issuer: &'a str,
    pub record: &'a [u8],
    pub payload: &'a [u8],
    /// The hub is known to have no record under this deny's key.
    pub lost_by_hub: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum QueuedDeny {
    Added,
    /// Already waiting to be published, or published.
    Known,
    /// The vault refused this record for good, with this code.
    NeverSigned(String),
    /// Another record has this id.
    IdTaken,
}

/// A revoke or deny of this computer that isn't published yet.
pub struct FleetLocalRecord {
    pub record: Vec<u8>,
    /// The vault's code if it will never sign the record.
    pub refused: Option<String>,
}

pub struct FleetAnswer {
    pub answer: Vec<u8>,
    pub record: Vec<u8>,
    pub queued: bool,
}

#[derive(Default)]
pub struct FleetMarks {
    answered: BTreeMap<(String, String), String>,
    lacking_deny: BTreeMap<(String, String), String>,
    delivered: BTreeMap<String, String>,
}

impl FleetMarks {
    /// The guard process whose answer settles a record.
    pub fn answered_by(&self, id: &str, digest: &str) -> Option<&str> {
        self.answered
            .get(&(id.to_owned(), digest.to_owned()))
            .map(String::as_str)
    }

    /// The guard process that has looked at a lift and doesn't have its deny.
    pub fn lacking_deny(&self, id: &str, digest: &str) -> Option<&str> {
        self.lacking_deny
            .get(&(id.to_owned(), digest.to_owned()))
            .map(String::as_str)
    }

    /// The guard process that last took a container.
    pub fn delivered_to(&self, hash: &str) -> Option<&str> {
        self.delivered.get(hash).map(String::as_str)
    }
}

#[derive(Clone)]
pub struct FleetPublication {
    pub kind: String,
    pub id: String,
    pub digest: String,
    pub issuer: String,
    pub value: Vec<u8>,
    /// What a deny forbids. Its container carries it next to the record.
    pub payload: Option<Vec<u8>>,
    pub floor: u64,
}

/// How many announced keys are kept for one computer.
const FLEET_KEYS_PER_COMPUTER: i64 = 16;

/// A machine id's announced fleet-record keys.
pub type FleetRecordKeys = BTreeMap<String, BTreeSet<[u8; 32]>>;

fn fleet_record_key(public: &str) -> Option<[u8; 32]> {
    hex::decode(public).ok()?.try_into().ok()
}

/// Remember a fleet-record key that a paired computer announced, so that the
/// removals and denies it signed still verify after it has left. The caller has checked
/// that the peer is a verified computer and that `machine_id` is the one bound
/// at its pairing. `announced_anew` makes a key that is already known the
/// newest again. Returns whether a row changed.
pub(super) fn record_fleet_key_seen(
    tx: &rusqlite::Transaction<'_>,
    machine_id: &str,
    public: &str,
    now_ms: i64,
    announced_anew: bool,
) -> rusqlite::Result<bool> {
    let Some(key) = fleet_record_key(public).map(hex::encode) else {
        return Ok(false);
    };
    let own: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM fed_identity WHERE id = 0 AND machine_id = ?1)",
        [machine_id],
        |row| row.get(0),
    )?;
    if own {
        return Ok(false);
    }
    // After the clock is set back, a new key must still not count as older
    // than the ones before it. Its time is at least theirs, and a replaced row
    // also gets the highest row id, which decides between equal times.
    let on_conflict = if announced_anew { "REPLACE" } else { "IGNORE" };
    let changed = tx.execute(
        &format!(
            "INSERT OR {on_conflict} INTO fleet_record_keys_seen (machine_id, public_key, learned_ms)
             VALUES (?1, ?2, MAX(?3, COALESCE(
                 (SELECT MAX(learned_ms) FROM fleet_record_keys_seen WHERE machine_id = ?1), 0)))"
        ),
        rusqlite::params![machine_id, key, now_ms],
    )? != 0;
    if changed {
        tx.execute(
            "DELETE FROM fleet_record_keys_seen WHERE machine_id = ?1 AND public_key NOT IN (
                 SELECT public_key FROM fleet_record_keys_seen WHERE machine_id = ?1
                 ORDER BY learned_ms DESC, rowid DESC LIMIT ?2)",
            rusqlite::params![machine_id, FLEET_KEYS_PER_COMPUTER],
        )?;
    }
    Ok(changed)
}

/// See [`FedStore::occupy_writer_for_test`].
#[cfg(any(test, feature = "fault-hooks"))]
pub struct OccupiedWriter {
    release: Option<std::sync::mpsc::Sender<()>>,
    holder: Option<std::thread::JoinHandle<()>>,
}

#[cfg(any(test, feature = "fault-hooks"))]
impl Drop for OccupiedWriter {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(holder) = self.holder.take() {
            let _ = holder.join();
        }
    }
}

impl FedStore {
    /// Every fleet-record key a paired computer ever announced here, including
    /// those of computers that have left since.
    pub fn fleet_record_keys_seen(&self) -> Result<FleetRecordKeys, StoreError> {
        self.store.with_read(|conn| {
            let mut keys = FleetRecordKeys::new();
            let mut query =
                conn.prepare_cached("SELECT machine_id, public_key FROM fleet_record_keys_seen")?;
            let mut rows = query.query([])?;
            while let Some(row) = rows.next()? {
                if let Some(key) = fleet_record_key(row.get_ref(1)?.as_str()?) {
                    keys.entry(row.get(0)?).or_default().insert(key);
                }
            }
            Ok(keys)
        })
    }

    /// Occupy the store's writer while `hold` runs.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn hold_writer_for_test(&self, hold: impl FnOnce()) -> Result<(), StoreError> {
        self.store.with_conn(|_| {
            hold();
            Ok(())
        })
    }

    /// Occupy the store's writer until the returned guard is dropped, as
    /// somebody else's commit does while it waits for the disk.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn occupy_writer_for_test(self: &std::sync::Arc<Self>) -> OccupiedWriter {
        let (occupied, waits) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let store = std::sync::Arc::clone(self);
        let holder = std::thread::spawn(move || {
            store
                .hold_writer_for_test(|| {
                    let _ = occupied.send(());
                    // The limit only turns a deadlock of a broken test into a failure.
                    let _ = released.recv_timeout(std::time::Duration::from_secs(60));
                })
                .expect("occupy the store's writer");
        });
        waits.recv().expect("the writer is occupied");
        OccupiedWriter {
            release: Some(release),
            holder: Some(holder),
        }
    }

    /// How many container and answer rows the store holds.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn fleet_row_counts(&self) -> Result<(i64, i64), StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT (SELECT COUNT(*) FROM fleet_containers_seen), (SELECT COUNT(*) FROM fleet_answers)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
    }

    /// Save what checking containers found, in one transaction. A refused
    /// container gets no row of its own, or anyone who can write the hub could
    /// grow this table; it only updates the row of one accepted earlier.
    /// Returns whether a row changed.
    pub fn fleet_seen(
        &self,
        fleet: &str,
        seen: &[SeenFleetContainer<'_>],
    ) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let mut changed = 0;
            {
                let mut accepted = tx.prepare(
                    "INSERT INTO fleet_containers_seen (fleet_id, container_hash, bucket_key, outcome, record_id, record_digest, issuer, record, signer_fingerprint)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(fleet_id, container_hash) DO UPDATE SET
                        outcome = excluded.outcome, bucket_key = excluded.bucket_key,
                        record_id = COALESCE(record_id, excluded.record_id),
                        record_digest = COALESCE(record_digest, excluded.record_digest),
                         issuer = COALESCE(issuer, excluded.issuer), record = COALESCE(record, excluded.record),
                         signer_fingerprint = COALESCE(signer_fingerprint, excluded.signer_fingerprint)
                      WHERE outcome != excluded.outcome OR bucket_key != excluded.bucket_key
                         OR (signer_fingerprint IS NULL AND excluded.signer_fingerprint IS NOT NULL)",
                )?;
                // A copy in another record's place says nothing about the
                // same container in its own.
                let mut refused = tx.prepare(
                    "UPDATE fleet_containers_seen SET outcome = ?4
                     WHERE fleet_id = ?1 AND container_hash = ?2 AND bucket_key = ?3 AND outcome != ?4",
                )?;
                for row in seen {
                    changed += match row.record {
                        Some((id, digest, issuer, record)) => accepted.execute(rusqlite::params![
                            fleet, row.hash, row.key, row.outcome, id, digest, issuer, record, row.signer_fingerprint
                        ])?,
                        None => refused
                            .execute(rusqlite::params![fleet, row.hash, row.key, row.outcome])?,
                    };
                }
            }
            tx.commit()?;
            Ok(changed != 0)
        })
    }

    /// Keep removals, record any capacity skips, and apply definite rejections
    /// (bucket key, container digest) in one transaction. Never discard a
    /// previously verified removal.
    pub fn fleet_keep_removals(
        &self,
        fleet: &str,
        removals: &[FleetRemoval<'_>],
        rejected: &[(&str, &str)],
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| keep_removals(tx, fleet, removals, rejected))
    }

    /// The key and hash of every kept removal, and whether it is verified. Those come first, so
    /// that a genuine one takes its key before a forged one can.
    pub fn fleet_removals(&self, fleet: &str) -> Result<Vec<(String, String, bool)>, StoreError> {
        self.store.with_read(|conn| {
            conn.prepare_cached(
                "SELECT bucket_key, container_hash, verified FROM fleet_removals WHERE fleet_id = ?1
                 ORDER BY verified DESC, bucket_key, container_hash",
            )?
            .query_map([fleet], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?
            .collect()
        })
    }

    pub fn fleet_removal_container(
        &self,
        fleet: &str,
        key: &str,
        hash: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.store.with_read(|conn| {
            conn.query_row(
                "SELECT container FROM fleet_removals
                 WHERE fleet_id = ?1 AND bucket_key = ?2 AND container_hash = ?3",
                [fleet, key, hash],
                |row| row.get(0),
            )
            .optional()
        })
    }

    /// Canonical grants previously accepted by a cut, and local verdicts that can show a
    /// guard already took a grant in. The signed grant containers are not kept here.
    #[allow(clippy::type_complexity)]
    pub fn fleet_return_grants(
        &self,
        fleet: &str,
    ) -> Result<(Vec<Vec<u8>>, Vec<(Vec<u8>, Vec<u8>)>), StoreError> {
        self.store.with_read(|conn| {
            let mut candidates = conn.prepare_cached(
                "SELECT DISTINCT record FROM fleet_containers_seen
                 WHERE fleet_id = ?1 AND bucket_key LIKE 'grant.%' AND outcome = 'deliver'",
            )?;
            let grants = candidates
                .query_map([fleet], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            let mut answers = conn
                .prepare_cached("SELECT record, answer FROM fleet_answers WHERE fleet_id = ?1")?;
            let verdicts = answers
                .query_map([fleet], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<_, _>>()?;
            Ok((grants, verdicts))
        })
    }

    /// Which guard processes have answered and received this fleet's records.
    pub fn fleet_marks(&self, fleet: &str) -> Result<FleetMarks, StoreError> {
        self.store.with_read(|conn| {
            let mut answered = BTreeMap::new();
            let mut lacking_deny = BTreeMap::new();
            let mut query = conn.prepare_cached(
                "SELECT record_id, record_digest, answered_by, answer FROM fleet_answers WHERE fleet_id = ?1",
            )?;
            let mut rows = query.query([fleet])?;
            while let Some(row) = rows.next()? {
                use crate::fleet_carrier::{read_answer, Answer};
                let marks = match read_answer(row.get_ref(3)?.as_blob()?) {
                    Answer::Settled => &mut answered,
                    Answer::LacksDeny => &mut lacking_deny,
                    Answer::Open => continue,
                };
                marks.insert((row.get(0)?, row.get(1)?), row.get(2)?);
            }
            let mut query = conn.prepare_cached(
                "SELECT container_hash, delivered_to FROM fleet_containers_seen
                 WHERE fleet_id = ?1 AND delivered_to IS NOT NULL",
            )?;
            let delivered = query
                .query_map([fleet], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(FleetMarks {
                answered,
                lacking_deny,
                delivered,
            })
        })
    }

    /// Delete the rows of containers the hub no longer holds, given every one
    /// it does hold. A container handed to a guard keeps its row until the
    /// guard has answered and the answer is published, unless it is for other
    /// computers only, which no guard answers. Settings change often
    /// and never come back, so a replaced one goes with its answer, unless it
    /// was delivered after `settings_since_ms`: an app can still be showing
    /// it. Answers about every other record stay, with the revision their next
    /// publication has to exceed, because a guard can publish those records
    /// again.
    pub fn fleet_prune(
        &self,
        fleet: &str,
        live: &[&str],
        settings_since_ms: u64,
    ) -> Result<(), StoreError> {
        let live = serde_json::to_string(live).expect("hashes serialize");
        self.store.with_conn(|conn| {
            let since = sql_integer(settings_since_ms)?;
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM fleet_answers AS a WHERE fleet_id = ?1
                   AND EXISTS (SELECT 1 FROM fleet_containers_seen s WHERE s.fleet_id = ?1
                       AND s.record_id = a.record_id AND s.record_digest = a.record_digest
                       AND s.bucket_key LIKE 'setting.%')
                   AND NOT EXISTS (SELECT 1 FROM fleet_containers_seen s WHERE s.fleet_id = ?1
                       AND s.record_id = a.record_id AND s.record_digest = a.record_digest
                       AND (s.delivered_at_ms > ?3 OR s.container_hash IN (SELECT value FROM json_each(?2))))
                   AND NOT EXISTS (SELECT 1 FROM fleet_outbox o WHERE o.fleet_id = ?1 AND o.kind = 'answer'
                       AND o.record_id = a.record_id AND o.record_digest = a.record_digest)",
                rusqlite::params![fleet, live, since],
            )?;
            tx.execute(
                "DELETE FROM fleet_containers_seen AS s WHERE fleet_id = ?1
                   AND outcome != 'published_local'
                   AND container_hash NOT IN (SELECT value FROM json_each(?2))
                   AND NOT EXISTS (SELECT 1 FROM fleet_outbox o WHERE o.fleet_id = ?1 AND o.kind = 'answer'
                       AND o.record_id = s.record_id AND o.record_digest = s.record_digest)
                   AND CASE WHEN bucket_key LIKE 'setting.%'
                       THEN delivered_at_ms IS NULL OR delivered_at_ms <= ?3
                       ELSE delivered_to IS NULL OR outcome = 'not_addressed' OR EXISTS (SELECT 1 FROM fleet_answers a WHERE a.fleet_id = ?1
                           AND a.record_id = s.record_id AND a.record_digest = s.record_digest) END",
                rusqlite::params![fleet, live, since],
            )?;
            tx.commit()
        })
    }

    /// Note when the daemon first took these settings. It gets the settings in
    /// force again and again, whether it has answered or not, so nothing notes
    /// which daemon process has them.
    pub fn fleet_settings_delivered(
        &self,
        fleet: &str,
        hashes: &[String],
        now: u64,
    ) -> Result<(), StoreError> {
        let hashes = serde_json::to_string(hashes).expect("hashes serialize");
        self.store.with_conn(|conn| {
            conn.execute(
                "UPDATE fleet_containers_seen SET delivered_at_ms = ?3
                 WHERE fleet_id = ?1 AND delivered_at_ms IS NULL
                   AND container_hash IN (SELECT value FROM json_each(?2))",
                rusqlite::params![fleet, hashes, sql_integer(now)?],
            )?;
            Ok(())
        })
    }

    pub fn fleet_delivered(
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

    pub fn fleet_record_for_report(
        &self,
        fleet: &str,
        id: &str,
        digest: &str,
        issuer: &str,
        incarnation: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.store.with_read(|conn| {
            conn.query_row(
                "SELECT value FROM fleet_outbox WHERE fleet_id = ?1 AND kind IN ('revoke', 'deny') AND record_id = ?2 AND record_digest = ?3 AND issuer = ?4
                 UNION ALL SELECT record FROM fleet_containers_seen WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND issuer = ?4 AND delivered_to = ?5
                     AND outcome != 'not_addressed' LIMIT 1",
                rusqlite::params![fleet, id, digest, issuer, incarnation], |row| row.get(0),
            ).optional()
        })
    }

    pub fn fleet_record_from_bucket(
        &self,
        fleet: &str,
        id: &str,
        digest: &str,
    ) -> Result<Option<SeenFleetRecord>, StoreError> {
        self.store.with_read(|conn| {
            conn.query_row(
                "SELECT record, outcome, signer_fingerprint FROM fleet_containers_seen
                 WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND (delivered_at_ms IS NOT NULL OR outcome IN ('deliver', 'signer_unknown', 'issued_in_future', 'not_addressed', 'published_local'))
                 ORDER BY (delivered_at_ms IS NOT NULL) DESC, (outcome = 'deliver') DESC, container_hash LIMIT 1",
                rusqlite::params![fleet, id, digest], |row| Ok(SeenFleetRecord {
                    record: row.get(0)?, outcome: row.get(1)?, signer_fingerprint: row.get(2)?,
                }),
            ).optional()
        })
    }

    pub fn fleet_local_record(
        &self,
        fleet: &str,
        id: &str,
        digest: &str,
    ) -> Result<Option<FleetLocalRecord>, StoreError> {
        self.store.with_read(|conn| {
            conn.query_row(
                "SELECT value, refused FROM fleet_outbox WHERE fleet_id = ?1 AND kind IN ('revoke', 'deny') AND record_id = ?2 AND record_digest = ?3",
                rusqlite::params![fleet, id, digest], |row| Ok(FleetLocalRecord { record: row.get(0)?, refused: row.get(1)? }),
            ).optional()
        })
    }

    /// Queue a revoke to be signed and published. The same revoke again changes nothing,
    /// unless the vault has refused it for good: a guard that asks again wants it signed.
    pub fn fleet_queue_revoke(
        &self,
        fleet: &str,
        id: &str,
        digest: &str,
        issuer: &str,
        record: &[u8],
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT INTO fleet_outbox (fleet_id, kind, record_id, record_digest, issuer, value) VALUES (?1, 'revoke', ?2, ?3, ?4, ?5)
                 ON CONFLICT(fleet_id, kind, record_id, record_digest) DO UPDATE SET refused = NULL WHERE refused IS NOT NULL",
                rusqlite::params![fleet, id, digest, issuer, record],
            )?;
            Ok(())
        })
    }

    /// Queue a deny to be signed and published. The same deny again changes
    /// nothing, unless the hub has lost it since it was published.
    pub fn fleet_queue_deny(&self, deny: FleetDenyWrite<'_>) -> Result<QueuedDeny, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let waiting: Option<Option<String>> = tx
                .query_row(
                    "SELECT refused FROM fleet_outbox
                     WHERE fleet_id = ?1 AND kind = 'deny' AND record_id = ?2 AND record_digest = ?3",
                    [deny.fleet, deny.id, deny.digest],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(refused) = waiting {
                return Ok(refused.map_or(QueuedDeny::Known, QueuedDeny::NeverSigned));
            }
            // Only a record this computer sent or has verified can hold an id.
            // Anyone who can write the hub could take it with another one.
            let genuine = "fleet_id = ?1 AND record_id = ?2 AND
                (outcome IN ('deliver', 'published_local') OR delivered_at_ms IS NOT NULL)";
            let published: bool = tx.query_row(
                &format!(
                    "SELECT EXISTS (SELECT 1 FROM fleet_containers_seen
                         WHERE {genuine} AND record_digest = ?3)"
                ),
                [deny.fleet, deny.id, deny.digest],
                |row| row.get(0),
            )?;
            if published {
                if !deny.lost_by_hub {
                    return Ok(QueuedDeny::Known);
                }
            } else {
                // Results are filed under the record's id alone, so it has to
                // differ from the ids of all kinds.
                let taken: bool = tx.query_row(
                    &format!(
                        "SELECT EXISTS (SELECT 1 FROM fleet_containers_seen
                                 WHERE {genuine} AND record_digest != ?3)
                             OR EXISTS (SELECT 1 FROM fleet_outbox
                                 WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest != ?3)
                             OR EXISTS (SELECT 1 FROM fleet_answers
                                 WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest != ?3)"
                    ),
                    [deny.fleet, deny.id, deny.digest],
                    |row| row.get(0),
                )?;
                if taken {
                    return Ok(QueuedDeny::IdTaken);
                }
            }
            tx.execute(
                "INSERT INTO fleet_outbox (fleet_id, kind, record_id, record_digest, issuer, value, payload)
                 VALUES (?1, 'deny', ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    deny.fleet,
                    deny.id,
                    deny.digest,
                    deny.issuer,
                    deny.record,
                    deny.payload
                ],
            )?;
            tx.commit()?;
            Ok(QueuedDeny::Added)
        })
    }

    /// Note that the vault will never sign a queued revoke or deny. The row stays, so
    /// that its guard and a status can still say so. Returns `false`, without a note, if
    /// this computer has seen a signed one under this `key` on a hub: it's kept here then,
    /// and goes back to the hub that lacks it.
    pub fn fleet_removal_refused(
        &self,
        fleet: &str,
        pending: &FleetPublication,
        key: &str,
        code: &str,
    ) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let noted = conn.execute(
                "UPDATE fleet_outbox SET refused = ?6
                 WHERE fleet_id = ?1 AND kind = ?2 AND record_id = ?3 AND record_digest = ?4
                   AND NOT EXISTS (SELECT 1 FROM fleet_removals
                       WHERE fleet_id = ?1 AND bucket_key = ?5 AND verified = 1)",
                rusqlite::params![fleet, pending.kind, pending.id, pending.digest, key, code],
            )?;
            Ok(noted != 0)
        })
    }

    /// Save a guard's verdict on a record, and queue it for publication if it
    /// differs from the last one. A guard that restarts reports on everything
    /// it holds again, so a repeated verdict only notes who gave it. Returns
    /// whether something was queued.
    pub fn fleet_write_report(&self, report: FleetReportWrite<'_>) -> Result<bool, StoreError> {
        struct Previous {
            answer: Vec<u8>,
            issuer: String,
            seq: Option<Vec<u8>>,
            answered_by: String,
            /// Published already, or queued to be.
            handled: bool,
        }

        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let answer = report.answer;
            // A big-endian blob preserves the full unsigned counter range and its ordering.
            let seq = report.seq.map(|seq| seq.to_be_bytes().to_vec());
            let previous = tx.query_row(
                "SELECT answer, issuer, seq, answered_by, published_version IS NOT NULL OR EXISTS(
                    SELECT 1 FROM fleet_outbox WHERE fleet_id = ?1 AND kind = 'answer' AND record_id = ?2 AND record_digest = ?3
                 ) FROM fleet_answers WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3",
                rusqlite::params![answer.fleet_id, answer.record_id, answer.record_digest],
                |row| Ok(Previous {
                    answer: row.get(0)?,
                    issuer: row.get(1)?,
                    seq: row.get(2)?,
                    answered_by: row.get(3)?,
                    handled: row.get(4)?,
                }),
            ).optional()?;
            if let Some(previous) = previous {
                if previous.issuer != answer.guard {
                    return Ok(false);
                }
                let same_spawn = previous.answered_by == report.incarnation;
                // A new guard spawn can start with a restored counter. Within one
                // spawn, a replay at or below the last counter changes nothing.
                if same_spawn && seq.is_some() && previous.seq >= seq {
                    return Ok(false);
                }
                if previous.handled && same_verdict(&previous.answer, answer) {
                    if !same_spawn || previous.seq != seq {
                        tx.execute(
                            "UPDATE fleet_answers SET seq = ?4, answered_by = ?5
                             WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3",
                            rusqlite::params![answer.fleet_id, answer.record_id, answer.record_digest, seq, report.incarnation],
                        )?;
                        tx.commit()?;
                    }
                    return Ok(false);
                }
            }
            tx.execute(
                "INSERT INTO fleet_answers (fleet_id, record_id, record_digest, issuer, seq, answered_by, answer, record)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(fleet_id, record_id, record_digest) DO UPDATE SET
                    seq = excluded.seq, answered_by = excluded.answered_by, answer = excluded.answer",
                rusqlite::params![answer.fleet_id, answer.record_id, answer.record_digest, answer.guard, seq, report.incarnation, report.answer_bytes, report.record],
            )?;
            tx.execute(
                "INSERT INTO fleet_outbox (fleet_id, kind, record_id, record_digest, issuer, value)
                 VALUES (?1, 'answer', ?2, ?3, ?4, ?5)
                 ON CONFLICT(fleet_id, kind, record_id, record_digest) DO UPDATE SET value = excluded.value",
                rusqlite::params![answer.fleet_id, answer.record_id, answer.record_digest, answer.guard, report.answer_bytes],
            )?;
            tx.commit()?;
            Ok(true)
        })
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn fleet_answer_seq(&self, fleet: &str, id: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.store.with_read(|conn| {
            conn.query_row(
                "SELECT seq FROM fleet_answers WHERE fleet_id = ?1 AND record_id = ?2",
                [fleet, id],
                |row| row.get(0),
            )
        })
    }

    pub fn fleet_answer(
        &self,
        fleet: &str,
        id: &str,
        digest: &str,
    ) -> Result<Option<FleetAnswer>, StoreError> {
        self.store.with_read(|conn| {
            conn.query_row(
                "SELECT answer, record, EXISTS(
                    SELECT 1 FROM fleet_outbox WHERE fleet_id = ?1 AND kind = 'answer' AND record_id = ?2 AND record_digest = ?3
                 ) FROM fleet_answers WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3",
                rusqlite::params![fleet, id, digest], |row| Ok(FleetAnswer { answer: row.get(0)?, record: row.get(1)?, queued: row.get(2)? }),
            ).optional()
        })
    }

    /// What is waiting to be published, revokes and denies first.
    pub fn fleet_publications(&self, fleet: &str) -> Result<Vec<FleetPublication>, StoreError> {
        self.store.with_read(|conn| {
            let mut query = conn.prepare(
                "SELECT o.kind, o.record_id, o.record_digest, o.issuer, o.value,
                        COALESCE(a.revision_floor, 0), o.payload
                 FROM fleet_outbox o LEFT JOIN fleet_answers a
                    ON o.kind = 'answer' AND a.fleet_id = o.fleet_id
                       AND a.record_id = o.record_id AND a.record_digest = o.record_digest
                 WHERE o.fleet_id = ?1 AND o.refused IS NULL
                 ORDER BY o.kind = 'answer', o.record_id, o.record_digest",
            )?;
            let rows = query.query_map([fleet], |row| {
                let floor: i64 = row.get(5)?;
                Ok(FleetPublication {
                    kind: row.get(0)?,
                    id: row.get(1)?,
                    digest: row.get(2)?,
                    issuer: row.get(3)?,
                    value: row.get(4)?,
                    payload: row.get(6)?,
                    floor: u64::try_from(floor)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(5, floor))?,
                })
            })?;
            rows.collect()
        })
    }

    pub fn fleet_answer_published(
        &self,
        fleet: &str,
        pending: &FleetPublication,
        revision: u64,
        canonical: &[u8],
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let revision = sql_integer(revision)?;
            // A verdict replaced during its publication still advanced the
            // revision in the hub. Keep that floor without acknowledging the
            // newer verdict, which the stored answer no longer matches.
            tx.execute(
                "UPDATE fleet_answers SET revision_floor = MAX(revision_floor, ?4)
                 WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3",
                rusqlite::params![fleet, pending.id, pending.digest, revision],
            )?;
            let matched = tx.execute(
                "UPDATE fleet_answers SET published_version = ?4, answer = ?5
                 WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3
                   AND answer = ?6",
                rusqlite::params![
                    fleet,
                    pending.id,
                    pending.digest,
                    revision,
                    canonical,
                    pending.value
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

    /// Acknowledge a queued removal only after the caller has verified its signed container.
    /// Keep the exact bytes with the acknowledgement in case the hub loses them.
    /// Returns whether the queued record matched.
    pub fn fleet_record_published(
        &self,
        fleet: &str,
        pending: &FleetPublication,
        key: &str,
        hash: &str,
        container: &[u8],
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            let matched = tx.execute(
                "DELETE FROM fleet_outbox WHERE fleet_id = ?1 AND kind = ?5
                   AND record_id = ?2 AND record_digest = ?3 AND value = ?4
                   AND issuer = ?6 AND payload IS ?7",
                rusqlite::params![
                    fleet,
                    pending.id,
                    pending.digest,
                    pending.value,
                    pending.kind,
                    pending.issuer,
                    pending.payload
                ],
            )?;
            if matched == 0 {
                return Ok(false);
            }
            // Remember the record for status, without claiming it was delivered.
            tx.execute(
                "INSERT OR IGNORE INTO fleet_containers_seen
                     (fleet_id, container_hash, record_id, record_digest, issuer, record, bucket_key, outcome)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'published_local')",
                rusqlite::params![fleet, hash, pending.id, pending.digest, pending.issuer, pending.value, key],
            )?;
            keep_removals(
                tx,
                fleet,
                &[FleetRemoval {
                    key,
                    hash,
                    record_digest: Some(&pending.digest),
                    container,
                    is_checked: true,
                }],
                &[],
            )?;
            Ok(true)
        })
    }

    pub fn fleet_resync_guard(&self, fleet: &str, issuer: &str) -> Result<(), StoreError> {
        self.store
            .with_conn(|conn| resync_guard(conn, fleet, issuer))
    }

    /// Drop ordinary fleet state for every fleet except `fleet`. Keep queued
    /// and retained removals for any fleet with a recovery incident, since
    /// other witnesses may still need them after this computer releases its hold.
    pub fn fleet_drop_others(&self, fleet: Option<&str>) -> Result<(), StoreError> {
        use super::permission_recovery::{FLEET_HAS_RECOVERY, QUEUED_REMOVAL};

        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            for table in [
                "fleet_answers",
                "fleet_containers_seen",
                "fleet_settings_kept",
            ] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE ?1 IS NULL OR fleet_id != ?1"),
                    [fleet],
                )?;
            }
            tx.execute(
                &format!(
                    "DELETE FROM fleet_outbox AS f WHERE (?1 IS NULL OR fleet_id != ?1)
                     AND NOT ({QUEUED_REMOVAL} AND {FLEET_HAS_RECOVERY})"
                ),
                [fleet],
            )?;
            tx.execute(
                &format!(
                    "DELETE FROM fleet_removals AS f WHERE (?1 IS NULL OR fleet_id != ?1)
                     AND NOT {FLEET_HAS_RECOVERY}"
                ),
                [fleet],
            )?;
            tx.commit()
        })
    }
}

pub(super) fn resync_guard(
    conn: &rusqlite::Connection,
    fleet: &str,
    issuer: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE fleet_answers SET seq = NULL, answered_by = '' WHERE fleet_id = ?1 AND issuer = ?2",
        rusqlite::params![fleet, issuer],
    )?;
    // Nobody answers a record for other computers; only delivery says the guard has it.
    conn.execute(
        "UPDATE fleet_containers_seen SET delivered_to = NULL
         WHERE fleet_id = ?1 AND issuer = ?2 AND outcome = 'not_addressed'",
        rusqlite::params![fleet, issuer],
    )?;
    Ok(())
}

fn keep_removals(
    tx: &rusqlite::Transaction<'_>,
    fleet: &str,
    removals: &[FleetRemoval<'_>],
    rejected: &[(&str, &str)],
) -> rusqlite::Result<()> {
    use super::permission_recovery::{remember_removal_skip, resolve_removal_skips};

    for (key, hash) in rejected {
        tx.execute(
            "DELETE FROM fleet_removals
             WHERE fleet_id = ?1 AND bucket_key = ?2 AND container_hash = ?3 AND verified = 0",
            rusqlite::params![fleet, key, hash],
        )?;
        resolve_removal_skips(tx, fleet, key, hash, None)?;
    }

    let mut verified = tx.prepare(
        "INSERT INTO fleet_removals (fleet_id, bucket_key, container_hash, container, verified)
         VALUES (?1, ?2, ?3, ?4, 1)
         ON CONFLICT(fleet_id, bucket_key, container_hash) DO UPDATE SET verified = 1
         WHERE verified = 0",
    )?;
    // Apply proofs first, so rechecking a batch frees room before admitting
    // new held removals. A record digest already verified in this batch needs no skip.
    let mut proved_digests = std::collections::BTreeSet::new();
    for row in removals.iter().filter(|row| row.is_checked) {
        verified.execute(rusqlite::params![fleet, row.key, row.hash, row.container])?;
        resolve_removal_skips(tx, fleet, row.key, row.hash, row.record_digest)?;
        proved_digests.extend(row.record_digest);
    }

    let mut unverified = tx.prepare(
        "INSERT OR IGNORE INTO fleet_removals (fleet_id, bucket_key, container_hash, container, verified)
         SELECT ?1, ?2, ?3, ?4, 0 WHERE (
             SELECT COUNT(*) FROM fleet_removals WHERE fleet_id = ?1 AND verified = 0) < ?5",
    )?;
    let mut already_kept = tx.prepare(
        "SELECT EXISTS (SELECT 1 FROM fleet_removals
         WHERE fleet_id = ?1 AND bucket_key = ?2 AND container_hash = ?3)",
    )?;
    let mut known_digest = tx.prepare(
        "SELECT EXISTS (SELECT 1 FROM fleet_removals r JOIN fleet_containers_seen s
            USING (fleet_id, bucket_key, container_hash)
         WHERE r.fleet_id = ?1 AND r.bucket_key = ?2 AND verified = 1 AND s.record_digest = ?3)",
    )?;
    for row in removals.iter().filter(|row| !row.is_checked) {
        let (key, hash, container) = (row.key, row.hash, row.container);
        if unverified.execute(rusqlite::params![
            fleet,
            key,
            hash,
            container,
            UNVERIFIED_REMOVALS
        ])? != 0
            || already_kept.query_row(rusqlite::params![fleet, key, hash], |row| {
                row.get::<_, bool>(0)
            })?
        {
            continue;
        }
        if let Some(digest) = row.record_digest {
            if proved_digests.contains(digest)
                || known_digest.query_row(rusqlite::params![fleet, key, digest], |row| {
                    row.get::<_, bool>(0)
                })?
            {
                continue;
            }
        }
        remember_removal_skip(tx, fleet, key, hash, row.record_digest)?;
    }
    Ok(())
}

fn same_verdict(stored: &[u8], answer: &cortexkit_fleet_records::result::ResultRecord) -> bool {
    use cortexkit_fleet_records::Record;

    // The time and the revision are the carrier's additions, not the verdict.
    matches!(Record::decode(stored), Ok(Record::Result(stored))
        if stored.state == answer.state && stored.reason == answer.reason
            && stored.superseded_by == answer.superseded_by)
}
