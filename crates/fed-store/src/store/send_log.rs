use super::*;

use cortexkit_fed_client as client;

impl client::ClientStore for FedStore {
    fn local_identity(&self) -> Result<client::StoreIdentity, client::StoreError> {
        Ok(client::StoreIdentity {
            incarnation: self.effect_incarnation().to_owned(),
            ledger_epoch: self.ledger_epoch().to_owned(),
        })
    }

    fn next_sequence(&self) -> Result<u64, client::StoreError> {
        self.next_seq().map_err(client_store_error)
    }

    fn next_catalog_generation(&self) -> Result<u64, client::StoreError> {
        self.next_catalog_generation().map_err(client_store_error)
    }

    fn record_intent(
        &self,
        peer: &client::PeerEpoch,
        effect: &EffectRef,
        module: &str,
        name: &str,
    ) -> Result<(), client::StoreError> {
        self.send_log_intent(
            &peer.fingerprint,
            &peer.incarnation,
            &peer.ledger_epoch,
            effect,
            module,
            name,
        )
        .map_err(client_store_error)
    }

    fn effect(&self, effect: &EffectRef) -> Result<Option<client::SendLogRow>, client::StoreError> {
        self.send_log_get(effect)
            .map_err(client_store_error)?
            .map(TryInto::try_into)
            .transpose()
    }

    fn unsettled(&self, peer: &str) -> Result<Vec<client::SendLogRow>, client::StoreError> {
        self.send_log_unsettled_for_peer(peer)
            .map_err(client_store_error)?
            .into_iter()
            .map(TryInto::try_into)
            .collect()
    }

    fn has_unsettled(&self, peer: &str) -> Result<bool, client::StoreError> {
        self.send_log_has_unsettled_for_peer(peer)
            .map_err(client_store_error)
    }

    fn recorded_sentinel(
        &self,
        peer: &str,
        epoch: &str,
    ) -> Result<Option<EffectRef>, client::StoreError> {
        self.send_log_recorded_sentinel_meta(peer, epoch)
            .map(|sentinel| sentinel.map(|(incarnation, seq)| EffectRef { incarnation, seq }))
            .map_err(client_store_error)
    }

    fn settle_recorded(
        &self,
        effect: &EffectRef,
        kind: fed_core::frame::CallFrameKind,
        body: &[u8],
        binary: bool,
    ) -> Result<client::SettlementTransition, client::StoreError> {
        self.send_log_settle_with_binary(effect, kind.as_str(), body, binary)
            .map(client_settlement_transition)
            .map_err(client_store_error)
    }

    fn settle_without_outcome(
        &self,
        effect: &EffectRef,
        state: client::UnrecordedSettlement,
    ) -> Result<client::SettlementTransition, client::StoreError> {
        let state = match state {
            client::UnrecordedSettlement::NotSent => "not_sent",
            client::UnrecordedSettlement::Ambiguous => "ambiguous",
        };
        self.send_log_settle_state(effect, state)
            .map(client_settlement_transition)
            .map_err(client_store_error)
    }

    fn poison_epoch(
        &self,
        peer: &str,
        epoch: &str,
        reason: &str,
    ) -> Result<(), client::StoreError> {
        self.poison_peer_epoch(peer, epoch, reason)
            .map_err(client_store_error)
    }

    fn is_epoch_poisoned(&self, peer: &str, epoch: &str) -> Result<bool, client::StoreError> {
        Ok(self.is_peer_epoch_poisoned(peer, epoch))
    }

    fn settled_watermark(&self, peer: &str) -> Result<Option<EffectRef>, client::StoreError> {
        self.send_log_settled_watermark(peer)
            .map_err(client_store_error)
    }

    fn is_pinned(&self, peer: PublicKey) -> Result<bool, client::StoreError> {
        self.roster_entry(peer)
            .map(|entry| entry.is_some_and(|entry| entry.effective_verified()))
            .map_err(client_store_error)
    }

    fn is_tombstoned(&self, peer: PublicKey) -> Result<bool, client::StoreError> {
        self.rdv_is_tombstoned(peer).map_err(client_store_error)
    }

    fn pin_peer(&self, _peer: PublicKey) -> Result<(), client::StoreError> {
        // Only the daemon's pairing ceremonies can grant trust in its roster.
        Err(client::StoreError::Unsupported)
    }
}

fn client_store_error(error: StoreError) -> client::StoreError {
    client::StoreError::Backend(Box::new(error))
}

fn client_settlement_transition(transition: SettlementTransition) -> client::SettlementTransition {
    match transition {
        SettlementTransition::Applied => client::SettlementTransition::Applied,
        // The client's only difference between the two is whether the body's
        // bytes are counted as kept, and here none are.
        SettlementTransition::AppliedWithoutBody | SettlementTransition::AlreadyTerminal(_) => {
            client::SettlementTransition::AlreadyTerminal
        }
        SettlementTransition::Conflict => client::SettlementTransition::Conflict,
    }
}

impl TryFrom<SendLogRow> for client::SendLogRow {
    type Error = client::StoreError;

    fn try_from(row: SendLogRow) -> Result<Self, Self::Error> {
        let state = match row.state.as_str() {
            "intent" | "sent" => client::SendLogState::Unsettled,
            "recorded" => client::SendLogState::Recorded {
                kind: row.outcome_kind,
                body: row.outcome_body,
                binary: row.outcome_binary,
            },
            "not_sent" => client::SendLogState::NotSent,
            "ambiguous" => client::SendLogState::Ambiguous,
            _ => {
                return Err(client_store_error(StoreError::Backend(
                    "invalid send-log state".into(),
                )))
            }
        };
        Ok(Self {
            incarnation: row.incarnation,
            seq: row.seq,
            peer_incarnation: row.peer_incarnation,
            peer_ledger_epoch: row.peer_ledger_epoch,
            state,
        })
    }
}

impl FedStore {
    /// Insert the durable origin intent before the first network write.
    ///
    /// The peer identity facts come from the live negotiated session and share
    /// the same commit as the intent, making later miss classification durable.
    /// Only mutations are written to this log; recovery reads explicitly use
    /// `mutating = 1` so SQLite can select the mutation-only partial index.
    /// The recovery queries select that index explicitly because the legacy
    /// state index can otherwise win even with a mostly settled log.
    pub fn send_log_intent(
        &self,
        peer_fp: &str,
        peer_incarnation: &str,
        peer_ledger_epoch: &str,
        effect: &EffectRef,
        module: &str,
        name: &str,
    ) -> Result<(), StoreError> {
        let created_ms = now_unix_ms();
        let result = self.store.with_conn(|conn| {
            conn.execute(
                "INSERT INTO send_log
                 (incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                  state, module, name, mutating, outcome_kind, outcome_body,
                  created_ms, settled_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'intent', ?6, ?7, 1, NULL, NULL, ?8, NULL)",
                rusqlite::params![
                    effect.incarnation,
                    sql_seq(effect.seq, "effect seq")?,
                    peer_fp,
                    peer_incarnation,
                    peer_ledger_epoch,
                    module,
                    name,
                    sql_seq(created_ms, "send-log created_ms")?,
                ],
            )?;
            Ok(())
        });
        #[cfg(any(test, feature = "fault-hooks"))]
        if result.is_ok() {
            self.durable_transaction_commits
                .fetch_add(1, Ordering::SeqCst);
        }
        result
    }

    /// Seed the legacy pre-r6 in-process claim marker for compatibility tests.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn seed_legacy_sent(&self, effect: &EffectRef) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE send_log SET state = 'sent'
                 WHERE incarnation = ?1 AND seq = ?2 AND state = 'intent'",
                rusqlite::params![effect.incarnation, sql_seq(effect.seq, "effect seq")?],
            )?;
            if changed == 1 {
                Ok(())
            } else {
                Err(rusqlite::Error::QueryReturnedNoRows)
            }
        })
    }

    /// Durably settle a recorded outcome without overwriting another winner.
    ///
    /// Duplicate settlements compare `outcome_kind` + BLAKE3 `body_digest` (not
    /// the full body), so a later body-compaction pass cannot turn an identical
    /// retry into a false conflict. A row whose stored digest is NULL first gets
    /// its digest computed and saved.
    ///
    /// The answer of a computer that was removed while the call ran is recorded
    /// without its body (see [`forget_answers_conn`]). The check and the write
    /// share one write transaction, because a removal can commit from another
    /// process at any time.
    pub fn send_log_settle(
        &self,
        effect: &EffectRef,
        outcome_kind: &str,
        outcome_body: &[u8],
    ) -> Result<SettlementTransition, StoreError> {
        self.send_log_settle_with_binary(effect, outcome_kind, outcome_body, false)
    }

    pub fn send_log_settle_with_binary(
        &self,
        effect: &EffectRef,
        outcome_kind: &str,
        outcome_body: &[u8],
        binary: bool,
    ) -> Result<SettlementTransition, StoreError> {
        let settled_ms = now_unix_ms();
        let incoming_digest = send_log_body_digest(outcome_body);
        core::with_maybe_write_transaction(self, |conn| {
            let seq = sql_seq(effect.seq, "effect seq")?;
            let unsettled_peer: Option<String> = conn
                .query_row(
                    "SELECT peer_fp FROM send_log
                     WHERE incarnation = ?1 AND seq = ?2 AND state IN ('intent', 'sent')",
                    rusqlite::params![effect.incarnation, seq],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(peer_fp) = unsettled_peer {
                let keep_body = !origin_peer_removed_conn(conn, &peer_fp)?;
                conn.execute(
                    "UPDATE send_log
                     SET state = 'recorded', outcome_kind = ?3, outcome_body = ?4,
                         settled_ms = ?5, body_digest = ?6, body_compacted = ?8, outcome_binary = ?7
                     WHERE incarnation = ?1 AND seq = ?2 AND state IN ('intent', 'sent')",
                    rusqlite::params![
                        effect.incarnation,
                        seq,
                        outcome_kind,
                        keep_body.then_some(outcome_body),
                        sql_seq(settled_ms, "send-log settled_ms")?,
                        incoming_digest.as_slice(),
                        binary,
                        !keep_body,
                    ],
                )?;
                let transition = if keep_body {
                    SettlementTransition::Applied
                } else {
                    SettlementTransition::AppliedWithoutBody
                };
                return Ok((transition, true));
            }
            let Some(mut row) = send_log_get_conn(conn, effect)? else {
                return Ok((SettlementTransition::Conflict, false));
            };
            if row.state != "recorded" || row.outcome_kind.as_deref() != Some(outcome_kind) {
                return Ok((SettlementTransition::Conflict, false));
            }

            let changes_before = conn.total_changes();
            let Some(stored_digest) = resolve_stored_body_digest(conn, effect, &row)? else {
                return Ok((SettlementTransition::Conflict, false));
            };
            let digest_saved = conn.total_changes() > changes_before;
            row.body_digest = Some(stored_digest.to_vec());

            // Digest equality is the settlement identity after record time.
            // Comparing full bodies here would false-conflict compacted rows.
            let transition = if stored_digest == incoming_digest {
                SettlementTransition::AlreadyTerminal(Box::new(row))
            } else {
                SettlementTransition::Conflict
            };
            Ok((transition, digest_saved))
        })
    }

    /// Durably settle a recovery state without overwriting another winner.
    pub fn send_log_settle_state(
        &self,
        effect: &EffectRef,
        state: &str,
    ) -> Result<SettlementTransition, StoreError> {
        if !matches!(state, "not_sent" | "ambiguous") {
            return Err(StoreError::Backend(
                "send-log recovery state must be not_sent or ambiguous".into(),
            ));
        }
        let settled_ms = now_unix_ms();
        self.store.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE send_log
                 SET state = ?3, outcome_kind = NULL, outcome_body = NULL, settled_ms = ?4
                 WHERE incarnation = ?1 AND seq = ?2 AND state IN ('intent', 'sent')",
                rusqlite::params![
                    effect.incarnation,
                    sql_seq(effect.seq, "effect seq")?,
                    state,
                    sql_seq(settled_ms, "send-log settled_ms")?,
                ],
            )?;
            if changed == 1 {
                #[cfg(any(test, feature = "fault-hooks"))]
                self.durable_transaction_commits
                    .fetch_add(1, Ordering::SeqCst);
                return Ok(SettlementTransition::Applied);
            }
            let Some(row) = send_log_get_conn(conn, effect)? else {
                return Ok(SettlementTransition::Conflict);
            };
            if row.state == state {
                Ok(SettlementTransition::AlreadyTerminal(Box::new(row)))
            } else {
                Ok(SettlementTransition::Conflict)
            }
        })
    }

    /// Persist the peer's typed refusal alongside the local not-sent state.
    pub fn send_log_settle_not_sent(
        &self,
        effect: &EffectRef,
        code: Option<&str>,
    ) -> Result<SettlementTransition, StoreError> {
        let changed = core::with_write_transaction(self, |tx| {
            let changed = tx.execute("UPDATE send_log SET state = 'not_sent', outcome_code = ?3,
                settled_ms = ?4 WHERE incarnation = ?1 AND seq = ?2 AND state IN ('intent', 'sent')",
                rusqlite::params![effect.incarnation, sql_seq(effect.seq, "effect seq")?, code, sql_seq(now_unix_ms(), "settled time")?])?;
            Ok(changed != 0)
        })?;
        if changed {
            return Ok(SettlementTransition::Applied);
        }
        Ok(match self.send_log_get(effect)? {
            Some(row) if row.state == "not_sent" => {
                SettlementTransition::AlreadyTerminal(Box::new(row))
            }
            _ => SettlementTransition::Conflict,
        })
    }

    /// Non-terminal rows (`intent` or `sent`) consumed by the recovery slice.
    pub fn send_log_unsettled(&self) -> Result<Vec<SendLogRow>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(counted_sql(
                "SELECT incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                         state, module, name, mutating, outcome_kind, outcome_body,
                         created_ms, settled_ms, body_compacted, body_digest,
                         outcome_code, outcome_binary
                  FROM send_log INDEXED BY send_log_mutating_unsettled_peer_seq
                 WHERE mutating = 1 AND state IN ('intent', 'sent')
                 ORDER BY peer_fp ASC, incarnation ASC, seq ASC",
            ))?;
            let rows = stmt
                .query_map([], row_to_send_log)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// Non-terminal rows for one destination peer, oldest first.
    pub fn send_log_unsettled_for_peer(
        &self,
        peer_fp: &str,
    ) -> Result<Vec<SendLogRow>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(counted_sql(
                "SELECT incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                         state, module, name, mutating, outcome_kind, outcome_body,
                         created_ms, settled_ms, body_compacted, body_digest,
                         outcome_code, outcome_binary
                  FROM send_log INDEXED BY send_log_mutating_unsettled_peer_seq
                 WHERE peer_fp = ?1 AND mutating = 1 AND state IN ('intent', 'sent')
                 ORDER BY seq ASC",
            ))?;
            let rows = stmt
                .query_map(rusqlite::params![peer_fp], row_to_send_log)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// Read the durable state needed to rebuild in-memory origin capacity.
    ///
    /// Callers do this before opening admission; pre-admission itself must read
    /// only its in-memory mirror while holding the authority lock.
    pub fn send_log_capacity_snapshot(
        &self,
        peer_fp: &str,
    ) -> Result<SendLogCapacitySnapshot, StoreError> {
        self.store.with_conn(|conn| {
            let recorded_body_bytes = conn.query_row(
                SEND_LOG_RECORDED_BODY_BYTES_QUERY,
                rusqlite::params![peer_fp],
                |row| nonnegative_i64(row.get(0)?, "send-log recorded body bytes"),
            )?;
            let mut stmt = conn.prepare(
                "SELECT incarnation, seq
                   FROM send_log INDEXED BY send_log_mutating_unsettled_peer_seq
                  WHERE peer_fp = ?1 AND mutating = 1 AND state IN ('intent', 'sent')
                  ORDER BY seq ASC",
            )?;
            let unsettled_effects = stmt
                .query_map(rusqlite::params![peer_fp], |row| {
                    Ok(EffectRef {
                        incarnation: row.get(0)?,
                        seq: nonnegative_i64(row.get(1)?, "send-log unsettled sequence")?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(SendLogCapacitySnapshot {
                recorded_body_bytes,
                unsettled_effects,
            })
        })
    }

    pub fn send_log_get(&self, effect: &EffectRef) -> Result<Option<SendLogRow>, StoreError> {
        self.store.with_conn(|conn| send_log_get_conn(conn, effect))
    }

    /// Highest destination-scoped settled mutating seq for the peer.
    ///
    /// Only the current incarnation rides new calls. Earlier incarnations are
    /// confirmed separately on keepalives.
    pub fn send_log_settled_watermark(
        &self,
        peer_fp: &str,
    ) -> Result<Option<EffectRef>, StoreError> {
        self.store.with_read(|conn| {
            send_log_settled_watermark_conn(conn, peer_fp, self.effect_incarnation())
        })
    }

    /// One final watermark per finished earlier incarnation. Read these after
    /// reconnect recovery has settled outstanding changes to the peer. Seek
    /// between incarnations instead of reading their individual effects.
    /// Retry on a new session: a write is not a peer ACK.
    pub fn send_log_prior_watermarks(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
    ) -> Result<Vec<EffectRef>, StoreError> {
        let watermarks = self.store.with_read(|conn| {
            let mut query = conn.prepare_cached(
                "WITH RECURSIVE incarnations(incarnation) AS (
                     SELECT MIN(incarnation) FROM send_log WHERE peer_fp = ?1
                     UNION ALL
                     SELECT (SELECT MIN(incarnation) FROM send_log
                              WHERE peer_fp = ?1 AND incarnation > incarnations.incarnation)
                       FROM incarnations WHERE incarnation IS NOT NULL
                 )
                 SELECT i.incarnation, (SELECT MAX(seq) FROM send_log
                    WHERE peer_fp = ?1 AND incarnation = i.incarnation AND mutating = 1)
                 FROM incarnations i
                 WHERE i.incarnation != ?2 AND NOT EXISTS (
                     SELECT 1 FROM send_log INDEXED BY send_log_unsettled
                     WHERE state IN ('intent','sent') AND peer_fp = ?1
                       AND incarnation = i.incarnation AND mutating = 1
                 )",
            )?;
            let rows = query.query_map(
                rusqlite::params![peer_fp, self.effect_incarnation()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?)),
            )?;
            rows.filter_map(|row| match row {
                Ok((incarnation, Some(seq))) => Some(
                    nonnegative_i64(seq, "settled effect seq")
                        .map(|seq| EffectRef { incarnation, seq }),
                ),
                Ok((_, None)) => None,
                Err(error) => Some(Err(error)),
            })
            .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        if self.is_peer_epoch_poisoned(peer_fp, peer_ledger_epoch) {
            return Ok(Vec::new());
        }
        Ok(watermarks)
    }

    /// Epochs with age-eligible retained bodies for one origin peer.
    ///
    /// Rows without an epoch are deliberately skipped: no epoch-scoped fence can
    /// prove their retained bodies are safe to reclaim.
    pub fn send_log_compaction_epochs(&self, peer_fp: &str) -> Result<Vec<String>, StoreError> {
        let cutoff_ms = now_unix_ms().saturating_sub(BODY_RETENTION_FLOOR_MS);
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare_cached(SEND_LOG_COMPACTION_EPOCHS_QUERY)?;
            let epochs = stmt
                .query_map(
                    rusqlite::params![peer_fp, sql_seq(cutoff_ms, "body-retention cutoff")?],
                    |row| row.get(0),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(epochs)
        })
    }

    /// Oldest body that the current settled watermark could allow us to drop.
    /// The compaction transaction revalidates the watermark and epoch fence.
    pub fn send_log_next_compaction_ms(&self, peer_fp: &str) -> Result<Option<u64>, StoreError> {
        self.store.with_conn(|conn| {
            let oldest: Option<i64> = conn.query_row(
                "SELECT MIN(settled_ms) FROM send_log INDEXED BY send_log_compaction_candidates
                  WHERE peer_fp = ?1 AND mutating = 1 AND state = 'recorded'
                    AND body_compacted = 0 AND outcome_body IS NOT NULL AND settled_ms IS NOT NULL
                    AND peer_ledger_epoch IS NOT NULL AND NOT EXISTS (
                        SELECT 1 FROM send_log AS gap INDEXED BY send_log_unsettled
                        WHERE gap.state IN ('intent','sent') AND gap.mutating = 1
                          AND gap.peer_fp = send_log.peer_fp AND gap.incarnation = send_log.incarnation
                          AND gap.seq <= send_log.seq)",
                [peer_fp],
                |row| row.get(0),
            )?;
            oldest
                .map(|stamp| {
                    nonnegative_i64(stamp, "compaction timestamp")
                        .map(|at| at.saturating_add(BODY_RETENTION_FLOOR_MS))
                })
                .transpose()
        })
    }

    /// Compact one bounded batch of old recorded bodies for an epoch.
    ///
    /// The caller holds the admission lock that prevents compaction from racing
    /// a regression alarm for the destination ledger. Candidate selection checks for
    /// unsettled gaps in the same incarnation and transaction.
    pub fn send_log_compact(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
        batch_limit: usize,
    ) -> Result<SendLogCompaction, StoreError> {
        self.send_log_compact_with_byte_budget(
            peer_fp,
            peer_ledger_epoch,
            batch_limit,
            SEND_LOG_COMPACTION_BATCH_BYTES,
        )
    }

    pub(super) fn send_log_compact_with_byte_budget(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
        batch_limit: usize,
        byte_budget: u64,
    ) -> Result<SendLogCompaction, StoreError> {
        if batch_limit == 0 {
            return Ok(SendLogCompaction::default());
        }
        let cutoff_ms = now_unix_ms().saturating_sub(BODY_RETENTION_FLOOR_MS);
        let batch_limit = i64::try_from(batch_limit).unwrap_or(i64::MAX);
        // Keep normal transactions no smaller than one default-size body. The
        // first eligible row is always selected even when it exceeds this soft
        // cap, so a configured oversized body cannot be stranded forever.
        let byte_budget = byte_budget.max(DEFAULT_MAX_BODY_BYTES);
        with_write_transaction(self, |transaction| {
            let available = {
                let mut stmt = transaction.prepare_cached(SEND_LOG_COMPACTION_CANDIDATES_QUERY)?;
                let available = stmt
                    .query_map(
                        rusqlite::params![
                            peer_fp,
                            peer_ledger_epoch,
                            sql_seq(cutoff_ms, "body-retention cutoff")?,
                            batch_limit,
                        ],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, i64>(1)?,
                                nonnegative_i64(row.get(2)?, "send-log outcome body length")?,
                                row.get::<_, Option<Vec<u8>>>(3)?,
                            ))
                        },
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                available
            };

            let mut candidates = Vec::with_capacity(available.len());
            let mut prefix_bytes = 0_u64;
            for candidate in available {
                let next_bytes =
                    checked_u64_add(prefix_bytes, candidate.2, "send-log compaction batch bytes")?;
                if !candidates.is_empty() && next_bytes > byte_budget {
                    break;
                }
                prefix_bytes = next_bytes;
                candidates.push(candidate);
            }

            let mut legacy_body = transaction.prepare_cached(
                "SELECT outcome_body FROM send_log
                 WHERE incarnation = ?1 AND seq = ?2 AND outcome_body IS NOT NULL",
            )?;
            let mut compact = transaction.prepare(SEND_LOG_COMPACT_BODY_SQL)?;
            for (incarnation, seq, body_len, stored_digest) in &candidates {
                let digest = match stored_digest {
                    Some(digest) if digest.len() == 32 => digest.clone(),
                    Some(_) => {
                        return Err(send_log_corruption(
                            "recorded body has a non-32-byte body_digest before compaction",
                        ));
                    }
                    None => {
                        // Only migrated rows can lack the digest recorded by
                        // send_log_settle. Materialize one such body at a time.
                        #[cfg(test)]
                        self.compaction_body_reads.fetch_add(1, Ordering::SeqCst);
                        let body = legacy_body
                            .query_row(rusqlite::params![incarnation, seq], |row| {
                                row.get::<_, Vec<u8>>(0)
                            })?;
                        let materialized_len = u64::try_from(body.len()).map_err(|_| {
                            counter_error("send-log materialized body length does not fit u64")
                        })?;
                        if materialized_len != *body_len {
                            return Err(send_log_corruption(
                                "send-log outcome body length changed during compaction",
                            ));
                        }
                        send_log_body_digest(&body).to_vec()
                    }
                };
                compact.execute(rusqlite::params![incarnation, seq, digest])?;
            }
            let released_body_bytes =
                candidates
                    .iter()
                    .try_fold(0_u64, |total, (_, _, body_len, _)| {
                        checked_u64_add(total, *body_len, "send-log compacted body bytes")
                    })?;
            Ok(SendLogCompaction {
                rows: candidates.len(),
                released_body_bytes,
            })
        })
    }

    /// Drop the answers still stored for computers that are no longer paired.
    /// Removing a computer drops them in the same commit
    /// ([`forget_answers_conn`]), so this finds only computers that an older
    /// version removed. Each batch is a transaction of its own and rechecks the
    /// removal; a pass with nothing to drop writes nothing.
    ///
    /// Leftover answers don't get in the way of serving, so a failure is logged
    /// and the next start tries again.
    pub(super) fn forget_answers_of_removed_peers(&self) {
        let peers = self.store.with_conn(|conn| {
            conn.prepare(
                "SELECT DISTINCT peer_fp FROM send_log INDEXED BY send_log_recorded_body
                  WHERE state = 'recorded' AND outcome_body IS NOT NULL",
            )?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()
        });
        let peers = match peers {
            Ok(peers) => peers,
            Err(error) => {
                tracing::warn!(target: "store", %error,
                    "could not look for answers of computers that are no longer paired");
                return;
            }
        };
        for peer_fp in peers {
            let mut rows = 0;
            loop {
                let dropped = core::with_maybe_write_transaction(self, |conn| {
                    if !origin_peer_removed_conn(conn, &peer_fp)? {
                        return Ok((0, false));
                    }
                    let dropped = forget_answer_batch_conn(conn, &peer_fp)?;
                    Ok((dropped, dropped != 0))
                });
                match dropped {
                    Ok(0) => break,
                    Ok(dropped) => rows += dropped,
                    Err(error) => {
                        tracing::warn!(target: "store", peer_id = %peer_fp, %error,
                            "could not drop the answers of a computer that is no longer paired");
                        break;
                    }
                }
            }
            if rows != 0 {
                tracing::info!(target: "store", peer_id = %peer_fp, row_count = rows,
                    "dropped the answers of a computer that is no longer paired");
            }
        }
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn age_send_log_settlement_for_test(
        &self,
        effect: &EffectRef,
        age_ms: u64,
    ) -> Result<(), StoreError> {
        let settled_ms = i64::try_from(now_unix_ms().saturating_sub(age_ms)).map_err(|_| {
            StoreError::Backend("test settlement age exceeds SQLite INTEGER".into())
        })?;
        self.store.with_conn(|conn| {
            conn.execute(
                "UPDATE send_log SET settled_ms = ?3 WHERE incarnation = ?1 AND seq = ?2",
                rusqlite::params![
                    effect.incarnation,
                    sql_seq(effect.seq, "effect seq")?,
                    settled_ms
                ],
            )?;
            Ok(())
        })
    }

    pub fn send_log_has_unsettled_for_peer(&self, peer_fp: &str) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                counted_sql(
                    "SELECT EXISTS(
                     SELECT 1 FROM send_log INDEXED BY send_log_mutating_unsettled_peer_seq
                     WHERE peer_fp = ?1 AND mutating = 1 AND state IN ('intent', 'sent')
                 )",
                ),
                rusqlite::params![peer_fp],
                |r| r.get::<_, i64>(0).map(|v| v != 0),
            )
        })
    }

    /// Whether this peer ledger epoch has any outcome-confirmed row.
    ///
    /// Activation needs only existence, so this query never projects a retained
    /// outcome body.
    pub fn send_log_has_recorded_for_epoch(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
    ) -> Result<bool, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        self.recorded_sentinel_existence_reads
            .fetch_add(1, Ordering::SeqCst);
        self.store.with_conn(|conn| {
            conn.query_row(
                SEND_LOG_HAS_RECORDED_FOR_EPOCH_QUERY,
                rusqlite::params![peer_fp, peer_ledger_epoch],
                |_| Ok(true),
            )
            .or_else(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => Ok(false),
                other => Err(other),
            })
        })
    }

    /// Identity of the highest outcome-confirmed row for this peer ledger epoch.
    ///
    /// Recovery uses this row only as an existence tripwire and effect-status
    /// key, so projecting the retained outcome body would be wasted work.
    pub fn send_log_recorded_sentinel_meta(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
    ) -> Result<Option<(String, u64)>, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        self.recorded_sentinel_metadata_reads
            .fetch_add(1, Ordering::SeqCst);
        self.store.with_conn(|conn| {
            conn.query_row(
                SEND_LOG_RECORDED_SENTINEL_META_QUERY,
                rusqlite::params![peer_fp, peer_ledger_epoch],
                |row| {
                    Ok((
                        row.get(0)?,
                        nonnegative_i64(row.get(1)?, "send-log sentinel sequence")?,
                    ))
                },
            )
            .map(Some)
            .or_else(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
        })
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn send_log_sentinel_read_counts(&self) -> (usize, usize) {
        (
            self.recorded_sentinel_existence_reads
                .load(Ordering::SeqCst),
            self.recorded_sentinel_metadata_reads.load(Ordering::SeqCst),
        )
    }

    /// Append an epoch poison alarm. Poison history is intentionally never
    /// deleted.
    ///
    /// The epoch cache decides whether a mutation may be admitted, so after a
    /// panic under its lock it stays refused: it is never changed again, and
    /// every read reports all epochs poisoned.
    pub fn poison_peer_epoch(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
        reason: &str,
    ) -> Result<(), StoreError> {
        // Fence readers before the database write. An INSERT failure must not
        // undo the alarm; recovery retains it and retries the durable write.
        let cached = self
            .poisoned_epochs
            .lock()
            .map(|mut epochs| {
                epochs
                    .entry(peer_fp.to_string())
                    .or_default()
                    .insert(peer_ledger_epoch.to_string());
            })
            .is_ok();
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO peer_epoch_poison
                 (peer_fp, peer_ledger_epoch, poisoned_ms, reason)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    peer_fp,
                    peer_ledger_epoch,
                    sql_seq(now_unix_ms(), "now_unix_ms")?,
                    reason
                ],
            )?;
            Ok(())
        })?;
        // A poisoned cache refuses all reads even though the alarm is durable.
        if cached {
            Ok(())
        } else {
            Err(StoreError::Backend(
                "epoch cache poisoned; durable poison retained".into(),
            ))
        }
    }

    pub fn is_peer_epoch_poisoned(&self, peer_fp: &str, peer_ledger_epoch: &str) -> bool {
        // Tier 2: a poisoned cache reports every epoch as poisoned, so a missed
        // alarm can only refuse a mutation, never admit a duplicate.
        self.poisoned_epochs.lock().map_or(true, |epochs| {
            epochs
                .get(peer_fp)
                .is_some_and(|peer_epochs| peer_epochs.contains(peer_ledger_epoch))
        })
    }

    pub fn poisoned_peer_epochs(&self) -> Result<Vec<(String, String)>, StoreError> {
        self.poisoned_epochs
            .lock()
            .map(|epochs| {
                epochs
                    .iter()
                    .flat_map(|(peer, epochs)| {
                        epochs.iter().map(|epoch| (peer.clone(), epoch.clone()))
                    })
                    .collect()
            })
            .map_err(|_| StoreError::Backend("epoch cache poisoned; reload the store".into()))
    }
}

/// Drop one body and keep its digest, which stays the row's settlement identity.
const SEND_LOG_COMPACT_BODY_SQL: &str =
    "UPDATE send_log SET outcome_body = NULL, body_compacted = 1, body_digest = ?3
     WHERE incarnation = ?1 AND seq = ?2";

/// Most bodies one step of [`forget_answer_batch_conn`] drops.
const FORGET_ANSWERS_BATCH_ROWS: usize = 256;

/// Drop every answer that a removed computer gave, inside the transaction that
/// removes it (unpair, retire, or a durable tombstone).
///
/// The hourly compaction runs only inside a paired computer's runtime, so the
/// bodies, which can hold file contents, would stay forever. The rows stay:
/// they are the record of what was sent. Neither the age of an answer nor an
/// earlier call without one holds a body back, as they do for the compaction,
/// because no recovery with this computer follows.
///
/// A row without an outcome is left as it is. If its answer still arrives, the
/// settlement records it without the body
/// ([`FedStore::send_log_settle_with_binary`]).
///
/// The capacity count in a runtime that is still ending then includes bytes
/// that are gone. That can only refuse a call too early, and the runtime
/// corrects it (`PeerAdmission::recount_origin_bodies`).
pub(super) fn forget_answers_conn(
    conn: &rusqlite::Connection,
    peer_fp: &str,
) -> rusqlite::Result<()> {
    while forget_answer_batch_conn(conn, peer_fp)? != 0 {}
    Ok(())
}

/// Drop up to [`FORGET_ANSWERS_BATCH_ROWS`] bodies and return how many. Zero
/// means that none are left.
fn forget_answer_batch_conn(conn: &rusqlite::Connection, peer_fp: &str) -> rusqlite::Result<usize> {
    let rows = conn
        .prepare_cached(
            "SELECT incarnation, seq, body_digest
               FROM send_log INDEXED BY send_log_recorded_body
              WHERE peer_fp = ?1 AND state = 'recorded' AND outcome_body IS NOT NULL
              LIMIT ?2",
        )?
        .query_map(
            rusqlite::params![peer_fp, FORGET_ANSWERS_BATCH_ROWS as i64],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut read_body = conn.prepare_cached(
        "SELECT CAST(outcome_body AS BLOB) FROM send_log WHERE incarnation = ?1 AND seq = ?2",
    )?;
    let mut compact = conn.prepare_cached(SEND_LOG_COMPACT_BODY_SQL)?;
    for (incarnation, seq, stored_digest) in &rows {
        // A damaged digest must not keep a computer from being removed, so it
        // is computed again, like the missing one of a migrated row.
        let digest = match stored_digest {
            Some(digest) if digest.len() == 32 => digest.clone(),
            _ => {
                let body: Vec<u8> =
                    read_body.query_row(rusqlite::params![incarnation, seq], |row| row.get(0))?;
                send_log_body_digest(&body).to_vec()
            }
        };
        compact.execute(rusqlite::params![incarnation, seq, digest])?;
    }
    Ok(rows.len())
}

/// Whether the computer that `peer_fp` names is no longer paired. The log keeps
/// only the fingerprint, so the paired keys are searched for it. What counts as
/// removed is the same as for the calls we serve
/// (`super::ledger::serving_peer_removed_conn`).
///
/// A name that isn't a key's fingerprint says nothing about any computer, so it
/// never counts as removed.
fn origin_peer_removed_conn(conn: &rusqlite::Connection, peer_fp: &str) -> rusqlite::Result<bool> {
    let mut keys = conn.prepare_cached(
        "SELECT peer_pubkey_hex FROM roster UNION SELECT public_key_hex FROM paired_devices",
    )?;
    let mut rows = keys.query([])?;
    while let Some(row) = rows.next()? {
        let key = PublicKey::from_hex(&row.get::<_, String>(0)?);
        if let Some(key) = key.ok().filter(|key| key.fingerprint() == peer_fp) {
            return super::ledger::serving_peer_removed_conn(conn, key);
        }
    }
    let is_fingerprint = peer_fp.len() == 32
        && peer_fp
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    Ok(is_fingerprint)
}

/// Find the settled prefix in one snapshot so a concurrent intent cannot appear
/// between the gap check and the last-sequence lookup.
fn send_log_settled_watermark_conn(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
) -> rusqlite::Result<Option<EffectRef>> {
    let row = conn
        .prepare_cached(SEND_LOG_WATERMARK_QUERY)?
        .query_row(rusqlite::params![peer_fp, incarnation], |row| {
            row.get::<_, Option<i64>>(0)
        })?;

    row.map(|seq| {
        nonnegative_i64(seq, "watermark seq").map(|seq| EffectRef {
            incarnation: incarnation.to_string(),
            seq,
        })
    })
    .transpose()
}

pub(super) fn send_log_get_conn(
    conn: &rusqlite::Connection,
    effect: &EffectRef,
) -> rusqlite::Result<Option<SendLogRow>> {
    conn.query_row(
        "SELECT incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                state, module, name, mutating, outcome_kind, outcome_body,
                created_ms, settled_ms, body_compacted, body_digest,
                outcome_code, outcome_binary
         FROM send_log
         WHERE incarnation = ?1 AND seq = ?2",
        rusqlite::params![effect.incarnation, sql_seq(effect.seq, "effect seq")?],
        row_to_send_log,
    )
    .map(Some)
    .or_else(|error| match error {
        rusqlite::Error::QueryReturnedNoRows => Ok(None),
        other => Err(other),
    })
}

fn row_to_send_log(row: &rusqlite::Row<'_>) -> rusqlite::Result<SendLogRow> {
    Ok(SendLogRow {
        incarnation: row.get(0)?,
        seq: nonnegative_i64(row.get(1)?, "send_log seq")?,
        peer_fp: row.get(2)?,
        peer_incarnation: row.get(3)?,
        peer_ledger_epoch: row.get(4)?,
        state: row.get(5)?,
        module: row.get(6)?,
        name: row.get(7)?,
        mutating: row.get::<_, i64>(8)? != 0,
        outcome_kind: row.get(9)?,
        outcome_body: row.get(10)?,
        created_ms: nonnegative_i64(row.get(11)?, "created_ms")?,
        settled_ms: row
            .get::<_, Option<i64>>(12)?
            .map(|v| nonnegative_i64(v, "settled_ms"))
            .transpose()?,
        body_compacted: row.get::<_, i64>(13)? != 0,
        body_digest: row.get(14)?,
        outcome_code: row.get(15)?,
        outcome_binary: row.get(16)?,
    })
}

/// BLAKE3 digest of a send_log outcome body (pinned algorithm for settlement identity).
pub(super) fn send_log_body_digest(body: &[u8]) -> [u8; 32] {
    *blake3::hash(body).as_bytes()
}

fn send_log_corruption(message: &str) -> rusqlite::Error {
    tracing::error!(target: "store", error = message, "the send log holds a corrupt row");
    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        message.to_string(),
    )))
}

/// Resolve the durable body digest for a recorded row, lazy-backfilling when needed.
///
/// Returns `None` only when the row has no digest and no body to hash (cannot
/// establish settlement identity). Compacted rows with a missing/invalid digest
/// are corruption and return an error (fail closed — never silent accept).
fn resolve_stored_body_digest(
    conn: &rusqlite::Connection,
    effect: &EffectRef,
    row: &SendLogRow,
) -> rusqlite::Result<Option<[u8; 32]>> {
    if let Some(digest) = row.body_digest.as_deref() {
        if let Ok(bytes) = <[u8; 32]>::try_from(digest) {
            return Ok(Some(bytes));
        }
        if row.body_compacted {
            return Err(send_log_corruption(
                "send_log corruption: body_compacted=1 with non-32-byte body_digest",
            ));
        }
        // Uncompacted garbage digest: fall through to recompute from body if present.
    } else if row.body_compacted {
        return Err(send_log_corruption(
            "send_log corruption: body_compacted=1 with NULL body_digest",
        ));
    }

    // Never compare an incoming digest against NULL: backfill from a present body.
    let Some(body) = row.outcome_body.as_deref() else {
        return Ok(None);
    };
    let digest = send_log_body_digest(body);
    // Persist during duplicate settlement so later retries skip re-hashing.
    conn.execute(
        "UPDATE send_log SET body_digest = ?3
         WHERE incarnation = ?1 AND seq = ?2",
        rusqlite::params![effect.incarnation, effect.seq as i64, digest.as_slice(),],
    )?;
    Ok(Some(digest))
}
