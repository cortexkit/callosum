use super::*;

impl LedgerApplyResult {
    pub fn committed(self) -> bool {
        matches!(self, Self::Committed)
    }
}

impl LedgerUsage {
    pub fn committed_bytes(self) -> u128 {
        u128::from(self.reserved_bytes) + u128::from(self.settled_bytes)
    }
}

impl fmt::Display for LedgerRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "{error}"),
            Self::UnreservedOrphan => write!(f, "serving ledger row has no live reservation"),
            Self::Conflict => write!(f, "serving ledger row already has a different terminal"),
            Self::ReservationExceeded {
                reservation,
                actual,
            } => write!(
                f,
                "serving ledger terminal is {actual} bytes but reserved only {reservation} bytes"
            ),
        }
    }
}

impl std::error::Error for LedgerRecordError {}

impl From<StoreError> for LedgerRecordError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}
impl FedStore {
    /// Read one origin incarnation's serving-side ledger metadata.
    pub fn ledger_meta_get(
        &self,
        peer_fp: &str,
        incarnation: &str,
    ) -> Result<Option<LedgerMeta>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT high_water_seq, expired_floor_seq, confirmed_watermark_seq, reachable_time_ms
                 FROM ledger_meta
                 WHERE peer_fp = ?1 AND incarnation = ?2",
                rusqlite::params![peer_fp, incarnation],
                row_to_ledger_meta,
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
        })
    }

    /// Persist one origin incarnation's serving-side ledger metadata.
    pub fn ledger_meta_set(
        &self,
        peer_fp: &str,
        incarnation: &str,
        meta: &LedgerMeta,
    ) -> Result<(), StoreError> {
        self.with_ledger_transaction(peer_fp, |conn| {
            upsert_ledger_meta(conn, peer_fp, incarnation, meta)
        })
    }

    /// All known ledger incarnations for one peer, used by retention.
    pub fn ledger_meta_for_peer(&self, peer_fp: &str) -> Result<Vec<PeerLedgerMeta>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT peer_fp, incarnation, high_water_seq, expired_floor_seq, confirmed_watermark_seq, reachable_time_ms
                 FROM ledger_meta
                 WHERE peer_fp = ?1
                 ORDER BY incarnation ASC",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![peer_fp], |row| {
                    Ok(PeerLedgerMeta {
                        peer_fp: row.get(0)?,
                        incarnation: row.get(1)?,
                        meta: LedgerMeta {
                            high_water_seq: decode_seq_option(row.get::<_, i64>(2)?)?,
                            expired_floor_seq: decode_seq_option(row.get::<_, i64>(3)?)?,
                            confirmed_watermark_seq: decode_seq_option(row.get::<_, i64>(4)?)?,
                            reachable_time_ms: nonnegative_i64(row.get(5)?, "reachable_time_ms")?,
                        },
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// Exact admitted rows are serving-side orphans after a restart. They must
    /// remain queryable so recovery can answer `ledger_complete:false` honestly.
    pub fn ledger_orphans(
        &self,
        peer_fp: &str,
        incarnation: &str,
    ) -> Result<BTreeSet<u64>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT seq FROM dedup_ledger
                 WHERE peer_fp = ?1 AND incarnation = ?2 AND state = 'admitted'
                 ORDER BY seq ASC",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![peer_fp, incarnation], |row| {
                    let seq: i64 = row.get(0)?;
                    u64::try_from(seq).map_err(|_| counter_error("admitted row has a negative seq"))
                })?
                .collect::<rusqlite::Result<BTreeSet<_>>>()?;
            Ok(rows)
        })
    }

    /// Queue an admitted row for release by the next existing ledger transaction.
    /// The key-only set makes repeated abandonment and an already-drained row no-ops.
    ///
    /// Tier 2 in `lock_poison`: the queue decides which ledger rows a
    /// transaction releases, so a poisoned queue keeps the old refusal. The
    /// durable rows are untouched; recovery releases them again.
    pub fn abandon_admitted(&self, peer_fp: &str, effect: &EffectRef) -> Result<(), StoreError> {
        crate::lock_poison::lock_or_refuse(&self.orphan_releases)
            .map_err(|_| StoreError::Backend("orphan release queue poisoned".into()))?
            .insert(LedgerKey {
                peer_fp: peer_fp.to_string(),
                incarnation: effect.incarnation.clone(),
                seq: effect.seq,
            });
        Ok(())
    }

    /// True if this peer has any queued orphan releases awaiting drainage.
    /// O(log n) existence check over the peer-contiguous range (`LedgerKey`
    /// orders by `peer_fp` first), not a full scan.
    pub(crate) fn has_queued_orphan_releases(&self, peer_fp: &str) -> Result<bool, StoreError> {
        let start = LedgerKey {
            peer_fp: peer_fp.to_string(),
            incarnation: String::new(),
            seq: 0,
        };
        Ok(crate::lock_poison::lock_or_refuse(&self.orphan_releases)
            .map_err(|_| StoreError::Backend("orphan release queue poisoned".into()))?
            .range(start..)
            .next()
            .is_some_and(|key| key.peer_fp == peer_fp))
    }

    #[cfg(test)]
    pub(crate) fn queued_orphan_releases(&self, peer_fp: &str) -> usize {
        crate::lock_poison::lock(&self.orphan_releases)
            .iter()
            .filter(|key| key.peer_fp == peer_fp)
            .count()
    }

    /// Count every write transaction the writer connection commits from now
    /// on, whichever store method runs it. Each such commit is one WAL fsync.
    /// Installing a second counter replaces the first.
    #[cfg(test)]
    pub(crate) fn count_writer_commits(&self) -> Arc<AtomicUsize> {
        let commits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&commits);
        self.store
            .with_conn(|conn| {
                // SQLite invokes the hook only for transactions that wrote.
                conn.commit_hook(Some(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                    false
                }));
                Ok(())
            })
            .expect("install the writer commit counter");
        commits
    }

    /// Classify, reserve an execution slot, and durably admit in one immediate
    /// transaction. Every non-Admit decision rolls back, including any orphan
    /// releases tentatively drained at the start of the transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn ledger_admit_typed(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        reservation_bytes: u64,
        max_rows_per_peer: u64,
        max_bytes_per_peer: u64,
        reachable_delta_ms: u64,
        confirmed_watermark: Option<&EffectRef>,
        try_acquire: &mut dyn FnMut() -> bool,
    ) -> Result<LedgerAdmitResult, StoreError> {
        self.ledger_admit_claim(
            peer_fp,
            effect,
            reservation_bytes,
            max_rows_per_peer,
            max_bytes_per_peer,
            reachable_delta_ms,
            confirmed_watermark,
            try_acquire,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ledger_admit_claim(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        reservation_bytes: u64,
        max_rows_per_peer: u64,
        max_bytes_per_peer: u64,
        reachable_delta_ms: u64,
        confirmed_watermark: Option<&EffectRef>,
        try_acquire: &mut dyn FnMut() -> bool,
        claim: Option<&serde_json::Value>,
    ) -> Result<LedgerAdmitResult, StoreError> {
        self.ledger_admit_claim_with_deferred(
            peer_fp,
            effect,
            reservation_bytes,
            max_rows_per_peer,
            max_bytes_per_peer,
            reachable_delta_ms,
            confirmed_watermark,
            try_acquire,
            claim,
            false,
        )
    }

    /// Admit a deferred mutation only after the receiver verifies that the local
    /// provider marks the operation deferrable and supports federated scopes,
    /// for a new effect on a session that negotiated `deferred-v1`. The fixed
    /// reply cap replaces the session's negotiated maximum-body reservation in
    /// the main serving-ledger quota and its deferred sub-quota.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ledger_admit_deferred_claim(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        max_rows_per_peer: u64,
        max_bytes_per_peer: u64,
        reachable_delta_ms: u64,
        confirmed_watermark: Option<&EffectRef>,
        try_acquire: &mut dyn FnMut() -> bool,
        claim: Option<&serde_json::Value>,
    ) -> Result<LedgerAdmitResult, StoreError> {
        self.ledger_admit_claim_with_deferred(
            peer_fp,
            effect,
            DEFERRED_REPLY_CAP_BYTES,
            max_rows_per_peer,
            max_bytes_per_peer,
            reachable_delta_ms,
            confirmed_watermark,
            try_acquire,
            claim,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn ledger_admit_claim_with_deferred(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        reservation_bytes: u64,
        max_rows_per_peer: u64,
        max_bytes_per_peer: u64,
        reachable_delta_ms: u64,
        confirmed_watermark: Option<&EffectRef>,
        try_acquire: &mut dyn FnMut() -> bool,
        claim: Option<&serde_json::Value>,
        deferred: bool,
    ) -> Result<LedgerAdmitResult, StoreError> {
        let admitted_ms = now_unix_ms();
        let release_keys = self.pending_release_keys(peer_fp)?;
        let result = self.store.with_conn(|conn| {
            let transaction = rusqlite::Transaction::new_unchecked(
                conn,
                rusqlite::TransactionBehavior::Immediate,
            )?;
            drain_orphan_releases(self, &transaction, peer_fp, &release_keys)?;

            if !ledger_claim_matches(&transaction, peer_fp, effect, claim)? {
                return Ok(LedgerAdmitResult {
                    decision: LedgerAdmitDecision::ClaimMismatch,
                    committed: false,
                });
            }

            let exact: Option<LedgerRowState> = transaction
                .query_row(
                    "SELECT state, outcome_kind, outcome_body, reservation_bytes, outcome_binary, deferred
                     FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![
                        peer_fp,
                        effect.incarnation,
                        sql_seq(effect.seq, "effect seq")?
                    ],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                        ))
                    },
                )
                .optional()?;
            let exact_present = exact.is_some();
            if let Some((state, kind, body, reservation, binary, _)) = exact {
                let reservation = checked_nonnegative(reservation, "reservation_bytes")?;
                if state == "recorded" {
                    if reservation != 0 {
                        return Err(counter_error(
                            "recorded row retains a nonzero reservation_bytes value",
                        ));
                    }
                    let kind =
                        kind.ok_or_else(|| counter_error("recorded row has NULL outcome_kind"))?;
                    let body =
                        body.ok_or_else(|| counter_error("recorded row has NULL outcome_body"))?;
                    return Ok(LedgerAdmitResult {
                        decision: LedgerAdmitDecision::ReplayRecorded { kind, body, binary },
                        committed: false,
                    });
                }
                if state == "not_dispatched" {
                    if reservation != 0 || kind.is_some() || body.is_some() || binary {
                        return Err(counter_error("malformed not_dispatched serving-ledger row"));
                    }
                    validate_not_dispatched_row(&transaction, peer_fp, effect)?;
                } else if state != "admitted" || kind.is_some() || body.is_some() {
                    return Err(counter_error("malformed serving-ledger row"));
                }
            }

            let mut meta =
                query_ledger_meta(&transaction, peer_fp, &effect.incarnation)?.unwrap_or_default();
            if meta
                .expired_floor_seq
                .is_some_and(|floor| effect.seq <= floor)
            {
                return Ok(LedgerAdmitResult {
                    decision: LedgerAdmitDecision::Expired,
                    committed: false,
                });
            }
            if exact_present
                || meta
                    .high_water_seq
                    .is_some_and(|high_water| effect.seq <= high_water)
            {
                return Ok(LedgerAdmitResult {
                    decision: LedgerAdmitDecision::Fenced,
                    committed: false,
                });
            }

            let canonical_claim=claim.map(crate::claims::canonical_replay_identity).transpose()
                .map_err(|_|counter_error("invalid claim metadata"))?
                .map(|claim|claim.to_string());
            let usage = query_usage_row(&transaction, peer_fp)?;
            if usage.is_none()
                && transaction.query_row(
                    "SELECT EXISTS(SELECT 1 FROM dedup_ledger WHERE peer_fp = ?1)",
                    rusqlite::params![peer_fp],
                    |row| row.get::<_, bool>(0),
                )?
            {
                return Err(counter_error(
                    "dedup rows exist without ledger_peer_usage row",
                ));
            }
            let usage_exists = usage.is_some();
            let current = usage.unwrap_or_default();
            let quota_exempt = incarnation_is_quota_exempt(
                &transaction,
                peer_fp,
                &effect.incarnation,
                current.superseded_through_generation,
            )?;
            if !quota_exempt {
                let row_count = checked_nonnegative(current.row_count, "row_count")? as u64;
                let reserved =
                    checked_nonnegative(current.reserved_bytes, "reserved_bytes")? as u64;
                let settled = checked_nonnegative(current.settled_bytes, "settled_bytes")? as u64;
                let row_full = u128::from(row_count) + 1 > u128::from(max_rows_per_peer);
                let byte_full =
                    u128::from(reserved) + u128::from(settled) + u128::from(reservation_bytes)
                        > u128::from(max_bytes_per_peer);
                if row_full || byte_full {
                    return Ok(LedgerAdmitResult {
                        decision: LedgerAdmitDecision::LedgerFull {
                            reservation_driven: byte_full,
                        },
                        committed: false,
                    });
                }
                if deferred {
                    let rows = checked_nonnegative(current.deferred_row_count, "deferred_row_count")? as u64;
                    let reserved = checked_nonnegative(current.deferred_reserved_bytes, "deferred_reserved_bytes")? as u64;
                    let settled = checked_nonnegative(current.deferred_settled_bytes, "deferred_settled_bytes")? as u64;
                    if u128::from(rows) + 1 > u128::from(max_rows_per_peer / 4)
                        || u128::from(reserved) + u128::from(settled) + u128::from(reservation_bytes)
                            > u128::from(max_bytes_per_peer / 4)
                    {
                        return Ok(LedgerAdmitResult {
                            decision: LedgerAdmitDecision::DeferredQuotaFull,
                            committed: false,
                        });
                    }
                }
            }
            if !try_acquire() {
                return Ok(LedgerAdmitResult {
                    decision: LedgerAdmitDecision::Busy,
                    committed: false,
                });
            }

            accrue_ledger_reachable_time(&transaction, peer_fp, reachable_delta_ms)?;
            meta =
                query_ledger_meta(&transaction, peer_fp, &effect.incarnation)?.unwrap_or_default();
            meta.high_water_seq = Some(
                meta.high_water_seq
                    .map_or(effect.seq, |high| high.max(effect.seq)),
            );
            if let Some(watermark) =
                confirmed_watermark.filter(|watermark| watermark.incarnation == effect.incarnation)
            {
                advance_confirmed_watermark(&mut meta, watermark);
            }
            let reservation_i64 = i64::try_from(reservation_bytes)
                .map_err(|_| counter_error("reservation_bytes does not fit sqlite INTEGER"))?;
            transaction.execute(
                "INSERT INTO dedup_ledger
                 (peer_fp, incarnation, seq, state, outcome_kind, outcome_body, admitted_ms,
                   recorded_ms, admitted_reachable_ms, recorded_reachable_ms, reservation_bytes, remote_claim, deferred)
                  VALUES (?1, ?2, ?3, 'admitted', NULL, NULL, ?4, NULL, ?5, NULL, ?6, ?7, ?8)",
                rusqlite::params![
                    peer_fp,
                    effect.incarnation,
                    sql_seq(effect.seq, "effect seq")?,
                    sql_seq(admitted_ms, "admitted_ms")?,
                    i64::try_from(meta.reachable_time_ms)
                        .map_err(|_| counter_error("reachable_time_ms exceeds SQLite INTEGER"))?,
                    reservation_i64,
                    canonical_claim,
                    deferred,
                ],
            )?;
            #[cfg(feature = "fault-hooks")]
            if self
                .fault_hooks
                .fail(FaultPoint::AfterLedgerAdmitRowBeforeCounter)
            {
                return Err(fault_error(FaultPoint::AfterLedgerAdmitRowBeforeCounter));
            }

            if !quota_exempt {
                let next_usage = LedgerUsageRow {
                    row_count: checked_counter_add(current.row_count, 1, "row_count")?,
                    reserved_bytes: checked_counter_add(
                        current.reserved_bytes,
                        reservation_bytes,
                        "reserved_bytes",
                    )?,
                    settled_bytes: checked_nonnegative(current.settled_bytes, "settled_bytes")?,
                    deferred_row_count: checked_counter_add(current.deferred_row_count, u64::from(deferred), "deferred_row_count")?,
                    deferred_reserved_bytes: checked_counter_add(current.deferred_reserved_bytes, if deferred { reservation_bytes } else { 0 }, "deferred_reserved_bytes")?,
                    deferred_settled_bytes: current.deferred_settled_bytes,
                    superseded_through_generation: current.superseded_through_generation,
                };
                if usage_exists {
                    update_usage_row(&transaction, peer_fp, next_usage)?;
                } else {
                    transaction.execute(
                        "INSERT INTO ledger_peer_usage
                         (peer_fp, row_count, reserved_bytes, settled_bytes,
                          superseded_through_generation, deferred_row_count, deferred_reserved_bytes, deferred_settled_bytes)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        rusqlite::params![
                            peer_fp,
                            next_usage.row_count,
                            next_usage.reserved_bytes,
                            next_usage.settled_bytes,
                            next_usage.superseded_through_generation.to_string(),
                            next_usage.deferred_row_count,
                            next_usage.deferred_reserved_bytes,
                            next_usage.deferred_settled_bytes,
                        ],
                    )?;
                }
            }
            upsert_ledger_meta(&transaction, peer_fp, &effect.incarnation, &meta)?;
            if let Some(watermark) =
                confirmed_watermark.filter(|watermark| watermark.incarnation != effect.incarnation)
            {
                let mut watermark_meta =
                    query_ledger_meta(&transaction, peer_fp, &watermark.incarnation)?
                        .unwrap_or_default();
                if advance_confirmed_watermark(&mut watermark_meta, watermark) {
                    upsert_ledger_meta(
                        &transaction,
                        peer_fp,
                        &watermark.incarnation,
                        &watermark_meta,
                    )?;
                }
            }
            #[cfg(feature = "fault-hooks")]
            if self.fault_hooks.fail(FaultPoint::BeforeLedgerCommit) {
                return Err(fault_error(FaultPoint::BeforeLedgerCommit));
            }
            transaction.commit()?;
            Ok(LedgerAdmitResult {
                decision: LedgerAdmitDecision::Admit,
                committed: true,
            })
        })?;
        if result.committed {
            self.acknowledge_releases(&release_keys)?;
            #[cfg(test)]
            self.durable_transaction_commits
                .fetch_add(1, Ordering::SeqCst);
        }
        Ok(result)
    }

    /// Durable terminal outcome before the serving side can externalize it.
    pub fn ledger_record(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        kind: &str,
        body: &[u8],
        binary: bool,
        reachable_delta_ms: u64,
    ) -> Result<LedgerApplyResult, LedgerRecordError> {
        self.ledger_record_audited(peer_fp, effect, kind, body, binary, reachable_delta_ms, &[])
    }

    /// [`Self::ledger_record`] that also appends `audit` to the audit chain in
    /// the same write transaction, in order.
    ///
    /// A serving ledgered call otherwise pays one commit (one WAL fsync) for
    /// its outcome and one more for each audit row. Writing them together
    /// halves the commits a ledgered call makes after admission, and makes the
    /// outcome and its audit rows atomic: either both are durable or neither
    /// is. When the record fails, nothing in `audit` is written, so a caller
    /// that must keep some of those rows appends them on its own.
    #[allow(clippy::too_many_arguments)]
    pub fn ledger_record_audited(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        kind: &str,
        body: &[u8],
        binary: bool,
        reachable_delta_ms: u64,
        audit: &[AuditEvent],
    ) -> Result<LedgerApplyResult, LedgerRecordError> {
        self.ledger_finish_audited(
            peer_fp,
            effect,
            kind,
            body,
            binary,
            reachable_delta_ms,
            audit,
            false,
        )
    }

    /// Persist a proof of non-dispatch, releasing the live reservation in the
    /// same transaction as its audit. Never replaces a different terminal.
    pub fn ledger_record_not_dispatched_audited(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        reachable_delta_ms: u64,
        audit: &[AuditEvent],
    ) -> Result<LedgerApplyResult, LedgerRecordError> {
        self.ledger_finish_audited(
            peer_fp,
            effect,
            "",
            &[],
            false,
            reachable_delta_ms,
            audit,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn ledger_finish_audited(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        kind: &str,
        body: &[u8],
        binary: bool,
        reachable_delta_ms: u64,
        audit: &[AuditEvent],
        not_dispatched: bool,
    ) -> Result<LedgerApplyResult, LedgerRecordError> {
        let recorded_ms = now_unix_ms();
        let release_keys = self
            .pending_release_keys(peer_fp)
            .map_err(LedgerRecordError::Store)?;
        let mut state_error = None;
        let mut repeated_proof = false;
        let result = with_write_transaction(self, |conn| {
            drain_orphan_releases(self, conn, peer_fp, &release_keys)?;
            let row: Option<LedgerRowState> = conn
                .query_row(
                    "SELECT state, outcome_kind, outcome_body, reservation_bytes, outcome_binary, deferred
                     FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![
                        peer_fp,
                        effect.incarnation,
                        sql_seq(effect.seq, "effect seq")?
                    ],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                        ))
                    },
                )
                .optional()?;
            let Some((state, stored_kind, stored_body, reservation_bytes, stored_binary, deferred)) =
                row
            else {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            };
            let reservation = checked_nonnegative(reservation_bytes, "reservation_bytes")? as u64;

            if state == "not_dispatched" {
                if reservation != 0
                    || stored_kind.is_some()
                    || stored_body.is_some()
                    || stored_binary
                {
                    return Err(counter_error("malformed not_dispatched serving-ledger row"));
                }
                validate_not_dispatched_row(conn, peer_fp, effect)?;
                if !not_dispatched {
                    tracing::error!(target: "store", "module outcome conflicts with non-dispatch proof for {peer_fp} {}:{}", effect.incarnation, effect.seq);
                    state_error = Some(LedgerRecordError::Conflict);
                    return Err(rusqlite::Error::InvalidQuery);
                }
                repeated_proof = true;
                accrue_ledger_reachable_time(conn, peer_fp, reachable_delta_ms)?;
                return Ok(if reachable_delta_ms > 0 {
                    LedgerApplyResult::Committed
                } else {
                    LedgerApplyResult::Noop
                });
            }
            if state == "recorded" {
                if reservation != 0 {
                    return Err(counter_error(
                        "recorded row retains a nonzero reservation_bytes value",
                    ));
                }
                let stored_kind = stored_kind
                    .ok_or_else(|| counter_error("recorded row has NULL outcome_kind"))?;
                let stored_body = stored_body
                    .ok_or_else(|| counter_error("recorded row has NULL outcome_body"))?;
                if !not_dispatched
                    && stored_kind == kind
                    && stored_body == body
                    && stored_binary == binary
                {
                    accrue_ledger_reachable_time(conn, peer_fp, reachable_delta_ms)?;
                    append_audit_rows_tx(conn, audit)?;
                    #[cfg(feature = "fault-hooks")]
                    if self.fault_hooks.fail(FaultPoint::BeforeLedgerCommit) {
                        return Err(fault_error(FaultPoint::BeforeLedgerCommit));
                    }
                    return Ok(if reachable_delta_ms > 0 {
                        LedgerApplyResult::Committed
                    } else {
                        LedgerApplyResult::Noop
                    });
                }
                state_error = Some(LedgerRecordError::Conflict);
                return Err(rusqlite::Error::InvalidQuery);
            }
            if state != "admitted" || stored_kind.is_some() || stored_body.is_some() {
                return Err(counter_error("malformed admitted serving-ledger row"));
            }
            if reservation == 0 {
                state_error = Some(LedgerRecordError::UnreservedOrphan);
                return Err(rusqlite::Error::InvalidQuery);
            }
            let actual = u64::try_from(body.len())
                .map_err(|_| counter_error("terminal body length does not fit u64"))?;
            if actual > reservation {
                state_error = Some(LedgerRecordError::ReservationExceeded {
                    reservation,
                    actual,
                });
                return Err(rusqlite::Error::InvalidQuery);
            }

            let usage = query_usage_row(conn, peer_fp)?
                .ok_or_else(|| counter_error("dedup row exists without ledger_peer_usage row"))?;
            let quota_exempt = incarnation_is_quota_exempt(
                conn,
                peer_fp,
                &effect.incarnation,
                usage.superseded_through_generation,
            )?;
            let next_usage = if quota_exempt {
                None
            } else {
                Some(LedgerUsageRow {
                    row_count: checked_nonnegative(usage.row_count, "row_count")?,
                    reserved_bytes: checked_counter_sub(
                        usage.reserved_bytes,
                        reservation,
                        "reserved_bytes",
                    )?,
                    settled_bytes: checked_counter_add(
                        usage.settled_bytes,
                        actual,
                        "settled_bytes",
                    )?,
                    deferred_row_count: usage.deferred_row_count,
                    deferred_reserved_bytes: checked_counter_sub(
                        usage.deferred_reserved_bytes,
                        if deferred { reservation } else { 0 },
                        "deferred_reserved_bytes",
                    )?,
                    deferred_settled_bytes: checked_counter_add(
                        usage.deferred_settled_bytes,
                        if deferred { actual } else { 0 },
                        "deferred_settled_bytes",
                    )?,
                    superseded_through_generation: usage.superseded_through_generation,
                })
            };

            accrue_ledger_reachable_time(conn, peer_fp, reachable_delta_ms)?;
            let meta = query_ledger_meta(conn, peer_fp, &effect.incarnation)?.unwrap_or_default();
            let changed = conn.execute(
                "UPDATE dedup_ledger
                 SET state = ?10, outcome_kind = ?4, outcome_body = ?5, recorded_ms = ?6,
                     recorded_reachable_ms = ?7, reservation_bytes = 0, outcome_binary = ?9
                 WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3
                   AND state = 'admitted' AND reservation_bytes = ?8",
                rusqlite::params![
                    peer_fp,
                    effect.incarnation,
                    sql_seq(effect.seq, "effect seq")?,
                    (!not_dispatched).then_some(kind),
                    (!not_dispatched).then_some(body),
                    sql_seq(recorded_ms, "recorded_ms")?,
                    i64::try_from(meta.reachable_time_ms)
                        .map_err(|_| counter_error("reachable_time_ms exceeds SQLite INTEGER"))?,
                    reservation_bytes,
                    binary,
                    if not_dispatched {
                        "not_dispatched"
                    } else {
                        "recorded"
                    },
                ],
            )?;
            if changed != 1 {
                return Err(counter_error("admitted row changed during ledger_record"));
            }
            #[cfg(feature = "fault-hooks")]
            if self
                .fault_hooks
                .fail(FaultPoint::AfterLedgerRecordRowBeforeCounter)
            {
                return Err(fault_error(FaultPoint::AfterLedgerRecordRowBeforeCounter));
            }
            if let Some(next_usage) = next_usage {
                update_usage_row(conn, peer_fp, next_usage)?;
            }
            append_audit_rows_tx(conn, audit)?;
            #[cfg(feature = "fault-hooks")]
            if self.fault_hooks.fail(FaultPoint::BeforeLedgerCommit) {
                return Err(fault_error(FaultPoint::BeforeLedgerCommit));
            }
            Ok(LedgerApplyResult::Committed)
        });

        if let Some(error) = state_error {
            return Err(error);
        }
        let result = result.map_err(LedgerRecordError::Store)?;
        // The outcome is already durable. A refused acknowledgement leaves the
        // queue entry, and the next ledger transaction releases an already
        // released row as a no-op, so a poisoned queue is logged, not raised.
        if let Err(error) = self.acknowledge_releases(&release_keys) {
            tracing::error!(target: "store",
                "orphan release acknowledgement refused for {peer_fp}: {error}"
            );
        }
        if !audit.is_empty() && !repeated_proof {
            self.notify_audit_append(audit.len() as u64);
        }
        Ok(result)
    }

    /// Read replay metadata before validating a new claim or spending placement budget.
    pub(crate) fn ledger_classify_claim(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        claim: Option<&serde_json::Value>,
        ledgered: bool,
    ) -> Result<LedgerAdmitDecision, StoreError> {
        #[cfg(test)]
        if self.fault_hooks.fail(FaultPoint::BeforeLedgerClaimLookup) {
            return Err(StoreError::Backend(
                "fault hook rejected claim lookup".into(),
            ));
        }
        self.store.with_read(|conn| {
            if !ledger_claim_matches(conn, peer_fp, effect, claim)? {
                return Ok(LedgerAdmitDecision::ClaimMismatch);
            }
            let row: Option<LedgerOutcomeRow> = conn
                .query_row(
                    "SELECT state, outcome_kind, outcome_body, outcome_binary FROM dedup_ledger
                 WHERE peer_fp=?1 AND incarnation=?2 AND seq=?3",
                    rusqlite::params![
                        peer_fp,
                        effect.incarnation,
                        sql_seq(effect.seq, "effect seq")?
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;
            if let Some((state, kind, body, binary)) = &row {
                if state == "recorded" {
                    return Ok(LedgerAdmitDecision::ReplayRecorded {
                        kind: recorded_ledger_column(kind.clone(), 1, "outcome_kind")?,
                        body: recorded_ledger_column(body.clone(), 2, "outcome_body")?,
                        binary: *binary,
                    });
                }
            }
            let meta = query_ledger_meta(conn, peer_fp, &effect.incarnation)?.unwrap_or_default();
            if meta
                .expired_floor_seq
                .is_some_and(|floor| effect.seq <= floor)
            {
                return Ok(LedgerAdmitDecision::Expired);
            }
            if row.is_some()
                || (ledgered && meta.high_water_seq.is_some_and(|high| effect.seq <= high))
                || confirmed_range_contains(conn, peer_fp, &effect.incarnation, effect.seq)?
            {
                return Ok(LedgerAdmitDecision::Fenced);
            }
            Ok(LedgerAdmitDecision::Admit)
        })
    }

    /// Query one serving-side ledger effect answer.
    ///
    /// Runs on the read pool, not the writer connection. Pure-call admission
    /// calls this for every inbound pure call, and the writer connection is
    /// held across every other ledger and audit commit, fsync included, so a
    /// lookup there waited out whatever commit was in flight. A WAL reader
    /// never waits for a writer and still sees every commit that returned
    /// before the read began. One read transaction also keeps the row and the
    /// ledger metadata it consults on a single snapshot.
    pub fn ledger_lookup(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
    ) -> Result<LedgerAnswer, StoreError> {
        self.store.with_read(|conn| {
            let row: Option<LedgerOutcomeRow> = conn
                .query_row(
                    "SELECT state, outcome_kind, outcome_body, outcome_binary
                     FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![
                        peer_fp,
                        effect.incarnation,
                        sql_seq(effect.seq, "effect seq")?
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .map(Some)
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            let state = if let Some((state, kind, body, binary)) = row {
                if state == "recorded" {
                    let kind = recorded_ledger_column(kind, 1, "outcome_kind")?;
                    let body = recorded_ledger_column(body, 2, "outcome_body")?;
                    return Ok(LedgerAnswer::Recorded { kind, body, binary });
                }
                Some(state)
            } else {
                None
            };

            lookup_unrecorded_ledger_answer(conn, peer_fp, effect, state.as_deref())
        })
    }

    /// Legacy sessions have no wire value for confirmed, so only a confirmed
    /// range hit becomes expired; every other lookup result stays unchanged.
    pub fn ledger_lookup_for_session(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        effects_v2: bool,
    ) -> Result<LedgerAnswer, StoreError> {
        let answer = self.ledger_lookup(peer_fp, effect)?;
        if !effects_v2 && answer == LedgerAnswer::Confirmed {
            Ok(LedgerAnswer::Expired)
        } else {
            Ok(answer)
        }
    }

    /// Query one serving-side ledger effect answer without reading a recorded
    /// outcome body that exceeds the current peer cap.
    ///
    /// Runs on the read pool for the same reason as [`Self::ledger_lookup`]:
    /// a reconnecting origin's effect-status list calls this once per effect,
    /// and on the writer connection each call waited out any commit in flight.
    pub fn ledger_lookup_capped(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        peer_max_body: u64,
    ) -> Result<CappedLedgerAnswer, StoreError> {
        let sql_max_body = i64::try_from(peer_max_body).unwrap_or(i64::MAX);
        self.store.with_read(|conn| {
            let row: Option<CappedLedgerSqlRow> = conn
                .query_row(
                    LEDGER_LOOKUP_CAPPED_SQL,
                    rusqlite::params![
                        peer_fp,
                        effect.incarnation,
                        sql_seq(effect.seq, "effect seq")?,
                        sql_max_body
                    ],
                    |row| {
                        let body_type = row.get::<_, String>(2)?;
                        let body = match body_type.as_str() {
                            "null" => None,
                            "blob" => row.get(4)?,
                            "integer" => {
                                return Err(rusqlite::Error::InvalidColumnType(
                                    2,
                                    "outcome_body".to_string(),
                                    rusqlite::types::Type::Integer,
                                ));
                            }
                            "real" => {
                                return Err(rusqlite::Error::InvalidColumnType(
                                    2,
                                    "outcome_body".to_string(),
                                    rusqlite::types::Type::Real,
                                ));
                            }
                            "text" => {
                                return Err(rusqlite::Error::InvalidColumnType(
                                    2,
                                    "outcome_body".to_string(),
                                    rusqlite::types::Type::Text,
                                ));
                            }
                            other => {
                                return Err(counter_error(&format!(
                                    "unknown SQLite outcome_body type '{other}'"
                                )));
                            }
                        };
                        Ok(CappedLedgerSqlRow {
                            state: row.get(0)?,
                            kind: row.get(1)?,
                            body_len: row.get(3)?,
                            body,
                        })
                    },
                )
                .map(Some)
                .or_else(|error| match error {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            let state = if let Some(CappedLedgerSqlRow {
                state,
                kind,
                body_len,
                body,
            }) = row
            {
                if state == "recorded" {
                    let kind = recorded_ledger_column(kind, 1, "outcome_kind")?;
                    let body_len = recorded_ledger_column(body_len, 2, "outcome_body")?;
                    let body_len = nonnegative_i64(body_len, "outcome_body length")?;
                    let body = if body_len > peer_max_body {
                        if body.is_some() {
                            return Err(counter_error(
                                "capped ledger lookup projected an omitted outcome body",
                            ));
                        }
                        CappedLedgerBody::Omitted { body_len }
                    } else {
                        CappedLedgerBody::Present(recorded_ledger_column(body, 2, "outcome_body")?)
                    };
                    return Ok(CappedLedgerAnswer::Recorded { kind, body });
                }
                Some(state)
            } else {
                None
            };

            Ok(
                match lookup_unrecorded_ledger_answer(conn, peer_fp, effect, state.as_deref())? {
                    LedgerAnswer::NotFound { ledger_complete } => {
                        CappedLedgerAnswer::NotFound { ledger_complete }
                    }
                    LedgerAnswer::Expired => CappedLedgerAnswer::Expired,
                    LedgerAnswer::Confirmed => CappedLedgerAnswer::Confirmed,
                    LedgerAnswer::NotDispatched => CappedLedgerAnswer::NotDispatched,
                    LedgerAnswer::Recorded { .. } => unreachable!("recorded rows returned above"),
                },
            )
        })
    }

    /// Record the generation attested for a peer's origin-store incarnation.
    ///
    /// A missing supersession row intentionally leaves the incarnation unmapped:
    /// only a durable authoritative generation can release quota.  This read and
    /// the mapping write run during session admission, never on the call path.
    pub(crate) fn ledger_note_attested_incarnation(
        &self,
        peer_fp: &str,
        peer_pubkey: PublicKey,
        incarnation: &str,
    ) -> Result<(), StoreError> {
        let Some(supersession) = self.rdv_supersession_for(peer_pubkey)? else {
            return Ok(());
        };
        self.ledger_note_incarnation_generation(
            peer_fp,
            incarnation,
            supersession.superseded_through_generation,
        )
    }

    /// First-seen mappings are immutable.  The per-peer watermark is a cached
    /// accounting boundary: it lets ordinary call admission keep using counters
    /// while this cold session path removes only newly superseded rows once.
    pub(crate) fn ledger_note_incarnation_generation(
        &self,
        peer_fp: &str,
        incarnation: &str,
        generation: u64,
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |conn| {
            let mapping_inserted = conn.execute(
                "INSERT INTO ledger_incarnation_generation
                 (peer_fp, incarnation, attested_generation)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(peer_fp, incarnation) DO NOTHING",
                rusqlite::params![peer_fp, incarnation, generation.to_string()],
            )? == 1;
            let prior_usage = query_usage_row(conn, peer_fp)?;
            let mut usage = prior_usage.unwrap_or_default();
            let prior_generation = usage.superseded_through_generation;
            let mappings = ledger_incarnation_generations(conn, peer_fp)?;
            let mut newly_exempted = BTreeSet::new();

            if generation > prior_generation {
                newly_exempted.extend(
                    mappings
                        .iter()
                        .filter(|(_, mapped_generation)| {
                            *mapped_generation >= prior_generation
                                && *mapped_generation < generation
                        })
                        .map(|(mapped_incarnation, _)| mapped_incarnation.clone()),
                );
                usage.superseded_through_generation = generation;
            } else if mapping_inserted && generation < prior_generation {
                newly_exempted.insert(incarnation.to_string());
            }

            for exempted_incarnation in newly_exempted {
                let released = ledger_usage_for_incarnation(conn, peer_fp, &exempted_incarnation)?;
                usage.row_count = checked_counter_sub(
                    usage.row_count,
                    checked_nonnegative(released.row_count, "row_count")? as u64,
                    "row_count",
                )?;
                usage.reserved_bytes = checked_counter_sub(
                    usage.reserved_bytes,
                    checked_nonnegative(released.reserved_bytes, "reserved_bytes")? as u64,
                    "reserved_bytes",
                )?;
                usage.settled_bytes = checked_counter_sub(
                    usage.settled_bytes,
                    checked_nonnegative(released.settled_bytes, "settled_bytes")? as u64,
                    "settled_bytes",
                )?;
                usage.deferred_row_count = checked_counter_sub(
                    usage.deferred_row_count,
                    checked_nonnegative(released.deferred_row_count, "deferred_row_count")? as u64,
                    "deferred_row_count",
                )?;
                usage.deferred_reserved_bytes = checked_counter_sub(
                    usage.deferred_reserved_bytes,
                    checked_nonnegative(
                        released.deferred_reserved_bytes,
                        "deferred_reserved_bytes",
                    )? as u64,
                    "deferred_reserved_bytes",
                )?;
                usage.deferred_settled_bytes = checked_counter_sub(
                    usage.deferred_settled_bytes,
                    checked_nonnegative(released.deferred_settled_bytes, "deferred_settled_bytes")?
                        as u64,
                    "deferred_settled_bytes",
                )?;
            }

            if prior_usage.is_some() {
                update_usage_row(conn, peer_fp, usage)?;
            } else if generation > prior_generation {
                conn.execute(
                    "INSERT INTO ledger_peer_usage
                     (peer_fp, row_count, reserved_bytes, settled_bytes,
                      superseded_through_generation)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        peer_fp,
                        usage.row_count,
                        usage.reserved_bytes,
                        usage.settled_bytes,
                        usage.superseded_through_generation.to_string(),
                    ],
                )?;
            }
            Ok(())
        })
    }

    /// Current quota usage for one peer across all non-superseded incarnations.
    pub fn ledger_quota_usage(&self, peer_fp: &str) -> Result<(u64, u64), StoreError> {
        let usage = self.ledger_usage(peer_fp)?;
        let committed = u64::try_from(usage.committed_bytes()).map_err(|_| {
            StoreError::Backend("serving ledger committed-byte total does not fit u64".to_string())
        })?;
        Ok((usage.row_count, committed))
    }

    pub fn ledger_usage(&self, peer_fp: &str) -> Result<LedgerUsage, StoreError> {
        self.store.with_conn(|conn| {
            let Some(usage) = query_usage_row(conn, peer_fp)? else {
                return Ok(LedgerUsage::default());
            };
            Ok(LedgerUsage {
                row_count: checked_nonnegative(usage.row_count, "row_count")? as u64,
                reserved_bytes: checked_nonnegative(usage.reserved_bytes, "reserved_bytes")? as u64,
                settled_bytes: checked_nonnegative(usage.settled_bytes, "settled_bytes")? as u64,
            })
        })
    }

    /// The deferred subset of [`Self::ledger_usage`], with the same superseded
    /// incarnation exemptions. Reading usage does not release reservations for
    /// abandoned calls; the next ledger write does that transactionally.
    pub fn ledger_deferred_usage(&self, peer_fp: &str) -> Result<LedgerUsage, StoreError> {
        self.store.with_conn(|conn| {
            let usage = query_usage_row(conn, peer_fp)?.unwrap_or_default();
            Ok(LedgerUsage {
                row_count: checked_nonnegative(usage.deferred_row_count, "deferred_row_count")?
                    as u64,
                reserved_bytes: checked_nonnegative(
                    usage.deferred_reserved_bytes,
                    "deferred_reserved_bytes",
                )? as u64,
                settled_bytes: checked_nonnegative(
                    usage.deferred_settled_bytes,
                    "deferred_settled_bytes",
                )? as u64,
            })
        })
    }

    /// Apply all confirmations from one frame atomically. A frame exceeding the
    /// per-incarnation range limit is ignored without affecting its other fields.
    pub fn ledger_apply_confirmed_ranges(
        &self,
        peer_fp: &str,
        ranges: &[fed_core::frame::ConfirmedRange],
    ) -> Result<(), StoreError> {
        self.with_ledger_transaction(peer_fp, |conn| {
            let mut updates: std::collections::BTreeMap<String, Vec<(u64, u64)>> =
                std::collections::BTreeMap::new();
            for range in ranges {
                let Some(meta) = query_ledger_meta(conn, peer_fp, &range.incarnation)? else {
                    continue;
                };
                let Some(high) = meta.high_water_seq else {
                    continue;
                };
                let start = meta
                    .expired_floor_seq
                    .map_or(range.from, |floor| range.from.max(floor.saturating_add(1)));
                let end = range.to.min(high);
                if start > end {
                    continue;
                }
                let current = match updates.entry(range.incarnation.clone()) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(query_confirmed_ranges(conn, peer_fp, &range.incarnation)?)
                    }
                };
                let mut cursor = start;
                let mut orphans = conn.prepare_cached(
                    "SELECT seq FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2
                       AND seq BETWEEN ?3 AND ?4 AND state = 'admitted'
                       AND outcome_kind IS NULL ORDER BY seq",
                )?;
                let orphan_seqs = orphans.query_map(
                    rusqlite::params![
                        peer_fp,
                        range.incarnation,
                        sql_seq(start, "confirmed range start")?,
                        sql_seq(end, "confirmed range end")?
                    ],
                    |row| row.get::<_, i64>(0),
                )?;
                for orphan in orphan_seqs {
                    let orphan = nonnegative_i64(orphan?, "dedup_ledger.seq")?;
                    if cursor < orphan {
                        current.push((cursor, orphan - 1));
                    }
                    cursor = orphan + 1;
                }
                if cursor <= end {
                    current.push((cursor, end));
                }
                merge_confirmed_ranges(current);
            }
            if updates.values().any(|ranges| ranges.len() > 64) {
                return Ok(());
            }
            let mut delete = conn.prepare(
                "DELETE FROM ledger_confirmed_ranges WHERE peer_fp = ?1 AND incarnation = ?2",
            )?;
            let mut insert = conn.prepare(
                "INSERT INTO ledger_confirmed_ranges (peer_fp, incarnation, from_seq, to_seq)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (incarnation, merged) in updates {
                delete.execute(rusqlite::params![peer_fp, incarnation])?;
                for (from, to) in merged {
                    insert.execute(rusqlite::params![
                        peer_fp,
                        incarnation,
                        sql_seq(from, "confirmed range start")?,
                        sql_seq(to, "confirmed range end")?
                    ])?;
                }
            }
            Ok(())
        })
    }

    /// Note an origin-provided confirmed settlement watermark. Regressions are
    /// ignored, as required by fed-wire §8.8.
    pub fn ledger_note_confirmed_watermark(
        &self,
        peer_fp: &str,
        watermark: &EffectRef,
    ) -> Result<Option<u64>, StoreError> {
        self.with_ledger_transaction(peer_fp, |conn| {
            let mut meta =
                query_ledger_meta(conn, peer_fp, &watermark.incarnation)?.unwrap_or_default();
            if advance_confirmed_watermark(&mut meta, watermark) {
                upsert_ledger_meta(conn, peer_fp, &watermark.incarnation, &meta)?;
            }
            Ok(meta.confirmed_watermark_seq)
        })
    }

    /// Add reachable-session time to every serving-ledger incarnation for a peer.
    ///
    /// Production retention uses the due-aware operations below. This direct
    /// operation remains for callers that explicitly require an immediate flush.
    pub fn ledger_accrue_reachable_time(
        &self,
        peer_fp: &str,
        reachable_ms: u64,
    ) -> Result<LedgerApplyResult, StoreError> {
        if reachable_ms == 0 {
            return Ok(LedgerApplyResult::Noop);
        }
        self.with_ledger_transaction(peer_fp, |conn| {
            let updated = accrue_ledger_reachable_time(conn, peer_fp, reachable_ms)?;
            Ok(if updated > 0 {
                LedgerApplyResult::Committed
            } else {
                LedgerApplyResult::Noop
            })
        })
    }

    /// Flush pending reachable time at session close when retained rows exist.
    pub fn ledger_flush_reachable_time(
        &self,
        peer_fp: &str,
        pending_ms: u64,
    ) -> Result<LedgerRetentionResult, StoreError> {
        self.ledger_retention_maintenance(peer_fp, pending_ms, RetentionMaintenance::Flush)
    }

    /// Accrue pending reachable time and prune every due incarnation in one commit.
    pub fn ledger_prune_due(
        &self,
        peer_fp: &str,
        pending_ms: u64,
        retention_grace_ms: u64,
    ) -> Result<LedgerRetentionResult, StoreError> {
        self.ledger_retention_maintenance(
            peer_fp,
            pending_ms,
            RetentionMaintenance::Prune { retention_grace_ms },
        )
    }

    fn ledger_retention_maintenance(
        &self,
        peer_fp: &str,
        pending_ms: u64,
        maintenance: RetentionMaintenance,
    ) -> Result<LedgerRetentionResult, StoreError> {
        let release_keys = self.pending_release_keys(peer_fp)?;
        let should_write = self.store.with_conn(|conn| {
            if !release_keys.is_empty() {
                return Ok(true);
            }
            if !ledger_has_rows(conn, peer_fp)? {
                return Ok(false);
            }
            match maintenance {
                RetentionMaintenance::Flush => Ok(pending_ms > 0),
                RetentionMaintenance::Prune { retention_grace_ms } => {
                    has_eligible_retention_rows(conn, peer_fp, pending_ms, retention_grace_ms)
                }
            }
        })?;
        if !should_write {
            return Ok(LedgerRetentionResult::Noop);
        }

        #[cfg(test)]
        self.fault_hooks
            .check(FaultPoint::BeforeLedgerRetentionTransaction);

        let result = self.store.with_conn(|conn| {
            let transaction = rusqlite::Transaction::new_unchecked(
                conn,
                rusqlite::TransactionBehavior::Immediate,
            )?;
            drain_orphan_releases(self, &transaction, peer_fp, &release_keys)?;

            let has_rows = ledger_has_rows(&transaction, peer_fp)?;
            let accrued_incarnations =
                accrue_ledger_reachable_time(&transaction, peer_fp, pending_ms)?;
            // Enumerate once, after accrual, under the write lock. The earlier
            // existence probe only decided whether to start a transaction; a
            // concurrent writer may have removed its eligible rows. If no rows
            // remain eligible, dropping the transaction rolls back accrual
            // rather than publishing a spurious commit.
            let candidates = match maintenance {
                RetentionMaintenance::Prune { retention_grace_ms } => {
                    eligible_retention_candidates(&transaction, peer_fp, 0, retention_grace_ms)?
                }
                RetentionMaintenance::Flush => Vec::new(),
            };
            let has_work = if !release_keys.is_empty() {
                true
            } else {
                match maintenance {
                    RetentionMaintenance::Flush => pending_ms > 0 && has_rows,
                    RetentionMaintenance::Prune { .. } => !candidates.is_empty(),
                }
            };
            if !has_work {
                return Ok(LedgerRetentionResult::Noop);
            }

            let mut totals = PrunedLedgerRows::default();
            let usage = query_usage_row(&transaction, peer_fp)?;
            if let RetentionMaintenance::Prune { .. } = maintenance {
                for candidate in candidates {
                    let quota_exempt = match usage {
                        Some(usage) => incarnation_is_quota_exempt(
                            &transaction,
                            peer_fp,
                            &candidate.incarnation,
                            usage.superseded_through_generation,
                        )?,
                        None => false,
                    };
                    if let Some(watermark) = candidate.meta.confirmed_watermark_seq {
                        let pruned = delete_eligible_ledger_rows(
                            &transaction,
                            peer_fp,
                            &candidate.incarnation,
                            watermark,
                            candidate.cutoff_reachable_ms,
                            !quota_exempt,
                        )?;
                        if let Some(pruned_high) = pruned.high_seq {
                            let mut meta = candidate.meta.clone();
                            meta.expired_floor_seq = Some(
                                meta.expired_floor_seq
                                    .map_or(pruned_high, |floor| floor.max(pruned_high)),
                            );
                            upsert_ledger_meta(
                                &transaction,
                                peer_fp,
                                &candidate.incarnation,
                                &meta,
                            )?;
                            evict_confirmed_ranges(
                                &transaction,
                                peer_fp,
                                &candidate.incarnation,
                                meta.expired_floor_seq.expect("just set expired floor"),
                            )?;
                        }
                        totals.merge(pruned)?;
                    }
                    let range_pruned = delete_eligible_confirmed_rows(
                        &transaction,
                        peer_fp,
                        &candidate.incarnation,
                        candidate.meta.confirmed_watermark_seq,
                        candidate.cutoff_reachable_ms,
                        !quota_exempt,
                    )?;
                    totals.merge(range_pruned)?;
                }
            }

            #[cfg(feature = "fault-hooks")]
            if totals.row_count > 0
                && self
                    .fault_hooks
                    .fail(FaultPoint::AfterLedgerPruneRowsBeforeCounter)
            {
                return Err(fault_error(FaultPoint::AfterLedgerPruneRowsBeforeCounter));
            }
            release_pruned_usage(&transaction, peer_fp, usage, &totals)?;
            #[cfg(feature = "fault-hooks")]
            if self.fault_hooks.fail(FaultPoint::BeforeLedgerCommit) {
                return Err(fault_error(FaultPoint::BeforeLedgerCommit));
            }
            transaction.commit()?;
            #[cfg(test)]
            self.durable_transaction_commits
                .fetch_add(1, Ordering::SeqCst);
            Ok(LedgerRetentionResult::Committed {
                accrued_ms: if accrued_incarnations > 0 {
                    pending_ms
                } else {
                    0
                },
                pruned_rows: totals.row_count,
            })
        })?;
        if matches!(result, LedgerRetentionResult::Committed { .. }) {
            // Already durable: a refused acknowledgement is logged, and the
            // duplicate release the next pass attempts is a no-op.
            if let Err(error) = self.acknowledge_releases(&release_keys) {
                tracing::error!(target: "store",
                    "orphan release acknowledgement refused for {peer_fp}: {error}"
                );
            }
        }
        Ok(result)
    }

    /// Prune rows the watermark and reachable-time grace have both released,
    /// advancing the expired floor to the highest pruned sequence.
    ///
    /// `up_to_seq` only narrows the prune: it is clamped to the incarnation's
    /// confirmed watermark, and nothing is pruned without one, because
    /// pruning must never remove a row the watermark has not passed
    /// (fed-wire §8.8, retention rule). Rows released only by a confirmed
    /// range are left to [`Self::ledger_prune_due`].
    ///
    /// Unit tests only: their fixtures age a row past the grace without a
    /// retention pass. Production prunes through `ledger_prune_due` and the
    /// retention worker.
    #[cfg(test)]
    pub fn ledger_prune(
        &self,
        peer_fp: &str,
        incarnation: &str,
        up_to_seq: u64,
        retention_grace_ms: u64,
    ) -> Result<Option<u64>, StoreError> {
        let release_keys = self.pending_release_keys(peer_fp)?;
        let result = with_write_transaction(self, |conn| {
            drain_orphan_releases(self, conn, peer_fp, &release_keys)?;
            let mut meta = query_ledger_meta(conn, peer_fp, incarnation)?.unwrap_or_default();
            if meta.reachable_time_ms < retention_grace_ms {
                return Ok(None);
            }
            let Some(watermark) = meta.confirmed_watermark_seq else {
                return Ok(None);
            };
            let up_to_seq = up_to_seq.min(watermark);
            let cutoff_reachable_ms = meta.reachable_time_ms - retention_grace_ms;
            let usage = query_usage_row(conn, peer_fp)?;
            let quota_exempt = match usage {
                Some(usage) => incarnation_is_quota_exempt(
                    conn,
                    peer_fp,
                    incarnation,
                    usage.superseded_through_generation,
                )?,
                None => false,
            };
            let pruned = delete_eligible_ledger_rows(
                conn,
                peer_fp,
                incarnation,
                up_to_seq,
                cutoff_reachable_ms,
                !quota_exempt,
            )?;

            #[cfg(feature = "fault-hooks")]
            if pruned.row_count > 0
                && self
                    .fault_hooks
                    .fail(FaultPoint::AfterLedgerPruneRowsBeforeCounter)
            {
                return Err(fault_error(FaultPoint::AfterLedgerPruneRowsBeforeCounter));
            }
            release_pruned_usage(conn, peer_fp, usage, &pruned)?;

            if let Some(pruned_high) = pruned.high_seq {
                meta.expired_floor_seq = Some(
                    meta.expired_floor_seq
                        .map_or(pruned_high, |floor| floor.max(pruned_high)),
                );
                upsert_ledger_meta(conn, peer_fp, incarnation, &meta)?;
                evict_confirmed_ranges(
                    conn,
                    peer_fp,
                    incarnation,
                    meta.expired_floor_seq.expect("just set expired floor"),
                )?;
            }
            #[cfg(feature = "fault-hooks")]
            if self.fault_hooks.fail(FaultPoint::BeforeLedgerCommit) {
                return Err(fault_error(FaultPoint::BeforeLedgerCommit));
            }
            Ok(pruned.high_seq)
        });
        if result.is_ok() {
            // Already durable: same as above, logged rather than raised.
            if let Err(error) = self.acknowledge_releases(&release_keys) {
                tracing::error!(target: "store",
                    "orphan release acknowledgement refused for {peer_fp}: {error}"
                );
            }
        }
        result
    }

    fn with_ledger_transaction<T>(
        &self,
        peer_fp: &str,
        apply: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let release_keys = self.pending_release_keys(peer_fp)?;
        let result = with_write_transaction(self, |transaction| {
            drain_orphan_releases(self, transaction, peer_fp, &release_keys)?;
            apply(transaction)
        });
        if result.is_ok() {
            self.acknowledge_releases(&release_keys)?;
        }
        result
    }

    /// Tier 2 in `lock_poison`: these keys tell `drain_orphan_releases` which
    /// ledger rows this transaction may release, so a poisoned queue keeps the
    /// old refusal instead of recovering a possibly stale list.
    pub(super) fn pending_release_keys(&self, peer_fp: &str) -> Result<Vec<LedgerKey>, StoreError> {
        let start = LedgerKey {
            peer_fp: peer_fp.to_string(),
            incarnation: String::new(),
            seq: 0,
        };
        // LedgerKey orders by peer_fp first, so one peer's keys are contiguous
        // in the orphan-release BTreeSet.
        Ok(crate::lock_poison::lock_or_refuse(&self.orphan_releases)
            .map_err(|_| StoreError::Backend("orphan release queue poisoned".into()))?
            .range(start..)
            .take_while(|key| key.peer_fp == peer_fp)
            .cloned()
            .collect())
    }

    fn acknowledge_releases(&self, released: &[LedgerKey]) -> Result<(), StoreError> {
        if released.is_empty() {
            return Ok(());
        }
        let mut queued = crate::lock_poison::lock_or_refuse(&self.orphan_releases)
            .map_err(|_| StoreError::Backend("orphan release queue poisoned".into()))?;
        for key in released {
            queued.remove(key);
        }
        Ok(())
    }
}

impl PrunedLedgerRows {
    fn merge(&mut self, other: Self) -> rusqlite::Result<()> {
        if let Some(high_seq) = other.high_seq {
            self.high_seq = Some(self.high_seq.map_or(high_seq, |high| high.max(high_seq)));
        }
        self.row_count = checked_u64_add(self.row_count, other.row_count, "pruned row_count")?;
        self.charged_row_count = checked_u64_add(
            self.charged_row_count,
            other.charged_row_count,
            "pruned charged row_count",
        )?;
        self.charged_reserved_bytes = checked_u64_add(
            self.charged_reserved_bytes,
            other.charged_reserved_bytes,
            "pruned charged reserved_bytes",
        )?;
        self.charged_settled_bytes = checked_u64_add(
            self.charged_settled_bytes,
            other.charged_settled_bytes,
            "pruned charged settled_bytes",
        )?;
        self.deferred_row_count = checked_u64_add(
            self.deferred_row_count,
            other.deferred_row_count,
            "pruned deferred_row_count",
        )?;
        self.deferred_reserved_bytes = checked_u64_add(
            self.deferred_reserved_bytes,
            other.deferred_reserved_bytes,
            "pruned deferred_reserved_bytes",
        )?;
        self.deferred_settled_bytes = checked_u64_add(
            self.deferred_settled_bytes,
            other.deferred_settled_bytes,
            "pruned deferred_settled_bytes",
        )?;
        Ok(())
    }

    fn charge_deferred(&mut self, reservation: u64, settled: u64) -> rusqlite::Result<()> {
        self.deferred_row_count =
            checked_u64_add(self.deferred_row_count, 1, "pruned deferred_row_count")?;
        self.deferred_reserved_bytes = checked_u64_add(
            self.deferred_reserved_bytes,
            reservation,
            "pruned deferred_reserved_bytes",
        )?;
        self.deferred_settled_bytes = checked_u64_add(
            self.deferred_settled_bytes,
            settled,
            "pruned deferred_settled_bytes",
        )?;
        Ok(())
    }
}

fn query_confirmed_ranges(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
) -> rusqlite::Result<Vec<(u64, u64)>> {
    let mut statement = conn.prepare_cached(
        "SELECT from_seq, to_seq FROM ledger_confirmed_ranges
         WHERE peer_fp = ?1 AND incarnation = ?2 ORDER BY from_seq",
    )?;
    let rows = statement.query_map(rusqlite::params![peer_fp, incarnation], |row| {
        Ok((
            nonnegative_i64(row.get(0)?, "confirmed range start")?,
            nonnegative_i64(row.get(1)?, "confirmed range end")?,
        ))
    })?;
    rows.collect()
}

fn merge_confirmed_ranges(ranges: &mut Vec<(u64, u64)>) {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for &(start, end) in ranges.iter() {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    *ranges = merged;
}

fn confirmed_range_contains(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    seq: u64,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM ledger_confirmed_ranges
         WHERE peer_fp = ?1 AND incarnation = ?2 AND from_seq <= ?3 AND to_seq >= ?3)",
        rusqlite::params![peer_fp, incarnation, sql_seq(seq, "ledger seq")?],
        |row| row.get(0),
    )
}

fn evict_confirmed_ranges(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    floor: u64,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM ledger_confirmed_ranges
         WHERE peer_fp = ?1 AND incarnation = ?2 AND to_seq <= ?3",
        rusqlite::params![peer_fp, incarnation, sql_seq(floor, "superseded floor")?],
    )?;
    conn.execute(
        "UPDATE ledger_confirmed_ranges SET from_seq = ?3 + 1
         WHERE peer_fp = ?1 AND incarnation = ?2 AND from_seq <= ?3",
        rusqlite::params![peer_fp, incarnation, sql_seq(floor, "superseded floor")?],
    )?;
    Ok(())
}

pub(super) fn has_eligible_retention_rows(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    pending_ms: u64,
    retention_grace_ms: u64,
) -> rusqlite::Result<bool> {
    let (Ok(pending), Ok(grace)) = (i64::try_from(pending_ms), i64::try_from(retention_grace_ms))
    else {
        // SQLite cannot express these durations as integers. Preserve the
        // checked Rust arithmetic for callers outside the clock-sized range.
        return Ok(
            !eligible_retention_candidates(conn, peer_fp, pending_ms, retention_grace_ms)?
                .is_empty(),
        );
    };
    conn.query_row(
        counted_sql(
            "SELECT EXISTS(
            SELECT 1 FROM ledger_meta AS m WHERE m.peer_fp = ?1
              AND (m.confirmed_watermark_seq != -1 OR EXISTS (
                  SELECT 1 FROM ledger_confirmed_ranges AS r
                   WHERE r.peer_fp = m.peer_fp AND r.incarnation = m.incarnation))
              AND (m.reachable_time_ms < 0 OR m.high_water_seq < -1
                   OR m.expired_floor_seq < -1 OR m.confirmed_watermark_seq < -1
                   OR m.reachable_time_ms > 9223372036854775807 - ?2
                   OR (m.reachable_time_ms + ?2 >= ?3 AND (EXISTS (
                  SELECT 1 FROM dedup_ledger AS d INDEXED BY dedup_ledger_retention_age
                   WHERE d.peer_fp = m.peer_fp AND d.incarnation = m.incarnation
                     AND d.seq <= m.confirmed_watermark_seq
                     AND COALESCE(d.recorded_reachable_ms, d.admitted_reachable_ms)
                         <= m.reachable_time_ms + ?2 - ?3
              ) OR EXISTS (
                  SELECT 1 FROM ledger_confirmed_ranges AS r
                  JOIN dedup_ledger AS d INDEXED BY dedup_ledger_retention_age
                    ON d.peer_fp = r.peer_fp AND d.incarnation = r.incarnation
                   AND d.seq BETWEEN r.from_seq AND r.to_seq
                   WHERE r.peer_fp = m.peer_fp AND r.incarnation = m.incarnation
                      AND d.state IN ('recorded', 'not_dispatched') AND d.seq > m.confirmed_watermark_seq
                     AND COALESCE(d.recorded_reachable_ms, d.admitted_reachable_ms)
                         <= m.reachable_time_ms + ?2 - ?3
              ))))
        )",
        ),
        rusqlite::params![peer_fp, pending, grace],
        |row| row.get(0),
    )
}

pub(super) fn eligible_retention_candidates(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    pending_ms: u64,
    retention_grace_ms: u64,
) -> rusqlite::Result<Vec<RetentionCandidate>> {
    let metas = {
        let mut statement = conn.prepare_cached(counted_sql(
            "SELECT incarnation, high_water_seq, expired_floor_seq,
                    confirmed_watermark_seq, reachable_time_ms
             FROM ledger_meta
             WHERE peer_fp = ?1 AND (confirmed_watermark_seq != ?2
                OR EXISTS (SELECT 1 FROM ledger_confirmed_ranges AS r
                           WHERE r.peer_fp = ledger_meta.peer_fp
                             AND r.incarnation = ledger_meta.incarnation))
             ORDER BY incarnation ASC",
        ))?;
        let metas = statement
            .query_map(rusqlite::params![peer_fp, NONE_SEQ], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    LedgerMeta {
                        high_water_seq: decode_seq_option(row.get::<_, i64>(1)?)?,
                        expired_floor_seq: decode_seq_option(row.get::<_, i64>(2)?)?,
                        confirmed_watermark_seq: decode_seq_option(row.get::<_, i64>(3)?)?,
                        reachable_time_ms: nonnegative_i64(
                            row.get::<_, i64>(4)?,
                            "ledger_meta.reachable_time_ms",
                        )?,
                    },
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        metas
    };
    let mut exists_statement = conn.prepare_cached(
        "SELECT EXISTS(
             SELECT 1 FROM dedup_ledger INDEXED BY dedup_ledger_retention_age
              WHERE peer_fp = ?1 AND incarnation = ?2 AND seq <= ?3
               AND COALESCE(recorded_reachable_ms, admitted_reachable_ms) <= ?4
         )",
    )?;
    let mut range_statement = conn.prepare_cached(
        "SELECT EXISTS(
             SELECT 1 FROM dedup_ledger AS d INDEXED BY dedup_ledger_retention_age
             JOIN ledger_confirmed_ranges AS r
               ON r.peer_fp = d.peer_fp AND r.incarnation = d.incarnation
              AND d.seq BETWEEN r.from_seq AND r.to_seq
             WHERE d.peer_fp = ?1 AND d.incarnation = ?2
                AND d.state IN ('recorded', 'not_dispatched') AND d.seq > ?3
               AND COALESCE(d.recorded_reachable_ms, d.admitted_reachable_ms) <= ?4
         )",
    )?;
    let mut candidates = Vec::new();
    for (incarnation, meta) in metas {
        let effective_reachable_ms = meta
            .reachable_time_ms
            .checked_add(pending_ms)
            .ok_or_else(|| counter_error("reachable_time_ms overflow"))?;
        if effective_reachable_ms < retention_grace_ms {
            continue;
        }
        let cutoff_reachable_ms = effective_reachable_ms
            .checked_sub(retention_grace_ms)
            .ok_or_else(|| counter_error("reachable-time retention cutoff underflow"))?;
        let cutoff = i64::try_from(cutoff_reachable_ms).map_err(|_| {
            counter_error("reachable-time retention cutoff does not fit sqlite INTEGER")
        })?;
        let watermark = meta
            .confirmed_watermark_seq
            .map(|seq| {
                i64::try_from(seq)
                    .map_err(|_| counter_error("confirmed watermark does not fit sqlite INTEGER"))
            })
            .transpose()?;
        let watermark_eligible = if let Some(watermark) = watermark {
            exists_statement.query_row(
                rusqlite::params![peer_fp, incarnation, watermark, cutoff],
                |row| row.get::<_, bool>(0),
            )?
        } else {
            false
        };
        let eligible = watermark_eligible
            || range_statement.query_row(
                rusqlite::params![peer_fp, incarnation, watermark.unwrap_or(NONE_SEQ), cutoff],
                |row| row.get::<_, bool>(0),
            )?;
        if eligible {
            candidates.push(RetentionCandidate {
                incarnation,
                meta,
                cutoff_reachable_ms,
            });
        }
    }
    Ok(candidates)
}

fn delete_eligible_ledger_rows(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    up_to_seq: u64,
    cutoff_reachable_ms: u64,
    counts_toward_quota: bool,
) -> rusqlite::Result<PrunedLedgerRows> {
    let mut statement = conn.prepare_cached(
        "DELETE FROM dedup_ledger
         WHERE peer_fp = ?1
           AND incarnation = ?2
           AND seq <= ?3
            AND state IN ('recorded', 'admitted', 'not_dispatched')
           AND COALESCE(recorded_reachable_ms, admitted_reachable_ms) <= ?4
         RETURNING seq, state, reservation_bytes, LENGTH(outcome_body), deferred",
    )?;
    let deleted = statement.query_map(
        rusqlite::params![
            peer_fp,
            incarnation,
            i64::try_from(up_to_seq)
                .map_err(|_| counter_error("prune watermark does not fit sqlite INTEGER"))?,
            i64::try_from(cutoff_reachable_ms).map_err(|_| counter_error(
                "reachable-time retention cutoff does not fit sqlite INTEGER"
            ))?,
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<i64>>(3)?,
                row.get::<_, bool>(4)?,
            ))
        },
    )?;
    let mut pruned = PrunedLedgerRows::default();
    for row in deleted {
        let (seq, state, reservation, settled, deferred) = row?;
        let seq = nonnegative_i64(seq, "dedup_ledger.seq")?;
        let reservation = checked_nonnegative(reservation, "reservation_bytes")? as u64;
        match state.as_str() {
            "admitted" => {
                if settled.is_some() {
                    return Err(counter_error("admitted row has a non-NULL outcome body"));
                }
                if counts_toward_quota {
                    pruned.charged_reserved_bytes = checked_u64_add(
                        pruned.charged_reserved_bytes,
                        reservation,
                        "pruned charged reserved_bytes",
                    )?;
                }
            }
            "recorded" => {
                if reservation != 0 {
                    return Err(counter_error("recorded row retains reservation_bytes"));
                }
                let settled =
                    settled.ok_or_else(|| counter_error("recorded row has a NULL outcome body"))?;
                if counts_toward_quota {
                    pruned.charged_settled_bytes = checked_u64_add(
                        pruned.charged_settled_bytes,
                        checked_nonnegative(settled, "outcome body length")? as u64,
                        "pruned charged settled_bytes",
                    )?;
                }
            }
            "not_dispatched" => {
                if reservation != 0 || settled.is_some() {
                    return Err(counter_error("malformed not_dispatched serving-ledger row"));
                }
            }
            _ => return Err(counter_error("unknown serving-ledger row state")),
        }
        pruned.row_count = checked_u64_add(pruned.row_count, 1, "pruned row_count")?;
        if counts_toward_quota {
            pruned.charged_row_count =
                checked_u64_add(pruned.charged_row_count, 1, "pruned charged row_count")?;
            if deferred {
                pruned.charge_deferred(
                    reservation,
                    checked_nonnegative(settled.unwrap_or(0), "outcome body length")? as u64,
                )?;
            }
        }
        pruned.high_seq = Some(pruned.high_seq.map_or(seq, |high| high.max(seq)));
    }
    Ok(pruned)
}

fn delete_eligible_confirmed_rows(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    watermark: Option<u64>,
    cutoff_reachable_ms: u64,
    counts_toward_quota: bool,
) -> rusqlite::Result<PrunedLedgerRows> {
    let mut statement = conn.prepare_cached(
        "DELETE FROM dedup_ledger
         WHERE peer_fp = ?1 AND incarnation = ?2 AND state IN ('recorded', 'not_dispatched')
           AND seq > ?3
           AND COALESCE(recorded_reachable_ms, admitted_reachable_ms) <= ?4
           AND EXISTS (SELECT 1 FROM ledger_confirmed_ranges AS r
                       WHERE r.peer_fp = dedup_ledger.peer_fp
                         AND r.incarnation = dedup_ledger.incarnation
                         AND dedup_ledger.seq BETWEEN r.from_seq AND r.to_seq)
          RETURNING LENGTH(outcome_body), reservation_bytes, state, deferred",
    )?;
    let rows = statement.query_map(
        rusqlite::params![
            peer_fp,
            incarnation,
            encode_seq_option(watermark)?,
            i64::try_from(cutoff_reachable_ms).map_err(|_| counter_error(
                "reachable-time retention cutoff does not fit sqlite INTEGER"
            ))?
        ],
        |row| {
            Ok((
                row.get::<_, Option<i64>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, bool>(3)?,
            ))
        },
    )?;
    let mut pruned = PrunedLedgerRows::default();
    for row in rows {
        let (body_len, reservation, state, deferred) = row?;
        if reservation != 0 {
            return Err(counter_error("recorded row retains reservation_bytes"));
        }
        let body_len = if state == "not_dispatched" {
            if body_len.is_some() {
                return Err(counter_error("not_dispatched row has an outcome body"));
            }
            0
        } else {
            body_len.ok_or_else(|| counter_error("recorded row has a NULL outcome body"))?
        };
        pruned.row_count = checked_u64_add(pruned.row_count, 1, "pruned row_count")?;
        if counts_toward_quota {
            pruned.charged_row_count =
                checked_u64_add(pruned.charged_row_count, 1, "pruned charged row_count")?;
            pruned.charged_settled_bytes = checked_u64_add(
                pruned.charged_settled_bytes,
                checked_nonnegative(body_len, "outcome body length")? as u64,
                "pruned charged settled_bytes",
            )?;
            if deferred {
                pruned.charge_deferred(
                    0,
                    checked_nonnegative(body_len, "outcome body length")? as u64,
                )?;
            }
        }
    }
    Ok(pruned)
}

fn ledger_has_rows(conn: &rusqlite::Connection, peer_fp: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM dedup_ledger WHERE peer_fp = ?1)",
        rusqlite::params![peer_fp],
        |row| row.get(0),
    )
}

fn query_usage_row(
    conn: &rusqlite::Connection,
    peer_fp: &str,
) -> rusqlite::Result<Option<LedgerUsageRow>> {
    conn.query_row(
        counted_sql(
            "SELECT row_count, reserved_bytes, settled_bytes, superseded_through_generation,
                    deferred_row_count, deferred_reserved_bytes, deferred_settled_bytes
         FROM ledger_peer_usage WHERE peer_fp = ?1",
        ),
        rusqlite::params![peer_fp],
        |row| {
            let generation = row.get::<_, String>(3)?;
            let superseded_through_generation = generation.parse::<u64>().map_err(|error| {
                counter_error(&format!(
                    "superseded-through generation is invalid: {error}"
                ))
            })?;
            Ok(LedgerUsageRow {
                row_count: row.get(0)?,
                reserved_bytes: row.get(1)?,
                settled_bytes: row.get(2)?,
                deferred_row_count: row.get(4)?,
                deferred_reserved_bytes: row.get(5)?,
                deferred_settled_bytes: row.get(6)?,
                superseded_through_generation,
            })
        },
    )
    .optional()
}

pub(super) fn ledger_incarnation_generations(
    conn: &rusqlite::Connection,
    peer_fp: &str,
) -> rusqlite::Result<Vec<(String, u64)>> {
    let mut statement = conn.prepare_cached(
        "SELECT incarnation, attested_generation
         FROM ledger_incarnation_generation
         WHERE peer_fp = ?1",
    )?;
    let mappings = statement
        .query_map(rusqlite::params![peer_fp], |row| {
            let generation = row.get::<_, String>(1)?;
            let generation = generation.parse::<u64>().map_err(|error| {
                counter_error(&format!("incarnation generation is invalid: {error}"))
            })?;
            Ok((row.get(0)?, generation))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(mappings)
}

fn ledger_usage_for_incarnation(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
) -> rusqlite::Result<LedgerUsageRow> {
    conn.query_row(
        "SELECT COUNT(*),
                COALESCE(SUM(CASE WHEN state = 'admitted' THEN reservation_bytes ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN state = 'recorded' THEN LENGTH(outcome_body) ELSE 0 END), 0),
                COALESCE(SUM(deferred), 0),
                COALESCE(SUM(CASE WHEN deferred = 1 AND state = 'admitted' THEN reservation_bytes ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN deferred = 1 AND state = 'recorded' THEN LENGTH(outcome_body) ELSE 0 END), 0)
         FROM dedup_ledger
         WHERE peer_fp = ?1 AND incarnation = ?2",
        rusqlite::params![peer_fp, incarnation],
        |row| {
            Ok(LedgerUsageRow {
                row_count: row.get(0)?,
                reserved_bytes: row.get(1)?,
                settled_bytes: row.get(2)?,
                deferred_row_count: row.get(3)?,
                deferred_reserved_bytes: row.get(4)?,
                deferred_settled_bytes: row.get(5)?,
                superseded_through_generation: 0,
            })
        },
    )
}

fn incarnation_is_quota_exempt(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    superseded_through_generation: u64,
) -> rusqlite::Result<bool> {
    if superseded_through_generation == 0 {
        return Ok(false);
    }
    let mapped_generation: Option<String> = conn
        .query_row(
            "SELECT attested_generation
             FROM ledger_incarnation_generation
             WHERE peer_fp = ?1 AND incarnation = ?2",
            rusqlite::params![peer_fp, incarnation],
            |row| row.get(0),
        )
        .optional()?;
    mapped_generation
        .map(|generation| {
            generation
                .parse::<u64>()
                .map(|generation| generation < superseded_through_generation)
                .map_err(|error| {
                    counter_error(&format!("incarnation generation is invalid: {error}"))
                })
        })
        .transpose()
        .map(|exempt| exempt.unwrap_or(false))
}

fn update_usage_row(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    usage: LedgerUsageRow,
) -> rusqlite::Result<()> {
    let changed = conn.execute(
        "UPDATE ledger_peer_usage
          SET row_count = ?2, reserved_bytes = ?3, settled_bytes = ?4,
              superseded_through_generation = ?5,
              deferred_row_count = ?6, deferred_reserved_bytes = ?7, deferred_settled_bytes = ?8
          WHERE peer_fp = ?1",
        rusqlite::params![
            peer_fp,
            usage.row_count,
            usage.reserved_bytes,
            usage.settled_bytes,
            usage.superseded_through_generation.to_string(),
            usage.deferred_row_count,
            usage.deferred_reserved_bytes,
            usage.deferred_settled_bytes,
        ],
    )?;
    if changed != 1 {
        return Err(counter_error("ledger_peer_usage row is missing"));
    }
    Ok(())
}

fn drain_orphan_releases(
    _store: &FedStore,
    conn: &rusqlite::Connection,
    peer_fp: &str,
    keys: &[LedgerKey],
) -> rusqlite::Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let usage = query_usage_row(conn, peer_fp)?;
    let mut released_bytes = 0_u64;
    let mut deferred_released_bytes = 0_u64;
    let mut select = conn.prepare_cached(
        "SELECT state, reservation_bytes, deferred FROM dedup_ledger
         WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
    )?;
    let mut release = conn.prepare(
        "UPDATE dedup_ledger SET reservation_bytes = 0
         WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3
           AND state = 'admitted' AND reservation_bytes = ?4",
    )?;
    for key in keys.iter().filter(|key| key.peer_fp == peer_fp) {
        let row: Option<(String, i64, bool)> = select
            .query_row(
                rusqlite::params![
                    key.peer_fp,
                    key.incarnation,
                    sql_seq(key.seq, "queued orphan seq")?
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((state, reservation, deferred)) = row else {
            continue;
        };
        let reservation = checked_nonnegative(reservation, "reservation_bytes")? as u64;
        if state == "recorded" || state == "not_dispatched" {
            if reservation != 0 {
                return Err(counter_error(
                    "recorded row queued for abandonment retains reservation_bytes",
                ));
            }
            continue;
        }
        if state != "admitted" {
            return Err(counter_error("unknown serving-ledger row state"));
        }
        if reservation == 0 {
            continue;
        }
        let changed = release.execute(rusqlite::params![
            key.peer_fp,
            key.incarnation,
            sql_seq(key.seq, "queued orphan seq")?,
            i64::try_from(reservation)
                .map_err(|_| counter_error("reservation_bytes does not fit i64"))?
        ])?;
        if changed != 1 {
            return Err(counter_error(
                "admitted row changed while draining orphan release",
            ));
        }
        let quota_exempt = match usage {
            Some(usage) => incarnation_is_quota_exempt(
                conn,
                peer_fp,
                &key.incarnation,
                usage.superseded_through_generation,
            )?,
            None => false,
        };
        if !quota_exempt {
            released_bytes =
                checked_u64_add(released_bytes, reservation, "abandoned reserved_bytes")?;
            if deferred {
                deferred_released_bytes = checked_u64_add(
                    deferred_released_bytes,
                    reservation,
                    "abandoned deferred_reserved_bytes",
                )?;
            }
        }
    }

    #[cfg(feature = "fault-hooks")]
    if released_bytes > 0
        && _store
            .fault_hooks
            .fail(FaultPoint::AfterLedgerAbandonRowsBeforeCounter)
    {
        return Err(fault_error(FaultPoint::AfterLedgerAbandonRowsBeforeCounter));
    }
    if released_bytes == 0 {
        return Ok(());
    }
    let usage =
        usage.ok_or_else(|| counter_error("abandoned row exists without ledger_peer_usage row"))?;
    update_usage_row(
        conn,
        peer_fp,
        LedgerUsageRow {
            row_count: checked_nonnegative(usage.row_count, "row_count")?,
            reserved_bytes: checked_counter_sub(
                usage.reserved_bytes,
                released_bytes,
                "reserved_bytes",
            )?,
            settled_bytes: checked_nonnegative(usage.settled_bytes, "settled_bytes")?,
            deferred_reserved_bytes: checked_counter_sub(
                usage.deferred_reserved_bytes,
                deferred_released_bytes,
                "deferred_reserved_bytes",
            )?,
            deferred_row_count: usage.deferred_row_count,
            deferred_settled_bytes: usage.deferred_settled_bytes,
            superseded_through_generation: usage.superseded_through_generation,
        },
    )
}

fn advance_confirmed_watermark(meta: &mut LedgerMeta, watermark: &EffectRef) -> bool {
    let next = meta
        .confirmed_watermark_seq
        .map_or(watermark.seq, |current| current.max(watermark.seq));
    let advanced = meta.confirmed_watermark_seq != Some(next);
    meta.confirmed_watermark_seq = Some(next);
    advanced
}

fn accrue_ledger_reachable_time(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    reachable_delta_ms: u64,
) -> rusqlite::Result<usize> {
    if reachable_delta_ms == 0 {
        return Ok(0);
    }
    let delta = i64::try_from(reachable_delta_ms)
        .map_err(|_| counter_error("reachable-time delta does not fit sqlite INTEGER"))?;
    let max_reachable = conn.query_row(
        "SELECT MAX(reachable_time_ms) FROM ledger_meta WHERE peer_fp = ?1",
        rusqlite::params![peer_fp],
        |row| row.get::<_, Option<i64>>(0),
    )?;
    if let Some(max_reachable) = max_reachable {
        checked_nonnegative(max_reachable, "ledger_meta.reachable_time_ms")?
            .checked_add(delta)
            .ok_or_else(|| counter_error("reachable_time_ms overflow"))?;
    }
    conn.execute(
        "UPDATE ledger_meta
         SET reachable_time_ms = reachable_time_ms + ?2
         WHERE peer_fp = ?1",
        rusqlite::params![peer_fp, delta],
    )
}

fn ledger_claim_matches(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    effect: &EffectRef,
    claim: Option<&serde_json::Value>,
) -> rusqlite::Result<bool> {
    let stored: Option<Option<String>> = conn
        .query_row(
            "SELECT remote_claim FROM dedup_ledger WHERE peer_fp=?1 AND incarnation=?2 AND seq=?3",
            rusqlite::params![
                peer_fp,
                effect.incarnation,
                sql_seq(effect.seq, "effect seq")?
            ],
            |row| row.get(0),
        )
        .optional()?;
    let Some(stored) = stored else {
        return Ok(true);
    };
    let stored = stored
        .map(|text| {
            serde_json::from_str::<serde_json::Value>(&text)
                .map_err(|_| counter_error("invalid stored claim metadata"))
        })
        .transpose()?;
    let stored = stored
        .as_ref()
        .map(crate::claims::canonical_replay_identity)
        .transpose()
        .map_err(|_| counter_error("invalid stored claim identity"))?;
    let incoming = claim.map(|value| {
        crate::claims::canonical_replay_identity(value).unwrap_or_else(|_| value.clone())
    });
    Ok(stored == incoming)
}

fn lookup_unrecorded_ledger_answer(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    effect: &EffectRef,
    state: Option<&str>,
) -> rusqlite::Result<LedgerAnswer> {
    if !matches!(state, None | Some("admitted" | "not_dispatched")) {
        return Err(counter_error("unknown serving-ledger row state"));
    }
    if state == Some("not_dispatched") {
        validate_not_dispatched_row(conn, peer_fp, effect)?;
    }
    let meta = query_ledger_meta(conn, peer_fp, &effect.incarnation)?;
    if meta
        .as_ref()
        .and_then(|meta| meta.expired_floor_seq)
        .is_some_and(|floor| effect.seq <= floor)
    {
        return Ok(LedgerAnswer::Expired);
    }
    if state == Some("admitted") {
        return Ok(LedgerAnswer::NotFound {
            ledger_complete: false,
        });
    }
    if confirmed_range_contains(conn, peer_fp, &effect.incarnation, effect.seq)? {
        return Ok(LedgerAnswer::Confirmed);
    }
    if state == Some("not_dispatched") {
        return Ok(LedgerAnswer::NotDispatched);
    }
    // A plain miss is complete only within this on-disk epoch; callers needing
    // cross-restart honesty also compare the ledger epoch.
    Ok(LedgerAnswer::NotFound {
        ledger_complete: true,
    })
}

fn validate_not_dispatched_row(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    effect: &EffectRef,
) -> rusqlite::Result<()> {
    let valid: bool = conn.query_row(
        "SELECT outcome_kind IS NULL AND outcome_body IS NULL AND outcome_binary = 0
            AND reservation_bytes = 0 AND recorded_ms IS NOT NULL
            AND recorded_reachable_ms IS NOT NULL AND recorded_reachable_ms >= 0
         FROM dedup_ledger WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3
            AND state = 'not_dispatched'",
        rusqlite::params![
            peer_fp,
            effect.incarnation,
            sql_seq(effect.seq, "effect seq")?
        ],
        |row| row.get(0),
    )?;
    if valid {
        Ok(())
    } else {
        Err(counter_error("malformed not_dispatched serving-ledger row"))
    }
}

fn query_ledger_meta(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
) -> rusqlite::Result<Option<LedgerMeta>> {
    conn.query_row(
        "SELECT high_water_seq, expired_floor_seq, confirmed_watermark_seq, reachable_time_ms
         FROM ledger_meta
         WHERE peer_fp = ?1 AND incarnation = ?2",
        rusqlite::params![peer_fp, incarnation],
        row_to_ledger_meta,
    )
    .map(Some)
    .or_else(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => Ok(None),
        other => Err(other),
    })
}

/// A column a `recorded` ledger row must carry. NULL there is a corrupt row,
/// reported as the column's type error so both ledger lookups fail alike.
fn recorded_ledger_column<T>(value: Option<T>, index: usize, name: &str) -> rusqlite::Result<T> {
    value.ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(index, name.to_string(), rusqlite::types::Type::Null)
    })
}

/// Return the quota that pruned rows were charged against to the peer's usage
/// counters. Both prune paths settle their deleted rows through here.
fn release_pruned_usage(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    usage: Option<LedgerUsageRow>,
    pruned: &PrunedLedgerRows,
) -> rusqlite::Result<()> {
    if pruned.charged_row_count == 0 {
        return Ok(());
    }
    let usage =
        usage.ok_or_else(|| counter_error("pruned charged rows lack ledger_peer_usage row"))?;
    update_usage_row(
        conn,
        peer_fp,
        LedgerUsageRow {
            row_count: checked_counter_sub(usage.row_count, pruned.charged_row_count, "row_count")?,
            reserved_bytes: checked_counter_sub(
                usage.reserved_bytes,
                pruned.charged_reserved_bytes,
                "reserved_bytes",
            )?,
            settled_bytes: checked_counter_sub(
                usage.settled_bytes,
                pruned.charged_settled_bytes,
                "settled_bytes",
            )?,
            deferred_row_count: checked_counter_sub(
                usage.deferred_row_count,
                pruned.deferred_row_count,
                "deferred_row_count",
            )?,
            deferred_reserved_bytes: checked_counter_sub(
                usage.deferred_reserved_bytes,
                pruned.deferred_reserved_bytes,
                "deferred_reserved_bytes",
            )?,
            deferred_settled_bytes: checked_counter_sub(
                usage.deferred_settled_bytes,
                pruned.deferred_settled_bytes,
                "deferred_settled_bytes",
            )?,
            superseded_through_generation: usage.superseded_through_generation,
        },
    )
}

fn upsert_ledger_meta(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    meta: &LedgerMeta,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO ledger_meta
         (peer_fp, incarnation, high_water_seq, expired_floor_seq, confirmed_watermark_seq, reachable_time_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(peer_fp, incarnation) DO UPDATE SET
             high_water_seq = excluded.high_water_seq,
             expired_floor_seq = excluded.expired_floor_seq,
             confirmed_watermark_seq = excluded.confirmed_watermark_seq,
             reachable_time_ms = excluded.reachable_time_ms",
        rusqlite::params![
            peer_fp,
            incarnation,
            encode_seq_option(meta.high_water_seq)?,
            encode_seq_option(meta.expired_floor_seq)?,
            encode_seq_option(meta.confirmed_watermark_seq)?,
            i64::try_from(meta.reachable_time_ms).map_err(|_| counter_error("reachable_time_ms exceeds SQLite INTEGER"))?,
        ],
    )?;
    Ok(())
}

fn encode_seq_option(value: Option<u64>) -> rusqlite::Result<i64> {
    value
        .map(|seq| i64::try_from(seq).map_err(|_| counter_error("sequence exceeds SQLite INTEGER")))
        .transpose()
        .map(|seq| seq.unwrap_or(NONE_SEQ))
}

fn decode_seq_option(value: i64) -> rusqlite::Result<Option<u64>> {
    if value == NONE_SEQ {
        Ok(None)
    } else {
        nonnegative_i64(value, "sequence").map(Some)
    }
}

fn row_to_ledger_meta(row: &rusqlite::Row<'_>) -> rusqlite::Result<LedgerMeta> {
    Ok(LedgerMeta {
        high_water_seq: decode_seq_option(row.get(0)?)?,
        expired_floor_seq: decode_seq_option(row.get(1)?)?,
        confirmed_watermark_seq: decode_seq_option(row.get(2)?)?,
        reachable_time_ms: nonnegative_i64(row.get(3)?, "reachable_time_ms")?,
    })
}

#[cfg(test)]
mod deferred_quota_tests {
    use super::*;
    use cortexkit_store::{StorageBackend, StorageDescriptor};

    const MIB: u64 = 1024 * 1024;
    const HOUR: u64 = 60 * 60 * 1000;

    fn descriptor(path: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn fixture() -> (FedStore, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("deferred-quota-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        (FedStore::open(&descriptor(&dir)).unwrap(), dir)
    }

    fn effect(incarnation: &str, seq: u64) -> EffectRef {
        EffectRef {
            incarnation: incarnation.into(),
            seq,
        }
    }

    fn admit(store: &FedStore, effect: &EffectRef, rows: u64, bytes: u64) -> LedgerAdmitResult {
        store
            .ledger_admit_deferred_claim("peer", effect, rows, bytes, 0, None, &mut || true, None)
            .unwrap()
    }

    fn usage(store: &FedStore, expected: (u64, u64, u64)) {
        let actual = store.ledger_deferred_usage("peer").unwrap();
        assert_eq!(
            (
                actual.row_count,
                actual.reserved_bytes,
                actual.settled_bytes
            ),
            expected
        );
    }

    fn ordinary(
        store: &FedStore,
        effect: &EffectRef,
        reservation: u64,
        rows: u64,
        bytes: u64,
    ) -> LedgerAdmitResult {
        store
            .ledger_admit_typed(
                "peer",
                effect,
                reservation,
                rows,
                bytes,
                0,
                None,
                &mut || true,
            )
            .unwrap()
    }

    #[test]
    fn deferred_quota_reserves_one_mib_and_checks_main_before_subquota_before_permit() {
        let (store, dir) = fixture();
        let first = effect("inc", 1);
        assert_eq!(
            admit(&store, &first, 16, 8 * MIB).decision,
            LedgerAdmitDecision::Admit
        );
        usage(&store, (1, MIB, 0));
        assert_eq!(store.ledger_usage("peer").unwrap().reserved_bytes, MIB);
        assert_eq!(
            admit(&store, &effect("inc", 2), 16, 8 * MIB).decision,
            LedgerAdmitDecision::Admit
        );
        let mut permits = 0;
        for (rows, bytes, expected) in [
            (
                2,
                8 * MIB,
                LedgerAdmitDecision::LedgerFull {
                    reservation_driven: false,
                },
            ),
            (
                16,
                2 * MIB,
                LedgerAdmitDecision::LedgerFull {
                    reservation_driven: true,
                },
            ),
            (16, 8 * MIB, LedgerAdmitDecision::DeferredQuotaFull),
        ] {
            let result = store
                .ledger_admit_deferred_claim(
                    "peer",
                    &effect("inc", 3),
                    rows,
                    bytes,
                    HOUR,
                    None,
                    &mut || {
                        permits += 1;
                        true
                    },
                    None,
                )
                .unwrap();
            assert_eq!(result.decision, expected);
            assert!(!result.committed);
            assert!(matches!(
                store.ledger_lookup("peer", &effect("inc", 3)).unwrap(),
                LedgerAnswer::NotFound { .. }
            ));
        }
        assert_eq!(permits, 0);
        assert_eq!(
            store
                .ledger_meta_get("peer", "inc")
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            0
        );
        assert_eq!(
            ordinary(&store, &effect("inc", 3), MIB, 16, 8 * MIB).decision,
            LedgerAdmitDecision::Admit
        );
        usage(&store, (2, 2 * MIB, 0));
        assert_eq!(store.ledger_usage("peer").unwrap().reserved_bytes, 3 * MIB);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn deferred_quota_not_dispatched_keeps_row_charge_and_replay_fence_until_pruned() {
        let (store, dir) = fixture();
        let call = effect("inc", 1);
        assert_eq!(
            admit(&store, &call, 4, 8 * MIB).decision,
            LedgerAdmitDecision::Admit
        );
        store
            .ledger_record_not_dispatched_audited("peer", &call, 0, &[])
            .unwrap();
        usage(&store, (1, 0, 0));
        assert_eq!(
            store.ledger_usage("peer").unwrap(),
            store.ledger_deferred_usage("peer").unwrap()
        );
        assert_eq!(
            admit(&store, &call, 4, 8 * MIB).decision,
            LedgerAdmitDecision::Fenced
        );
        store
            .ledger_record_not_dispatched_audited("peer", &call, 0, &[])
            .unwrap();
        assert_eq!(
            admit(&store, &effect("inc", 2), 4, 8 * MIB).decision,
            LedgerAdmitDecision::DeferredQuotaFull
        );
        assert_eq!(
            ordinary(&store, &effect("inc", 2), 1, 4, 8 * MIB).decision,
            LedgerAdmitDecision::Admit
        );
        usage(&store, (1, 0, 0));
        store
            .ledger_note_confirmed_watermark("peer", &call)
            .unwrap();
        store
            .ledger_accrue_reachable_time("peer", 24 * HOUR - 1)
            .unwrap();
        store.ledger_prune_due("peer", 0, 24 * HOUR).unwrap();
        usage(&store, (1, 0, 0));
        store.ledger_prune_due("peer", 1, 24 * HOUR).unwrap();
        usage(&store, (0, 0, 0));
        assert_eq!(
            admit(&store, &call, 4, 8 * MIB).decision,
            LedgerAdmitDecision::Expired
        );
        assert_eq!(store.ledger_usage("peer").unwrap().row_count, 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn deferred_quota_settlement_releases_to_actual_size_and_enforces_reply_cap() {
        let (store, dir) = fixture();
        let call = effect("inc", 1);
        admit(&store, &call, 4096, 256 * MIB);
        let oversized = vec![0; MIB as usize + 1];
        assert!(
            matches!(store.ledger_record("peer", &call, "response", &oversized, true, 0), Err(LedgerRecordError::ReservationExceeded { reservation: MIB, actual }) if actual == MIB + 1)
        );
        usage(&store, (1, MIB, 0));
        let exact = vec![0; MIB as usize];
        store
            .ledger_record("peer", &call, "response", &exact, true, 0)
            .unwrap();
        store
            .ledger_record("peer", &call, "response", &exact, true, 0)
            .unwrap();
        usage(&store, (1, 0, MIB));
        let smaller = effect("inc", 2);
        admit(&store, &smaller, 4096, 256 * MIB);
        store
            .ledger_record("peer", &smaller, "response", b"ok", false, 0)
            .unwrap();
        usage(&store, (2, 0, MIB + 2));
        assert_eq!(
            store.ledger_usage("peer").unwrap(),
            store.ledger_deferred_usage("peer").unwrap()
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn deferred_quota_orphan_release_is_atomic_with_admission_and_keeps_rows() {
        let (store, dir) = fixture();
        let orphan = effect("inc", 1);
        admit(&store, &orphan, 16, 8 * MIB);
        store.abandon_admitted("peer", &orphan).unwrap();
        let next = effect("inc", 2);
        assert_eq!(
            admit(&store, &next, 1, 8 * MIB).decision,
            LedgerAdmitDecision::LedgerFull {
                reservation_driven: false
            }
        );
        usage(&store, (1, MIB, 0));
        assert!(store.has_queued_orphan_releases("peer").unwrap());
        let busy = store
            .ledger_admit_deferred_claim(
                "peer",
                &next,
                16,
                8 * MIB,
                HOUR,
                None,
                &mut || false,
                None,
            )
            .unwrap();
        assert_eq!(busy.decision, LedgerAdmitDecision::Busy);
        assert!(!busy.committed);
        usage(&store, (1, MIB, 0));
        assert_eq!(
            admit(&store, &next, 16, 8 * MIB).decision,
            LedgerAdmitDecision::Admit
        );
        usage(&store, (2, MIB, 0));
        assert!(!store.has_queued_orphan_releases("peer").unwrap());
        assert!(matches!(
            store.ledger_record("peer", &orphan, "response", b"late", false, 0),
            Err(LedgerRecordError::UnreservedOrphan)
        ));
        store
            .ledger_note_confirmed_watermark("peer", &orphan)
            .unwrap();
        store
            .ledger_accrue_reachable_time("peer", 24 * HOUR)
            .unwrap();
        assert_eq!(
            store.ledger_prune("peer", "inc", 1, 24 * HOUR).unwrap(),
            Some(1)
        );
        usage(&store, (1, MIB, 0));
        assert_eq!(
            store.ledger_usage("peer").unwrap(),
            store.ledger_deferred_usage("peer").unwrap()
        );
        store
            .ledger_note_confirmed_watermark("peer", &next)
            .unwrap();
        assert_eq!(
            store.ledger_prune("peer", "inc", 2, 24 * HOUR).unwrap(),
            Some(2)
        );
        usage(&store, (0, 0, 0));
        assert_eq!(store.ledger_usage("peer").unwrap(), LedgerUsage::default());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn deferred_quota_both_pruning_paths_release_only_the_deferred_subset() {
        for watermark_prune in [false, true] {
            let (store, dir) = fixture();
            for seq in 1..=4 {
                let call = effect("inc", seq);
                if seq == 4 {
                    ordinary(&store, &call, 10, 4096, 256 * MIB);
                } else {
                    admit(&store, &call, 4096, 256 * MIB);
                }
                if seq == 2 {
                    store
                        .ledger_record_not_dispatched_audited("peer", &call, 0, &[])
                        .unwrap();
                } else {
                    store
                        .ledger_record("peer", &call, "response", b"ok", false, 0)
                        .unwrap();
                }
            }
            usage(&store, (3, 0, 4));
            if watermark_prune {
                store
                    .ledger_note_confirmed_watermark("peer", &effect("inc", 3))
                    .unwrap();
                store
                    .ledger_accrue_reachable_time("peer", 24 * HOUR)
                    .unwrap();
                assert_eq!(
                    store.ledger_prune("peer", "inc", 3, 24 * HOUR).unwrap(),
                    Some(3)
                );
            } else {
                store
                    .ledger_apply_confirmed_ranges(
                        "peer",
                        &[fed_core::frame::ConfirmedRange {
                            incarnation: "inc".into(),
                            from: 1,
                            to: 3,
                        }],
                    )
                    .unwrap();
                store
                    .ledger_prune_due("peer", 24 * HOUR, 24 * HOUR)
                    .unwrap();
            }
            usage(&store, (0, 0, 0));
            assert_eq!(
                store.ledger_usage("peer").unwrap(),
                LedgerUsage {
                    row_count: 1,
                    reserved_bytes: 0,
                    settled_bytes: 2
                }
            );
            std::fs::remove_dir_all(dir).ok();
        }
    }

    #[test]
    fn deferred_quota_superseded_incarnations_are_exempt_on_every_release_path() {
        let (store, dir) = fixture();
        store
            .ledger_note_incarnation_generation("peer", "old", 1)
            .unwrap();
        for seq in 1..=4 {
            admit(&store, &effect("old", seq), 4096, 256 * MIB);
        }
        store
            .ledger_record("peer", &effect("old", 1), "response", b"old", false, 0)
            .unwrap();
        store
            .ledger_record_not_dispatched_audited("peer", &effect("old", 2), 0, &[])
            .unwrap();
        usage(&store, (4, 2 * MIB, 3));
        store
            .ledger_note_incarnation_generation("peer", "new", 2)
            .unwrap();
        usage(&store, (0, 0, 0));
        admit(&store, &effect("new", 1), 4096, 256 * MIB);
        store
            .ledger_record("peer", &effect("old", 3), "response", b"late", false, 0)
            .unwrap();
        store.abandon_admitted("peer", &effect("old", 4)).unwrap();
        store
            .ledger_note_confirmed_watermark("peer", &effect("old", 4))
            .unwrap();
        usage(&store, (1, MIB, 0));
        // Even a new effect from a superseded incarnation is exempt from both quotas.
        assert_eq!(
            admit(&store, &effect("old", 5), 0, 0).decision,
            LedgerAdmitDecision::Admit
        );
        store
            .ledger_record_not_dispatched_audited("peer", &effect("old", 5), 0, &[])
            .unwrap();
        store
            .ledger_note_confirmed_watermark("peer", &effect("old", 5))
            .unwrap();
        store
            .ledger_prune_due("peer", 24 * HOUR, 24 * HOUR)
            .unwrap();
        usage(&store, (1, MIB, 0));
        assert_eq!(
            store.ledger_usage("peer").unwrap(),
            store.ledger_deferred_usage("peer").unwrap()
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn deferred_quota_restarts_at_two_reachable_hours_per_day_for_many_days() {
        let (mut store, dir) = fixture();
        let mut retained = Vec::new();
        let mut reachable = 0;
        for day in 0..40 {
            let call = effect("inc", day + 1);
            assert_eq!(
                admit(&store, &call, 4096, 256 * MIB).decision,
                LedgerAdmitDecision::Admit
            );
            let bytes = if day % 3 == 0 {
                store
                    .ledger_record("peer", &call, "response", b"kept", false, 0)
                    .unwrap();
                4
            } else if day % 3 == 1 {
                store
                    .ledger_record_not_dispatched_audited("peer", &call, 0, &[])
                    .unwrap();
                0
            } else {
                store.abandon_admitted("peer", &call).unwrap();
                0
            };
            retained.push((reachable, bytes));
            store
                .ledger_note_confirmed_watermark("peer", &call)
                .unwrap();
            // Session close persists only the online two hours, never the offline day.
            store.ledger_flush_reachable_time("peer", 2 * HOUR).unwrap();
            store.ledger_prune_due("peer", 0, 24 * HOUR).unwrap();
            reachable += 2 * HOUR;
            retained.retain(|(stamp, _)| reachable - stamp < 24 * HOUR);
            let expected = (
                retained.len() as u64,
                0,
                retained.iter().map(|(_, bytes)| bytes).sum(),
            );
            usage(&store, expected);
            drop(store);
            store = FedStore::open(&descriptor(&dir)).unwrap();
            usage(&store, expected);
            assert_eq!(
                store.ledger_usage("peer").unwrap(),
                store.ledger_deferred_usage("peer").unwrap()
            );
            assert_eq!(
                store
                    .ledger_meta_get("peer", "inc")
                    .unwrap()
                    .unwrap()
                    .reachable_time_ms,
                reachable
            );
            store.ledger_prune_due("peer", 0, 24 * HOUR).unwrap();
            usage(&store, expected);
        }
        assert_eq!(retained.len(), 11);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn deferred_quota_migration_65_preserves_ordinary_rows_and_never_seeds_usage() {
        let dir = std::env::temp_dir().join(format!("deferred-migration-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let old = open_sqlite(&descriptor(&dir)).unwrap();
        let boundary = MIGRATIONS
            .iter()
            .position(|migration| migration.version == 65)
            .unwrap();
        assert_eq!(MIGRATIONS[boundary - 1].version, 64);
        old.migrate("fed", &MIGRATIONS[..boundary]).unwrap();
        old.with_conn(|conn| {
            conn.execute("INSERT INTO dedup_ledger (peer_fp, incarnation, seq, state, admitted_ms, reservation_bytes) VALUES ('peer', 'inc', 1, 'admitted', 0, 7)", [])?;
            conn.execute("INSERT INTO ledger_peer_usage (peer_fp, row_count, reserved_bytes, settled_bytes) VALUES ('peer', 1, 7, 0)", [])?;
            Ok(())
        }).unwrap();
        drop(old);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        usage(&store, (0, 0, 0));
        assert_eq!(
            store.ledger_usage("peer").unwrap(),
            LedgerUsage {
                row_count: 1,
                reserved_bytes: 7,
                settled_bytes: 0
            }
        );
        store
            .store
            .with_conn(|conn| {
                assert!(
                    !conn.query_row("SELECT deferred FROM dedup_ledger", [], |row| row
                        .get::<_, bool>(0))?
                );
                assert_eq!(
                    conn.query_row("SELECT COUNT(*) FROM ledger_peer_usage", [], |row| row
                        .get::<_, u64>(0))?,
                    1
                );
                Ok(())
            })
            .unwrap();
        let (fresh, fresh_dir) = fixture();
        fresh
            .store
            .with_conn(|conn| {
                for table in ["dedup_ledger", "ledger_peer_usage"] {
                    assert_eq!(
                        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row
                            .get::<_, u64>(0))?,
                        0
                    );
                }
                Ok(())
            })
            .unwrap();
        std::fs::remove_dir_all(dir).ok();
        std::fs::remove_dir_all(fresh_dir).ok();
    }

    #[test]
    fn deferred_quota_default_limits_and_peer_and_incarnation_boundaries() {
        let (store, dir) = fixture();
        for seq in 1..=64 {
            assert_eq!(
                admit(&store, &effect("inc", seq), 4096, 256 * MIB).decision,
                LedgerAdmitDecision::Admit
            );
        }
        usage(&store, (64, 64 * MIB, 0));
        assert_eq!(
            admit(&store, &effect("another", 1), 4096, 256 * MIB).decision,
            LedgerAdmitDecision::DeferredQuotaFull
        );
        assert_eq!(
            store
                .ledger_admit_deferred_claim(
                    "another-peer",
                    &effect("inc", 1),
                    4096,
                    256 * MIB,
                    0,
                    None,
                    &mut || true,
                    None
                )
                .unwrap()
                .decision,
            LedgerAdmitDecision::Admit
        );
        for seq in 1..=64 {
            store
                .ledger_record_not_dispatched_audited("peer", &effect("inc", seq), 0, &[])
                .unwrap();
        }
        for seq in 65..=1024 {
            let call = effect("inc", seq);
            assert_eq!(
                admit(&store, &call, 4096, 256 * MIB).decision,
                LedgerAdmitDecision::Admit
            );
            store
                .ledger_record_not_dispatched_audited("peer", &call, 0, &[])
                .unwrap();
        }
        usage(&store, (1024, 0, 0));
        assert_eq!(
            admit(&store, &effect("inc", 1025), 4096, 256 * MIB).decision,
            LedgerAdmitDecision::DeferredQuotaFull
        );
        assert_eq!(
            ordinary(&store, &effect("inc", 1025), MIB, 4096, 256 * MIB).decision,
            LedgerAdmitDecision::Admit
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(feature = "fault-hooks")]
    #[test]
    fn deferred_quota_faults_rollback_both_counters_with_rows_across_reopen() {
        let (mut store, dir) = fixture();
        let call = effect("inc", 1);
        for fault in [
            FaultPoint::AfterLedgerAdmitRowBeforeCounter,
            FaultPoint::BeforeLedgerCommit,
        ] {
            store.fault_hooks().arm(fault);
            assert!(store
                .ledger_admit_deferred_claim(
                    "peer",
                    &call,
                    16,
                    8 * MIB,
                    0,
                    None,
                    &mut || true,
                    None
                )
                .is_err());
            drop(store);
            store = FedStore::open(&descriptor(&dir)).unwrap();
            usage(&store, (0, 0, 0));
            assert_eq!(store.ledger_usage("peer").unwrap(), LedgerUsage::default());
        }
        admit(&store, &call, 16, 8 * MIB);
        for not_dispatched in [false, true] {
            store
                .fault_hooks()
                .arm(FaultPoint::AfterLedgerRecordRowBeforeCounter);
            let result = if not_dispatched {
                store.ledger_record_not_dispatched_audited("peer", &call, 0, &[])
            } else {
                store.ledger_record("peer", &call, "response", b"ok", false, 0)
            };
            assert!(result.is_err());
            drop(store);
            store = FedStore::open(&descriptor(&dir)).unwrap();
            usage(&store, (1, MIB, 0));
            assert_eq!(
                store.ledger_usage("peer").unwrap(),
                store.ledger_deferred_usage("peer").unwrap()
            );
        }
        store.abandon_admitted("peer", &call).unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AfterLedgerAbandonRowsBeforeCounter);
        assert!(store.ledger_accrue_reachable_time("peer", HOUR).is_err());
        usage(&store, (1, MIB, 0));
        assert!(store.has_queued_orphan_releases("peer").unwrap());
        store.ledger_accrue_reachable_time("peer", HOUR).unwrap();
        usage(&store, (1, 0, 0));
        let recorded = effect("inc", 2);
        admit(&store, &recorded, 16, 8 * MIB);
        store
            .ledger_record("peer", &recorded, "response", b"ok", false, 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark("peer", &recorded)
            .unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AfterLedgerPruneRowsBeforeCounter);
        assert!(store
            .ledger_prune_due("peer", 24 * HOUR, 24 * HOUR)
            .is_err());
        drop(store);
        store = FedStore::open(&descriptor(&dir)).unwrap();
        usage(&store, (2, 0, 2));
        assert_eq!(
            store.ledger_usage("peer").unwrap(),
            store.ledger_deferred_usage("peer").unwrap()
        );
        store
            .ledger_prune_due("peer", 24 * HOUR, 24 * HOUR)
            .unwrap();
        usage(&store, (0, 0, 0));
        std::fs::remove_dir_all(dir).ok();
    }
}
