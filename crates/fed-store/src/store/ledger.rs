use super::*;

const SERVING_LEDGER_PRUNE_BATCH_ROWS: u64 = 512;

/// Most rows one admission deletes when the ledger of a device is full. Large
/// enough that a device which is always at its limit pays for it only once in
/// so many changes.
pub(super) const SERVING_LEDGER_MAKE_ROOM_ROWS: u64 = 256;

/// Longest time a confirmation waits in memory for another write of its
/// peer's ledger to carry it.
const CONFIRMATION_WRITE_DELAY: std::time::Duration = std::time::Duration::from_secs(30);

/// What the next write of one peer's ledger carries along, so that it needs no
/// commit of its own.
struct LedgerRiders {
    /// Rows whose reservation is released, see [`FedStore::abandon_admitted`].
    releases: Vec<LedgerKey>,
    /// See [`FedStore::ledger_defer_confirmed_watermark`].
    confirmations: Vec<EffectRef>,
}

impl LedgerRiders {
    fn is_empty(&self) -> bool {
        self.releases.is_empty() && self.confirmations.is_empty()
    }
}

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
    /// Read one origin incarnation's serving-side ledger metadata, with a
    /// confirmation that still waits to be written.
    ///
    /// Runs on the read pool: a session asks for this between two frames, and
    /// must not wait there for the disk flush of somebody else's write.
    pub fn ledger_meta_get(
        &self,
        peer_fp: &str,
        incarnation: &str,
    ) -> Result<Option<LedgerMeta>, StoreError> {
        // Read before the row: a confirmation that is written in between is in
        // the row by then.
        let waiting = crate::lock_poison::lock(&self.pending_confirmations)
            .get(peer_fp)
            .and_then(|pending| pending.seqs.get(incarnation).copied());
        let meta = self
            .store
            .with_read(|conn| query_ledger_meta(conn, peer_fp, incarnation))?;
        Ok(meta.map(|mut meta| {
            // `None` is smaller than every position.
            meta.confirmed_watermark_seq = meta.confirmed_watermark_seq.max(waiting);
            meta
        }))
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
    pub fn has_queued_orphan_releases(&self, peer_fp: &str) -> Result<bool, StoreError> {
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

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn queued_orphan_releases(&self, peer_fp: &str) -> usize {
        crate::lock_poison::lock(&self.orphan_releases)
            .iter()
            .filter(|key| key.peer_fp == peer_fp)
            .count()
    }

    /// Count every write transaction the writer connection commits from now
    /// on, whichever store method runs it. Each such commit is one WAL fsync.
    /// Installing a second counter replaces the first.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn count_writer_commits(&self) -> Arc<AtomicUsize> {
        let commits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&commits);
        self.store
            .with_conn_mut(|conn| {
                // SQLite invokes the hook only for transactions that wrote.
                conn.commit_hook(Some(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                    false
                }))
            })
            .expect("install the writer commit counter");
        commits
    }

    /// Classify, reserve an execution slot, and durably admit in one immediate
    /// transaction. Every non-Admit decision rolls back, including any orphan
    /// releases tentatively drained at the start of the transaction.
    ///
    /// Test convenience for a made-up fingerprint: the peer's key comes from
    /// [`Self::ledger_test_peer_key`], which gives it a roster row.
    #[cfg(any(test, feature = "fault-hooks"))]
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
        let peer_key = self.ledger_test_peer_key(peer_fp)?;
        self.ledger_admit_claim(
            peer_key,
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

    /// Test support: a stable stand-in key for a made-up serving-ledger
    /// fingerprint, paired through [`Self::pair_device_for_test`] so that
    /// ledger admission and settlement treat it as a paired device.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn ledger_test_peer_key(&self, peer_fp: &str) -> Result<PublicKey, StoreError> {
        let key = PublicKey::from_hex(&blake3::hash(peer_fp.as_bytes()).to_hex())
            .map_err(|error| StoreError::Backend(format!("test peer key: {error}")))?;
        self.pair_device_for_test(key)?;
        Ok(key)
    }

    /// Test support: give `key` a paired-device row, the smallest fact that
    /// makes the store treat it as paired. A roster row would also do, but
    /// many tests create and inspect roster rows themselves. The insert is
    /// raw on purpose: it fires no change signal and is not counted as a
    /// commit of the code under test.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn pair_device_for_test(&self, key: PublicKey) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO paired_devices
                     (public_key_hex, name, address, bind_session, permission_group)
                 VALUES (?1, 'test peer', NULL, 'fed-peer-test', NULL)",
                [key.to_hex()],
            )
            .map(|_| ())
        })
    }

    /// Classify, reserve an execution slot, and durably admit in one immediate
    /// transaction, for the device `peer_key` whose rows are filed under
    /// `peer_fp`. Every non-Admit decision rolls back, including any orphan
    /// releases tentatively drained at the start of the transaction. A device
    /// the store shows as removed is refused before anything else
    /// (`serving_peer_removed_conn`).
    ///
    /// A device at one of its limits makes room with its oldest confirmed rows
    /// ([`make_ledger_room`]), and is refused only if none are left.
    #[allow(clippy::too_many_arguments)]
    pub fn ledger_admit_claim(
        &self,
        peer_key: PublicKey,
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
        let admitted_ms = now_unix_ms();
        let riders = self.ledger_riders(peer_fp)?;
        let result = self.store.with_conn(|conn| {
            let transaction = rusqlite::Transaction::new_unchecked(
                conn,
                rusqlite::TransactionBehavior::Immediate,
            )?;
            if serving_peer_removed_conn(&transaction, peer_key)? {
                return Ok(LedgerAdmitResult {
                    decision: LedgerAdmitDecision::PeerRemoved,
                    committed: false,
                });
            }
            write_ledger_riders(self, &transaction, peer_fp, &riders)?;

            if !ledger_claim_matches(&transaction, peer_fp, effect, claim)? {
                return Ok(LedgerAdmitResult {
                    decision: LedgerAdmitDecision::ClaimMismatch,
                    committed: false,
                });
            }

            let exact: Option<LedgerRowState> = transaction
                .query_row(
                    "SELECT state, outcome_kind, outcome_body, reservation_bytes, outcome_binary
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
                        ))
                    },
                )
                .optional()?;
            let exact_present = exact.is_some();
            if let Some((state, kind, body, reservation, binary)) = exact {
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
            let mut current = usage.unwrap_or_default();
            if incarnation_is_quota_exempt(
                &transaction,
                peer_fp,
                &effect.incarnation,
                current.superseded_through_generation,
            )? {
                // A new call proves that this store is still in use. Charge its
                // existing rows before checking whether the new one fits.
                Self::note_incarnation_generation_conn(
                    &transaction,
                    peer_fp,
                    &effect.incarnation,
                    current.superseded_through_generation,
                )?;
                current = query_usage_row(&transaction, peer_fp)?
                    .ok_or_else(|| counter_error("missing usage after reactivating an incarnation"))?;
            }
            let limits = LedgerLimits {
                rows: max_rows_per_peer,
                bytes: max_bytes_per_peer,
            };
            if limits.refusal(current, reservation_bytes)?.is_some() {
                // This call's own watermark can confirm the rows that make
                // room for it.
                if let Some(watermark) = confirmed_watermark {
                    note_confirmed_watermark(&transaction, peer_fp, watermark)?;
                }
                let deleted = make_ledger_room(&transaction, peer_fp, current)?;
                current = query_usage_row(&transaction, peer_fp)?.unwrap_or_default();
                // A full batch says that there may be more to delete. Then
                // the change goes ahead although the ledger is still over a
                // limit, and the next changes delete the rest: the ledger
                // shrinks by far more rows than it gains.
                if deleted < SERVING_LEDGER_MAKE_ROOM_ROWS {
                    if let Some(decision) = limits.refusal(current, reservation_bytes)? {
                        return Ok(LedgerAdmitResult {
                            decision,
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

            accrue_ledger_reachable_time(&transaction, peer_fp, reachable_delta_ms, Some(&effect.incarnation))?;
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
                    recorded_ms, admitted_reachable_ms, recorded_reachable_ms, reservation_bytes, remote_claim)
                   VALUES (?1, ?2, ?3, 'admitted', NULL, NULL, ?4, NULL, ?5, NULL, ?6, ?7)",
                rusqlite::params![
                    peer_fp,
                    effect.incarnation,
                    sql_seq(effect.seq, "effect seq")?,
                    sql_seq(admitted_ms, "admitted_ms")?,
                    i64::try_from(meta.reachable_time_ms)
                        .map_err(|_| counter_error("reachable_time_ms exceeds SQLite INTEGER"))?,
                    reservation_i64,
                    canonical_claim,
                ],
            )?;
            #[cfg(feature = "fault-hooks")]
            if self
                .fault_hooks
                .fail(FaultPoint::AfterLedgerAdmitRowBeforeCounter)
            {
                return Err(fault_error(FaultPoint::AfterLedgerAdmitRowBeforeCounter));
            }

            let next_usage = LedgerUsageRow {
                row_count: checked_counter_add(current.row_count, 1, "row_count")?,
                reserved_bytes: checked_counter_add(
                    current.reserved_bytes,
                    reservation_bytes,
                    "reserved_bytes",
                )?,
                settled_bytes: checked_nonnegative(current.settled_bytes, "settled_bytes")?,
                superseded_through_generation: current.superseded_through_generation,
            };
            if usage_exists {
                update_usage_row(&transaction, peer_fp, next_usage)?;
            } else {
                transaction.execute(
                    "INSERT INTO ledger_peer_usage
                     (peer_fp, row_count, reserved_bytes, settled_bytes,
                       superseded_through_generation)
                      VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        peer_fp,
                        next_usage.row_count,
                        next_usage.reserved_bytes,
                        next_usage.settled_bytes,
                        next_usage.superseded_through_generation.to_string(),
                    ],
                )?;
            }
            upsert_ledger_meta(&transaction, peer_fp, &effect.incarnation, &meta)?;
            if let Some(watermark) =
                confirmed_watermark.filter(|watermark| watermark.incarnation != effect.incarnation)
            {
                note_confirmed_watermark(&transaction, peer_fp, watermark)?;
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
            self.acknowledge_riders(peer_fp, &riders)?;
            #[cfg(any(test, feature = "fault-hooks"))]
            self.durable_transaction_commits
                .fetch_add(1, Ordering::SeqCst);
        }
        Ok(result)
    }

    /// Durable terminal outcome before the serving side can externalize it.
    /// Test convenience for a made-up fingerprint; see
    /// [`Self::ledger_test_peer_key`].
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn ledger_record(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        kind: &str,
        body: &[u8],
        binary: bool,
        reachable_delta_ms: u64,
    ) -> Result<LedgerApplyResult, LedgerRecordError> {
        let peer_key = self
            .ledger_test_peer_key(peer_fp)
            .map_err(LedgerRecordError::Store)?;
        self.ledger_record_audited(
            peer_key,
            peer_fp,
            effect,
            kind,
            body,
            binary,
            reachable_delta_ms,
            &[],
        )
    }

    /// Record the durable terminal outcome of `peer_key`'s effect, filed
    /// under `peer_fp`, and append `audit` to the audit chain in the same
    /// write transaction, in order.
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
        peer_key: PublicKey,
        peer_fp: &str,
        effect: &EffectRef,
        kind: &str,
        body: &[u8],
        binary: bool,
        reachable_delta_ms: u64,
        audit: &[AuditEvent],
    ) -> Result<LedgerApplyResult, LedgerRecordError> {
        self.ledger_finish_audited(
            peer_key,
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
        peer_key: PublicKey,
        peer_fp: &str,
        effect: &EffectRef,
        reachable_delta_ms: u64,
        audit: &[AuditEvent],
    ) -> Result<LedgerApplyResult, LedgerRecordError> {
        self.ledger_finish_audited(
            peer_key,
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
        peer_key: PublicKey,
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
        let riders = self
            .ledger_riders(peer_fp)
            .map_err(LedgerRecordError::Store)?;
        let mut state_error = None;
        let mut repeated_proof = false;
        let result = with_write_transaction(self, |conn| {
            write_ledger_riders(self, conn, peer_fp, &riders)?;
            let row: Option<(LedgerRowState, bool)> = conn
                .query_row(
                    "SELECT state, outcome_kind, outcome_body, reservation_bytes, outcome_binary,
                            EXISTS (SELECT 1 FROM ledger_meta WHERE peer_fp = ?1
                                    AND incarnation = ?2 AND expired_floor_seq >= ?3)
                     FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![
                        peer_fp,
                        effect.incarnation,
                        sql_seq(effect.seq, "effect seq")?
                    ],
                    |row| {
                        Ok((
                            (
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                            ),
                            row.get(5)?,
                        ))
                    },
                )
                .optional()?;
            let Some((
                (state, stored_kind, stored_body, reservation_bytes, stored_binary),
                expired,
            )) = row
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
                    tracing::error!(target: "store", peer_id = %peer_fp, effect_id = %effect,
                        "module outcome conflicts with non-dispatch proof");
                    state_error = Some(LedgerRecordError::Conflict);
                    return Err(rusqlite::Error::InvalidQuery);
                }
                repeated_proof = true;
                accrue_ledger_reachable_time(conn, peer_fp, reachable_delta_ms, None)?;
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
                    accrue_ledger_reachable_time(conn, peer_fp, reachable_delta_ms, None)?;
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
                    superseded_through_generation: usage.superseded_through_generation,
                })
            };

            accrue_ledger_reachable_time(conn, peer_fp, reachable_delta_ms, None)?;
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
            // Retirement raises the floor but leaves running calls to settle.
            // The same key may already be paired again. Never turn an expired
            // admission back into a replayable result for that new pairing.
            if expired || serving_peer_removed_conn(conn, peer_key)? {
                conn.execute(
                    "DELETE FROM dedup_ledger WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![
                        peer_fp,
                        effect.incarnation,
                        sql_seq(effect.seq, "effect seq")?
                    ],
                )?;
                if let Some(settled) = next_usage {
                    update_usage_row(
                        conn,
                        peer_fp,
                        LedgerUsageRow {
                            row_count: checked_counter_sub(settled.row_count, 1, "row_count")?,
                            settled_bytes: checked_counter_sub(
                                settled.settled_bytes,
                                actual,
                                "settled_bytes",
                            )?,
                            ..settled
                        },
                    )?;
                }
            }
            #[cfg(feature = "fault-hooks")]
            if self.fault_hooks.fail(FaultPoint::BeforeLedgerCommit) {
                return Err(fault_error(FaultPoint::BeforeLedgerCommit));
            }
            Ok(LedgerApplyResult::Committed)
        });

        // A refused state (a conflict, an orphan) is not an audit failure; a
        // store error writing the outcome and its audit rows is.
        if !audit.is_empty() && state_error.is_none() && !repeated_proof {
            self.observe_audit_commit(result.is_ok());
        }
        if let Some(error) = state_error {
            return Err(error);
        }
        let result = result.map_err(LedgerRecordError::Store)?;
        // The outcome is already durable. A refused acknowledgement leaves the
        // queue entry, and the next ledger transaction releases an already
        // released row as a no-op, so a poisoned queue is logged, not raised.
        if let Err(error) = self.acknowledge_riders(peer_fp, &riders) {
            tracing::error!(target: "store", peer_id = %peer_fp, %error,
                "orphan release acknowledgement refused");
        }
        if !audit.is_empty() && !repeated_proof {
            self.notify_audit_append(audit.len() as u64);
        }
        Ok(result)
    }

    /// Read replay metadata before validating a new claim or spending placement budget.
    pub fn ledger_classify_claim(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        claim: Option<&serde_json::Value>,
        ledgered: bool,
    ) -> Result<LedgerAdmitDecision, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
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
                .prepare_cached(
                    "SELECT state, outcome_kind, outcome_body, outcome_binary FROM dedup_ledger
                 WHERE peer_fp=?1 AND incarnation=?2 AND seq=?3",
                )?
                .query_row(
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
    /// the mapping write run during session admission. New calls under an older
    /// incarnation reuse the generation already recorded for the peer.
    pub fn ledger_note_attested_incarnation(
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

    /// Note that the device uses `incarnation` at `generation`, which counts how
    /// often its key was enrolled in the account.
    ///
    /// An incarnation last used before the newest enrollment belongs to a store
    /// that is gone, for example of a deleted app. Nobody will confirm its rows
    /// any more, so they stop counting towards the device's limits. An app that
    /// keeps its store when the person signs in again also keeps its
    /// incarnation, so the generation of an incarnation follows its latest use,
    /// and its rows count again if they had stopped.
    ///
    /// The counters in `ledger_peer_usage` let admission check the limits
    /// without reading the rows. They are recounted only when an incarnation
    /// starts or stops counting.
    pub(crate) fn ledger_note_incarnation_generation(
        &self,
        peer_fp: &str,
        incarnation: &str,
        generation: u64,
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |conn| {
            Self::note_incarnation_generation_conn(conn, peer_fp, incarnation, generation)
        })
    }

    fn note_incarnation_generation_conn(
        conn: &rusqlite::Connection,
        peer_fp: &str,
        incarnation: &str,
        generation: u64,
    ) -> rusqlite::Result<()> {
        let prior_usage = query_usage_row(conn, peer_fp)?;
        let mut usage = prior_usage.unwrap_or_default();
        let prior_generation = usage.superseded_through_generation;
        let mappings = ledger_incarnation_generations(conn, peer_fp)?;
        let mapped = mappings
            .iter()
            .find(|(known, _)| known == incarnation)
            .map(|(_, generation)| *generation);
        let used_at = mapped.map_or(generation, |mapped| mapped.max(generation));
        if mapped != Some(used_at) {
            conn.execute(
                "INSERT INTO ledger_incarnation_generation
                     (peer_fp, incarnation, attested_generation)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(peer_fp, incarnation) DO UPDATE SET
                         attested_generation = excluded.attested_generation",
                rusqlite::params![peer_fp, incarnation, used_at.to_string()],
            )?;
        }
        usage.superseded_through_generation = prior_generation.max(generation);
        // An app can use a new incarnation at every start. Without rows, an
        // earlier one has nothing to count, and if it is ever used again,
        // its session notes it again.
        conn.execute(
            "DELETE FROM ledger_incarnation_generation AS known
                  WHERE peer_fp = ?1 AND incarnation != ?2 AND NOT EXISTS (
                      SELECT 1 FROM dedup_ledger AS d
                       WHERE d.peer_fp = known.peer_fp AND d.incarnation = known.incarnation)",
            rusqlite::params![peer_fp, incarnation],
        )?;

        // An incarnation without a generation counts, as in
        // `incarnation_is_quota_exempt`.
        let counted = |known: Option<u64>| known.is_none_or(|known| known >= prior_generation);
        let newest_generation = usage.superseded_through_generation;
        let counts = |known: u64| known >= newest_generation;
        let mut changed: Vec<(&str, bool)> = mappings
            .iter()
            .filter(|(known, _)| known != incarnation)
            .filter(|(_, known)| counted(Some(*known)) && !counts(*known))
            .map(|(known, _)| (known.as_str(), false))
            .collect();
        if counted(mapped) != counts(used_at) {
            changed.push((incarnation, counts(used_at)));
        }
        for (incarnation, now_counts) in changed {
            let rows = ledger_usage_for_incarnation(conn, peer_fp, incarnation)?;
            for (total, part, name) in [
                (&mut usage.row_count, rows.row_count, "row_count"),
                (
                    &mut usage.reserved_bytes,
                    rows.reserved_bytes,
                    "reserved_bytes",
                ),
                (
                    &mut usage.settled_bytes,
                    rows.settled_bytes,
                    "settled_bytes",
                ),
            ] {
                let part = checked_nonnegative(part, name)? as u64;
                *total = if now_counts {
                    checked_counter_add(*total, part, name)?
                } else {
                    checked_counter_sub(*total, part, name)?
                };
            }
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

    /// Apply all confirmations from one frame atomically. A frame exceeding the
    /// per-incarnation range limit is ignored without affecting its other fields.
    ///
    /// An origin may repeat the same confirmations on every call. A frame that
    /// would leave the stored ranges as they are is answered from a read, with
    /// no write transaction and so no commit, unless queued reservation
    /// releases are waiting for the peer (admitted rows whose dispatcher was
    /// lost): those ride on the next ledger write.
    pub fn ledger_apply_confirmed_ranges(
        &self,
        peer_fp: &str,
        ranges: &[fed_core::frame::ConfirmedRange],
    ) -> Result<(), StoreError> {
        if self.pending_release_keys(peer_fp)?.is_empty() {
            let writes_nothing = self.store.with_read(|conn| {
                Ok(confirmed_range_updates_write_nothing(
                    &confirmed_range_updates(conn, peer_fp, ranges)?,
                ))
            })?;
            if writes_nothing {
                return Ok(());
            }
        }
        self.with_ledger_transaction(peer_fp, |conn| {
            let updates = confirmed_range_updates(conn, peer_fp, ranges)?;
            if updates.values().any(|update| update.merged.len() > 64) {
                return Ok(());
            }
            let mut delete = conn.prepare(
                "DELETE FROM ledger_confirmed_ranges WHERE peer_fp = ?1 AND incarnation = ?2",
            )?;
            let mut insert = conn.prepare(
                "INSERT INTO ledger_confirmed_ranges (peer_fp, incarnation, from_seq, to_seq)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (incarnation, update) in updates {
                if update.stored == update.merged {
                    continue;
                }
                delete.execute(rusqlite::params![peer_fp, incarnation])?;
                for (from, to) in update.merged {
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
    ///
    /// A watermark only bounds the pruning of rows this server holds, so one
    /// that names an incarnation with no ledger state is ignored, the same way
    /// a confirmed range for such an incarnation is. Recording it would let a
    /// peer add a never-deleted metadata row for every fresh incarnation it
    /// names. Ignoring it loses nothing: the only readers of a confirmed
    /// watermark are retention and its read cache, an admission records the
    /// watermark its own call carries in the admitting transaction, and every
    /// later call and keepalive carries the current watermark again.
    pub fn ledger_note_confirmed_watermark(
        &self,
        peer_fp: &str,
        watermark: &EffectRef,
    ) -> Result<Option<u64>, StoreError> {
        // Answered from a read when there is nothing to write. Queued releases
        // of rows whose admission was abandoned (`pending_release_keys`) still
        // need a ledger write, so they take the transaction.
        if self.pending_release_keys(peer_fp)?.is_empty()
            && self
                .ledger_meta_get(peer_fp, &watermark.incarnation)?
                .is_none()
        {
            return Ok(None);
        }
        self.with_ledger_transaction(peer_fp, |conn| {
            Ok(note_confirmed_watermark(conn, peer_fp, watermark)?
                .and_then(|meta| meta.confirmed_watermark_seq))
        })
    }

    /// Take in a confirmed settlement watermark without a commit of its own.
    /// Returns what is confirmed now, like
    /// [`Self::ledger_note_confirmed_watermark`].
    ///
    /// A watermark only allows deleting rows, and the peer repeats it with its
    /// next change. So it waits in memory for the next write of this peer's
    /// ledger. If there is none, the retention pass that
    /// [`Self::ledger_retention_delay_ms`] asks for writes it, after
    /// [`CONFIRMATION_WRITE_DELAY`] at the latest, and the end of the session
    /// writes it too. A pass writes it in the transaction that deletes, before
    /// it looks for rows. A crash that loses it only makes rows stay longer.
    pub fn ledger_defer_confirmed_watermark(
        &self,
        peer_fp: &str,
        watermark: &EffectRef,
    ) -> Result<Option<u64>, StoreError> {
        // A position that SQLite can't hold must fail here, not in the write of
        // another change that would carry it.
        decimal_sql_value(watermark.seq, "confirmed watermark")?;
        let Some(meta) = self.ledger_meta_get(peer_fp, &watermark.incarnation)? else {
            return Ok(None);
        };
        if meta.confirmed_watermark_seq >= Some(watermark.seq) {
            return Ok(meta.confirmed_watermark_seq);
        }
        let mut pending = crate::lock_poison::lock(&self.pending_confirmations);
        let seq = pending
            .entry(peer_fp.to_string())
            .or_insert_with(PendingConfirmations::new)
            .seqs
            .entry(watermark.incarnation.clone())
            .or_insert(watermark.seq);
        *seq = (*seq).max(watermark.seq);
        Ok(Some(*seq))
    }

    /// Add reachable-session time to every incarnation still retaining rows for a peer.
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
            let updated = accrue_ledger_reachable_time(conn, peer_fp, reachable_ms, None)?;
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

    /// Accrue pending reachable time and prune one bounded batch. Later ticks
    /// continue draining due rows without holding SQLite's write lock across batches.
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

    /// Delay in connected time, not wall time. This only plans a wake: the
    /// pruning transaction still rechecks the confirmation and age bounds. A
    /// confirmation that waits to be written makes the pass due as well.
    ///
    /// It runs after every change, and `ledger_meta` keeps an entry for every
    /// past start of an app, so it reads only those that still have rows.
    pub fn ledger_retention_delay_ms(
        &self,
        peer_fp: &str,
        pending_ms: u64,
        grace_ms: u64,
    ) -> Result<Option<u64>, StoreError> {
        if self.has_queued_orphan_releases(peer_fp)? {
            return Ok(Some(0));
        }
        let write_due = crate::lock_poison::lock(&self.pending_confirmations)
            .get(peer_fp)
            .map(|pending| {
                let left = CONFIRMATION_WRITE_DELAY.saturating_sub(pending.since.elapsed());
                u64::try_from(left.as_millis()).unwrap_or(u64::MAX)
            });
        let prune_due = self.store.with_conn(|conn| {
            let mut query = conn.prepare_cached(counted_sql(
                "WITH RECURSIVE retained(incarnation) AS (
                     SELECT MIN(incarnation) FROM dedup_ledger WHERE peer_fp = ?1
                     UNION ALL
                     SELECT (SELECT MIN(incarnation) FROM dedup_ledger
                             WHERE peer_fp = ?1 AND incarnation > retained.incarnation)
                     FROM retained WHERE incarnation IS NOT NULL
                 )
                 SELECT m.reachable_time_ms,
                        MIN(COALESCE(d.recorded_reachable_ms, d.admitted_reachable_ms))
                 FROM retained
                 CROSS JOIN ledger_meta m
                   ON m.peer_fp = ?1 AND m.incarnation = retained.incarnation
                 CROSS JOIN dedup_ledger d
                   ON d.peer_fp = m.peer_fp AND d.incarnation = m.incarnation
                 WHERE (
                     (m.confirmed_watermark_seq >= d.seq AND d.state IN ('recorded','admitted','not_dispatched'))
                     OR (d.seq > m.confirmed_watermark_seq AND d.state IN ('recorded','not_dispatched')
                         AND EXISTS (SELECT 1 FROM ledger_confirmed_ranges r
                            WHERE r.peer_fp = m.peer_fp AND r.incarnation = m.incarnation
                              AND d.seq BETWEEN r.from_seq AND r.to_seq)))
                 GROUP BY m.incarnation",
            ))?;
            let mut delays = query.query_map([peer_fp], |row| {
                let sampled: u64 = sql_unsigned(row, 0)?;
                let stamp: u64 = sql_unsigned(row, 1)?;
                Ok(stamp.saturating_add(grace_ms).saturating_sub(sampled.saturating_add(pending_ms)))
            })?;
            delays.try_fold(None, |next: Option<u64>, delay| {
                let delay = delay?;
                Ok(Some(next.map_or(delay, |current| current.min(delay))))
            })
        })?;
        Ok(prune_due.into_iter().chain(write_due).min())
    }

    fn ledger_retention_maintenance(
        &self,
        peer_fp: &str,
        pending_ms: u64,
        maintenance: RetentionMaintenance,
    ) -> Result<LedgerRetentionResult, StoreError> {
        let riders = self.ledger_riders(peer_fp)?;
        let should_write = self.store.with_conn(|conn| {
            if !riders.is_empty() {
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
            write_ledger_riders(self, &transaction, peer_fp, &riders)?;

            let has_rows = ledger_has_rows(&transaction, peer_fp)?;
            let accrued_incarnations =
                accrue_ledger_reachable_time(&transaction, peer_fp, pending_ms, None)?;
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
            let has_work = if !riders.is_empty() {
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
                    let rows_before = totals.row_count;
                    let remaining = SERVING_LEDGER_PRUNE_BATCH_ROWS - totals.row_count;
                    if remaining == 0 {
                        break;
                    }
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
                            remaining,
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
                    let remaining = SERVING_LEDGER_PRUNE_BATCH_ROWS - totals.row_count;
                    if remaining > 0 {
                        let range_pruned = delete_eligible_confirmed_rows(
                            &transaction,
                            peer_fp,
                            &candidate.incarnation,
                            candidate.meta.confirmed_watermark_seq,
                            candidate.cutoff_reachable_ms,
                            !quota_exempt,
                            remaining,
                        )?;
                        totals.merge(range_pruned)?;
                    }
                    if totals.row_count > rows_before {
                        clear_empty_incarnation_clock(
                            &transaction,
                            peer_fp,
                            &candidate.incarnation,
                        )?;
                    }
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
            #[cfg(any(test, feature = "fault-hooks"))]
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
            if let Err(error) = self.acknowledge_riders(peer_fp, &riders) {
                tracing::error!(target: "store", peer_id = %peer_fp, %error,
                    "orphan release acknowledgement refused");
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
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn ledger_prune(
        &self,
        peer_fp: &str,
        incarnation: &str,
        up_to_seq: u64,
        retention_grace_ms: u64,
    ) -> Result<Option<u64>, StoreError> {
        let riders = self.ledger_riders(peer_fp)?;
        let result = with_write_transaction(self, |conn| {
            write_ledger_riders(self, conn, peer_fp, &riders)?;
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
                i64::MAX as u64,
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
            if let Err(error) = self.acknowledge_riders(peer_fp, &riders) {
                tracing::error!(target: "store", peer_id = %peer_fp, %error,
                    "orphan release acknowledgement refused");
            }
        }
        result
    }

    fn with_ledger_transaction<T>(
        &self,
        peer_fp: &str,
        apply: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let riders = self.ledger_riders(peer_fp)?;
        let result = with_write_transaction(self, |transaction| {
            write_ledger_riders(self, transaction, peer_fp, &riders)?;
            apply(transaction)
        });
        if result.is_ok() {
            self.acknowledge_riders(peer_fp, &riders)?;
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

    fn ledger_riders(&self, peer_fp: &str) -> Result<LedgerRiders, StoreError> {
        let releases = self.pending_release_keys(peer_fp)?;
        let confirmations = crate::lock_poison::lock(&self.pending_confirmations)
            .get(peer_fp)
            .into_iter()
            .flat_map(|pending| &pending.seqs)
            .map(|(incarnation, seq)| EffectRef {
                incarnation: incarnation.clone(),
                seq: *seq,
            })
            .collect();
        Ok(LedgerRiders {
            releases,
            confirmations,
        })
    }

    /// Forget what a committed write carried along.
    fn acknowledge_riders(&self, peer_fp: &str, riders: &LedgerRiders) -> Result<(), StoreError> {
        if !riders.confirmations.is_empty() {
            let mut pending = crate::lock_poison::lock(&self.pending_confirmations);
            if let Some(waiting) = pending.get_mut(peer_fp) {
                for written in &riders.confirmations {
                    // A higher one that arrived during the write still waits.
                    if waiting.seqs.get(&written.incarnation) == Some(&written.seq) {
                        waiting.seqs.remove(&written.incarnation);
                    }
                }
                if waiting.seqs.is_empty() {
                    pending.remove(peer_fp);
                } else {
                    waiting.since = std::time::Instant::now();
                }
            }
        }
        self.acknowledge_releases(&riders.releases)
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

/// One incarnation's confirmed ranges as stored, and as they would be after a
/// frame's confirmations are merged in.
struct ConfirmedRangeUpdate {
    stored: Vec<(u64, u64)>,
    merged: Vec<(u64, u64)>,
}

/// The stored and merged ranges for every incarnation a frame's
/// confirmations touch, following the fed-wire §8.8 rules: a range is ignored
/// without a high-water mark, clipped to that mark and above the expired
/// floor, and split around admitted rows that have no outcome.
fn confirmed_range_updates(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    ranges: &[fed_core::frame::ConfirmedRange],
) -> rusqlite::Result<std::collections::BTreeMap<String, ConfirmedRangeUpdate>> {
    let mut updates: std::collections::BTreeMap<String, ConfirmedRangeUpdate> =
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
        let update = match updates.entry(range.incarnation.clone()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let stored = query_confirmed_ranges(conn, peer_fp, &range.incarnation)?;
                entry.insert(ConfirmedRangeUpdate {
                    merged: stored.clone(),
                    stored,
                })
            }
        };
        let current = &mut update.merged;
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
    Ok(updates)
}

/// True when applying these updates would change nothing: every merged set
/// equals what is stored, or one exceeds the per-key limit, which makes the
/// whole frame's confirmations an ignore.
fn confirmed_range_updates_write_nothing(
    updates: &std::collections::BTreeMap<String, ConfirmedRangeUpdate>,
) -> bool {
    updates.values().any(|update| update.merged.len() > 64)
        || updates
            .values()
            .all(|update| update.stored == update.merged)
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
    conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM ledger_confirmed_ranges
         WHERE peer_fp = ?1 AND incarnation = ?2 AND from_seq <= ?3 AND to_seq >= ?3)",
    )?
    .query_row(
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
              AND m.incarnation IN (
                  WITH RECURSIVE retained(incarnation) AS (
                      SELECT MIN(incarnation) FROM dedup_ledger WHERE peer_fp = ?1
                      UNION ALL
                      SELECT (SELECT MIN(incarnation) FROM dedup_ledger
                              WHERE peer_fp = ?1 AND incarnation > retained.incarnation)
                      FROM retained WHERE incarnation IS NOT NULL
                  )
                  SELECT incarnation FROM retained)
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
            "WITH RECURSIVE retained(incarnation) AS (
                 SELECT MIN(incarnation) FROM dedup_ledger WHERE peer_fp = ?1
                 UNION ALL
                 SELECT (SELECT MIN(incarnation) FROM dedup_ledger
                         WHERE peer_fp = ?1 AND incarnation > retained.incarnation)
                 FROM retained WHERE incarnation IS NOT NULL
             )
             SELECT m.incarnation, m.high_water_seq, m.expired_floor_seq,
                    m.confirmed_watermark_seq, m.reachable_time_ms
             FROM retained
             CROSS JOIN ledger_meta AS m
               ON m.peer_fp = ?1 AND m.incarnation = retained.incarnation
             WHERE m.confirmed_watermark_seq != ?2
                OR EXISTS (SELECT 1 FROM ledger_confirmed_ranges AS r
                           WHERE r.peer_fp = m.peer_fp AND r.incarnation = m.incarnation)
             ORDER BY m.incarnation ASC",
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
    batch_rows: u64,
) -> rusqlite::Result<PrunedLedgerRows> {
    let mut statement = conn.prepare_cached(
        "WITH eligible AS MATERIALIZED (
           SELECT seq FROM dedup_ledger
            WHERE peer_fp = ?1 AND incarnation = ?2 AND seq <= ?3
              AND state IN ('recorded', 'admitted', 'not_dispatched')
              AND COALESCE(recorded_reachable_ms, admitted_reachable_ms) <= ?4
            ORDER BY seq LIMIT ?5
         )
         DELETE FROM dedup_ledger
          WHERE peer_fp = ?1 AND incarnation = ?2 AND seq IN (SELECT seq FROM eligible)
          RETURNING seq, state, reservation_bytes, LENGTH(outcome_body)",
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
            sql_seq(batch_rows, "serving ledger prune batch size")?,
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        },
    )?;
    let mut pruned = PrunedLedgerRows::default();
    for row in deleted {
        let (seq, state, reservation, settled) = row?;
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
    batch_rows: u64,
) -> rusqlite::Result<PrunedLedgerRows> {
    let mut statement = conn.prepare_cached(
        "WITH eligible AS MATERIALIZED (
           SELECT seq FROM dedup_ledger
            WHERE peer_fp = ?1 AND incarnation = ?2 AND state IN ('recorded', 'not_dispatched')
              AND seq > ?3
              AND COALESCE(recorded_reachable_ms, admitted_reachable_ms) <= ?4
              AND EXISTS (SELECT 1 FROM ledger_confirmed_ranges AS r
                          WHERE r.peer_fp = dedup_ledger.peer_fp
                            AND r.incarnation = dedup_ledger.incarnation
                            AND dedup_ledger.seq BETWEEN r.from_seq AND r.to_seq)
            ORDER BY seq LIMIT ?5
         )
         DELETE FROM dedup_ledger
          WHERE peer_fp = ?1 AND incarnation = ?2 AND seq IN (SELECT seq FROM eligible)
           RETURNING LENGTH(outcome_body), reservation_bytes, state",
    )?;
    let rows = statement.query_map(
        rusqlite::params![
            peer_fp,
            incarnation,
            encode_seq_option(watermark)?,
            i64::try_from(cutoff_reachable_ms).map_err(|_| counter_error(
                "reachable-time retention cutoff does not fit sqlite INTEGER"
            ))?,
            sql_seq(batch_rows, "serving ledger prune batch size")?,
        ],
        |row| {
            Ok((
                row.get::<_, Option<i64>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
            ))
        },
    )?;
    let mut pruned = PrunedLedgerRows::default();
    for row in rows {
        let (body_len, reservation, state) = row?;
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
        }
    }
    Ok(pruned)
}

/// What one device may hold in the ledger.
#[derive(Clone, Copy)]
struct LedgerLimits {
    rows: u64,
    bytes: u64,
}

impl LedgerLimits {
    /// Why one more change with this reservation doesn't fit, if it doesn't.
    fn refusal(
        self,
        usage: LedgerUsageRow,
        reservation_bytes: u64,
    ) -> rusqlite::Result<Option<LedgerAdmitDecision>> {
        let rows = checked_nonnegative(usage.row_count, "row_count")? as u64;
        let reserved = checked_nonnegative(usage.reserved_bytes, "reserved_bytes")? as u64;
        let settled = checked_nonnegative(usage.settled_bytes, "settled_bytes")? as u64;
        let row_full = u128::from(rows) + 1 > u128::from(self.rows);
        let settled_and_new = u128::from(settled) + u128::from(reservation_bytes);
        let byte_full = settled_and_new + u128::from(reserved) > u128::from(self.bytes);
        Ok(
            (row_full || byte_full).then_some(LedgerAdmitDecision::LedgerFull {
                reservation_driven: byte_full,
                lasting: row_full || settled_and_new > u128::from(self.bytes),
            }),
        )
    }
}

/// Delete up to [`SERVING_LEDGER_MAKE_ROOM_ROWS`] of the oldest rows that this
/// device has confirmed, although their time isn't over yet, and return how
/// many went.
///
/// The device has promised never to need the outcome of a confirmed change
/// again, so the time these rows stay is only a precaution, and a device that
/// can't change anything any more is worse. A change under way and an outcome
/// that isn't confirmed always stay. The expired floor and the high-water mark
/// keep a repeated change from running a second time.
///
/// Rows of incarnations that don't count towards the limits stay: deleting them
/// makes no room.
fn make_ledger_room(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    usage: LedgerUsageRow,
) -> rusqlite::Result<u64> {
    // Numbers come from one counter per device, so the incarnation with the
    // lowest number is the oldest.
    let incarnations = conn
        .prepare_cached(
            "WITH RECURSIVE retained(incarnation) AS (
                 SELECT MIN(incarnation) FROM dedup_ledger WHERE peer_fp = ?1
                 UNION ALL
                 SELECT (SELECT MIN(incarnation) FROM dedup_ledger
                         WHERE peer_fp = ?1 AND incarnation > retained.incarnation)
                 FROM retained WHERE incarnation IS NOT NULL
             )
             SELECT incarnation FROM retained WHERE incarnation IS NOT NULL
             ORDER BY (SELECT MIN(seq) FROM dedup_ledger
                       WHERE peer_fp = ?1 AND incarnation = retained.incarnation)",
        )?
        .query_map([peer_fp], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut deleted = PrunedLedgerRows::default();
    for incarnation in incarnations {
        let remaining = SERVING_LEDGER_MAKE_ROOM_ROWS - deleted.row_count;
        if remaining == 0 {
            break;
        }
        if incarnation_is_quota_exempt(
            conn,
            peer_fp,
            &incarnation,
            usage.superseded_through_generation,
        )? {
            continue;
        }
        let Some(mut meta) = query_ledger_meta(conn, peer_fp, &incarnation)? else {
            continue;
        };
        let rows = delete_oldest_confirmed_rows(
            conn,
            peer_fp,
            &incarnation,
            meta.confirmed_watermark_seq,
            remaining,
        )?;
        if rows.row_count == 0 {
            continue;
        }
        if let Some(high) = rows.high_seq {
            let floor = meta.expired_floor_seq.map_or(high, |floor| floor.max(high));
            meta.expired_floor_seq = Some(floor);
            upsert_ledger_meta(conn, peer_fp, &incarnation, &meta)?;
            evict_confirmed_ranges(conn, peer_fp, &incarnation, floor)?;
        }
        clear_empty_incarnation_clock(conn, peer_fp, &incarnation)?;
        deleted.merge(rows)?;
    }
    release_pruned_usage(conn, peer_fp, Some(usage), &deleted)?;
    Ok(deleted.row_count)
}

/// Delete the oldest confirmed rows of one incarnation that counts towards the
/// limits. `high_seq` of the result is the highest deleted number that the
/// watermark confirms: a confirmed range doesn't raise the expired floor.
fn delete_oldest_confirmed_rows(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    watermark: Option<u64>,
    batch_rows: u64,
) -> rusqlite::Result<PrunedLedgerRows> {
    let mut statement = conn.prepare_cached(
        "WITH oldest AS MATERIALIZED (
           SELECT seq FROM dedup_ledger AS d
            WHERE peer_fp = ?1 AND incarnation = ?2 AND state IN ('recorded', 'not_dispatched')
              AND (seq <= ?3 OR EXISTS (
                  SELECT 1 FROM ledger_confirmed_ranges AS r
                   WHERE r.peer_fp = d.peer_fp AND r.incarnation = d.incarnation
                     AND d.seq BETWEEN r.from_seq AND r.to_seq))
            ORDER BY seq LIMIT ?4
         )
         DELETE FROM dedup_ledger
          WHERE peer_fp = ?1 AND incarnation = ?2 AND seq IN (SELECT seq FROM oldest)
          RETURNING seq, LENGTH(outcome_body)",
    )?;
    let deleted = statement.query_map(
        rusqlite::params![
            peer_fp,
            incarnation,
            encode_seq_option(watermark)?,
            sql_seq(batch_rows, "serving ledger room batch size")?,
        ],
        |row| {
            Ok((
                nonnegative_i64(row.get(0)?, "dedup_ledger.seq")?,
                row.get::<_, Option<i64>>(1)?,
            ))
        },
    )?;
    let mut rows = PrunedLedgerRows::default();
    for row in deleted {
        let (seq, body_len) = row?;
        let body_len = checked_nonnegative(body_len.unwrap_or(0), "outcome body length")? as u64;
        rows.row_count += 1;
        rows.charged_row_count += 1;
        rows.charged_settled_bytes = checked_u64_add(
            rows.charged_settled_bytes,
            body_len,
            "deleted settled_bytes",
        )?;
        if watermark.is_some_and(|watermark| seq <= watermark) {
            rows.high_seq = Some(rows.high_seq.map_or(seq, |high| high.max(seq)));
        }
    }
    Ok(rows)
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
            "SELECT row_count, reserved_bytes, settled_bytes, superseded_through_generation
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

/// Let go of the enrollment numbers that a former account counted for this
/// device, in the transaction that moves the device to another account. Numbers
/// of two accounts are never compared.
///
/// An incarnation that counted towards the limits goes on counting, because one
/// without a number always does. One that had stopped keeps the number 0. Every
/// account counts from 1, so it stays stopped: nobody will confirm its rows, and
/// a record full of them would lock the device out. If the device uses it again
/// all the same, it gets a number of the new account and counts again, as in
/// [`FedStore::ledger_note_incarnation_generation`].
///
/// The same rows count as before, so the counters stay right as they are, also
/// for changes that are still running.
pub(super) fn forget_enrollment_numbers_conn(
    conn: &rusqlite::Connection,
    peer_fp: &str,
) -> rusqlite::Result<()> {
    let usage = query_usage_row(conn, peer_fp)?;
    let newest = usage.map_or(0, |usage| usage.superseded_through_generation);
    let mut any_stopped = false;
    for (incarnation, generation) in ledger_incarnation_generations(conn, peer_fp)? {
        let stopped = generation < newest;
        any_stopped |= stopped;
        conn.execute(
            if stopped {
                "UPDATE ledger_incarnation_generation SET attested_generation = '0'
                  WHERE peer_fp = ?1 AND incarnation = ?2"
            } else {
                "DELETE FROM ledger_incarnation_generation
                  WHERE peer_fp = ?1 AND incarnation = ?2"
            },
            rusqlite::params![peer_fp, incarnation],
        )?;
    }
    if let Some(usage) = usage {
        let superseded_through_generation = u64::from(any_stopped);
        let usage = LedgerUsageRow {
            superseded_through_generation,
            ..usage
        };
        update_usage_row(conn, peer_fp, usage)?;
    }
    Ok(())
}

pub(super) fn ledger_usage_for_incarnation(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
) -> rusqlite::Result<LedgerUsageRow> {
    conn.query_row(
        "SELECT COUNT(*),
                COALESCE(SUM(CASE WHEN state = 'admitted' THEN reservation_bytes ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN state = 'recorded' THEN LENGTH(outcome_body) ELSE 0 END), 0)
         FROM dedup_ledger
         WHERE peer_fp = ?1 AND incarnation = ?2",
        rusqlite::params![peer_fp, incarnation],
        |row| {
            Ok(LedgerUsageRow {
                row_count: row.get(0)?,
                reserved_bytes: row.get(1)?,
                settled_bytes: row.get(2)?,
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
               superseded_through_generation = ?5
          WHERE peer_fp = ?1",
        rusqlite::params![
            peer_fp,
            usage.row_count,
            usage.reserved_bytes,
            usage.settled_bytes,
            usage.superseded_through_generation.to_string(),
        ],
    )?;
    if changed != 1 {
        return Err(counter_error("ledger_peer_usage row is missing"));
    }
    Ok(())
}

/// Retire a removed peer's serving ledger, inside the caller's transaction.
///
/// A peer whose roster row was deleted (unpair, retire) or whose key got a
/// durable tombstone never holds a session again unless it is paired again,
/// and serving-ledger retention only runs during that peer's own sessions, so
/// its rows and outcome bodies would stay forever. They go now. Its metadata
/// stays, with the expired floor raised to the high-water mark: if the same
/// key is paired again and replays an old effect id, admission answers
/// `fed_outcome_expired`, never a fresh execution and never "not sent".
///
/// Rows still `admitted` stay: their dispatches may still be running, and
/// each one's outcome and audit rows must commit when it settles. The settle
/// commit deletes the row then (`ledger_finish_audited`). Usage keeps exactly
/// what those rows still hold.
pub(super) fn retire_serving_ledger_conn(
    conn: &rusqlite::Connection,
    peer_fp: &str,
) -> rusqlite::Result<()> {
    // NONE_SEQ (-1) encodes an absent sequence, so MAX keeps whichever is set.
    conn.execute(
        "UPDATE ledger_meta SET expired_floor_seq = MAX(expired_floor_seq, high_water_seq)
         WHERE peer_fp = ?1",
        [peer_fp],
    )?;
    conn.execute(
        "DELETE FROM dedup_ledger WHERE peer_fp = ?1 AND state != 'admitted'",
        [peer_fp],
    )?;
    // Every confirmed range now lies at or below the expired floor.
    conn.execute(
        "DELETE FROM ledger_confirmed_ranges WHERE peer_fp = ?1",
        [peer_fp],
    )?;
    let Some(usage) = query_usage_row(conn, peer_fp)? else {
        return Ok(());
    };
    let admitted = {
        let mut rows = conn.prepare(
            "SELECT incarnation, reservation_bytes FROM dedup_ledger
              WHERE peer_fp = ?1 AND state = 'admitted'",
        )?;
        let admitted = rows
            .query_map([peer_fp], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        admitted
    };
    let (mut row_count, mut reserved_bytes) = (0_i64, 0_i64);
    for (incarnation, reservation) in admitted {
        // Rows of a superseded incarnation never counted against the quota.
        if !incarnation_is_quota_exempt(
            conn,
            peer_fp,
            &incarnation,
            usage.superseded_through_generation,
        )? {
            row_count += 1;
            reserved_bytes += reservation;
        }
    }
    conn.execute(
        "UPDATE ledger_peer_usage SET row_count = ?2, reserved_bytes = ?3, settled_bytes = 0
         WHERE peer_fp = ?1",
        rusqlite::params![peer_fp, row_count, reserved_bytes],
    )?;
    Ok(())
}

/// Whether serving-ledger work for `peer` must stop because the device was
/// removed. It reads the facts the removal commits write: unpair and retire
/// delete the device's roster row and its paired-device row, and a durable
/// tombstone that applies to the key's current enrollment makes the store's
/// tombstone predicate hold. A device with only a paired-device row is still
/// paired.
pub(super) fn serving_peer_removed_conn(
    conn: &rusqlite::Connection,
    peer: PublicKey,
) -> rusqlite::Result<bool> {
    let hex = peer.to_hex();
    let paired: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM roster WHERE peer_pubkey_hex = ?1)
             OR EXISTS(SELECT 1 FROM paired_devices WHERE public_key_hex = ?1)",
        [&hex],
        |row| row.get(0),
    )?;
    Ok(!paired || super::rendezvous::rdv_is_tombstoned_conn(conn, &hex)?)
}

fn write_ledger_riders(
    store: &FedStore,
    conn: &rusqlite::Connection,
    peer_fp: &str,
    riders: &LedgerRiders,
) -> rusqlite::Result<()> {
    drain_orphan_releases(store, conn, peer_fp, &riders.releases)?;
    for watermark in &riders.confirmations {
        note_confirmed_watermark(conn, peer_fp, watermark)?;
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
    let mut select = conn.prepare_cached(
        "SELECT state, reservation_bytes FROM dedup_ledger
         WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
    )?;
    let mut release = conn.prepare(
        "UPDATE dedup_ledger SET reservation_bytes = 0
         WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3
           AND state = 'admitted' AND reservation_bytes = ?4",
    )?;
    for key in keys.iter().filter(|key| key.peer_fp == peer_fp) {
        let row: Option<(String, i64)> = select
            .query_row(
                rusqlite::params![
                    key.peer_fp,
                    key.incarnation,
                    sql_seq(key.seq, "queued orphan seq")?
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((state, reservation)) = row else {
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
            superseded_through_generation: usage.superseded_through_generation,
        },
    )
}

/// Advance the watermark of an incarnation that has ledger state, and return
/// that state. A watermark only bounds rows already held, so one that names
/// another incarnation is ignored; see
/// [`FedStore::ledger_note_confirmed_watermark`].
fn note_confirmed_watermark(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    watermark: &EffectRef,
) -> rusqlite::Result<Option<LedgerMeta>> {
    let Some(mut meta) = query_ledger_meta(conn, peer_fp, &watermark.incarnation)? else {
        return Ok(None);
    };
    if advance_confirmed_watermark(&mut meta, watermark) {
        upsert_ledger_meta(conn, peer_fp, &watermark.incarnation, &meta)?;
    }
    Ok(Some(meta))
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
    incoming_incarnation: Option<&str>,
) -> rusqlite::Result<usize> {
    if reachable_delta_ms == 0 {
        return Ok(0);
    }
    let delta = i64::try_from(reachable_delta_ms)
        .map_err(|_| counter_error("reachable-time delta does not fit sqlite INTEGER"))?;
    // Seek once per incarnation with retained rows; do not walk past either
    // every retained effect or all past incarnations. Include the incoming
    // incarnation if it needs a timestamp before its first insert.
    let active = "WITH RECURSIVE retained(incarnation) AS (
        SELECT MIN(incarnation) FROM dedup_ledger WHERE peer_fp = ?1
        UNION ALL
        SELECT (SELECT MIN(incarnation) FROM dedup_ledger
                WHERE peer_fp = ?1 AND incarnation > retained.incarnation)
        FROM retained WHERE incarnation IS NOT NULL
    ), active(incarnation) AS (
        SELECT incarnation FROM retained WHERE incarnation IS NOT NULL
        UNION SELECT ?2 WHERE ?2 IS NOT NULL
    )";
    let max_reachable = conn
        .prepare_cached(&format!(
            "{active} SELECT MAX(m.reachable_time_ms) FROM active
         CROSS JOIN ledger_meta m ON m.peer_fp = ?1 AND m.incarnation = active.incarnation"
        ))?
        .query_row(rusqlite::params![peer_fp, incoming_incarnation], |row| {
            row.get::<_, Option<i64>>(0)
        })?;
    if let Some(max_reachable) = max_reachable {
        checked_nonnegative(max_reachable, "ledger_meta.reachable_time_ms")?
            .checked_add(delta)
            .ok_or_else(|| counter_error("reachable_time_ms overflow"))?;
    }
    conn.prepare_cached(&format!(
        "{active} UPDATE ledger_meta SET reachable_time_ms = reachable_time_ms + ?3
         WHERE peer_fp = ?1 AND incarnation IN (SELECT incarnation FROM active)"
    ))?
    .execute(rusqlite::params![peer_fp, incoming_incarnation, delta])
}

fn clear_empty_incarnation_clock(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
) -> rusqlite::Result<()> {
    // With no row timestamps left to age, the clock is disposable. The floor,
    // high-water mark and confirmations still answer status and replay checks.
    conn.prepare_cached(
        "UPDATE ledger_meta SET reachable_time_ms = 0
         WHERE peer_fp = ?1 AND incarnation = ?2 AND reachable_time_ms != 0
           AND NOT EXISTS (SELECT 1 FROM dedup_ledger WHERE peer_fp = ?1 AND incarnation = ?2)",
    )?
    .execute(rusqlite::params![peer_fp, incarnation])?;
    Ok(())
}

fn ledger_claim_matches(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    effect: &EffectRef,
    claim: Option<&serde_json::Value>,
) -> rusqlite::Result<bool> {
    let stored: Option<Option<String>> = conn
        .prepare_cached(
            "SELECT remote_claim FROM dedup_ledger WHERE peer_fp=?1 AND incarnation=?2 AND seq=?3",
        )?
        .query_row(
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
    conn.prepare_cached(
        "SELECT high_water_seq, expired_floor_seq, confirmed_watermark_seq, reachable_time_ms
         FROM ledger_meta
         WHERE peer_fp = ?1 AND incarnation = ?2",
    )?
    .query_row(rusqlite::params![peer_fp, incarnation], row_to_ledger_meta)
    .optional()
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
