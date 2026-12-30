use super::*;

impl StoreDomain {
    /// The prefix every error in this domain starts with.
    pub fn label(self) -> &'static str {
        match self {
            Self::ServingLedger => "serving ledger invariant",
            Self::Roster => "roster invariant",
            Self::Authority => "authority invariant",
            Self::PeerKey => "peer key invariant",
            Self::Supersession => "supersession invariant",
            Self::Tombstone => "tombstone invariant",
            Self::Rendezvous => "rendezvous invariant",
            Self::Pairing => "pairing invariant",
            Self::Audit => "audit invariant",
        }
    }
}

/// The domain member of a `StoreError::Backend` message, when it carries one.
///
/// Transactions work in `rusqlite::Result`, so the domain is attached as a
/// prefix of the error text and recovered here. The prefix survives the wrap
/// into `StoreError::Backend` (which repeats the driver's message), so callers
/// that need to tell one domain's failure from another match on this value
/// rather than repeating the message text.
pub fn store_error_domain(error: &StoreError) -> Option<StoreDomain> {
    const DOMAINS: [StoreDomain; 9] = [
        StoreDomain::ServingLedger,
        StoreDomain::Roster,
        StoreDomain::Authority,
        StoreDomain::PeerKey,
        StoreDomain::Supersession,
        StoreDomain::Tombstone,
        StoreDomain::Rendezvous,
        StoreDomain::Pairing,
        StoreDomain::Audit,
    ];
    match error {
        StoreError::Backend(message) => DOMAINS
            .into_iter()
            .find(|domain| message.contains(domain.label())),
        _ => None,
    }
}
impl FedStore {
    pub fn external_revision(
        &self,
        cadence: std::time::Duration,
    ) -> std::sync::Arc<crate::management_watch::ExternalRevision> {
        self.management_signals
            .external_revision(self.database_path.clone(), cadence)
    }
    /// Open and migrate the store without starting a new serving lifetime.
    /// Offline operations must not replace the serving proof boundaries.
    pub fn open(descriptor: &StorageDescriptor) -> Result<Self, StoreError> {
        Self::open_with_lease(descriptor, None)
    }

    fn open_with_lease(
        descriptor: &StorageDescriptor,
        lease: Option<cortexkit_store::StoreLease>,
    ) -> Result<Self, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        if super::migrated_copy::applies() {
            super::migrated_copy::place(descriptor);
        }
        let store = match lease {
            Some(lease) => lease.open_live(Default::default())?,
            None => open_sqlite(descriptor)?,
        };
        #[cfg(any(test, feature = "fault-hooks"))]
        if super::migrated_copy::applies() {
            super::migrated_copy::skip_flushes(&store)?;
        }
        let database_path = match &descriptor.backend {
            cortexkit_store::StorageBackend::Sqlite { path } => fs::canonicalize(path)
                .map_err(|error| StoreError::Backend(format!("resolve store path: {error}")))?,
            _ => return Err(StoreError::Backend("SQLite storage required".into())),
        };
        let data_dir = database_path
            .parent()
            .ok_or_else(|| StoreError::Backend("store path has no directory".into()))?
            .to_path_buf();
        let outcome = super::permission_recovery::migrate(&store)?;
        // A newer program may have added steps that this one can go on without, and the
        // store says up to which one it can't. Refuse the rest, naming both versions: the
        // repair is a newer binary, never a store edit.
        if !outcome.can_serve() {
            let needed = outcome.needed.unwrap_or(outcome.migrated.recorded);
            return Err(StoreError::Migration(format!(
                "store schema v{} is ahead of this binary's chain (max v{}); \
                 refusing to serve a schema this build cannot query -- install \
                 a binary at or above v{needed} rather than editing the store",
                outcome.migrated.recorded, outcome.migrated.chain_max
            )));
        }
        // Refuse to boot if durable authority cannot be measured within its bounds.
        probe_authority_byte_budget(&store)?;
        probe_authority_row_budget(&store)?;
        backfill_rdv_tombstone_summaries(&store)?;
        super::consent_key::backfill_voucher_keys(&store)?;
        super::peer_account::fill_missing_owners(&store)?;
        // Needs the tombstone summaries and the vouching computers.
        super::consent_key::delete_keys_of_ended_pairings(&store)?;
        super::rendezvous::acknowledge_joins_of_paired_devices(&store)?;
        if let cortexkit_store::StorageBackend::Sqlite { path } = &descriptor.backend {
            let store_dir = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
            ensure_roster_retirement_journal(store_dir)?;
            // Created at open, like the journal, so a backup always finds it.
            super::audit::ensure_audit_break_dir(store_dir).map_err(|error| {
                trust_error(format!("create the audit break evidence folder: {error}"))
            })?;
        }

        let (incarnation, effect_incarnation, ledger_epoch) = store.with_conn(|conn| {
            let existing: Option<(String, String, Option<String>)> = conn
                .query_row(
                    "SELECT incarnation, COALESCE(effect_incarnation, incarnation), ledger_epoch
                     FROM fed_identity WHERE id = 0",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map(Some)
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            match existing {
                Some((incarnation, effect_incarnation, Some(ledger_epoch))) => {
                    Ok((incarnation, effect_incarnation, ledger_epoch))
                }
                Some((incarnation, effect_incarnation, None)) => {
                    let ledger_epoch = uuid::Uuid::new_v4().to_string();
                    conn.execute(
                        "UPDATE fed_identity SET ledger_epoch = ?1 WHERE id = 0",
                        rusqlite::params![ledger_epoch],
                    )?;
                    Ok((incarnation, effect_incarnation, ledger_epoch))
                }
                None => {
                    let incarnation = uuid::Uuid::new_v4().to_string();
                    let ledger_epoch = uuid::Uuid::new_v4().to_string();
                    conn.execute(
                        "INSERT INTO fed_identity (id, incarnation, ledger_epoch) VALUES (0, ?1, ?2)",
                        rusqlite::params![incarnation, ledger_epoch],
                    )?;
                    Ok((incarnation.clone(), incarnation, ledger_epoch))
                }
            }
        })?;

        let seq_reserved = load_reserved(&store, "seq")?;
        let generation_reserved = load_reserved(&store, "catalog_generation")?;
        let poisoned_epochs = store.with_conn(|conn| {
            let mut stmt =
                conn.prepare("SELECT peer_fp, peer_ledger_epoch FROM peer_epoch_poison")?;
            let mut epochs = BTreeMap::<String, BTreeSet<String>>::new();
            for row in stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get(1)?)))? {
                let (peer, epoch) = row?;
                epochs.entry(peer).or_default().insert(epoch);
            }
            Ok(epochs)
        })?;
        // No dispatcher survives store open, so every live reservation left by a
        // prior process is now an orphan. Reading the keys is sufficient: the next
        // existing ledger transaction releases their current reservations.
        let orphan_releases = store.with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT peer_fp, incarnation, seq FROM dedup_ledger
                 WHERE state = 'admitted' AND reservation_bytes > 0",
            )?;
            let rows = statement
                .query_map([], |row| {
                    Ok(LedgerKey {
                        peer_fp: row.get(0)?,
                        incarnation: row.get(1)?,
                        seq: nonnegative_i64(row.get(2)?, "dedup_ledger.seq")?,
                    })
                })?
                .collect::<rusqlite::Result<BTreeSet<_>>>()?;
            Ok(rows)
        })?;
        // Only one process serves this store at a time. AUTOINCREMENT gives every
        // relay attempt this process starts an id above this boundary.
        let relay_attempt_boot_boundary = store.with_conn(|conn| {
            conn.query_row(
                "SELECT COALESCE(MAX(row_id), 0) FROM rdv_relay_attempts",
                [],
                |row| row.get(0),
            )
        })?;

        let result = Self {
            store,
            management_signals: crate::management_watch::Signals::default(),
            unpaired_devices: Default::default(),
            vault_group: Default::default(),
            remote_vault_fence: std::sync::Mutex::new(()),
            first_apps: Default::default(),
            kept_yeses: Default::default(),
            hub_move_turn: Default::default(),
            hub_move_wake: Default::default(),
            hub_hello_revision: Default::default(),
            #[cfg(any(test, feature = "fault-hooks"))]
            remote_pair_grant_busy: std::sync::Mutex::default(),
            read_summaries: std::sync::OnceLock::new(),
            share: ShareStoreState::default(),
            data_dir,
            database_path,
            incarnation,
            effect_incarnation,
            ledger_epoch,
            seq: Mutex::new(CounterState {
                next: seq_reserved,
                reserved: seq_reserved,
            }),
            generation: Mutex::new(CounterState {
                next: generation_reserved,
                reserved: generation_reserved,
            }),
            poisoned_epochs: Mutex::new(poisoned_epochs),
            orphan_releases: Mutex::new(orphan_releases),
            pending_confirmations: Default::default(),
            audit_prune_wake: Mutex::new(None),
            audit_append_wake_rows: std::sync::atomic::AtomicU64::new(0),
            audit_writes: Default::default(),
            audit_groups: Default::default(),
            relay_retention: Mutex::new(RelayRetentionSchedule::default()),
            relay_attempt_boot_boundary,
            start_retirements: Default::default(),
            #[cfg(feature = "fault-hooks")]
            fault_hooks: FaultHooks::default(),
            #[cfg(any(test, feature = "fault-hooks"))]
            durable_transaction_commits: AtomicUsize::new(0),
            #[cfg(test)]
            audit_writer_lock_acquisitions: AtomicUsize::new(0),
            #[cfg(test)]
            compaction_body_reads: AtomicUsize::new(0),
            #[cfg(any(test, feature = "fault-hooks"))]
            recorded_sentinel_existence_reads: AtomicUsize::new(0),
            #[cfg(any(test, feature = "fault-hooks"))]
            recorded_sentinel_metadata_reads: AtomicUsize::new(0),
            #[cfg(any(test, feature = "fault-hooks"))]
            roster_entries_reads: AtomicUsize::new(0),
            #[cfg(any(test, feature = "fault-hooks"))]
            roster_entry_reads: AtomicUsize::new(0),
            #[cfg(any(test, feature = "fault-hooks"))]
            audit_prune_target_selections: AtomicUsize::new(0),
            #[cfg(test)]
            authority_byte_limit: std::sync::atomic::AtomicU64::new(MAX_AUTHORITY_BYTES),
        };
        // Share admission stays disabled during store initialization until this sweep succeeds.
        let _ = result.share_boot_sweep();
        Ok(result)
    }

    /// Persist fresh proof boundaries before any session can open. A backup can
    /// roll the database back but cannot make these random namespaces repeat.
    ///
    /// This is also where unused space goes back to the disk: nothing else has
    /// the store open yet, and no device is waiting for an answer.
    ///
    /// If an older copy was put in the store's place, its paired devices are held
    /// here, before anybody can connect (see `instance`).
    pub fn open_for_serving(descriptor: &StorageDescriptor) -> Result<Self, StoreError> {
        Self::open_for_serving_with_lease(descriptor, None)
    }

    /// Keep a lease taken for startup maintenance through the live store open.
    pub fn open_for_serving_with_lease(
        descriptor: &StorageDescriptor,
        lease: Option<cortexkit_store::StoreLease>,
    ) -> Result<Self, StoreError> {
        let mut store = Self::open_with_lease(descriptor, lease)?;
        // The hold is committed before the file beside the store names this copy.
        // A crash in between only repeats it.
        let opened = store.compare_with_last_used()?;
        store.start_retirements = store.end_retired_pairings(opened)?;
        // Dropped answers leave unused space, so this comes before giving it back.
        store.forget_answers_of_removed_peers();
        store.compact();
        let effect_incarnation = uuid::Uuid::new_v4().to_string();
        let ledger_epoch = uuid::Uuid::new_v4().to_string();
        let renamed = with_write_transaction(&store, |tx| {
            tx.execute(
                "UPDATE fed_identity SET effect_incarnation = ?1, ledger_epoch = ?2 WHERE id = 0",
                rusqlite::params![effect_incarnation, ledger_epoch],
            )?;
            store.renew_instance_tx(tx, instance::Renewal::Start)
        })?;
        if renamed {
            store.name_only_this_instance();
        }
        store.effect_incarnation = effect_incarnation;
        store.ledger_epoch = ledger_epoch;
        Ok(store)
    }

    /// Shrink the store file if most of it is unused. The store works the same
    /// either way, so a failure is only logged.
    fn compact(&self) {
        let compacted = self
            .store
            .with_conn(|conn| Ok(compaction::compact(conn, &self.database_path)))
            .unwrap_or_else(|error| Err(error.to_string()));
        match compacted {
            Ok(None) => {}
            Ok(Some(done)) => tracing::info!(target: "store",
                before_mb = done.before_bytes / (1024 * 1024),
                after_mb = done.after_bytes / (1024 * 1024),
                took_ms = u64::try_from(done.took.as_millis()).unwrap_or(u64::MAX),
                "gave the store's unused space back to the disk"
            ),
            Err(error) => {
                tracing::warn!(target: "store", %error, "could not give the store's unused space back to the disk");
            }
        }
    }

    /// Absolute directory of the opened store, independent of profile scope.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Record the daemon's machine id for this store, writing only when it
    /// differs from the recorded one. Returns whether the row changed.
    ///
    /// There is no way to clear the column through this: a daemon that sends
    /// no id says nothing about the machine, so the caller leaves the recorded
    /// id as it is.
    pub fn record_machine_id(&self, machine_id: &MachineId) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE fed_identity SET machine_id = ?1
                  WHERE id = 0 AND machine_id IS NOT ?1",
                [machine_id.as_str()],
            )?;
            Ok(changed > 0)
        })
    }

    /// The machine id recorded in `fed_identity`, if any.
    pub fn machine_id(&self) -> Result<Option<MachineId>, StoreError> {
        let recorded: Option<String> = self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT machine_id FROM fed_identity WHERE id = 0",
                [],
                |row| row.get(0),
            )
        })?;
        recorded
            .map(|value| {
                MachineId::parse(&value).map_err(|error| {
                    trust_error(format!(
                        "fed_identity.machine_id {value:?} is malformed: {error}"
                    ))
                })
            })
            .transpose()
    }

    /// The stable store identity used in pairing IDs, not in new effect IDs.
    pub fn incarnation(&self) -> &str {
        &self.incarnation
    }

    /// The origin namespace for new effects (fed-wire §8.2).
    pub fn effect_incarnation(&self) -> &str {
        &self.effect_incarnation
    }

    /// The serving ledger's proof boundary for a status miss (fed-wire §8.8).
    pub fn ledger_epoch(&self) -> &str {
        &self.ledger_epoch
    }

    #[cfg(feature = "fault-hooks")]
    pub fn fault_hooks(&self) -> &FaultHooks {
        &self.fault_hooks
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn durable_transaction_commit_count(&self) -> usize {
        self.durable_transaction_commits.load(Ordering::SeqCst)
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn audit_prune_target_selection_count(&self) -> usize {
        self.audit_prune_target_selections.load(Ordering::SeqCst)
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn ledger_row_reachable_stamps(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
    ) -> Result<(u64, Option<u64>), StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT admitted_reachable_ms, recorded_reachable_ms
                 FROM dedup_ledger
                 WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                rusqlite::params![
                    peer_fp,
                    effect.incarnation,
                    sql_seq(effect.seq, "effect seq")?
                ],
                |row| {
                    Ok((
                        nonnegative_i64(row.get(0)?, "admitted_reachable_ms")?,
                        row.get::<_, Option<i64>>(1)?
                            .map(|value| nonnegative_i64(value, "recorded_reachable_ms"))
                            .transpose()?,
                    ))
                },
            )
        })
    }

    /// Mint the next effect seq (monotonic per incarnation, across all peers).
    pub fn next_seq(&self) -> Result<u64, StoreError> {
        self.mint(&self.seq, "seq")
    }

    /// Mint the next catalog generation (fed-wire §7.1 — persisted so a
    /// restart under the same incarnation never re-issues low generations).
    pub fn next_catalog_generation(&self) -> Result<u64, StoreError> {
        self.mint(&self.generation, "catalog_generation")
    }

    fn mint(&self, counter: &Mutex<CounterState>, name: &str) -> Result<u64, StoreError> {
        let mut state = crate::lock_poison::lock(counter);
        if state.next > MAX_SAFE_INT {
            return Err(StoreError::Backend(format!(
                "counter '{name}' reached the fed-wire safe-integer ceiling"
            )));
        }
        if state.next >= state.reserved {
            // `reserved` is an exclusive high-water, so MAX_SAFE_INT + 1 permits
            // minting MAX_SAFE_INT itself without ever exposing the larger value.
            let reservation_limit = MAX_SAFE_INT + 1;
            let new_reserved = state
                .reserved
                .checked_add(BLOCK)
                .ok_or_else(|| StoreError::Backend("counter overflow".to_string()))?
                .min(reservation_limit);
            if new_reserved <= state.reserved {
                return Err(StoreError::Backend(format!(
                    "counter '{name}' reached the fed-wire safe-integer ceiling"
                )));
            }
            self.store.with_conn(|conn| {
                conn.execute(
                    "INSERT INTO fed_counters (name, reserved) VALUES (?1, ?2)
                     ON CONFLICT(name) DO UPDATE SET reserved = excluded.reserved",
                    rusqlite::params![name, sql_seq(new_reserved, "reserved counter")?],
                )?;
                Ok(())
            })?;
            state.reserved = new_reserved;
        }
        let minted = state.next;
        state.next += 1;
        Ok(minted)
    }
}

pub(super) fn sql_unsigned<T: TryFrom<i64>>(
    row: &rusqlite::Row<'_>,
    column: usize,
) -> rusqlite::Result<T> {
    let value: i64 = row.get(column)?;
    T::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}

pub(super) fn sql_optional_unsigned<T: TryFrom<i64>>(
    row: &rusqlite::Row<'_>,
    column: usize,
) -> rusqlite::Result<Option<T>> {
    row.get::<_, Option<i64>>(column)?
        .map(|value| {
            T::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
        })
        .transpose()
}

pub(super) fn sql_integer<T>(value: T) -> rusqlite::Result<i64>
where
    i64: TryFrom<T, Error = std::num::TryFromIntError>,
{
    i64::try_from(value).map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

pub(super) fn checked_nonnegative(value: i64, name: &str) -> rusqlite::Result<i64> {
    if value < 0 {
        return Err(counter_error(&format!("{name} is negative")));
    }
    Ok(value)
}

pub(super) fn nonnegative_i64(value: i64, name: &str) -> rusqlite::Result<u64> {
    Ok(checked_nonnegative(value, name)? as u64)
}

pub(super) fn checked_counter_add(value: i64, delta: u64, name: &str) -> rusqlite::Result<i64> {
    let value = checked_nonnegative(value, name)?;
    let delta = i64::try_from(delta)
        .map_err(|_| counter_error(&format!("{name} increment does not fit i64")))?;
    value
        .checked_add(delta)
        .ok_or_else(|| counter_error(&format!("{name} overflow")))
}

pub(super) fn checked_counter_sub(value: i64, delta: u64, name: &str) -> rusqlite::Result<i64> {
    let value = checked_nonnegative(value, name)?;
    let delta = i64::try_from(delta)
        .map_err(|_| counter_error(&format!("{name} decrement does not fit i64")))?;
    value
        .checked_sub(delta)
        .filter(|next| *next >= 0)
        .ok_or_else(|| counter_error(&format!("{name} underflow")))
}

pub(super) fn checked_u64_add(value: u64, delta: u64, name: &str) -> rusqlite::Result<u64> {
    value
        .checked_add(delta)
        .ok_or_else(|| counter_error(&format!("{name} overflow")))
}

pub(super) fn domain_error(domain: StoreDomain, message: &str) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(format!("{}: {message}", domain.label()))
}

pub(super) fn counter_error(message: &str) -> rusqlite::Error {
    domain_error(StoreDomain::ServingLedger, message)
}

#[cfg(feature = "fault-hooks")]
pub(super) fn fault_error(point: FaultPoint) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(format!("fault injected at {point:?}"))
}

/// Read a counter's persisted reservation high-water (0 when never reserved).
fn load_reserved(store: &SqliteStore, name: &str) -> Result<u64, StoreError> {
    store.with_conn(|conn| {
        conn.query_row(
            "SELECT COALESCE((SELECT reserved FROM fed_counters WHERE name = ?1), 0)",
            rusqlite::params![name],
            |r| r.get::<_, i64>(0).map(|v| v as u64),
        )
    })
}

#[cfg(not(any(test, feature = "fault-hooks")))]
fn with_write_connection<T>(
    store: &SqliteStore,
    run: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>,
) -> Result<T, StoreError> {
    store.with_conn(run)
}

#[cfg(any(test, feature = "fault-hooks"))]
fn with_write_connection<T>(
    store: &SqliteStore,
    run: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>,
) -> Result<T, StoreError> {
    // Keep the writer locked from busy-handler installation through its reset.
    store.with_conn_mut(|conn| super::remote_pair::with_grant_busy_probe(conn, run))
}

pub(super) fn with_write_transaction<T, F>(store: &FedStore, f: F) -> Result<T, StoreError>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
{
    with_hello_sensitive_write_transaction(store, |tx| Ok((f(tx)?, false)))
}

pub(super) fn with_hello_sensitive_write_transaction<T>(
    store: &FedStore,
    f: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<(T, bool)>,
) -> Result<T, StoreError> {
    with_write_connection(&store.store, |conn| {
        let transaction =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let (value, hello_changed) = f(&transaction)?;
        if hello_changed {
            store.commit_hub_hello(transaction)?;
        } else {
            transaction.commit()?;
        }
        #[cfg(any(test, feature = "fault-hooks"))]
        store
            .durable_transaction_commits
            .fetch_add(1, Ordering::SeqCst);
        Ok(value)
    })
}

/// Wake local views only after their durable input is visible to readers.
pub(super) fn with_pairing_write_transaction<T>(
    store: &FedStore,
    f: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
) -> Result<T, StoreError> {
    let result = with_hello_pairing_transaction(store, f)?;
    store.management_signals.pairing_changed();
    Ok(result)
}

pub(super) fn with_hello_pairing_transaction<T>(
    store: &FedStore,
    f: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
) -> Result<T, StoreError> {
    with_hello_sensitive_write_transaction(store, |tx| {
        let value = f(tx)?;
        // A new pairing or removal can invalidate one peer's alignment while
        // the shared choice stays the same.
        Ok((value, hub_local::hello_role_state(tx)?.1))
    })
}

pub(super) fn with_registry_write_transaction<T>(
    store: &FedStore,
    affected_peer: Option<PublicKey>,
    f: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
) -> Result<T, StoreError> {
    let (result, cards_changed, pairing_changed) = with_write_transaction(store, |tx| {
        // The hub keeps its receiver during reconnect grace so cached cards
        // still invalidate on relevant writes. A cold hub reads fresh cards.
        let cards_listener = store.management_signals.has_approvals_listener();
        let pairing_listener = store.management_signals.has_pairing_listener();
        if !cards_listener && !pairing_listener {
            return f(tx).map(|result| (result, false, true));
        }
        let peer = affected_peer.map(|key| key.to_hex());
        let before = registry_card_facts(tx, peer.as_deref());
        let pairing_before = pairing_listener.then(|| registry_pairing_facts(tx, peer.as_deref()));
        let result = f(tx)?;
        let after = registry_card_facts(tx, peer.as_deref());
        let pairing_after = pairing_listener.then(|| registry_pairing_facts(tx, peer.as_deref()));
        // A notification must not change whether the registry commit succeeds.
        // If reading the registry facts fails, conservatively wake their readers.
        let cards_changed = match (&before, &after) {
            (Ok(before), Ok(after)) => before != after,
            _ => true,
        };
        let pairing_changed = cards_changed
            || match (pairing_before, pairing_after) {
                (Some(Ok(before)), Some(Ok(after))) => before != after,
                _ => true,
            };
        Ok((result, cards_listener && cards_changed, pairing_changed))
    })?;
    store
        .management_signals
        .registry_changed(cards_changed, pairing_changed);
    Ok(result)
}

type RegistryCardFacts = Vec<Vec<Vec<rusqlite::types::Value>>>;

// The local enrollment id is not peer metadata and cannot change a pairing
// or an approval card.
fn registry_peer_platform_filter(peer: Option<&str>) -> &'static str {
    if peer.is_some() {
        "WHERE peer_pubkey_hex IS NOT (SELECT public_key_hex FROM fed_identity WHERE id = 0)
           AND peer_pubkey_hex = ?1"
    } else {
        "WHERE peer_pubkey_hex IS NOT (SELECT public_key_hex FROM fed_identity WHERE id = 0)
         ORDER BY peer_pubkey_hex"
    }
}

/// What the pairing watches (pairing candidates, peer keys, device access)
/// read from the tables a registry write can touch, beyond the card facts:
/// everything except timestamps and addresses, so presence traffic that only
/// refreshes those does not wake them. A one-peer write reads only that
/// peer's rows, as [`registry_card_facts`] does.
fn registry_pairing_facts(
    conn: &rusqlite::Connection,
    peer: Option<&str>,
) -> rusqlite::Result<RegistryCardFacts> {
    let mut facts = vec![registry_rows(
        conn,
        "SELECT id, path, vault FROM qr_credential_selector ORDER BY id",
        None,
    )?];
    let platform = registry_peer_platform_filter(peer);
    let tombstones = if peer.is_some() {
        "WHERE x25519_pubkey_hex = ?1 ORDER BY row_id"
    } else {
        "ORDER BY row_id"
    };
    facts.push(registry_rows(
        conn,
        &format!(
            "SELECT peer_pubkey_hex, enrollment_id, supersession_generation, capabilities FROM rdv_registry_platform {platform}"
        ),
        peer,
    )?);
    facts.push(registry_rows(
        conn,
        &format!(
            "SELECT x25519_pubkey_hex, record_json, supersession_generation FROM rdv_tombstones {tombstones}"
        ),
        peer,
    )?);
    Ok(facts)
}

fn registry_rows(
    conn: &rusqlite::Connection,
    sql: &str,
    peer: Option<&str>,
) -> rusqlite::Result<Vec<Vec<rusqlite::types::Value>>> {
    let mut statement = conn.prepare(sql)?;
    let columns = statement.column_count();
    let rows = statement.query_map(rusqlite::params_from_iter(peer), |row| {
        (0..columns)
            .map(|index| row.get::<_, rusqlite::types::Value>(index))
            .collect::<rusqlite::Result<Vec<_>>>()
    })?;
    rows.collect()
}

/// Addresses, timestamps and transport sequence numbers cannot change a card.
/// Compare only account membership, labels, lineage and key bindings so normal
/// rendezvous presence traffic never becomes approval-list cloud traffic.
fn registry_card_facts(
    conn: &rusqlite::Connection,
    peer: Option<&str>,
) -> rusqlite::Result<RegistryCardFacts> {
    // A one-peer write can also invalidate the selected account's snapshot.
    // Include these single-row facts even when the per-peer lookups use an index.
    let mut facts = vec![
        registry_rows(
            conn,
            "SELECT binding FROM qr_account_snapshot ORDER BY id",
            None,
        )?,
        registry_rows(
            conn,
            "SELECT own_pubkey_hex, name, binding FROM rdv_own_registry_name ORDER BY id",
            None,
        )?,
    ];
    let restriction = if peer.is_some() {
        "WHERE peer_pubkey_hex = ?1"
    } else {
        "ORDER BY peer_pubkey_hex"
    };
    for (columns, table) in [
        ("peer_pubkey_hex, name", "qr_account_devices"),
        (
            "peer_pubkey_hex, registry_name, platform",
            "rdv_registry_platform",
        ),
        (
            "peer_pubkey_hex, ed25519_pubkey_hex, binding",
            "rdv_registry_approval_keys",
        ),
        (
            "peer_pubkey_hex, superseded_through_generation, reenrollment_enrollment_id",
            "rdv_supersession",
        ),
    ] {
        let restriction = if table == "rdv_registry_platform" {
            registry_peer_platform_filter(peer)
        } else {
            restriction
        };
        facts.push(registry_rows(
            conn,
            &format!("SELECT {columns} FROM {table} {restriction}"),
            peer,
        )?);
    }
    Ok(facts)
}

/// Run one immediate transaction only when the operation finds durable work.
/// The empty path rolls back so an idempotent bulk transition does not fsync.
pub(super) fn with_conditional_write_transaction<T, F>(
    store: &FedStore,
    f: F,
) -> Result<Option<T>, StoreError>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<Option<T>>,
{
    store.store.with_conn(|conn| {
        let transaction =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let Some(value) = f(&transaction)? else {
            transaction.rollback()?;
            return Ok(None);
        };
        transaction.commit()?;
        #[cfg(any(test, feature = "fault-hooks"))]
        store
            .durable_transaction_commits
            .fetch_add(1, Ordering::SeqCst);
        Ok(Some(value))
    })
}

/// Run one immediate transaction and let the operation choose commit or rollback
/// while retaining a result from either path.
pub(super) fn with_maybe_write_transaction<T, F>(store: &FedStore, f: F) -> Result<T, StoreError>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<(T, bool)>,
{
    with_maybe_write_transaction_inner(store, f, false)
}

pub(super) fn with_maybe_hello_pairing_transaction<T>(
    store: &FedStore,
    f: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<(T, bool)>,
) -> Result<T, StoreError> {
    with_maybe_write_transaction_inner(store, f, true)
}

fn with_maybe_write_transaction_inner<T>(
    store: &FedStore,
    f: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<(T, bool)>,
    check_hello: bool,
) -> Result<T, StoreError> {
    with_write_connection(&store.store, |conn| {
        let transaction =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let (value, commit) = f(&transaction)?;
        if commit {
            if check_hello && hub_local::hello_role_state(&transaction)?.1 {
                store.commit_hub_hello(transaction)?;
            } else {
                transaction.commit()?;
            }
            #[cfg(any(test, feature = "fault-hooks"))]
            store
                .durable_transaction_commits
                .fetch_add(1, Ordering::SeqCst);
        } else {
            transaction.rollback()?;
        }
        Ok(value)
    })
}

pub(super) fn decimal_sql_value(value: u64, name: &str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Backend(format!("{name} exceeds SQLite INTEGER")))
}

pub(super) fn parse_sql_u64(value: &str, name: &str) -> Result<u64, StoreError> {
    value
        .parse::<u64>()
        .map_err(|error| StoreError::Backend(format!("{name} is invalid: {error}")))
}

#[cfg(feature = "fault-hooks")]
impl FaultHooks {
    pub fn arm(&self, point: FaultPoint) {
        crate::lock_poison::lock(&self.registry).insert(point);
    }

    pub fn arm_times(&self, point: FaultPoint, times: usize) {
        if times == 0 {
            return;
        }
        crate::lock_poison::lock(&self.repeated).insert(point, times);
    }

    pub fn clear(&self) {
        crate::lock_poison::lock(&self.registry).clear();
        crate::lock_poison::lock(&self.repeated).clear();
        crate::lock_poison::lock(&self.callbacks).clear();
    }

    pub fn arm_callback(&self, point: FaultPoint, callback: impl FnOnce() + Send + 'static) {
        crate::lock_poison::lock(&self.callbacks).insert(point, Box::new(callback));
    }

    pub fn fail(&self, point: FaultPoint) -> bool {
        // Remove the callback before invoking it so a callback can safely
        // perform another fault-aware store operation without recursively
        // holding the callback registry mutex.
        let callback = crate::lock_poison::lock(&self.callbacks).remove(&point);
        if let Some(callback) = callback {
            callback();
            return true;
        }
        self.take_armed(point)
    }

    /// Consume one shot armed at `point`, by [`Self::arm_times`] or
    /// [`Self::arm`], and say whether there was one. [`Self::fail`] and
    /// [`Self::check`] share it so a point armed for N shots fires N times
    /// whichever of them observes it.
    fn take_armed(&self, point: FaultPoint) -> bool {
        let fired_repeated = {
            let mut repeated = crate::lock_poison::lock(&self.repeated);
            if let Some(remaining) = repeated.get_mut(&point) {
                *remaining -= 1;
                let exhausted = *remaining == 0;
                if exhausted {
                    repeated.remove(&point);
                }
                true
            } else {
                false
            }
        };
        fired_repeated || crate::lock_poison::lock(&self.registry).remove(&point)
    }

    pub fn check(&self, point: FaultPoint) {
        let callback = crate::lock_poison::lock(&self.callbacks).remove(&point);
        if let Some(callback) = callback {
            callback();
            return;
        }
        if self.take_armed(point) {
            panic!("fed-module fault hook fired at {point:?}");
        }
    }
}
