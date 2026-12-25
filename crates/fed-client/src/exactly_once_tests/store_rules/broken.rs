//! Stores that break one rule each, to show that the rule's test sees it.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::{Arc, Mutex, MutexGuard},
    thread::ThreadId,
    time::SystemTime,
};

use fed_core::{
    cpair::MachineId,
    frame::{CallFrameKind, EffectRef},
    identity::PublicKey,
    rdv::{AccountSigningKeyPin, RegistryChange, RegistryRow},
};
use rusqlite::Connection;

use super::{
    sqlite::{delete_record, from_sql, save_computer, save_record, Backup, SqliteStore},
    TestFiles,
};
use crate::{
    control::{RegistryStore, RegistryUpdate, RegistryUpdateView},
    remote_pairing::{PairingReceipt, PairingRecord, PairingStart, RemotePairingStore},
    store_rules::StoreFiles,
    ClientStore, CredentialStore, PeerEpoch, SendLogRow, SettlementTransition, StoreError,
    StoreIdentity, UnrecordedSettlement,
};

/// One way to break a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    IncarnationComesBack,
    EarlierChangesNotListed,
    EarlierChangesRenamed,
    EarlierNotReported,
    EarlierPassesOpen,
    EarlierOldestFirst,
    EarlierWithPresent,
    WatermarkOfEarlier,

    IdentityChanges,
    IdentityWithoutDashes,
    EmptyLedgerEpoch,
    SequenceNotSaved,
    SequenceSharedByThreads,
    GenerationNotSaved,
    IntentLost,
    IntentWithoutComputer,
    FoundByNumberAlone,
    ListedByText,
    SettledListedAsOpen,
    ListedForEveryComputer,
    NothingEverOpen,
    SettlementLost,
    LastSettlementWins,
    RepeatIsConflict,
    UnknownIsSettled,
    SentinelOfAnyEpoch,
    SentinelWithoutOutcome,
    PoisonLost,
    PoisonForEveryEpoch,
    WatermarkPassesOpen,
    SavedKeyLost,

    ListLost,
    SnapshotOnlyAdds,
    SnapshotDropsLeftOut,
    AccountsMixed,
    RemovedRowStays,
    UpdateIgnored,
    RemovalLost,
    OldRowLiftsRemoval,
    NothingLiftsRemoval,
    SameEnrollmentLiftsRemoval,
    FinalRemovalLifted,
    LastRemovalWins,
    KeyBackAfterRemoval,
    RepeatedRemovalEndsPairing,
    LateRemovalKeepsKey,
    LateRemovalRemoves,
    RemovalDeletesChanges,
    RemovalSettlesChanges,
    RemovalDeletesPoisons,
    AccountsCompared,
    AccountChangeLiftsAll,
    AccountChangeLiftsFinal,
    OldGenerationCounts,
    OldLineageCounts,

    RecordLost,
    ReceiptBlocksStart,
    OneRecordForAll,
    AnyRecordReplaced,
    BatchReplacesPaired,
    BatchReplacesReceipt,
    BatchStartLost,
    BatchStartsRemoved,
    RemovedGetsRecord,
    GrantLost,
    GrantKeepsReceipt,
    MachineNameLost,
    AnyReceiptGrants,
    ExpiredReceiptGrants,
    RemovedIsGranted,
    MachineNameInherited,
    MachineNameReplaced,
    RecordBackAfterRemoval,
    GrantBackAfterRemoval,
    MachineNameBackAfterRemoval,
    RepeatedRemovalEndsGrant,

    AccountLost,
    OldAccountStays,
    RenewalLost,
    AnyTokenRenewed,
    RenewalDropsAccount,
    RenewalBeatsSignIn,
}

/// What a broken store remembers beside its files, also over a reopen.
#[derive(Default)]
struct Memory {
    opened: usize,
    first_incarnation: String,
    /// Fingerprints of the computers with changes.
    computers: BTreeSet<String>,
    accounts: BTreeSet<String>,
    /// Keys saved by `pin_peer`, and by a grant with their machine name.
    pinned: BTreeSet<PublicKey>,
    granted: BTreeMap<PublicKey, Option<MachineId>>,
    removals: i64,
    late_removals: BTreeSet<PublicKey>,
    /// Computers and the generations of their removals, of any account.
    generations: BTreeSet<(String, String)>,
    rows: HashSet<PublicKey>,
    sequence: Option<(ThreadId, u64)>,
    /// The old and the new token of the last renewal.
    renewal: Option<(String, String)>,
}

pub(super) struct BrokenFiles {
    files: TestFiles,
    fault: Fault,
    memory: Arc<Mutex<Memory>>,
}

impl BrokenFiles {
    pub(super) fn new(fault: Fault, backup: Backup) -> Self {
        Self {
            files: TestFiles::prepared(backup),
            fault,
            memory: Arc::default(),
        }
    }
}

impl StoreFiles for BrokenFiles {
    type Store = BrokenStore;

    fn open(&self) -> Arc<BrokenStore> {
        let store = BrokenStore {
            inner: self.files.open(),
            fault: self.fault,
            memory: Arc::clone(&self.memory),
        };
        // Every rule runs against every broken store, and nobody cuts the
        // power here, so these stores needn't wait for the disk.
        store.sql("PRAGMA synchronous = OFF");
        if self.fault == Fault::IdentityWithoutDashes {
            store.sql("UPDATE identity SET incarnation = replace(incarnation, '-', '')");
        }
        let mut memory = store.memory();
        memory.opened += 1;
        if memory.opened == 1 {
            memory.first_incarnation = store.inner.local_identity().unwrap().incarnation;
        } else {
            let forgotten = |keys: Vec<PublicKey>| {
                keys.iter()
                    .map(|key| {
                        format!(
                            "DELETE FROM saved_computers WHERE key = '{}';",
                            key.to_hex()
                        )
                    })
                    .collect::<String>()
            };
            let after_reopen = match self.fault {
                Fault::IncarnationComesBack if memory.opened == 4 => format!(
                    "UPDATE identity SET incarnation = '{}'",
                    memory.first_incarnation
                ),
                Fault::IdentityChanges => {
                    "UPDATE identity SET ledger_epoch = ledger_epoch || '+'".into()
                }
                Fault::SequenceNotSaved => {
                    "UPDATE identity SET last_sequence = last_sequence - 1".into()
                }
                Fault::GenerationNotSaved => {
                    "UPDATE identity SET last_generation = last_generation - 1".into()
                }
                Fault::IntentLost => "DELETE FROM changes WHERE state = 'open'".into(),
                Fault::IntentWithoutComputer => "UPDATE changes SET computer_epoch = NULL".into(),
                Fault::SettlementLost => {
                    "UPDATE changes SET state = 'open', kind = NULL, body = NULL".into()
                }
                Fault::PoisonLost => "DELETE FROM poisons".into(),
                Fault::SavedKeyLost => forgotten(memory.pinned.iter().copied().collect()),
                Fault::ListLost => "DELETE FROM devices".into(),
                Fault::RemovalLost => "DELETE FROM removals".into(),
                Fault::RecordLost => "DELETE FROM pairings".into(),
                Fault::GrantLost => forgotten(memory.granted.keys().copied().collect()),
                Fault::MachineNameLost => "UPDATE saved_computers SET machine_id = NULL".into(),
                Fault::AccountLost => "UPDATE sign_in SET account = NULL".into(),
                Fault::RenewalLost => memory
                    .renewal
                    .as_ref()
                    .map_or_else(String::new, |(old, _)| {
                        format!("UPDATE sign_in SET token = '{old}'")
                    }),
                _ => String::new(),
            };
            store.sql(&after_reopen);
        }
        drop(memory);
        Arc::new(store)
    }
}

pub(super) struct BrokenStore {
    inner: Arc<SqliteStore>,
    fault: Fault,
    memory: Arc<Mutex<Memory>>,
}

type Stored<T> = Result<T, StoreError>;

impl BrokenStore {
    fn has(&self, fault: Fault) -> bool {
        self.fault == fault
    }

    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap()
    }

    fn with<T>(&self, run: impl FnOnce(&Connection) -> T) -> T {
        run(&self.inner.connection().unwrap())
    }

    fn sql(&self, sql: &str) {
        self.with(|db| db.execute_batch(sql)).unwrap();
    }

    fn highest(&self, computer: &str, settled: &str) -> Option<EffectRef> {
        self.with(|db| {
            db.query_row(
                &format!(
                    "SELECT incarnation, max(sequence) AS sequence FROM changes
                     WHERE computer = ?1 AND state {settled} HAVING count(*) > 0"
                ),
                [computer],
                |row| {
                    Ok(EffectRef {
                        incarnation: row.get(0)?,
                        seq: from_sql(row, "sequence")?,
                    })
                },
            )
            .ok()
        })
    }

    fn settled(
        &self,
        effect: &EffectRef,
        settle: impl Fn() -> Stored<SettlementTransition>,
    ) -> Stored<SettlementTransition> {
        let transition = settle()?;
        Ok(match (self.fault, transition) {
            (Fault::LastSettlementWins, SettlementTransition::Conflict)
                if self.inner.effect(effect)?.is_some() =>
            {
                self.sql(&format!(
                    "UPDATE changes SET state = 'open' WHERE sequence = {}",
                    effect.seq
                ));
                settle()?
            }
            (Fault::RepeatIsConflict, SettlementTransition::AlreadyTerminal) => {
                SettlementTransition::Conflict
            }
            (Fault::UnknownIsSettled, SettlementTransition::Conflict)
                if self.inner.effect(effect)?.is_none() =>
            {
                SettlementTransition::Applied
            }
            _ => transition,
        })
    }
}

impl ClientStore for BrokenStore {
    fn local_identity(&self) -> Stored<StoreIdentity> {
        let mut identity = self.inner.local_identity()?;
        if self.has(Fault::EmptyLedgerEpoch) {
            identity.ledger_epoch.clear();
        }
        Ok(identity)
    }

    fn next_sequence(&self) -> Stored<u64> {
        let mut memory = self.memory();
        let thread = std::thread::current().id();
        let given = match memory.sequence {
            Some((other, last)) if self.has(Fault::SequenceSharedByThreads) && other != thread => {
                last
            }
            _ => self.inner.next_sequence()?,
        };
        memory.sequence = Some((thread, given));
        Ok(given)
    }

    fn next_catalog_generation(&self) -> Stored<u64> {
        self.inner.next_catalog_generation()
    }

    fn record_intent(
        &self,
        peer: &PeerEpoch,
        effect: &EffectRef,
        module: &str,
        name: &str,
    ) -> Stored<()> {
        self.memory().computers.insert(peer.fingerprint.clone());
        self.inner.record_intent(peer, effect, module, name)
    }

    fn effect(&self, effect: &EffectRef) -> Stored<Option<SendLogRow>> {
        if self.has(Fault::FoundByNumberAlone) {
            return self.inner.effect(&EffectRef {
                incarnation: self.inner.local_identity()?.incarnation,
                seq: effect.seq,
            });
        }
        self.inner.effect(effect)
    }

    fn unsettled(&self, peer: &str) -> Stored<Vec<SendLogRow>> {
        let mut rows = self.inner.unsettled(peer)?;
        match self.fault {
            Fault::ListedByText => rows.sort_by_key(|row| row.seq.to_string()),
            Fault::SettledListedAsOpen => {
                let incarnation = self.inner.local_identity()?.incarnation;
                let last = rows.last().map_or(0, |row| row.seq);
                rows.clear();
                for seq in 1..=last {
                    rows.extend(self.inner.effect(&EffectRef {
                        incarnation: incarnation.clone(),
                        seq,
                    })?);
                }
            }
            Fault::EarlierChangesNotListed => {
                let present = self.inner.local_identity()?.incarnation;
                rows.retain(|row| row.incarnation == present);
            }
            Fault::EarlierChangesRenamed => {
                let present = self.inner.local_identity()?.incarnation;
                for row in &mut rows {
                    row.incarnation.clone_from(&present);
                }
            }
            Fault::ListedForEveryComputer => {
                for other in &self.memory().computers {
                    if other != peer {
                        rows.extend(self.inner.unsettled(other)?);
                    }
                }
            }
            _ => {}
        }
        Ok(rows)
    }

    fn has_unsettled(&self, peer: &str) -> Stored<bool> {
        Ok(!self.has(Fault::NothingEverOpen) && self.inner.has_unsettled(peer)?)
    }

    fn recorded_sentinel(&self, peer: &str, epoch: &str) -> Stored<Option<EffectRef>> {
        match self.fault {
            Fault::SentinelOfAnyEpoch => Ok(self.highest(peer, "= 'recorded'")),
            Fault::SentinelWithoutOutcome => {
                let ambiguous = self.highest(peer, "= 'ambiguous'");
                let recorded = self.inner.recorded_sentinel(peer, epoch)?;
                Ok(recorded.map(|recorded| match ambiguous {
                    Some(ambiguous) if ambiguous.seq > recorded.seq => ambiguous,
                    _ => recorded,
                }))
            }
            _ => self.inner.recorded_sentinel(peer, epoch),
        }
    }

    fn settle_recorded(
        &self,
        effect: &EffectRef,
        kind: CallFrameKind,
        body: &[u8],
        binary: bool,
    ) -> Stored<SettlementTransition> {
        self.settled(effect, || {
            self.inner.settle_recorded(effect, kind, body, binary)
        })
    }

    fn settle_without_outcome(
        &self,
        effect: &EffectRef,
        state: UnrecordedSettlement,
    ) -> Stored<SettlementTransition> {
        self.settled(effect, || self.inner.settle_without_outcome(effect, state))
    }

    fn poison_epoch(&self, peer: &str, epoch: &str, reason: &str) -> Stored<()> {
        self.inner.poison_epoch(peer, epoch, reason)
    }

    fn is_epoch_poisoned(&self, peer: &str, epoch: &str) -> Stored<bool> {
        if self.has(Fault::PoisonForEveryEpoch) {
            return Ok(self.with(|db| {
                db.query_row(
                    "SELECT EXISTS (SELECT 1 FROM poisons WHERE computer = ?1)",
                    [peer],
                    |row| row.get(0),
                )
                .unwrap()
            }));
        }
        self.inner.is_epoch_poisoned(peer, epoch)
    }

    fn settled_watermark(&self, peer: &str) -> Stored<Option<EffectRef>> {
        if self.has(Fault::WatermarkPassesOpen) {
            return Ok(self.highest(peer, "<> 'open'"));
        }
        let watermark = self.inner.settled_watermark(peer)?;
        if watermark.is_none() && self.has(Fault::WatermarkOfEarlier) {
            return Ok(self.inner.earlier_watermarks(peer)?.into_iter().next());
        }
        Ok(watermark)
    }

    fn earlier_watermarks(&self, peer: &str) -> Stored<Vec<EffectRef>> {
        let mut earlier = self.inner.earlier_watermarks(peer)?;
        match self.fault {
            Fault::EarlierNotReported => earlier.clear(),
            Fault::EarlierOldestFirst => earlier.reverse(),
            Fault::EarlierWithPresent => earlier.extend(self.inner.settled_watermark(peer)?),
            Fault::EarlierPassesOpen => {
                for effect in &mut earlier {
                    effect.seq = self.with(|db| {
                        db.query_row(
                            "SELECT max(sequence) AS sequence FROM changes
                             WHERE incarnation = ?1 AND state <> 'open'",
                            [&effect.incarnation],
                            |row| from_sql(row, "sequence"),
                        )
                        .unwrap()
                    });
                }
            }
            _ => {}
        }
        Ok(earlier)
    }

    fn is_pinned(&self, peer: PublicKey) -> Stored<bool> {
        let memory = self.memory();
        // The key only seems gone while the computer counts as removed.
        let hidden = match self.fault {
            Fault::KeyBackAfterRemoval => memory.pinned.contains(&peer),
            Fault::GrantBackAfterRemoval => memory.granted.contains_key(&peer),
            _ => false,
        };
        Ok(self.inner.is_pinned(peer)?
            || hidden && !self.inner.is_tombstoned(peer)? && !memory.late_removals.contains(&peer))
    }

    fn peer_machine_id(&self, peer: PublicKey) -> Stored<Option<MachineId>> {
        if self.has(Fault::MachineNameBackAfterRemoval) {
            return Ok(self.memory().granted.get(&peer).copied().flatten());
        }
        self.inner.peer_machine_id(peer)
    }

    fn keep_first_machine_id(&self, peer: PublicKey, id: &MachineId) -> Stored<()> {
        if self.has(Fault::MachineNameReplaced) && self.inner.is_pinned(peer)? {
            return self.with(|db| save_computer(db, peer, Some(id)));
        }
        if let Some(name) = self.memory().granted.get_mut(&peer) {
            name.get_or_insert(*id);
        }
        self.inner.keep_first_machine_id(peer, id)
    }

    fn is_tombstoned(&self, peer: PublicKey) -> Stored<bool> {
        let late =
            self.has(Fault::LateRemovalRemoves) && self.memory().late_removals.contains(&peer);
        Ok(late || self.inner.is_tombstoned(peer)?)
    }

    fn pin_peer(&self, peer: PublicKey) -> Stored<()> {
        self.inner.pin_peer(peer)?;
        self.memory().pinned.insert(peer);
        Ok(())
    }
}

fn row_key(row: &RegistryRow) -> PublicKey {
    PublicKey::from_hex(&row.x25519_pubkey_hex).unwrap()
}

impl BrokenStore {
    fn break_account_change(&self, account: &str, first_of_another_account: bool) {
        match self.fault {
            Fault::AccountsCompared => {
                self.sql(&format!("UPDATE counted_by SET account = '{account}'"));
            }
            // The numbers belong to the new account then, as if it had counted them.
            Fault::OldLineageCounts => self.sql(&format!(
                "UPDATE counted_by SET account = '{account}'
                 WHERE key IN (SELECT key FROM reenrolled)"
            )),
            Fault::AccountChangeLiftsAll if first_of_another_account => {
                self.sql("DELETE FROM removals WHERE lineage IS NOT NULL");
            }
            Fault::AccountChangeLiftsFinal if first_of_another_account => {
                self.sql("DELETE FROM removals WHERE lineage IS NULL");
            }
            _ => {}
        }
    }

    fn break_row(&self, row: &mut RegistryRow) -> Stored<()> {
        let key = row_key(row);
        self.memory().rows.insert(key);
        if !self.inner.is_tombstoned(key)? {
            return Ok(());
        }
        match self.fault {
            Fault::OldRowLiftsRemoval if !row.reenrolled_after_tombstone => self.sql(&format!(
                "DELETE FROM removals WHERE key = '{}'",
                key.to_hex()
            )),
            Fault::NothingLiftsRemoval => row.reenrolled_after_tombstone = false,
            Fault::SameEnrollmentLiftsRemoval => {
                let lineage = row.supersession_generation.as_ref().unwrap();
                row.supersession_generation = Some((lineage.parse_u64().unwrap() + 1).into());
            }
            _ => {}
        }
        Ok(())
    }
}

impl RegistryStore for BrokenStore {
    fn apply_registry(
        &self,
        account: &str,
        local_key: PublicKey,
        update: RegistryUpdate,
    ) -> Stored<()> {
        let first_of_another_account = {
            let accounts = &mut self.memory().accounts;
            accounts.insert(account.into()) && accounts.len() > 1
        };
        self.break_account_change(account, first_of_another_account);
        let mut update = update.into_view();
        let mut removed = None;
        match &mut update {
            RegistryUpdateView::Snapshot { rows, retained, .. } => {
                match self.fault {
                    Fault::SnapshotOnlyAdds => retained.extend(&self.memory().rows),
                    Fault::SnapshotDropsLeftOut => retained.clear(),
                    _ => {}
                }
                rows.iter_mut().try_for_each(|row| self.break_row(row))?;
            }
            RegistryUpdateView::Delta { change, row, .. } => {
                if self.has(Fault::RemovedRowStays) && *change == RegistryChange::Removed
                    || self.has(Fault::UpdateIgnored) && *change == RegistryChange::Updated
                {
                    return Ok(());
                }
                self.break_row(row)?;
            }
            RegistryUpdateView::Tombstone(record) => {
                let generation = (
                    record.x25519_pubkey_hex.clone(),
                    record.generation.as_str().to_owned(),
                );
                let used = !self.memory().generations.insert(generation);
                if used && self.has(Fault::OldGenerationCounts) {
                    return Ok(());
                }
                if self.has(Fault::FinalRemovalLifted) {
                    record
                        .supersession_generation
                        .get_or_insert_with(|| 1_u64.into());
                }
                if self.has(Fault::LastRemovalWins) {
                    let lineage = record
                        .supersession_generation
                        .as_ref()
                        .map_or("NULL", |n| n.as_str());
                    self.sql(&format!(
                        "UPDATE removals SET lineage = {} WHERE key = '{}'",
                        lineage, record.x25519_pubkey_hex
                    ));
                }
                removed = Some(PublicKey::from_hex(&record.x25519_pubkey_hex).unwrap());
            }
        }
        let before = removed
            .map(|key| {
                Ok::<_, StoreError>((self.inner.is_pinned(key)?, self.inner.pairing_record(key)?))
            })
            .transpose()?;
        self.inner
            .apply_registry(account, local_key, RegistryUpdate::verified(update))?;
        let (Some(key), Some((was_pinned, record))) = (removed, before) else {
            return Ok(());
        };
        let stored: i64 = self.with(|db| {
            db.query_row("SELECT count(*) FROM removals", [], |row| row.get(0))
                .unwrap()
        });
        let mut memory = self.memory();
        let repeated = std::mem::replace(&mut memory.removals, stored) == stored;
        if !repeated && !self.inner.is_tombstoned(key)? {
            memory.late_removals.insert(key);
        }
        let late = memory.late_removals.contains(&key);
        match self.fault {
            Fault::RepeatedRemovalEndsPairing if repeated && memory.pinned.contains(&key) => {
                self.forget(key);
            }
            Fault::RepeatedRemovalEndsGrant if repeated && memory.granted.contains_key(&key) => {
                self.forget(key);
            }
            Fault::LateRemovalKeepsKey if late && was_pinned => {
                self.with(|db| save_computer(db, key, None))?;
            }
            Fault::RemovalDeletesChanges => self.sql("DELETE FROM changes"),
            Fault::RemovalSettlesChanges => {
                self.sql("UPDATE changes SET state = 'not_sent' WHERE state = 'open'");
            }
            Fault::RemovalDeletesPoisons => self.sql("DELETE FROM poisons"),
            Fault::RecordBackAfterRemoval => {
                if let Some(record) = record {
                    self.with(|db| save_record(db, &record))?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn registry_row(&self, account: &str, peer: PublicKey) -> Stored<Option<RegistryRow>> {
        if self.has(Fault::AccountsMixed) {
            for account in &self.memory().accounts {
                if let Some(row) = self.inner.registry_row(account, peer)? {
                    return Ok(Some(row));
                }
            }
        }
        self.inner.registry_row(account, peer)
    }
}

impl BrokenStore {
    fn forget(&self, key: PublicKey) {
        self.sql(&format!(
            "DELETE FROM saved_computers WHERE key = '{}'",
            key.to_hex()
        ));
    }
}

impl RemotePairingStore for BrokenStore {
    fn begin_pairing(&self, start: PairingStart) -> Stored<()> {
        let record = self.inner.pairing_record(start.target)?;
        match (self.fault, record) {
            (Fault::ReceiptBlocksStart, Some(PairingRecord::Matched(_))) => return Ok(()),
            (Fault::OneRecordForAll, _) => self.sql("DELETE FROM pairings"),
            _ => {}
        }
        self.inner.begin_pairing(start)
    }

    fn begin_batch_pairing(&self, start: PairingStart) -> Stored<bool> {
        let record = self.inner.pairing_record(start.target)?;
        let pinned = self.inner.is_pinned(start.target)?;
        let removed = self.inner.is_tombstoned(start.target)?;
        let forced = match self.fault {
            Fault::BatchReplacesPaired => pinned,
            Fault::BatchReplacesReceipt => matches!(record, Some(PairingRecord::Matched(_))),
            Fault::BatchStartsRemoved => removed,
            _ => false,
        };
        if forced {
            self.inner.begin_pairing(start)?;
            return Ok(true);
        }
        let begun = self.inner.begin_batch_pairing(start)?;
        if begun && self.has(Fault::BatchStartLost) {
            self.with(|db| delete_record(db, start.target))?;
        }
        Ok(begun)
    }

    fn pairing_record(&self, target: PublicKey) -> Stored<Option<PairingRecord>> {
        self.inner.pairing_record(target)
    }

    fn replace_pairing(
        &self,
        expected: &PairingRecord,
        next: Option<PairingRecord>,
    ) -> Stored<bool> {
        let target = expected.start().target;
        let current = self.inner.pairing_record(target)?;
        match (self.fault, current, &next) {
            (Fault::AnyRecordReplaced, Some(current), _) => {
                self.inner.replace_pairing(&current, next)
            }
            (Fault::RemovedGetsRecord, _, Some(next)) if self.inner.is_tombstoned(target)? => {
                self.with(|db| save_record(db, next))?;
                Ok(true)
            }
            _ => self.inner.replace_pairing(expected, next),
        }
    }

    fn commit_pairing_grant(&self, expected: &PairingReceipt) -> Stored<bool> {
        self.commit_pairing_grant_with_machine_id(expected, None)
    }

    fn commit_pairing_grant_with_machine_id(
        &self,
        expected: &PairingReceipt,
        machine_id: Option<&MachineId>,
    ) -> Stored<bool> {
        let target = expected.start.target;
        let mut receipt = *expected;
        let mut machine_id = machine_id.copied();
        match (self.fault, self.inner.pairing_record(target)?) {
            (Fault::AnyReceiptGrants, Some(PairingRecord::Matched(saved))) => receipt = saved,
            (Fault::ExpiredReceiptGrants, Some(PairingRecord::Matched(_)))
                if !receipt.is_unexpired() =>
            {
                receipt.matched_at = SystemTime::now();
                self.with(|db| save_record(db, &PairingRecord::Matched(receipt)))?;
            }
            (Fault::RemovedIsGranted, _) if self.inner.is_tombstoned(target)? => {
                self.with(|db| save_computer(db, target, None))?;
                return Ok(true);
            }
            (Fault::MachineNameInherited, _) if machine_id.is_none() => {
                machine_id = self.inner.peer_machine_id(target)?;
            }
            _ => {}
        }
        let granted = self
            .inner
            .commit_pairing_grant_with_machine_id(&receipt, machine_id.as_ref())?;
        if granted {
            self.memory().granted.insert(target, machine_id);
            if self.has(Fault::GrantKeepsReceipt) {
                self.with(|db| save_record(db, &PairingRecord::Matched(receipt)))?;
            }
        }
        Ok(granted)
    }
}

impl CredentialStore for BrokenStore {
    fn renewal_token(&self) -> Stored<String> {
        self.inner.renewal_token()
    }

    fn account_pin(&self) -> Stored<Option<(String, AccountSigningKeyPin)>> {
        self.inner.account_pin()
    }

    fn publish_sign_in(&self, token: String, pin: AccountSigningKeyPin) -> Stored<()> {
        if self.has(Fault::OldAccountStays) && self.inner.account_pin()?.is_some() {
            self.sql(&format!("UPDATE sign_in SET token = '{token}'"));
            return Ok(());
        }
        self.inner.publish_sign_in(token, pin)
    }

    fn renew(&self, expected: &str, replacement: String) -> Stored<bool> {
        let current = self.inner.renewal_token()?;
        let expected = if self.has(Fault::AnyTokenRenewed) {
            &current
        } else {
            expected
        };
        let renewed = self.inner.renew(expected, replacement.clone())?;
        if renewed {
            self.memory().renewal = Some((current, replacement));
            if self.has(Fault::RenewalDropsAccount) {
                self.sql("UPDATE sign_in SET account = NULL");
            }
        }
        Ok(renewed)
    }

    fn persist_renewal(&self) -> Stored<()> {
        if let (true, Some((_, token))) =
            (self.has(Fault::RenewalBeatsSignIn), &self.memory().renewal)
        {
            self.sql(&format!("UPDATE sign_in SET token = '{token}'"));
        }
        self.inner.persist_renewal()
    }
}
