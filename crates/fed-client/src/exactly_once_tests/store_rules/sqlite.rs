//! A small store in one SQLite file, with all four storage traits.
//!
//! It is only for tests, but it is written to be read as an example of a store
//! that keeps the rules in `store_rules`. Each method that must be all or
//! nothing is one transaction.

use std::{
    path::Path,
    sync::{Mutex, MutexGuard},
    time::{Duration, UNIX_EPOCH},
};

use fed_core::{
    cpair::MachineId,
    frame::{CallFrameKind, EffectRef},
    identity::PublicKey,
    rdv::{AccountSigningKeyPin, DecimalString, LocalTombstoneRecord, RegistryChange, RegistryRow},
    remote_pair::{Attempt, Binding, Class, ConfirmerName, Window},
};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use serde_json::{json, Value};

use crate::{
    control::{RegistryStore, RegistryUpdate, RegistryUpdateView},
    enrollment::enrollment_account,
    remote_pairing::{
        PairingClaim, PairingReceipt, PairingRecord, PairingStart, RemotePairingStore,
    },
    ClientStore, CredentialStore, PeerEpoch, SendLogRow, SendLogState, SettlementTransition,
    StoreError, StoreIdentity, UnrecordedSettlement,
};

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS identity (
        only_row        INTEGER PRIMARY KEY CHECK (only_row = 1),
        incarnation     TEXT NOT NULL,
        ledger_epoch    TEXT NOT NULL,
        last_sequence   INTEGER NOT NULL DEFAULT 0,
        last_generation INTEGER NOT NULL DEFAULT 0
    );
    -- The send log. `state` is open, recorded, not_sent or ambiguous.
    CREATE TABLE IF NOT EXISTS changes (
        incarnation          TEXT NOT NULL,
        sequence             INTEGER NOT NULL,
        computer             TEXT NOT NULL,
        computer_incarnation TEXT,
        computer_epoch       TEXT,
        module               TEXT NOT NULL,
        name                 TEXT NOT NULL,
        state                TEXT NOT NULL DEFAULT 'open',
        kind                 TEXT,
        body                 BLOB,
        is_binary            INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (incarnation, sequence)
    );
    CREATE TABLE IF NOT EXISTS poisons (
        computer TEXT NOT NULL,
        epoch    TEXT NOT NULL,
        reason   TEXT NOT NULL,
        PRIMARY KEY (computer, epoch)
    );
    CREATE TABLE IF NOT EXISTS saved_computers (
        key        TEXT PRIMARY KEY,
        machine_id BLOB
    );
    CREATE TABLE IF NOT EXISTS pairings (
        target TEXT PRIMARY KEY,
        record TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS devices (
        account TEXT NOT NULL,
        key     TEXT NOT NULL,
        row     TEXT NOT NULL,
        PRIMARY KEY (account, key)
    );
    -- Every tombstone that was taken in. A NULL lineage is a final removal.
    CREATE TABLE IF NOT EXISTS removals (
        key        TEXT NOT NULL,
        generation INTEGER NOT NULL,
        lineage    INTEGER,
        PRIMARY KEY (key, generation)
    );
    -- The highest lineage of a computer that joined again after a removal.
    CREATE TABLE IF NOT EXISTS reenrolled (
        key     TEXT PRIMARY KEY,
        lineage INTEGER NOT NULL
    );
    -- The account whose service counted a computer's removals and lineages.
    CREATE TABLE IF NOT EXISTS counted_by (
        key     TEXT PRIMARY KEY,
        account TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sign_in (
        only_row   INTEGER PRIMARY KEY CHECK (only_row = 1),
        token      TEXT NOT NULL,
        account    TEXT,
        key_id     TEXT,
        public_key TEXT
    );
";

type Stored<T> = Result<T, StoreError>;

fn failed(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> StoreError {
    StoreError::Backend(error.into())
}

pub(super) struct SqliteStore {
    connection: Mutex<Connection>,
    /// A renewal that couldn't be written: the old token and the new one. The
    /// service may refuse the old one already, so the new one must not be lost.
    unsaved_renewal: Mutex<Option<(String, String)>>,
}

/// Whether a backup can bring older files of the store back; see [`ClientStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Backup {
    /// The files are kept out of every backup, so one incarnation is enough.
    Never,
    Possible,
}

impl SqliteStore {
    pub(super) fn open(path: &Path, backup: Backup) -> Stored<Self> {
        let mut connection = Connection::open(path).map_err(failed)?;
        // FULL makes each commit wait until the disk really has the data. With
        // less, a power cut could take back a change that this store has
        // already reported as saved, and the app would forget that it ran.
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(failed)?;
        let setup = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failed)?;
        setup.execute_batch(SCHEMA).map_err(failed)?;
        // A new file gets its identity here, before anyone can read it.
        setup
            .execute(
                "INSERT OR IGNORE INTO identity (only_row, incarnation, ledger_epoch)
                 VALUES (1, ?1, ?2)",
                [random_uuid(), random_uuid()],
            )
            .map_err(failed)?;
        // The file may be an older copy of itself. Under a new incarnation, the
        // numbers that this app used after the copy was made can't come back.
        // The two counters go on, and the rows in `changes` keep the incarnation
        // that they have.
        if backup == Backup::Possible {
            setup
                .execute("UPDATE identity SET incarnation = ?1", [random_uuid()])
                .map_err(failed)?;
        }
        setup.commit().map_err(failed)?;
        Ok(Self {
            connection: Mutex::new(connection),
            unsaved_renewal: Mutex::default(),
        })
    }

    pub(super) fn connection(&self) -> Stored<MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|_| failed("an earlier call panicked while it used the store"))
    }

    fn read<T>(&self, read: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Stored<T> {
        read(&*self.connection()?).map_err(failed)
    }

    /// Run `change` as one transaction. Nothing of it stays if it fails.
    /// `Immediate` takes the write lock first, so what `change` reads can't be
    /// changed by anyone else before it writes.
    fn write<T>(&self, change: impl FnOnce(&Transaction<'_>) -> Stored<T>) -> Stored<T> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failed)?;
        let result = change(&transaction)?;
        transaction.commit().map_err(failed)?;
        Ok(result)
    }

    fn settle(
        &self,
        effect: &EffectRef,
        state: &str,
        outcome: Option<(&str, &[u8], bool)>,
    ) -> Stored<SettlementTransition> {
        let (kind, body, is_binary) = match outcome {
            Some((kind, body, is_binary)) => (Some(kind), Some(body), is_binary),
            None => (None, None, false),
        };
        self.write(|tx| {
            // Only an open change is settled, so the first settlement wins.
            let settled = tx
                .execute(
                    "UPDATE changes SET state = ?3, kind = ?4, body = ?5, is_binary = ?6
                     WHERE incarnation = ?1 AND sequence = ?2 AND state = 'open'",
                    params![
                        effect.incarnation,
                        to_sql(effect.seq)?,
                        state,
                        kind,
                        body,
                        is_binary
                    ],
                )
                .map_err(failed)?;
            if settled == 1 {
                return Ok(SettlementTransition::Applied);
            }
            let same: bool = tx
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM changes
                     WHERE incarnation = ?1 AND sequence = ?2 AND state = ?3
                       AND kind IS ?4 AND body IS ?5 AND is_binary = ?6)",
                    params![
                        effect.incarnation,
                        to_sql(effect.seq)?,
                        state,
                        kind,
                        body,
                        is_binary
                    ],
                    |row| row.get(0),
                )
                .map_err(failed)?;
            Ok(if same {
                SettlementTransition::AlreadyTerminal
            } else {
                SettlementTransition::Conflict
            })
        })
    }
}

fn random_uuid() -> String {
    let mut bytes = rand::random::<[u8; 16]>();
    // The bits that mark a random UUID (version 4) in the standard layout.
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex = hex::encode(bytes);
    let (head, groups) = (&hex[..8], [&hex[8..12], &hex[12..16], &hex[16..20]]);
    format!("{head}-{}-{}", groups.join("-"), &hex[20..])
}

/// SQLite's integers are signed, so a number above `i64::MAX` is refused
/// instead of being saved as a negative one.
fn to_sql(number: u64) -> Stored<i64> {
    i64::try_from(number).map_err(failed)
}

pub(super) fn from_sql(row: &Row<'_>, column: &str) -> rusqlite::Result<u64> {
    let index = row.as_ref().column_index(column)?;
    let number: i64 = row.get(index)?;
    u64::try_from(number).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, number))
}

fn decimal(number: &DecimalString) -> Stored<i64> {
    to_sql(number.parse_u64().map_err(failed)?)
}

fn change_row(row: &Row<'_>) -> rusqlite::Result<SendLogRow> {
    let state: String = row.get("state")?;
    Ok(SendLogRow {
        incarnation: row.get("incarnation")?,
        seq: from_sql(row, "sequence")?,
        peer_incarnation: row.get("computer_incarnation")?,
        peer_ledger_epoch: row.get("computer_epoch")?,
        state: match state.as_str() {
            "open" => SendLogState::Unsettled,
            "not_sent" => SendLogState::NotSent,
            "ambiguous" => SendLogState::Ambiguous,
            _ => SendLogState::Recorded {
                kind: row.get("kind")?,
                body: row.get("body")?,
                binary: row.get("is_binary")?,
            },
        },
    })
}

fn effect_ref(row: &Row<'_>) -> rusqlite::Result<EffectRef> {
    Ok(EffectRef {
        incarnation: row.get("incarnation")?,
        seq: from_sql(row, "sequence")?,
    })
}

impl ClientStore for SqliteStore {
    fn local_identity(&self) -> Stored<StoreIdentity> {
        self.read(|db| {
            db.query_row(
                "SELECT incarnation, ledger_epoch FROM identity",
                [],
                |row| {
                    Ok(StoreIdentity {
                        incarnation: row.get(0)?,
                        ledger_epoch: row.get(1)?,
                    })
                },
            )
        })
    }

    fn next_sequence(&self) -> Stored<u64> {
        // One statement raises the number and reads it, so no other caller can
        // get the same one.
        self.read(|db| {
            db.query_row(
                "UPDATE identity SET last_sequence = last_sequence + 1 RETURNING last_sequence",
                [],
                |row| from_sql(row, "last_sequence"),
            )
        })
    }

    fn next_catalog_generation(&self) -> Stored<u64> {
        self.read(|db| {
            db.query_row(
                "UPDATE identity SET last_generation = last_generation + 1
                 RETURNING last_generation",
                [],
                |row| from_sql(row, "last_generation"),
            )
        })
    }

    fn record_intent(
        &self,
        peer: &PeerEpoch,
        effect: &EffectRef,
        module: &str,
        name: &str,
    ) -> Stored<()> {
        self.write(|tx| {
            tx.execute(
                "INSERT INTO changes (incarnation, sequence, computer, computer_incarnation,
                                      computer_epoch, module, name)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    effect.incarnation,
                    to_sql(effect.seq)?,
                    peer.fingerprint,
                    peer.incarnation,
                    peer.ledger_epoch,
                    module,
                    name
                ],
            )
            .map_err(failed)?;
            Ok(())
        })
    }

    fn effect(&self, effect: &EffectRef) -> Stored<Option<SendLogRow>> {
        let sequence = to_sql(effect.seq)?;
        self.read(|db| {
            db.query_row(
                "SELECT * FROM changes WHERE incarnation = ?1 AND sequence = ?2",
                params![effect.incarnation, sequence],
                change_row,
            )
            .optional()
        })
    }

    fn unsettled(&self, peer: &str) -> Stored<Vec<SendLogRow>> {
        self.read(|db| {
            db.prepare(
                "SELECT * FROM changes WHERE computer = ?1 AND state = 'open' ORDER BY sequence",
            )?
            .query_map([peer], change_row)?
            .collect()
        })
    }

    fn has_unsettled(&self, peer: &str) -> Stored<bool> {
        self.read(|db| {
            db.query_row(
                "SELECT EXISTS (SELECT 1 FROM changes WHERE computer = ?1 AND state = 'open')",
                [peer],
                |row| row.get(0),
            )
        })
    }

    fn recorded_sentinel(&self, peer: &str, epoch: &str) -> Stored<Option<EffectRef>> {
        self.read(|db| {
            db.query_row(
                "SELECT incarnation, sequence FROM changes
                 WHERE computer = ?1 AND computer_epoch = ?2 AND state = 'recorded'
                 ORDER BY sequence DESC LIMIT 1",
                [peer, epoch],
                effect_ref,
            )
            .optional()
        })
    }

    fn settle_recorded(
        &self,
        effect: &EffectRef,
        kind: CallFrameKind,
        body: &[u8],
        binary: bool,
    ) -> Stored<SettlementTransition> {
        self.settle(effect, "recorded", Some((kind.as_str(), body, binary)))
    }

    fn settle_without_outcome(
        &self,
        effect: &EffectRef,
        state: UnrecordedSettlement,
    ) -> Stored<SettlementTransition> {
        let state = match state {
            UnrecordedSettlement::NotSent => "not_sent",
            UnrecordedSettlement::Ambiguous => "ambiguous",
        };
        self.settle(effect, state, None)
    }

    fn poison_epoch(&self, peer: &str, epoch: &str, reason: &str) -> Stored<()> {
        self.write(|tx| {
            tx.execute(
                "INSERT OR IGNORE INTO poisons (computer, epoch, reason) VALUES (?1, ?2, ?3)",
                [peer, epoch, reason],
            )
            .map_err(failed)?;
            Ok(())
        })
    }

    fn is_epoch_poisoned(&self, peer: &str, epoch: &str) -> Stored<bool> {
        self.read(|db| {
            db.query_row(
                "SELECT EXISTS (SELECT 1 FROM poisons WHERE computer = ?1 AND epoch = ?2)",
                [peer, epoch],
                |row| row.get(0),
            )
        })
    }

    fn settled_watermark(&self, peer: &str) -> Stored<Option<EffectRef>> {
        self.read(|db| {
            db.query_row(
                "SELECT incarnation, sequence FROM changes AS settled
                 WHERE computer = ?1 AND incarnation = (SELECT incarnation FROM identity)
                   AND NOT EXISTS (
                     SELECT 1 FROM changes AS earlier
                     WHERE earlier.computer = settled.computer
                       AND earlier.incarnation = settled.incarnation
                       AND earlier.sequence <= settled.sequence
                       AND earlier.state = 'open')
                 ORDER BY sequence DESC LIMIT 1",
                [peer],
                effect_ref,
            )
            .optional()
        })
    }

    fn earlier_watermarks(&self, peer: &str) -> Stored<Vec<EffectRef>> {
        // The numbers go on over a new incarnation, so the incarnation with the
        // highest one is the newest.
        self.read(|db| {
            db.prepare(
                "SELECT incarnation, max(sequence) AS sequence FROM changes AS settled
                 WHERE computer = ?1 AND incarnation != (SELECT incarnation FROM identity)
                   AND NOT EXISTS (
                     SELECT 1 FROM changes AS earlier
                     WHERE earlier.computer = settled.computer
                       AND earlier.incarnation = settled.incarnation
                       AND earlier.sequence <= settled.sequence
                       AND earlier.state = 'open')
                 GROUP BY incarnation ORDER BY sequence DESC LIMIT 64",
            )?
            .query_map([peer], effect_ref)?
            .collect()
        })
    }

    fn is_pinned(&self, peer: PublicKey) -> Stored<bool> {
        self.read(|db| is_saved(db, peer))
    }

    fn peer_machine_id(&self, peer: PublicKey) -> Stored<Option<MachineId>> {
        self.read(|db| {
            db.query_row(
                "SELECT machine_id FROM saved_computers WHERE key = ?1",
                [peer.to_hex()],
                |row| row.get(0),
            )
            .optional()
            .map(Option::flatten)
        })
    }

    fn keep_first_machine_id(&self, peer: PublicKey, id: &MachineId) -> Stored<()> {
        self.write(|tx| {
            tx.execute(
                "UPDATE saved_computers SET machine_id = ?2 WHERE key = ?1 AND machine_id IS NULL",
                params![peer.to_hex(), id],
            )
            .map(drop)
            .map_err(failed)
        })
    }

    fn is_tombstoned(&self, peer: PublicKey) -> Stored<bool> {
        self.read(|db| is_removed(db, peer))
    }

    fn pin_peer(&self, peer: PublicKey) -> Stored<()> {
        self.write(|tx| {
            if is_removed(tx, peer).map_err(failed)? {
                return Err(failed("the account removed this computer"));
            }
            save_computer(tx, peer, None)
        })
    }
}

fn is_saved(db: &Connection, key: PublicKey) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS (SELECT 1 FROM saved_computers WHERE key = ?1)",
        [key.to_hex()],
        |row| row.get(0),
    )
}

/// A removal counts until an enrollment with a higher lineage follows it, and
/// one without a lineage counts for good.
fn is_removed(db: &Connection, key: PublicKey) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM removals LEFT JOIN reenrolled USING (key)
             WHERE key = ?1 AND (removals.lineage IS NULL
                                 OR reenrolled.lineage IS NULL
                                 OR reenrolled.lineage <= removals.lineage))",
        [key.to_hex()],
        |row| row.get(0),
    )
}

pub(super) fn save_computer(
    db: &Connection,
    key: PublicKey,
    machine_id: Option<&MachineId>,
) -> Stored<()> {
    db.execute(
        "INSERT OR REPLACE INTO saved_computers (key, machine_id) VALUES (?1, ?2)",
        params![key.to_hex(), machine_id],
    )
    .map_err(failed)?;
    Ok(())
}

impl RegistryStore for SqliteStore {
    fn apply_registry(
        &self,
        account_binding: &str,
        _local_key: PublicKey,
        update: RegistryUpdate,
    ) -> Stored<()> {
        self.write(|tx| match update.into_view() {
            RegistryUpdateView::Snapshot { rows, retained, .. } => {
                let listed: Vec<String> = tx
                    .prepare("SELECT key FROM devices WHERE account = ?1")
                    .and_then(|mut query| {
                        query.query_map([account_binding], |r| r.get(0))?.collect()
                    })
                    .map_err(failed)?;
                for key in listed {
                    if !retained.contains(&PublicKey::from_hex(&key).map_err(failed)?) {
                        delete_row(tx, account_binding, &key)?;
                    }
                }
                rows.iter()
                    .try_for_each(|row| save_row(tx, account_binding, row))
            }
            RegistryUpdateView::Delta {
                change: RegistryChange::Removed,
                row,
                ..
            } => delete_row(tx, account_binding, &row.x25519_pubkey_hex),
            RegistryUpdateView::Delta { row, .. } => save_row(tx, account_binding, &row),
            RegistryUpdateView::Tombstone(record) => take_in_removal(tx, account_binding, &record),
        })
    }

    fn registry_row(&self, account_binding: &str, peer: PublicKey) -> Stored<Option<RegistryRow>> {
        let row: Option<String> = self.read(|db| {
            db.query_row(
                "SELECT row FROM devices WHERE account = ?1 AND key = ?2",
                [account_binding, &peer.to_hex()],
                |row| row.get(0),
            )
            .optional()
        })?;
        row.map(|row| serde_json::from_str(&row).map_err(failed))
            .transpose()
    }
}

fn delete_row(db: &Connection, account: &str, key: &str) -> Stored<()> {
    db.execute(
        "DELETE FROM devices WHERE account = ?1 AND key = ?2",
        [account, key],
    )
    .map_err(failed)?;
    Ok(())
}

/// Every account counts from 1. Forget what another one counted for this
/// computer, before anything is compared. A removal without a lineage is final
/// in every account.
fn count_for(db: &Connection, account: &str, key: PublicKey) -> Stored<()> {
    let key = key.to_hex();
    let changed = db
        .execute(
            "INSERT INTO counted_by (key, account) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET account = excluded.account
             WHERE account <> excluded.account",
            [&key, account],
        )
        .map_err(failed)?;
    if changed == 1 {
        for delete in [
            "DELETE FROM removals WHERE key = ?1 AND lineage IS NOT NULL",
            "DELETE FROM reenrolled WHERE key = ?1",
        ] {
            db.execute(delete, [&key]).map_err(failed)?;
        }
    }
    Ok(())
}

fn save_row(db: &Connection, account: &str, row: &RegistryRow) -> Stored<()> {
    let key = PublicKey::from_hex(&row.x25519_pubkey_hex).map_err(failed)?;
    count_for(db, account, key)?;
    if let (true, Some(lineage)) = (row.reenrolled_after_tombstone, &row.supersession_generation) {
        db.execute(
            "INSERT INTO reenrolled (key, lineage) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET lineage = max(lineage, excluded.lineage)",
            params![key.to_hex(), decimal(lineage)?],
        )
        .map_err(failed)?;
    }
    // A late or replayed row of a removed computer brings nothing back.
    if is_removed(db, key).map_err(failed)? {
        return Ok(());
    }
    db.execute(
        "INSERT OR REPLACE INTO devices (account, key, row) VALUES (?1, ?2, ?3)",
        [
            account,
            &key.to_hex(),
            &serde_json::to_string(row).map_err(failed)?,
        ],
    )
    .map_err(failed)?;
    Ok(())
}

/// A removal ends the pairing with this computer for good. The send log and the
/// poisons stay, because a change that is still open may have run.
fn take_in_removal(db: &Connection, account: &str, record: &LocalTombstoneRecord) -> Stored<()> {
    let key = PublicKey::from_hex(&record.x25519_pubkey_hex).map_err(failed)?;
    count_for(db, account, key)?;
    let lineage = record
        .supersession_generation
        .as_ref()
        .map(decimal)
        .transpose()?;
    let new = db
        .execute(
            "INSERT OR IGNORE INTO removals (key, generation, lineage) VALUES (?1, ?2, ?3)",
            params![key.to_hex(), decimal(&record.generation)?, lineage],
        )
        .map_err(failed)?;
    if new == 0 {
        // The service repeats a removal until it is acknowledged. The person
        // may have paired again since the first time.
        return Ok(());
    }
    // The key and the machine name are one row.
    for delete in [
        "DELETE FROM saved_computers WHERE key = ?1",
        "DELETE FROM pairings WHERE target = ?1",
    ] {
        db.execute(delete, [key.to_hex()]).map_err(failed)?;
    }
    // The row of a newer enrollment can arrive before the removal, and stays.
    if is_removed(db, key).map_err(failed)? {
        db.execute("DELETE FROM devices WHERE key = ?1", [key.to_hex()])
            .map_err(failed)?;
    }
    Ok(())
}

impl RemotePairingStore for SqliteStore {
    fn begin_pairing(&self, start: PairingStart) -> Stored<()> {
        self.write(|tx| save_record(tx, &PairingRecord::Pending(start)))
    }

    fn begin_batch_pairing(&self, start: PairingStart) -> Stored<bool> {
        self.write(|tx| {
            if is_removed(tx, start.target).map_err(failed)? {
                return Err(failed("the account removed this computer"));
            }
            if is_saved(tx, start.target).map_err(failed)?
                || matches!(
                    saved_record(tx, start.target)?,
                    Some(PairingRecord::Matched(_))
                )
            {
                return Ok(false);
            }
            save_record(tx, &PairingRecord::Pending(start))?;
            Ok(true)
        })
    }

    fn pairing_record(&self, target: PublicKey) -> Stored<Option<PairingRecord>> {
        saved_record(&*self.connection()?, target)
    }

    fn replace_pairing(
        &self,
        expected: &PairingRecord,
        next: Option<PairingRecord>,
    ) -> Stored<bool> {
        let target = expected.start().target;
        self.write(|tx| {
            if saved_record(tx, target)?.as_ref() != Some(expected) {
                return Ok(false);
            }
            let Some(next) = next else {
                delete_record(tx, target)?;
                return Ok(true);
            };
            if next.start().target != target {
                return Err(failed("the new record is for another computer"));
            }
            if is_removed(tx, target).map_err(failed)? {
                return Err(failed("the account removed this computer"));
            }
            save_record(tx, &next)?;
            Ok(true)
        })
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
        self.write(|tx| {
            if saved_record(tx, target)? != Some(PairingRecord::Matched(*expected))
                || !expected.is_unexpired()
                || is_removed(tx, target).map_err(failed)?
            {
                return Ok(false);
            }
            save_computer(tx, target, machine_id)?;
            delete_record(tx, target)?;
            Ok(true)
        })
    }
}

fn saved_record(db: &Connection, target: PublicKey) -> Stored<Option<PairingRecord>> {
    let record: Option<String> = db
        .query_row(
            "SELECT record FROM pairings WHERE target = ?1",
            [target.to_hex()],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed)?;
    record
        .map(|record| {
            serde_json::from_str(&record)
                .ok()
                .and_then(|record| record_from_json(target, &record))
                .ok_or_else(|| failed("a saved pairing record can't be read"))
        })
        .transpose()
}

pub(super) fn save_record(db: &Connection, record: &PairingRecord) -> Stored<()> {
    db.execute(
        "INSERT OR REPLACE INTO pairings (target, record) VALUES (?1, ?2)",
        [
            record.start().target.to_hex(),
            record_to_json(record)?.to_string(),
        ],
    )
    .map_err(failed)?;
    Ok(())
}

pub(super) fn delete_record(db: &Connection, target: PublicKey) -> Stored<()> {
    db.execute("DELETE FROM pairings WHERE target = ?1", [target.to_hex()])
        .map_err(failed)?;
    Ok(())
}

fn record_to_json(record: &PairingRecord) -> Stored<Value> {
    let start = record.start();
    let mut value = json!({
        "id": hex::encode(start.id),
        "class": start.class.as_str(),
    });
    let window = |window: Window| json!([hex::encode(window.id), window.generation]);
    match record {
        PairingRecord::Pending(_) => value["state"] = "pending".into(),
        PairingRecord::Claimed(claim) | PairingRecord::Consumed(claim) => {
            let consumed = matches!(record, PairingRecord::Consumed(_));
            value["state"] = if consumed { "consumed" } else { "claimed" }.into();
            value["window"] = window(claim.binding.window);
            value["window_class"] = claim.binding.class.as_str().into();
            value["confirmer_key"] = hex::encode(claim.binding.confirmer_key).into();
            value["confirmer_name"] = claim.binding.confirmer_name.as_str().into();
            value["handshake_hash"] = hex::encode(claim.handshake_hash).into();
        }
        PairingRecord::Matched(receipt) => {
            // Keep the full time: the library compares whole records.
            let matched_at = receipt
                .matched_at
                .duration_since(UNIX_EPOCH)
                .map_err(failed)?;
            value["state"] = "matched".into();
            value["window"] = window(receipt.attempt.window);
            value["transcript_hash"] = hex::encode(receipt.attempt.transcript_hash).into();
            value["matched_at"] = json!([matched_at.as_secs(), matched_at.subsec_nanos()]);
        }
    }
    Ok(value)
}

/// `None` if the value isn't one that [`record_to_json`] writes.
fn record_from_json(target: PublicKey, value: &Value) -> Option<PairingRecord> {
    fn bytes<const N: usize>(value: &Value) -> Option<[u8; N]> {
        hex::decode(value.as_str()?).ok()?.try_into().ok()
    }
    let class = |value: &Value| {
        [Class::Phone, Class::App]
            .into_iter()
            .find(|class| value.as_str() == Some(class.as_str()))
    };
    let window = || {
        Some(Window {
            id: bytes(&value["window"][0])?,
            generation: serde_json::from_value(value["window"][1].clone()).ok()?,
        })
    };
    let start = PairingStart {
        id: bytes(&value["id"])?,
        target,
        class: class(&value["class"])?,
    };
    let claim = || {
        Some(PairingClaim {
            start,
            binding: Binding {
                window: window()?,
                class: class(&value["window_class"])?,
                confirmer_key: bytes(&value["confirmer_key"])?,
                confirmer_name: ConfirmerName::new(value["confirmer_name"].as_str()?.into())
                    .ok()?,
            },
            handshake_hash: bytes(&value["handshake_hash"])?,
        })
    };
    Some(match value["state"].as_str()? {
        "pending" => PairingRecord::Pending(start),
        "claimed" => PairingRecord::Claimed(claim()?),
        "consumed" => PairingRecord::Consumed(claim()?),
        "matched" => PairingRecord::Matched(PairingReceipt {
            start,
            attempt: Attempt {
                window: window()?,
                transcript_hash: bytes(&value["transcript_hash"])?,
            },
            matched_at: UNIX_EPOCH
                + Duration::new(
                    value["matched_at"][0].as_u64()?,
                    value["matched_at"][1].as_u64()?.try_into().ok()?,
                ),
        }),
        _ => return None,
    })
}

impl CredentialStore for SqliteStore {
    fn renewal_token(&self) -> Stored<String> {
        self.read(|db| db.query_row("SELECT token FROM sign_in", [], |row| row.get(0)))
    }

    fn account_pin(&self) -> Stored<Option<(String, AccountSigningKeyPin)>> {
        self.read(|db| {
            db.query_row(
                "SELECT account, key_id, public_key FROM sign_in WHERE account IS NOT NULL",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        AccountSigningKeyPin {
                            key_id: row.get(1)?,
                            ed25519_pubkey_hex: row.get(2)?,
                        },
                    ))
                },
            )
            .optional()
        })
    }

    fn publish_sign_in(&self, token: String, pin: AccountSigningKeyPin) -> Stored<()> {
        // The token's readable part names its account.
        let account = enrollment_account(&token).map_err(|error| failed(error.to_string()))?;
        self.write(|tx| {
            tx.execute(
                "INSERT OR REPLACE INTO sign_in (only_row, token, account, key_id, public_key)
                 VALUES (1, ?1, ?2, ?3, ?4)",
                [token, account, pin.key_id, pin.ed25519_pubkey_hex],
            )
            .map_err(failed)?;
            Ok(())
        })?;
        // The newer sign-in wins over a renewal of the earlier one.
        *self.unsaved_renewal()? = None;
        Ok(())
    }

    fn renew(&self, expected: &str, replacement: String) -> Stored<bool> {
        let renewed = self.replace_token(expected, &replacement);
        if renewed.is_err() {
            *self.unsaved_renewal()? = Some((expected.to_owned(), replacement));
        }
        renewed
    }

    fn persist_renewal(&self) -> Stored<()> {
        let mut unsaved = self.unsaved_renewal()?;
        if let Some((old, new)) = &*unsaved {
            // If the old token is gone, someone has signed in since, and
            // nothing is replaced.
            self.replace_token(old, new)?;
            *unsaved = None;
        }
        Ok(())
    }
}

impl SqliteStore {
    fn unsaved_renewal(&self) -> Stored<MutexGuard<'_, Option<(String, String)>>> {
        self.unsaved_renewal
            .lock()
            .map_err(|_| failed("an earlier call panicked while it used the store"))
    }

    fn replace_token(&self, expected: &str, replacement: &str) -> Stored<bool> {
        self.write(|tx| {
            let replaced = tx
                .execute(
                    "UPDATE sign_in SET token = ?2 WHERE token = ?1",
                    [expected, replacement],
                )
                .map_err(failed)?;
            Ok(replaced == 1)
        })
    }
}
