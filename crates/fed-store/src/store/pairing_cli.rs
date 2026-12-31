use super::*;

/// Pin the authoritative enrollment and roster version when a pairing window
/// opens. The confirmation command later consumes this exact ceremony snapshot.
///
/// Pins no peer machine id: the code is v1 and confirmation binds none.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn rdv_cli_begin_pairing_ceremony(
    path: &Path,
    peer: PublicKey,
    expires_at_ms: u64,
) -> Result<(), StoreError> {
    rdv_cli_begin_pairing_ceremony_for_machine(path, peer, expires_at_ms, None)
}

/// Open a pairing window and pin, alongside the enrollment and roster version,
/// the peer machine id the verification code is computed over (`None` for a
/// v1 code). Confirmation must present the same id, so it can never bind a
/// different id from the one the operator compared.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn rdv_cli_begin_pairing_ceremony_for_machine(
    path: &Path,
    peer: PublicKey,
    expires_at_ms: u64,
    expected_machine_id: Option<&MachineId>,
) -> Result<(), StoreError> {
    begin_pairing(path, peer, expires_at_ms, expected_machine_id)
}

#[cfg(any(test, feature = "fault-hooks"))]
fn begin_pairing(
    path: &Path,
    peer: PublicKey,
    expires_at_ms: u64,
    expected_machine_id: Option<&MachineId>,
) -> Result<(), StoreError> {
    let expires_at_ms = i64::try_from(expires_at_ms)
        .map_err(|_| StoreError::Backend("pairing-window expiry exceeds SQLite INTEGER".into()))?;
    let mut conn = open_daemon_migrated_store(path)?;
    refuse_pre_ceremony_schema(&conn)?;
    // Pin both ceremony coordinates from one SQLite snapshot. An immediate
    // transaction also prevents a concurrent re-enrollment writer from changing
    // the roster between this read and the durable ceremony insert.
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(format!("begin pairing ceremony: {error}")))?;
    let roster_version: Option<i64> = transaction
        .query_row(
            "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer.to_hex()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read ceremony roster version: {error}")))?;
    let roster_version = roster_version
        .map(|value| nonnegative_i64(value, "roster_version"))
        .transpose()
        .map_err(|error| StoreError::Backend(format!("read ceremony roster version: {error}")))?
        .unwrap_or(0);
    let expected_enrollment_id: Option<String> = transaction
        .query_row(
            "SELECT reenrollment_enrollment_id FROM rdv_supersession
             WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer.to_hex()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read ceremony enrollment: {error}")))?;
    transaction
        .execute(
            "INSERT INTO rdv_pairing_windows (peer_pubkey_hex, expires_at_ms)
             VALUES (?1, ?2)
             ON CONFLICT(peer_pubkey_hex) DO UPDATE SET expires_at_ms = excluded.expires_at_ms",
            rusqlite::params![peer.to_hex(), expires_at_ms],
        )
        .map_err(|error| StoreError::Backend(format!("write fed pairing window: {error}")))?;
    transaction
        .execute(
            "INSERT INTO rdv_pairing_ceremonies
                 (peer_pubkey_hex, expected_enrollment_id, expected_roster_version,
                  expected_machine_id)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                 expected_enrollment_id = excluded.expected_enrollment_id,
                 expected_roster_version = excluded.expected_roster_version,
                 expected_machine_id = excluded.expected_machine_id",
            rusqlite::params![
                peer.to_hex(),
                expected_enrollment_id,
                i64::try_from(roster_version).map_err(|_| StoreError::Backend(
                    "roster_version exceeds SQLite INTEGER".to_string()
                ))?,
                expected_machine_id.map(MachineId::as_str),
            ],
        )
        .map_err(|error| StoreError::Backend(format!("write pairing ceremony: {error}")))?;
    transaction
        .commit()
        .map_err(|error| StoreError::Backend(format!("commit pairing ceremony: {error}")))
}

/// Whether `table` has a column named `column`.
pub(super) fn table_has_column(
    conn: &rusqlite::Connection,
    table: &str,
    column: &str,
) -> Result<bool, StoreError> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
        rusqlite::params![table, column],
        |row| row.get(0),
    )
    .map_err(|error| StoreError::Backend(format!("inspect {table} columns: {error}")))
}

/// Open the store for a CLI command that writes it, refusing a store the
/// daemon has never created and migrated.
///
/// The CLI runs on a raw connection and never runs the migration chain, and
/// it must not create any schema either. The daemon's migration chain starts
/// from zero on a file with no migration record, so a table the CLI created
/// first makes a plain `CREATE TABLE` in that chain fail with "already
/// exists", the daemon refuses to start, and the only recovery is deleting
/// the store and the pairing with it. So a missing file is refused (and the
/// file is opened without the create flag, so this can never create it),
/// and so is a file whose `cortexkit_schema_version` ledger, which
/// cortexkit-store writes as it applies migrations, records no `fed`
/// migration. How far the daemon migrated is not judged here by a version
/// number: each command probes the columns it needs, and those refusals name
/// the same fix.
pub(super) fn open_daemon_migrated_store(path: &Path) -> Result<rusqlite::Connection, StoreError> {
    open_daemon_migrated_store_with(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
}

/// [`open_daemon_migrated_store`] for a CLI command that only reads: the same
/// refusals, on a read-only connection, so reading never needs write access
/// to the store and the command cannot write by accident.
pub(super) fn open_daemon_migrated_store_read_only(
    path: &Path,
) -> Result<rusqlite::Connection, StoreError> {
    open_daemon_migrated_store_with(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
}

fn open_daemon_migrated_store_with(
    path: &Path,
    access: rusqlite::OpenFlags,
) -> Result<rusqlite::Connection, StoreError> {
    let refusal = |reason: String| {
        StoreError::Backend(format!(
            "{reason}, so Connected Devices has never created and migrated it; start Connected Devices once \
             so it creates and migrates the store, then re-run the command"
        ))
    };
    if !path.exists() {
        return Err(refusal(format!(
            "the fed store {} does not exist",
            path.display()
        )));
    }
    let conn = rusqlite::Connection::open_with_flags(
        path,
        access | rusqlite::OpenFlags::SQLITE_OPEN_URI | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| StoreError::Backend(format!("open fed store: {error}")))?;
    let ledger_exists = table_exists(&conn, "cortexkit_schema_version")
        .map_err(|error| StoreError::Backend(format!("inspect schema ledger: {error}")))?;
    let fed_migrated = ledger_exists
        && conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM cortexkit_schema_version WHERE namespace = 'fed'
                 )",
                [],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|error| StoreError::Backend(format!("read schema ledger: {error}")))?;
    if !fed_migrated {
        return Err(refusal(format!(
            "the fed store {} has no record of a fed schema migration",
            path.display()
        )));
    }
    Ok(conn)
}

/// Refuse a store an older daemon migrated, before the schema the pairing
/// ceremony writes existed. The CLI cannot migrate it, so it names the fix.
///
/// A roster without `peer_machine_id` predates schema v33: the ceremony could
/// neither run its clone check nor write the binding. A store without an
/// `rdv_pairing_ceremonies` table carrying `expected_machine_id` predates
/// schema v34: the ceremony has nowhere to pin what the code covered. The
/// probes are the columns themselves rather than a version number, so they
/// test exactly what the ceremony is about to use.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn refuse_pre_ceremony_schema(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    if !table_has_column(conn, "roster", "peer_machine_id")? {
        return Err(StoreError::Backend(
            "this store's roster has no peer_machine_id column, so it predates schema v33 and \
             the pairing ceremony cannot record a peer's machine id; start Connected Devices once so \
             it migrates the store, then re-run the pairing"
                .into(),
        ));
    }
    if !table_has_column(conn, "rdv_pairing_ceremonies", "expected_machine_id")? {
        return Err(StoreError::Backend(
            "this store has no rdv_pairing_ceremonies table with an expected_machine_id column, \
             so it predates schema v34 and the pairing ceremony has nowhere to pin the code's \
             coordinates; start Connected Devices once so it migrates the store, then re-run the \
             pairing"
                .into(),
        ));
    }
    refuse_pre_device_class_schema(conn)
}

#[cfg(any(test, feature = "fault-hooks"))]
fn refuse_pre_device_class_schema(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    if !table_has_column(conn, "roster", "device_class")? {
        return Err(StoreError::Backend(
            "this store's roster has no device_class column; start Connected Devices once so it migrates the store, then re-run the command".into(),
        ));
    }
    Ok(())
}

/// Fill only the row and binding the operator inspected. A re-pair or another
/// backfill during the prompt must not change the subject of the confirmation.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn roster_cli_set_class(
    path: &Path,
    peer: PublicKey,
    version: u64,
    machine_id: Option<&str>,
    class: &str,
) -> Result<(), StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    refuse_pre_device_class_schema(&conn)?;
    let next_version = version
        .checked_add(1)
        .ok_or_else(|| StoreError::Backend("roster_version overflow".into()))?;
    let next_version = decimal_sql_value(next_version, "roster_version")?;
    let changed = conn.execute(
        "UPDATE roster SET device_class = ?2, roster_version = ?5
         WHERE peer_pubkey_hex = ?1 AND device_class IS NULL AND roster_version = ?3 AND peer_machine_id IS ?4",
        rusqlite::params![peer.to_hex(), class, decimal_sql_value(version, "roster_version")?, machine_id, next_version],
    ).map_err(|error| StoreError::Backend(format!("set roster device_class: {error}")))?;
    if changed != 1 {
        return Err(StoreError::Backend(
            "roster class already set or row changed; changing a class requires a re-pair".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
pub fn rdv_cli_pairing_ceremony(
    path: &Path,
    peer: PublicKey,
) -> Result<Option<RdvPairingCeremony>, StoreError> {
    let conn = open_daemon_migrated_store_read_only(path)?;
    refuse_pre_ceremony_schema(&conn)?;
    read_pairing_ceremony(&conn, &peer.to_hex())
}

#[cfg(any(test, feature = "fault-hooks"))]
fn read_pairing_ceremony(
    conn: &rusqlite::Connection,
    peer_pubkey_hex: &str,
) -> Result<Option<RdvPairingCeremony>, StoreError> {
    conn.query_row(
        "SELECT expected_enrollment_id, expected_roster_version, expected_machine_id
         FROM rdv_pairing_ceremonies WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer_pubkey_hex],
        |row| {
            Ok(RdvPairingCeremony {
                expected_enrollment_id: row.get(0)?,
                expected_roster_version: nonnegative_i64(row.get(1)?, "roster_version")?,
                expected_machine_id: row.get(2)?,
            })
        },
    )
    .optional()
    .map_err(|error| StoreError::Backend(format!("read pairing ceremony: {error}")))
}

/// Confirm one ceremony only while its pairing window and pinned authority
/// coordinates are current. Expiry, comparison, grant, and ceremony consumption
/// share one immediate transaction so permanent trust cannot outlive the window.
///
/// Confirms a v1 code: binds no peer machine id, and a ceremony that pinned
/// one is stale.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn rdv_cli_confirm_pairing_ceremony(
    path: &Path,
    peer: PublicKey,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    rdv_cli_confirm_pairing_ceremony_with_clock(path, peer, None, None, now_unix_ms)
}

/// Confirm one ceremony whose verification code covered `machine_id`: the
/// peer's id under a v2 code, `None` under v1. It must equal the id pinned
/// when the window opened, or the ceremony is stale. On success the row's
/// binding is set to exactly this value, NULL included.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn rdv_cli_confirm_pairing_ceremony_for_machine(
    path: &Path,
    peer: PublicKey,
    machine_id: Option<&MachineId>,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    rdv_cli_confirm_pairing_ceremony_with_clock(path, peer, machine_id, None, now_unix_ms)
}

/// Confirm with the operator's declared class in the same transaction as trust.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn rdv_cli_confirm_pairing_ceremony_for_device(
    path: &Path,
    peer: PublicKey,
    machine_id: Option<&MachineId>,
    device_class: &str,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    if !matches!(device_class, "phone" | "sim" | "app" | "computer") {
        return Err(StoreError::Backend(
            "device_class must be phone, sim, app or computer".into(),
        ));
    }
    if machine_id.is_some() && device_class == "app" {
        return Err(StoreError::Backend(
            "ceremony v2 requires class computer, not app".into(),
        ));
    }
    rdv_cli_confirm_pairing_ceremony_with_clock(
        path,
        peer,
        machine_id,
        Some(device_class),
        now_unix_ms,
    )
}

/// The shared confirmation. `device_class` is the class the operator
/// declared; only the older wrappers that predate classes pass `None`, which
/// leaves the stored class as it is.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn rdv_cli_confirm_pairing_ceremony_with_clock(
    path: &Path,
    peer: PublicKey,
    machine_id: Option<&MachineId>,
    device_class: Option<&str>,
    now: impl FnOnce() -> u64,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    confirm_pairing(path, peer, machine_id, device_class, now)
}

#[cfg(any(test, feature = "fault-hooks"))]
fn confirm_pairing(
    path: &Path,
    peer: PublicKey,
    machine_id: Option<&MachineId>,
    device_class: Option<&str>,
    now: impl FnOnce() -> u64,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    let peer_pubkey_hex = peer.to_hex();
    let peer_pubkey_hex = peer_pubkey_hex.as_str();
    let store_dir = path.parent().unwrap_or_else(|| Path::new("."));
    // Hold the journal lock from the database decision until the journal append,
    // so a later retirement can't be overtaken by this confirmation's Repair record.
    let mut journal = lock_roster_retirement_journal(store_dir)?;
    let mut conn = open_daemon_migrated_store(path)?;
    refuse_pre_ceremony_schema(&conn)?;
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(format!("begin pairing confirmation: {error}")))?;
    let expires_at_ms: Option<i64> = transaction
        .query_row(
            "SELECT expires_at_ms FROM rdv_pairing_windows WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read pairing-window expiry: {error}")))?;
    // The transaction acquisition is the confirmation linearization point.
    // Read the clock only after it, so a serialized replacement cannot be
    // evaluated against a timestamp captured before that replacement existed.
    let now_ms = i64::try_from(now())
        .map_err(|_| StoreError::Backend("current time exceeds SQLite INTEGER".into()))?;

    let outcome = match expires_at_ms {
        None => RdvPairingConfirmationOutcome::Missing,
        Some(expires_at_ms) if expires_at_ms <= now_ms => RdvPairingConfirmationOutcome::Expired,
        Some(_) => match read_pairing_ceremony(&transaction, peer_pubkey_hex)? {
            None => RdvPairingConfirmationOutcome::Missing,
            // The id the code covered is not the one pinned when the window
            // opened (a re-open in between, or a different id presented), so
            // this confirmation would bind an id nobody compared.
            Some(ceremony)
                if ceremony.expected_machine_id.as_deref() != machine_id.map(MachineId::as_str) =>
            {
                RdvPairingConfirmationOutcome::Stale
            }
            Some(ceremony) => {
                if let Some(machine_id) = machine_id {
                    refuse_machine_id_clone_tx(&transaction, peer_pubkey_hex, machine_id)?;
                }
                if roster_cli_compare_and_grant_tx(
                    &transaction,
                    peer_pubkey_hex,
                    ceremony.expected_enrollment_id.as_deref(),
                    ceremony.expected_roster_version,
                    machine_id,
                    true,
                )? {
                    note_known_retirement_tx(
                        &transaction,
                        &mut journal,
                        store_dir,
                        peer_pubkey_hex,
                    )
                    .map_err(|error| {
                        StoreError::Backend(format!("note known retirement: {error}"))
                    })?;
                    // The legacy helpers that declare no class leave the
                    // stored one alone: writing their `None` would erase the
                    // class an earlier pairing recorded.
                    if let Some(device_class) = device_class {
                        transaction
                            .execute(
                                "UPDATE roster SET device_class = ?2 WHERE peer_pubkey_hex = ?1",
                                rusqlite::params![peer_pubkey_hex, device_class],
                            )
                            .map_err(|error| {
                                StoreError::Backend(format!("write paired device_class: {error}"))
                            })?;
                    }
                    let paired_computer = if table_has_column(
                        &transaction,
                        "roster",
                        "device_class",
                    )? {
                        transaction.query_row(
                            "SELECT device_class IS 'computer' FROM roster WHERE peer_pubkey_hex = ?1",
                            [peer_pubkey_hex],
                            |row| row.get(0),
                        ).map_err(|error| StoreError::Backend(format!("read paired device class: {error}")))?
                    } else {
                        false
                    };
                    if paired_computer {
                        sharing::enable_paired_automatic_shares_tx(&transaction, peer_pubkey_hex)
                            .map_err(|error| {
                            StoreError::Backend(format!("enable paired automatic shares: {error}"))
                        })?;
                    }
                    RdvPairingConfirmationOutcome::Granted
                } else {
                    RdvPairingConfirmationOutcome::Stale
                }
            }
        },
    };

    consume_pairing_ceremony_tx(&transaction, peer_pubkey_hex)?;
    #[cfg(test)]
    if run_pairing_before_commit_hook(peer_pubkey_hex) {
        return Err(StoreError::Backend(
            "injected pairing fault before commit".into(),
        ));
    }
    transaction
        .commit()
        .map_err(|error| StoreError::Backend(format!("commit pairing confirmation: {error}")))?;
    // Retire records are appended and fsynced before the database commit; Repair
    // records only after it. So a crash or a failed commit always leaves the
    // retirement as the journal's last word. A crash between this commit and the
    // Repair append makes the next trust import retire this peer again. That's
    // the safe direction, and pairing again fixes it.
    if outcome == RdvPairingConfirmationOutcome::Granted {
        // The grant is committed by now, so a journal failure must not be
        // reported as a failed confirmation: the ceremony is consumed and a
        // retry could only answer `Missing`.
        if let Err(error) =
            pairing_roster_repair(&mut journal, store_dir, peer_pubkey_hex, now_ms as u64)
        {
            return Ok(RdvPairingConfirmationOutcome::GrantedJournalRepairFailed {
                reason: error.to_string(),
            });
        }
    }
    Ok(outcome)
}

pub(super) fn pairing_roster_repair(
    journal: &mut File,
    store_dir: &Path,
    peer_pubkey_hex: &str,
    now: u64,
) -> Result<(), StoreError> {
    // Windows byte-range locks are mandatory: a second handle cannot read
    // the range this journal handle owns. Read through this locked handle;
    // append mode still places any Repair record at EOF after the read.
    #[cfg(windows)]
    let entries = read_locked_roster_retirement_journal(journal, store_dir)?;
    #[cfg(not(windows))]
    let entries = read_roster_retirement_journal(store_dir)?;
    if entries
        .iter()
        .any(|entry| entry.peer_pubkey_hex() == peer_pubkey_hex)
    {
        append_locked_roster_retirement_journal(
            journal,
            &RosterJournalEntry::Repair {
                peer_pubkey_hex: peer_pubkey_hex.to_string(),
                at_ms: now,
            },
        )?;
    }
    Ok(())
}

/// The key of another roster row that holds this machine id. A ceremony must
/// not bind the id a second time.
///
/// Every row counts, whatever its provenance: a `Local(Pending)` or revoked
/// row still holds its id, and the repair for a stale row is to retire it.
/// Two live keys claiming one id is either a clone (one `adopt` run on two
/// machines; the repair is a new machine id on one of them) or a re-key whose
/// old row was never retired. Nothing here tells the two apart, so the old row
/// is never removed without the person. The unique index would also refuse, but
/// only with a raw constraint message.
pub(super) fn machine_id_holder(
    conn: &rusqlite::Connection,
    peer_pubkey_hex: &str,
    machine_id: &str,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT peer_pubkey_hex FROM roster
         WHERE peer_machine_id = ?1 AND peer_pubkey_hex != ?2",
        rusqlite::params![machine_id, peer_pubkey_hex],
        |row| row.get(0),
    )
    .optional()
}

/// Refuse a ceremony whose machine id another row holds. The refusal is an
/// error, so the transaction rolls back and the ceremony writes nothing.
#[cfg(any(test, feature = "fault-hooks"))]
fn refuse_machine_id_clone_tx(
    transaction: &rusqlite::Transaction<'_>,
    peer_pubkey_hex: &str,
    machine_id: &MachineId,
) -> Result<(), StoreError> {
    let holder = machine_id_holder(transaction, peer_pubkey_hex, machine_id.as_str())
        .map_err(|error| StoreError::Backend(format!("read machine id holder: {error}")))?;
    match holder {
        None => Ok(()),
        Some(holder) => Err(StoreError::Backend(format!(
            "machine id {machine_id} is already bound to roster row {} while pairing {}; \
             if the old row is a re-keyed machine, retire it with `ck callosum roster retire`; \
             if both machines are live, one is a clone and needs a new machine id",
            trust_row_fingerprint(&holder),
            trust_row_fingerprint(peer_pubkey_hex),
        ))),
    }
}

/// Retire one local roster row only when the operator pins its listed version.
///
/// The profile is outside SQLite, so the CLI resolves `peer_is_configured` from
/// one profile snapshot before this transaction begins. The version comparison
/// is inside the immediate transaction: a concurrent re-pair changes the row's
/// version and makes a stale retirement refuse rather than deleting fresh trust.
pub fn rdv_cli_retire_roster_entry(
    path: &Path,
    peer_pubkey_hex: &str,
    expected_roster_version: u64,
    peer_is_configured: bool,
) -> Result<RosterRetirementOutcome, StoreError> {
    let version = decimal_sql_value(expected_roster_version, "roster_version")?;
    retire_roster_entry(
        path,
        peer_pubkey_hex,
        Some(version),
        peer_is_configured,
        true,
        None,
    )
}

pub fn rdv_cli_unpair_device(
    path: &Path,
    peer: PublicKey,
) -> Result<RosterRetirementOutcome, StoreError> {
    retire_roster_entry(path, &peer.to_hex(), None, false, true, None)
}

/// [`rdv_cli_unpair_device`] for the running service. A greeting it is still
/// preparing for this device then becomes invalid together with the pairing.
pub fn unpair_device(
    store: &FedStore,
    peer: PublicKey,
) -> Result<RosterRetirementOutcome, StoreError> {
    retire_roster_entry(
        &store.database_path,
        &peer.to_hex(),
        None,
        false,
        true,
        Some(store),
    )
}

/// End a pairing that this computer itself found to be wrong. Unlike
/// [`rdv_cli_unpair_device`] it leaves no mark, because no person decided it.
pub(crate) fn unpair_device_unmarked(
    store: &FedStore,
    peer: PublicKey,
) -> Result<RosterRetirementOutcome, StoreError> {
    retire_roster_entry(
        &store.database_path,
        &peer.to_hex(),
        None,
        false,
        false,
        Some(store),
    )
}

fn retire_roster_entry(
    path: &Path,
    peer_pubkey_hex: &str,
    expected_roster_version: Option<i64>,
    legacy_peer_is_configured: bool,
    mark: bool,
    live_store: Option<&FedStore>,
) -> Result<RosterRetirementOutcome, StoreError> {
    let store_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut journal = lock_roster_retirement_journal(store_dir)?;
    let mut conn = open_daemon_migrated_store(path)?;
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(format!("begin roster retirement: {error}")))?;
    let (outcome, renamed) = retire_roster_entry_tx(
        &transaction,
        &mut RetirementJournal::new(&mut journal),
        store_dir,
        peer_pubkey_hex,
        expected_roster_version,
        legacy_peer_is_configured,
        mark,
    )?;
    commit_retirement(
        transaction,
        live_store,
        outcome == RosterRetirementOutcome::Retired,
    )?;
    if renamed {
        instance::name_only_current(&mut conn, store_dir);
    }
    Ok(outcome)
}

/// Stage a retirement in the caller's transaction and write its journal line.
/// The caller must hold the journal lock until the transaction is resolved.
pub(super) fn retire_roster_entry_tx(
    transaction: &rusqlite::Transaction<'_>,
    journal: &mut RetirementJournal<'_>,
    store_dir: &Path,
    peer_pubkey_hex: &str,
    expected_roster_version: Option<i64>,
    legacy_peer_is_configured: bool,
    mark: bool,
) -> Result<(RosterRetirementOutcome, bool), StoreError> {
    let store_error =
        |error: rusqlite::Error| StoreError::Backend(format!("update paired device: {error}"));
    let remove_device = expected_roster_version.is_none();
    let (removed, still_configured) =
        if table_exists(transaction, "paired_devices").map_err(store_error)? {
            if remove_device {
                let removed =
                    delete_saved_device_tx(transaction, peer_pubkey_hex).map_err(store_error)?;
                (removed, false)
            } else {
                (
                    false,
                    legacy_peer_is_configured || transaction
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM paired_devices WHERE public_key_hex = ?1)",
                            [peer_pubkey_hex],
                            |row| row.get::<_, bool>(0),
                        )
                        .map_err(store_error)?,
                )
            }
        } else {
            (false, legacy_peer_is_configured)
        };
    let current_version: Option<i64> = transaction
        .query_row(
            "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read roster retirement row: {error}")))?;
    let outcome = match current_version {
        None if removed => {
            // The stored device row is restored trust too, so its removal is
            // journaled like a roster retirement, before the commit; otherwise a
            // restore from an older backup brings the device back. A key with no
            // roster row has no roster version to record, so it records 0.
            journal.append_tx(transaction, peer_pubkey_hex, 0)?;
            RosterRetirementOutcome::Retired
        }
        None => RosterRetirementOutcome::NoSuchRow,
        Some(current_version) => {
            let actual = nonnegative_i64(current_version, "roster_version").map_err(|error| {
                StoreError::Backend(format!("read roster retirement row: {error}"))
            })?;
            let expected = u64::try_from(expected_roster_version.unwrap_or(current_version))
                .map_err(|_| {
                    StoreError::Backend("roster_version exceeds unsigned integer range".into())
                })?;
            if actual != expected {
                RosterRetirementOutcome::VersionMismatch { actual, expected }
            } else if still_configured {
                RosterRetirementOutcome::StillConfigured
            } else {
                if mark && is_computer_row(transaction, peer_pubkey_hex).map_err(store_error)? {
                    super::introduce::mark_tx(transaction, peer_pubkey_hex, now_unix_ms())
                        .map_err(store_error)?;
                }
                let now = now_unix_ms();
                super::unpaired_devices::remember_tx(transaction, peer_pubkey_hex, now, now)
                    .map_err(store_error)?;
                delete_roster_row_tx(transaction, Some(journal), peer_pubkey_hex, expected)?;
                RosterRetirementOutcome::Retired
            }
        }
    };
    // A retired key's serving ledger and its answers to our own calls go in the
    // same transaction; see `retire_serving_ledger_conn` and
    // `forget_answers_conn`.
    let mut renamed = false;
    if outcome == RosterRetirementOutcome::Retired {
        forget_ledgers_tx(transaction, peer_pubkey_hex)?;
        // A copy of the store from before this moment doesn't know the unpairing.
        renamed = instance::renew_tx(transaction, store_dir, instance::Renewal::Unpaired)
            .map_err(store_error)?;
    }
    Ok((outcome, renamed))
}

/// Commit a retirement. In the running service (`live_store`) it also makes
/// prepared greetings invalid while hub announcements are suppressed, because
/// what they may say then depends on the pairing. A separate `ck` process has
/// no greetings; the service reads the store again before it sends one.
pub(super) fn commit_retirement(
    transaction: rusqlite::Transaction<'_>,
    live_store: Option<&FedStore>,
    retired: bool,
) -> Result<(), StoreError> {
    let commit = match live_store {
        Some(store)
            if retired
                && hub_local::hello_role_state(&transaction)
                    .map_err(|error| {
                        StoreError::Backend(format!(
                            "read hub role during roster retirement: {error}"
                        ))
                    })?
                    .1 =>
        {
            store.commit_hub_hello(transaction)
        }
        _ => transaction.commit(),
    };
    commit.map_err(|error| StoreError::Backend(format!("commit roster retirement: {error}")))?;
    Ok(())
}

/// Drop the saved device of a pairing that ends. Returns whether there was one.
fn delete_saved_device_tx(
    transaction: &rusqlite::Transaction<'_>,
    peer_pubkey_hex: &str,
) -> rusqlite::Result<bool> {
    let removed = transaction.execute(
        "DELETE FROM paired_devices WHERE public_key_hex = ?1",
        [peer_pubkey_hex],
    )? != 0;
    if removed {
        super::paired_devices::bump_revision(transaction)?;
    }
    Ok(removed)
}

/// Kept in the enrollment state table: for each key, the last retirement in the journal that
/// this store has taken into account. It ended the pairing itself, or a pairing was granted
/// after it.
///
/// A new pairing writes its own line only after its commit, so a crash can lose that line. The
/// pairing then still knows the retirement that came before it, while a store that was put back
/// from before an unpairing can't know the line of that unpairing.
///
/// A pairing that was made while the journal couldn't be read keeps its time instead
/// (`paired_at_ms`), and every retirement up to then counts as known.
pub(super) const KNOWN_RETIREMENTS: &str = "known_retirements";

/// Kept in the enrollment state table: the highest version at which a roster row of each key was
/// deleted. A new row of that key goes on counting from there. The runtime takes a lower version
/// for an older state, so a new pairing that began at 1 again would be ignored by a runtime that
/// hasn't noticed yet that the old row is gone.
pub(super) const RETIRED_VERSIONS: &str = "retired_roster_versions";

fn retired_versions(conn: &rusqlite::Connection) -> rusqlite::Result<serde_json::Value> {
    // A command also works on a store from before this table.
    if !table_exists(conn, "fed_enrollment_state")? {
        return Ok(serde_json::json!({}));
    }
    Ok(super::enrollment::read_field(conn, RETIRED_VERSIONS)?
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({})))
}

/// Keep these versions of deleted rows, where they are higher than the kept ones.
fn note_retired_versions<'a>(
    conn: &rusqlite::Connection,
    versions: impl IntoIterator<Item = (&'a str, u64)>,
) -> rusqlite::Result<bool> {
    let mut kept = retired_versions(conn)?;
    let mut changed = false;
    for (hex, version) in versions {
        if kept[hex].as_u64().is_none_or(|kept| kept < version) {
            kept[hex] = version.into();
            changed = true;
        }
    }
    if changed && table_exists(conn, "fed_enrollment_state")? {
        super::enrollment::write_fields(conn, &[(RETIRED_VERSIONS, kept)])?;
    }
    Ok(changed)
}

/// Keep the version of a roster row that the caller deletes in the same transaction.
pub(super) fn note_retired_version_tx(
    tx: &rusqlite::Transaction<'_>,
    peer_pubkey_hex: &str,
) -> rusqlite::Result<()> {
    let version: Option<u64> = tx
        .query_row(
            "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
            [peer_pubkey_hex],
            |row| sql_unsigned(row, 0),
        )
        .optional()?;
    note_retired_versions(tx, version.map(|version| (peer_pubkey_hex, version)))?;
    Ok(())
}

/// The version of a new roster row for a key that has none.
pub(super) fn first_roster_version(
    conn: &rusqlite::Connection,
    peer_pubkey_hex: &str,
) -> rusqlite::Result<u64> {
    retired_versions(conn)?[peer_pubkey_hex]
        .as_u64()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| domain_error(StoreDomain::Roster, "roster_version overflow"))
}

/// All that a retirement line says about its key.
fn retirement_line(roster_version_retired: u64, retired_at_ms: u64) -> serde_json::Value {
    serde_json::json!({
        "roster_version_retired": roster_version_retired,
        "retired_at_ms": retired_at_ms,
    })
}

/// The keys whose last line in the journal is a retirement, each with that line.
fn last_retirements(entries: &[RosterJournalEntry]) -> BTreeMap<&str, serde_json::Value> {
    let mut last = BTreeMap::new();
    for entry in entries {
        match entry {
            RosterJournalEntry::Retire {
                peer_pubkey_hex,
                roster_version_retired,
                retired_at_ms,
            } => {
                last.insert(
                    peer_pubkey_hex.as_str(),
                    retirement_line(*roster_version_retired, *retired_at_ms),
                );
            }
            RosterJournalEntry::Repair {
                peer_pubkey_hex, ..
            } => {
                last.remove(peer_pubkey_hex.as_str());
            }
        }
    }
    last
}

/// Whether this store has taken the retirement into account. `known` is what it kept for the key.
fn knows_retirement(known: Option<&serde_json::Value>, line: &serde_json::Value) -> bool {
    let Some(known) = known else {
        return false;
    };
    match known["paired_at_ms"].as_u64() {
        Some(paired) => line["retired_at_ms"]
            .as_u64()
            .is_some_and(|retired| retired <= paired),
        None => known == line,
    }
}

fn known_retirements(conn: &rusqlite::Connection) -> rusqlite::Result<serde_json::Value> {
    Ok(super::enrollment::read_field(conn, KNOWN_RETIREMENTS)?
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({})))
}

fn know_retirement(
    conn: &rusqlite::Connection,
    peer_pubkey_hex: &str,
    known: serde_json::Value,
) -> rusqlite::Result<()> {
    // `roster retire` also works on a store from before this table.
    if !table_exists(conn, "fed_enrollment_state")? {
        return Ok(());
    }
    let mut all = known_retirements(conn)?;
    all[peer_pubkey_hex] = known;
    super::enrollment::write_fields(conn, &[(KNOWN_RETIREMENTS, all)])
}

/// A locked journal and the retirement that this transaction tried to append to it.
pub(super) struct RetirementJournal<'a> {
    file: &'a mut File,
    started: Option<serde_json::Value>,
}

impl<'a> RetirementJournal<'a> {
    pub(super) fn new(file: &'a mut File) -> Self {
        Self {
            file,
            started: None,
        }
    }

    pub(super) fn into_started(self) -> Option<serde_json::Value> {
        self.started
    }

    pub(super) fn file_mut(&mut self) -> &mut File {
        self.file
    }

    fn append_tx(
        &mut self,
        transaction: &rusqlite::Transaction<'_>,
        peer_pubkey_hex: &str,
        roster_version_retired: u64,
    ) -> Result<(), StoreError> {
        let retired_at_ms = now_unix_ms();
        let line = retirement_line(roster_version_retired, retired_at_ms);
        super::trust::append_locked_roster_retirement_journal_with_start(
            self.file,
            &RosterJournalEntry::Retire {
                peer_pubkey_hex: peer_pubkey_hex.to_string(),
                roster_version_retired,
                retired_at_ms,
            },
            || self.started = Some(line.clone()),
        )?;
        know_retirement(transaction, peer_pubkey_hex, line)
            .map_err(|error| StoreError::Backend(format!("keep the known retirement: {error}")))
    }
}

/// A missing roster row alone could be the result of a different writer. A
/// matching marker alone could be from an earlier startup that kept an org grant.
pub(super) fn retirement_committed(
    conn: &rusqlite::Connection,
    peer_pubkey_hex: &str,
    line: &serde_json::Value,
) -> rusqlite::Result<bool> {
    let snapshot = conn.unchecked_transaction()?;
    let absent: bool = snapshot.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM roster WHERE peer_pubkey_hex = ?1)",
        [peer_pubkey_hex],
        |row| row.get(0),
    )?;
    let known = known_retirements(&snapshot)?;
    Ok(absent && known.get(peer_pubkey_hex) == Some(line))
}

/// Save with a pairing which retirement of its key came before it. Every grant calls this in its
/// transaction, with the journal that it has locked. A journal that can't be read doesn't stop
/// the pairing.
pub(super) fn note_known_retirement_tx(
    tx: &rusqlite::Transaction<'_>,
    journal: &mut File,
    store_dir: &Path,
    peer_pubkey_hex: &str,
) -> rusqlite::Result<()> {
    let entries = match read_locked_roster_retirement_journal(journal, store_dir) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(target: "store", %error,
                "could not read when this device was unpaired before; saved the time of its new pairing instead");
            let paired = serde_json::json!({"paired_at_ms": now_unix_ms()});
            return know_retirement(tx, peer_pubkey_hex, paired);
        }
    };
    let Some(line) = last_retirements(&entries).remove(peer_pubkey_hex) else {
        return Ok(());
    };
    know_retirement(tx, peer_pubkey_hex, line)
}

/// What the retirement journal said when this store was opened for serving.
#[derive(Debug, Default)]
pub(super) struct StartRetirements {
    /// The devices whose pairing this start ended, each with the name it had here.
    pub(super) unpaired_again: Vec<(PublicKey, String)>,
    pub(super) journal_unreadable: bool,
    /// Whether devices of an older copy of the store wait until the journal can be read again.
    pub(super) held_without_journal: bool,
}

impl FedStore {
    /// End the pairings that somebody ended here after this store was saved, and hold every
    /// paired device if the store is another copy than the one used here last.
    ///
    /// The journal lies beside the store and isn't put back with it, so an older copy of the
    /// store has the row of a device that was unpaired since. Every retirement that the store
    /// doesn't know ends the pairing, takes the saved device away and leaves the mark that makes
    /// another computer's introduction ask a person first. In an older copy the device and the
    /// missing mark count without a pairing, too. In the store that was used last they don't: an
    /// earlier version didn't note which retirements it knew, and the person may have entered the
    /// device by hand since. A row that waits for a pairing stays, because it carries no trust.
    /// The journal has the line already, so none is written.
    ///
    /// A copy also doesn't know which devices the account removed, and the journal doesn't tell.
    /// So its devices are held as after a trust import. If the journal can't be read either, they
    /// stay held until it can. If an account has ever removed a device here, a computer that is
    /// signed out keeps them held, too.
    pub(super) fn end_retired_pairings(
        &self,
        opened: super::instance::Opened,
    ) -> Result<StartRetirements, StoreError> {
        let read = lock_roster_retirement_journal(self.data_dir()).and_then(|mut journal| {
            let entries = read_locked_roster_retirement_journal(&mut journal, self.data_dir())?;
            Ok((journal, entries))
        });
        // The lock is held until the commit, as by every other change of a pairing.
        let (_journal, entries) = match read {
            Ok((journal, entries)) => (Some(journal), Some(entries)),
            Err(error) => {
                tracing::warn!(target: "store", %error,
                    "could not read which devices were unpaired here; no pairing is ended for that");
                (None, None)
            }
        };
        let journal_unreadable = entries.is_none();
        let retired = entries.as_deref().map(last_retirements).unwrap_or_default();
        let sql = |error: StoreError| rusqlite::Error::InvalidParameterName(error.to_string());
        let (unpaired_again, held, held_without_journal) =
            with_maybe_write_transaction(self, |tx| {
                // A store from before this record existed knows no line, so its row goes: it is
                // either such an older copy, or a pairing whose own line was lost, and nothing
                // tells them apart.
                let mut known = known_retirements(tx)?;
                let mut ended = Vec::new();
                // An earlier version of this program, or another copy of the store, didn't keep
                // them here. The journal has a line for each.
                let mut changed = note_retired_versions(
                    tx,
                    entries.iter().flatten().filter_map(|entry| match entry {
                        RosterJournalEntry::Retire {
                            peer_pubkey_hex,
                            roster_version_retired,
                            ..
                        } => Some((peer_pubkey_hex.as_str(), *roster_version_retired)),
                        RosterJournalEntry::Repair { .. } => None,
                    }),
                )?;
                for (hex, line) in &retired {
                    if knows_retirement(known.get(*hex), line) {
                        continue;
                    }
                    changed = true;
                    known[*hex] = line.clone();
                    let entry = super::roster::roster_entry_conn(tx, hex)?.filter(|entry| {
                        entry.provenance == Provenance::Local(LocalTrust::Verified)
                    });
                    if entry.is_none() && opened == super::instance::Opened::Same {
                        continue;
                    }
                    let peer =
                        PublicKey::from_hex(hex).map_err(|_| rusqlite::Error::InvalidQuery)?;
                    let name = super::paired_devices::paired_device_name_conn(tx, peer)?
                        .map(|name| fed_core::pairing::display_safe(&name))
                        .filter(|name| !name.trim().is_empty())
                        .unwrap_or_else(|| peer.fingerprint());
                    tx.execute(
                        "INSERT OR IGNORE INTO introduction_marks (device_key, marked_ms)
                         VALUES (?1, 0)",
                        [hex],
                    )?;
                    delete_saved_device_tx(tx, hex)?;
                    let Some(entry) = entry else {
                        continue;
                    };
                    // Its approval keys ended when the person unpaired it, not now. The row below
                    // ends keys with the time of this start, so they go first. With that time,
                    // this computer would accept what the device signed after the unpairing to
                    // take back a denied shared permission, and no other computer would.
                    let now = now_unix_ms();
                    let retired_ms = line["retired_at_ms"].as_u64().unwrap_or(now).min(now);
                    super::unpaired_devices::remember_tx(tx, hex, retired_ms, now)?;
                    super::consent_key::delete_peer_keys(tx, hex, None, sql_integer(retired_ms)?)?;
                    delete_roster_row_tx(tx, None, hex, entry.roster_version).map_err(sql)?;
                    forget_ledgers_tx(tx, hex).map_err(sql)?;
                    // An earlier start may have held the device. Nothing is left to hold.
                    tx.execute(
                        "DELETE FROM trust_restore_unconfirmed WHERE peer_pubkey_hex = ?1",
                        [hex],
                    )?;
                    ended.push((peer, name));
                }
                if changed {
                    super::enrollment::write_fields(tx, &[(KNOWN_RETIREMENTS, known)])?;
                }
                if !journal_unreadable {
                    changed |= tx.execute(
                        "DELETE FROM fed_enrollment_state WHERE name = ?1",
                        [HOLD_NEEDS_JOURNAL],
                    )? != 0;
                }
                let mut held = 0;
                if let super::instance::Opened::AnotherCopy {
                    account_removed_devices,
                } = opened
                {
                    changed = true;
                    let now = sql_integer(now_unix_ms())?;
                    hold_paired_devices_tx(tx, now)?;
                    // The copy may be from before pairings whose ids others have seen. The vault
                    // keeps what a person allowed for such an id, so none may be given out again.
                    // The time is above every number that was counted up to then.
                    tx.execute(
                        "UPDATE ceremony_sequence SET next = MAX(next, ?1) WHERE id = 1",
                        [now],
                    )?;
                    held = held_device_count(tx)?;
                    let waits = serde_json::Value::Bool(true);
                    // Also without a device to hold: introductions ask a person until then.
                    if journal_unreadable {
                        super::enrollment::write_fields(
                            tx,
                            &[(HOLD_NEEDS_JOURNAL, waits.clone())],
                        )?;
                    }
                    if account_removed_devices {
                        super::enrollment::write_fields(tx, &[(HOLD_NEEDS_ACCOUNT, waits)])?;
                    }
                }
                if held_device_count(tx)? == 0 {
                    changed |= tx.execute(
                        "DELETE FROM fed_enrollment_state WHERE name = ?1",
                        [HOLD_NEEDS_ACCOUNT],
                    )? != 0;
                }
                Ok(((ended, held, hold_needs_journal(tx)?), changed))
            })?;
        for (peer, name) in &unpaired_again {
            tracing::warn!(target: "store", peer_id = %peer.fingerprint(), name,
                "this device was unpaired here after the store was saved that is used now; unpaired it again");
        }
        if held > 0 {
            tracing::warn!(target: "store", devices = held, journal_unreadable,
                "another copy of the store was put here, which may not know the latest removals; its paired devices stay refused until the account's registry lists them or they are paired again");
        }
        Ok(StartRetirements {
            unpaired_again,
            journal_unreadable,
            held_without_journal,
        })
    }

    /// The names of the devices that this start unpaired again because an older copy of the
    /// store was put back, without those that have been paired since.
    pub fn unpaired_again(&self) -> Vec<String> {
        let paired = |peer: PublicKey| matches!(self.roster_entry(peer), Ok(Some(entry)) if entry.effective_verified());
        self.start_retirements
            .unpaired_again
            .iter()
            .filter(|(peer, _)| !paired(*peer))
            .map(|(_, name)| name.clone())
            .collect()
    }

    /// Whether this start couldn't read which devices were unpaired here.
    pub fn retirement_journal_unreadable(&self) -> bool {
        self.start_retirements.journal_unreadable
    }

    /// Whether this start holds devices of an older copy of the store until that journal can be
    /// read again.
    pub fn devices_wait_for_retirement_journal(&self) -> bool {
        self.start_retirements.held_without_journal
            && self
                .trust_restore_unconfirmed_keys()
                .map_or(true, |held| !held.is_empty())
    }
}

/// Whether the row is a computer's. A row without a class counts as one, as
/// everywhere in computer pairing.
fn is_computer_row(conn: &rusqlite::Connection, peer_pubkey_hex: &str) -> rusqlite::Result<bool> {
    if !table_exists(conn, "introduction_marks")? {
        return Ok(false);
    }
    conn.query_row(
        "SELECT device_class IS NULL OR device_class = 'computer' FROM roster
         WHERE peer_pubkey_hex = ?1",
        [peer_pubkey_hex],
        |row| row.get(0),
    )
}

/// Delete a roster row with everything that belongs to its pairing, and write
/// the retirement to the journal, which the caller has locked. The entry is on
/// disk before the caller commits. Without a `journal`, the caller acts on an
/// entry that is there already.
pub(super) fn delete_roster_row_tx(
    transaction: &rusqlite::Transaction<'_>,
    journal: Option<&mut RetirementJournal<'_>>,
    peer_pubkey_hex: &str,
    version: u64,
) -> Result<(), StoreError> {
    let store_error =
        |error: rusqlite::Error| StoreError::Backend(format!("update paired device: {error}"));
    let before =
        super::consent_key::voucher_before(transaction, peer_pubkey_hex).map_err(store_error)?;
    delete_peer_projections_conn(transaction, peer_pubkey_hex)
        .map_err(|error| StoreError::Backend(format!("delete retired projections: {error}")))?;
    note_retired_version_tx(transaction, peer_pubkey_hex)
        .map_err(|error| StoreError::Backend(format!("keep the retired version: {error}")))?;
    transaction
        .execute(
            "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
        )
        .map_err(|error| StoreError::Backend(format!("delete retired roster row: {error}")))?;
    // The row holds the device's present enrollment in the account,
    // and up to which removal it replaced an older one. If the
    // account ever removed this device, that is one half of the
    // answer to "is it removed?"; the tombstone, which always stays,
    // is the other half. Without the row, a device that joined the
    // account again would count as removed from now on.
    //
    // While the account lists the device, the row stays as well. A
    // new pairing notes the enrollment at its start, and the grant
    // compares it. If the row came back only with the next message
    // of the account, that message would refuse a pairing that is
    // running, or end one that was just made.
    let listed = super::roster::account_lists(transaction, peer_pubkey_hex)
        .map_err(|error| StoreError::Backend(format!("read the account's devices: {error}")))?;
    transaction
        .execute(
            "DELETE FROM rdv_supersession WHERE peer_pubkey_hex = ?1 AND NOT ?2
             AND NOT EXISTS (SELECT 1 FROM rdv_tombstones WHERE x25519_pubkey_hex = ?1)",
            rusqlite::params![peer_pubkey_hex, listed],
        )
        .map_err(|error| {
            StoreError::Backend(format!("delete retired supersession row: {error}"))
        })?;
    // Facts learned from the retired key's sessions go with its
    // row, by explicit DELETE rather than the table's foreign-key
    // cascade, which fires only on a connection that enforces
    // foreign keys (a property of how SQLite was built or
    // configured, not of this code). A store older than the table
    // has no facts to leave behind, and retire must keep working
    // on it. The per-kind key rows go first, by their own explicit
    // DELETE for the same reason; a store migrated before they had
    // a table of their own has none.
    if table_exists(transaction, "peer_keys")
        .map_err(|error| StoreError::Backend(format!("inspect peer keys table: {error}")))?
    {
        transaction
            .execute(
                "DELETE FROM peer_keys WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer_pubkey_hex],
            )
            .map_err(|error| StoreError::Backend(format!("delete retired peer keys: {error}")))?;
    }
    if table_exists(transaction, "peer_facts")
        .map_err(|error| StoreError::Backend(format!("inspect peer facts table: {error}")))?
    {
        transaction
            .execute(
                "DELETE FROM peer_facts WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer_pubkey_hex],
            )
            .map_err(|error| StoreError::Backend(format!("delete retired peer facts: {error}")))?;
    }

    super::consent_key::voucher_after(transaction, peer_pubkey_hex, before).map_err(store_error)?;

    if let Some(journal) = journal {
        journal.append_tx(transaction, peer_pubkey_hex, version)?;
    }

    // Prove the journal append and fsync must occur before the
    // commit: the fault fires in that window, so a crash between
    // the two leaves an extra journal entry rather than a lost
    // retirement.
    #[cfg(any(test, feature = "fault-hooks"))]
    run_roster_retirement_before_commit_hook(peer_pubkey_hex)?;
    Ok(())
}

/// Forget what a retired key called here and what it answered to us.
pub(super) fn forget_ledgers_tx(
    transaction: &rusqlite::Transaction<'_>,
    peer_pubkey_hex: &str,
) -> Result<(), StoreError> {
    if let Ok(peer) = PublicKey::from_hex(peer_pubkey_hex) {
        super::ledger::retire_serving_ledger_conn(transaction, &peer.fingerprint())
            .map_err(|error| StoreError::Backend(format!("retire serving ledger: {error}")))?;
        super::send_log::forget_answers_conn(transaction, &peer.fingerprint())
            .map_err(|error| StoreError::Backend(format!("forget sent answers: {error}")))?;
    }
    Ok(())
}

#[cfg(any(test, feature = "fault-hooks"))]
fn consume_pairing_ceremony_tx(
    transaction: &rusqlite::Transaction<'_>,
    peer_pubkey_hex: &str,
) -> Result<(), StoreError> {
    transaction
        .execute(
            "DELETE FROM rdv_pairing_ceremonies WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
        )
        .map_err(|error| StoreError::Backend(format!("consume pairing ceremony: {error}")))?;
    transaction
        .execute(
            "DELETE FROM rdv_pairing_windows WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
        )
        .map_err(|error| StoreError::Backend(format!("consume pairing window: {error}")))?;
    Ok(())
}

/// Commit a pairing grant only if the durable roster and current rendezvous
/// lineage still match the supplied coordinates.
///
/// TEST-ONLY, AND IT MUST STAY THAT WAY. This reaches
/// [`roster_cli_compare_and_grant_tx`] without a pairing window, so it can
/// grant permanent trust with no live window and no ceremony to consume --
/// exactly what the window exists to prevent. Production grants go through
/// typed-code confirmation or [`qr_cli_confirm`]. Both check a live ceremony
/// and its pinned roster coordinates in the grant transaction; QR additionally
/// requires the locally typed words to match the completed Noise transcript.
///
/// It survives only because the coordinate cases below (modern, legacy, moved,
/// present) are properties of the conditional update itself, and driving them
/// through the full ceremony would test the ceremony instead. Compiled out of
/// production builds so no caller can appear by accident.
///
/// A first pairing has no roster row and pins version zero. Modern workers have
/// already published an enrollment coordinate by then, while legacy workers
/// have not; both forms may insert the initial verified row only while that
/// nullable coordinate remains current. Once a roster row exists, every grant
/// is an exact-version, null-safe conditional update.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn roster_cli_compare_and_grant(
    path: &Path,
    peer_pubkey_hex: &str,
    expected_enrollment_id: Option<&str>,
    expected_roster_version: u64,
) -> Result<bool, StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    refuse_pre_ceremony_schema(&conn)?;
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(format!("begin conditional roster grant: {error}")))?;
    let changed = roster_cli_compare_and_grant_tx(
        &transaction,
        peer_pubkey_hex,
        expected_enrollment_id,
        expected_roster_version,
        None,
        true,
    )?;
    transaction.commit().map_err(|error| {
        StoreError::Backend(format!("commit conditional roster grant: {error}"))
    })?;
    Ok(changed)
}

/// The grant itself. Besides provenance and version, every grant writes the
/// row's machine-id binding (the id under a v2 code, NULL under v1, since the
/// upserts keep columns they do not list and a keys-only re-pair must not keep
/// an old binding), deletes facts learned from the peer's earlier sessions,
/// and stamps `ceremony_counter` with the next value of the store-wide
/// ceremony sequence, so a session begun before this ceremony can tell. Old
/// build proof is cleared here; only a QR grant can replace it in this transaction.
/// If a person here confirmed this very device (`confirmed_here`), the notices that
/// it joined the account are acknowledged as well; the caller wakes the account
/// connection after the commit. A device that another computer brought along on a
/// permission stays new in the list, so that the person hears of it.
pub(super) fn roster_cli_compare_and_grant_tx(
    transaction: &rusqlite::Transaction<'_>,
    peer_pubkey_hex: &str,
    expected_enrollment_id: Option<&str>,
    expected_roster_version: u64,
    machine_id: Option<&MachineId>,
    confirmed_here: bool,
) -> Result<bool, StoreError> {
    let machine_id = machine_id.map(MachineId::as_str);
    let expected_version = decimal_sql_value(expected_roster_version, "roster_version")?;
    let next_version = expected_roster_version
        .checked_add(1)
        .ok_or_else(|| StoreError::Backend("roster_version overflow".into()))?;
    let next_version = decimal_sql_value(next_version, "roster_version")?;
    let current_enrollment_id: Option<String> = transaction
        .query_row(
            "SELECT reenrollment_enrollment_id FROM rdv_supersession
             WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| {
            StoreError::Backend(format!("read conditional roster lineage: {error}"))
        })?;
    let lineage_matches = current_enrollment_id.as_deref() == expected_enrollment_id;
    let row_present = transaction
        .query_row(
            "SELECT 1 FROM roster WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
            |_| Ok(()),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read conditional roster grant: {error}")))?
        .is_some();
    let before = super::consent_key::voucher_before(transaction, peer_pubkey_hex)
        .map_err(|error| StoreError::Backend(format!("read old voucher permission: {error}")))?;
    let eligible_keys =
        super::consent_key::eligible_keys_before_removal(transaction, peer_pubkey_hex).map_err(
            |error| StoreError::Backend(format!("read old fleet key eligibility: {error}")),
        )?;
    // Only a grant that can actually write draws from the sequence. A draw
    // whose conditional update then matches nothing just leaves a gap, which
    // is harmless: the fence needs values that never repeat, not dense ones.
    let next_ceremony_counter = || -> Result<i64, StoreError> {
        transaction
            .query_row(
                "UPDATE ceremony_sequence SET next = next + 1 WHERE id = 1 RETURNING next - 1",
                [],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::Backend(format!("advance ceremony sequence: {error}")))
    };
    let changed = if !lineage_matches {
        0
    } else if row_present {
        let ceremony_counter = next_ceremony_counter()?;
        transaction
            .execute(
                // The org-grant columns are cleared, matching the insert arm
                // below, which writes them as explicit NULLs. Without this the
                // two arms disagree: this one updates a row that already
                // exists, so a peer holding an org grant would keep its
                // `account`, `org`, `membership_epoch` and `grant_ref` while
                // its provenance flipped to local.
                //
                // Local trust doesn't depend on an account by design — it is why
                // a device that moves between rendezvous accounts keeps its
                // pairing — with one exception: a device that an account has named
                // isn't trusted once that account says that it is gone (see
                // `gone_device`). A local row carrying an account id breaks that
                // silently, surfacing later as an admission refusal with no
                // visible cause.
                //
                // Unreachable today only because the org plane is unshipped and
                // no OrgGrant row exists to pair over; it would become reachable
                // the day per-org authority activates. A schema CHECK tying
                // provenance to a NULL account is still owed as defence in
                // depth — a type-level fix cannot reach either arm, since both
                // are raw SQL against columns and neither builds a RosterEntry.
                //
                // The assertion anchor and the resync flag are reset to the
                // insert arm's values for the same reason: a re-pair starts the
                // row's session history afresh, and neither may survive from
                // the trust it replaces. `device_epoch` is left as it is.
                "UPDATE roster SET provenance = 'local_verified', roster_version = ?1,
                        org = NULL, account = NULL, membership_epoch = NULL, grant_ref = NULL,
                        session_assertion_anchor_ms = NULL, resync_required = 0,
                        peer_machine_id = ?5, ceremony_counter = ?6
                 WHERE peer_pubkey_hex = ?2
                   AND reenrollment_enrollment_id IS ?3
                   AND roster_version = ?4",
                rusqlite::params![
                    next_version,
                    peer_pubkey_hex,
                    expected_enrollment_id,
                    expected_version,
                    machine_id,
                    ceremony_counter,
                ],
            )
            .map_err(|error| StoreError::Backend(format!("conditional roster grant: {error}")))?
    } else if expected_roster_version == 0 {
        let ceremony_counter = next_ceremony_counter()?;
        let first_version = first_roster_version(transaction, peer_pubkey_hex)
            .and_then(sql_integer)
            .map_err(|error| StoreError::Backend(format!("read the retired version: {error}")))?;
        transaction
            .execute(
                "INSERT INTO roster
                    (peer_pubkey_hex, provenance, roster_version, device_epoch,
                     org, account, membership_epoch, grant_ref,
                     session_assertion_anchor_ms, reenrollment_enrollment_id,
                     resync_required, peer_machine_id, ceremony_counter)
                 VALUES (?1, 'local_verified', ?2, 0,
                         NULL, NULL, NULL, NULL, NULL, ?3, 0, ?4, ?5)",
                rusqlite::params![
                    peer_pubkey_hex,
                    first_version,
                    expected_enrollment_id,
                    machine_id,
                    ceremony_counter,
                ],
            )
            .map_err(|error| StoreError::Backend(format!("initial roster grant: {error}")))?
    } else {
        0
    };
    if changed == 1 {
        super::unpaired_devices::forget_tx(transaction, peer_pubkey_hex)
            .map_err(|error| StoreError::Backend(format!("forget the prior unpairing: {error}")))?;
        // The person paired this device again, so a restore no longer holds it.
        release_repaired_device_tx(transaction, peer_pubkey_hex).map_err(|error| {
            StoreError::Backend(format!("release a re-paired restored device: {error}"))
        })?;
        // A new pairing ceremony must agree on a hub again, even if it updated an
        // existing roster row instead of deleting it and firing its trigger.
        if row_present
            && table_exists(transaction, "hub_joined")
                .map_err(|error| StoreError::Backend(format!("inspect hub tables: {error}")))?
        {
            for delete in [
                "DELETE FROM hub_joined WHERE peer_key_hex = ?1",
                "DELETE FROM hub_peer_choices WHERE peer_key_hex = ?1",
            ] {
                transaction
                    .execute(delete, [peer_pubkey_hex])
                    .map_err(|error| {
                        StoreError::Backend(format!("clear re-paired hub agreement: {error}"))
                    })?;
            }
        }
        // Clear the previous pairing's switches. Computer pairing enables the
        // automatic shares after recording the confirmed class, in this transaction.
        if table_exists(transaction, "peer_sharing")
            .map_err(|error| StoreError::Backend(format!("inspect peer sharing table: {error}")))?
        {
            transaction
                .execute(
                    "DELETE FROM peer_sharing WHERE peer_pubkey_hex = ?1",
                    [peer_pubkey_hex],
                )
                .map_err(|error| {
                    StoreError::Backend(format!("clear re-paired sharing switches: {error}"))
                })?;
        }
        super::device_access::clear_on_repair_conn(transaction, peer_pubkey_hex).map_err(
            |error| StoreError::Backend(format!("clear re-paired device access: {error}")),
        )?;
        // Older daemon stores have no proof columns to clear. Where they exist,
        // erase the previous enrollment's proof in the roster grant transaction.
        if table_has_column(transaction, "roster", "attest_public_key")? {
            transaction.execute(
                "UPDATE roster SET attest_public_key = NULL, attest_counter = NULL, build_class = NULL WHERE peer_pubkey_hex = ?1",
                [peer_pubkey_hex],
            ).map_err(|error| StoreError::Backend(format!("clear re-paired build proof: {error}")))?;
        }
        // The Android proof's own row went with the changed ceremony counter.
        if table_has_column(transaction, "roster", "attest_format")? {
            transaction
                .execute(
                    "UPDATE roster SET attest_format = NULL WHERE peer_pubkey_hex = ?1",
                    [peer_pubkey_hex],
                )
                .map_err(|error| {
                    StoreError::Backend(format!("clear re-paired proof format: {error}"))
                })?;
        }
        // A re-pair starts from a clean slate: facts learned from earlier
        // sessions (a key record, a withheld name) are not carried into the
        // new trust. The row is updated, not deleted, so no cascade applies;
        // only these explicit DELETEs clear them. The per-kind key rows are
        // deleted by their own statement rather than through their cascade
        // from peer_facts, which runs only where foreign keys are enforced; a
        // store migrated before they had a table of their own has none.
        if table_exists(transaction, "peer_keys")
            .map_err(|error| StoreError::Backend(format!("inspect peer keys table: {error}")))?
        {
            transaction
                .execute(
                    "DELETE FROM peer_keys WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer_pubkey_hex],
                )
                .map_err(|error| {
                    StoreError::Backend(format!("clear re-paired peer keys: {error}"))
                })?;
        }
        transaction
            .execute(
                "DELETE FROM peer_facts WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer_pubkey_hex],
            )
            .map_err(|error| StoreError::Backend(format!("clear re-paired peer facts: {error}")))?;
        // The previous pairing's approval key must register again under the
        // new pairing. Record the removal so earlier approvals stay cancelled.
        super::consent_key::delete_peer_keys_with_eligibility(
            transaction,
            peer_pubkey_hex,
            None,
            decimal_sql_value(now_unix_ms(), "approval key removal time")?,
            &eligible_keys,
        )
        .map_err(|error| StoreError::Backend(format!("clear re-paired consent keys: {error}")))?;
        super::consent_key::voucher_after(transaction, peer_pubkey_hex, before).map_err(
            |error| StoreError::Backend(format!("retire old voucher permission: {error}")),
        )?;
        super::rendezvous::acknowledge_known_device_tx(
            transaction,
            peer_pubkey_hex,
            Ok(confirmed_here),
        );
    }
    Ok(changed == 1)
}

/// Return pending roster entries whose authoritative generation strictly
/// supersedes a local tombstone. This is the CLI's re-pair-required surface.
/// A device that was removed in another account has no tombstone here any more.
/// It is found by the device class that was declared when it was paired.
/// A device that is neither saved here nor has a class was never paired here, or
/// was unpaired since, so there is nothing to repair.
///
/// Each candidate is judged by [`rdv_is_tombstoned_conn`], the same predicate
/// admission uses, so the answer includes its summary and revision checks.
/// A key that fails validation is reported on its own rather than failing
/// the whole listing.
pub fn roster_cli_reenrolled_pending(path: &Path) -> Result<Vec<ReenrolledPending>, StoreError> {
    let mut conn = open_read_only_store(path)?;
    let snapshot = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|error| StoreError::Backend(format!("begin re-enrolled device read: {error}")))?;
    // Before the daemon's first start with this version, a store can still lack
    // the table.
    let saved = if table_exists(&snapshot, "paired_devices")
        .map_err(|error| StoreError::Backend(format!("read re-enrolled devices: {error}")))?
    {
        "EXISTS (SELECT 1 FROM paired_devices d WHERE d.public_key_hex = r.peer_pubkey_hex)"
    } else {
        "0"
    };
    let peers = {
        let mut statement = snapshot
            .prepare(&format!(
                "SELECT r.peer_pubkey_hex
                 FROM roster r
                 JOIN rdv_supersession s ON s.peer_pubkey_hex = r.peer_pubkey_hex
                 WHERE r.provenance = 'local_pending'
                   AND r.reenrollment_enrollment_id = s.reenrollment_enrollment_id
                   AND r.reenrollment_enrollment_id != ''
                   AND (r.device_class IS NOT NULL OR {saved})
                 ORDER BY r.peer_pubkey_hex",
            ))
            .map_err(|error| StoreError::Backend(format!("read re-enrolled devices: {error}")))?;
        let peers = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|error| StoreError::Backend(format!("read re-enrolled devices: {error}")))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|error| {
                StoreError::Backend(format!("read re-enrolled device row: {error}"))
            })?;
        peers
    };
    let mut pending = Vec::new();
    for peer_pubkey_hex in peers {
        match rdv_is_tombstoned_conn(&snapshot, &peer_pubkey_hex) {
            Ok(true) => {}
            Ok(false) => pending.push(ReenrolledPending::RepairRequired { peer_pubkey_hex }),
            Err(error) => pending.push(ReenrolledPending::Unreadable {
                peer_pubkey_hex,
                reason: error.to_string(),
            }),
        }
    }
    Ok(pending)
}
