use super::*;

/// Pin the authoritative enrollment and roster version when a pairing window
/// opens. The confirmation command later consumes this exact ceremony snapshot.
///
/// Pins no peer machine id: the code is v1 and confirmation binds none.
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
pub fn rdv_cli_begin_pairing_ceremony_for_machine(
    path: &Path,
    peer: PublicKey,
    expires_at_ms: u64,
    expected_machine_id: Option<&MachineId>,
) -> Result<(), StoreError> {
    begin_pairing(path, peer, expires_at_ms, expected_machine_id, None)
}

pub(crate) fn rdv_cli_begin_registry_pair(
    path: &Path,
    peer: PublicKey,
    expires: u64,
    name: &str,
    group: &str,
    class: &str,
) -> Result<(), StoreError> {
    begin_pairing(path, peer, expires, None, Some((name, group, class)))
}

fn begin_pairing(
    path: &Path,
    peer: PublicKey,
    expires_at_ms: u64,
    expected_machine_id: Option<&MachineId>,
    device: Option<(&str, &str, &str)>,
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
    if table_has_column(&transaction, "rdv_pairing_ceremonies", "device_name")
        .map_err(|error| StoreError::Backend(error.to_string()))?
    {
        let (name, group, class) = device.map_or((None, None, None), |(name, group, class)| {
            (Some(name), Some(group), Some(class))
        });
        transaction.execute("UPDATE rdv_pairing_ceremonies SET device_name = ?2, device_group = ?3, device_class = ?4 WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer.to_hex(), name, group, class]).map_err(|error| StoreError::Backend(error.to_string()))?;
    } else if device.is_some() {
        return Err(StoreError::Backend(
            "start the current daemon to migrate the device store".into(),
        ));
    }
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
            "{reason}, so the daemon has never created and migrated it; start the daemon once \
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
pub(super) fn refuse_pre_ceremony_schema(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    if !table_has_column(conn, "roster", "peer_machine_id")? {
        return Err(StoreError::Backend(
            "this store's roster has no peer_machine_id column, so it predates schema v33 and \
             the pairing ceremony cannot record a peer's machine id; start the daemon once so \
             it migrates the store, then re-run the pairing"
                .into(),
        ));
    }
    if !table_has_column(conn, "rdv_pairing_ceremonies", "expected_machine_id")? {
        return Err(StoreError::Backend(
            "this store has no rdv_pairing_ceremonies table with an expected_machine_id column, \
             so it predates schema v34 and the pairing ceremony has nowhere to pin the code's \
             coordinates; start the daemon once so it migrates the store, then re-run the \
             pairing"
                .into(),
        ));
    }
    refuse_pre_device_class_schema(conn)
}

fn refuse_pre_device_class_schema(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    if !table_has_column(conn, "roster", "device_class")? {
        return Err(StoreError::Backend(
            "this store's roster has no device_class column; start the daemon once so it migrates the store, then re-run the command".into(),
        ));
    }
    Ok(())
}

/// Resolve fingerprints from durable rows without requiring a profile name.
pub fn roster_cli_class_peers(path: &Path) -> Result<Vec<PublicKey>, StoreError> {
    let conn = open_daemon_migrated_store_read_only(path)?;
    refuse_pre_device_class_schema(&conn)?;
    roster_entries_conn(&conn)
        .map(|rows| rows.into_iter().map(|(peer, _)| peer).collect())
        .map_err(|error| StoreError::Backend(format!("read roster class peers: {error}")))
}

/// Read the binding shown to the operator before a NULL-only backfill.
pub fn roster_cli_class_binding(
    path: &Path,
    peer: PublicKey,
) -> Result<(Option<String>, Option<String>, u64), StoreError> {
    let conn = open_daemon_migrated_store_read_only(path)?;
    refuse_pre_device_class_schema(&conn)?;
    conn.query_row(
        "SELECT device_class, peer_machine_id, roster_version FROM roster WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()],
        |row| Ok((row.get(0)?, row.get(1)?, sql_unsigned(row, 2)?)),
    ).map_err(|error| StoreError::Backend(format!("read roster class binding: {error}")))
}

/// Fill only the row and binding the operator inspected. A re-pair or another
/// backfill during the prompt must not change the subject of the confirmation.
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

pub fn rdv_cli_pairing_ceremony(
    path: &Path,
    peer: PublicKey,
) -> Result<Option<RdvPairingCeremony>, StoreError> {
    let conn = open_daemon_migrated_store_read_only(path)?;
    refuse_pre_ceremony_schema(&conn)?;
    read_pairing_ceremony(&conn, &peer.to_hex())
}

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
pub fn rdv_cli_confirm_pairing_ceremony_for_machine(
    path: &Path,
    peer: PublicKey,
    machine_id: Option<&MachineId>,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    rdv_cli_confirm_pairing_ceremony_with_clock(path, peer, machine_id, None, now_unix_ms)
}

/// Confirm with the operator's declared class in the same transaction as trust.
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
pub(super) fn rdv_cli_confirm_pairing_ceremony_with_clock(
    path: &Path,
    peer: PublicKey,
    machine_id: Option<&MachineId>,
    device_class: Option<&str>,
    now: impl FnOnce() -> u64,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    confirm_pairing(path, peer, machine_id, device_class, None, now)
}

pub(crate) fn rdv_cli_confirm_registry_pair(
    path: &Path,
    peer: PublicKey,
    own: PublicKey,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    confirm_pairing(path, peer, None, None, Some(own), now_unix_ms)
}

fn confirm_pairing(
    path: &Path,
    peer: PublicKey,
    machine_id: Option<&MachineId>,
    device_class: Option<&str>,
    registry_owner: Option<PublicKey>,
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
    let registry_device = if registry_owner.is_some() {
        transaction.query_row(
            "SELECT device_name, device_group, device_class FROM rdv_pairing_ceremonies
              WHERE peer_pubkey_hex = ?1 AND device_name IS NOT NULL AND device_group IS NOT NULL AND device_class IS NOT NULL",
            [peer_pubkey_hex], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)),
        ).optional().map_err(|error| StoreError::Backend(format!("read registry pairing intent: {error}")))?
    } else {
        None
    };
    if registry_owner.is_some() && registry_device.is_none() {
        return Ok(RdvPairingConfirmationOutcome::Missing);
    }
    let device_class =
        device_class.or_else(|| registry_device.as_ref().map(|(_, _, class)| class.as_str()));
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
                )? {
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
                    if let (Some(own), Some((name, group, _))) = (registry_owner, &registry_device)
                    {
                        if transaction.query_row("SELECT EXISTS(SELECT 1 FROM paired_devices WHERE public_key_hex = ?1)", [peer_pubkey_hex], |row| row.get::<_, bool>(0)).map_err(|error| StoreError::Backend(error.to_string()))? {
                            return Ok(RdvPairingConfirmationOutcome::Stale);
                        }
                        super::paired_devices::record_paired_device(
                            &transaction,
                            own,
                            PairedDevice {
                                public_key: peer,
                                name: name.clone(),
                                address: None,
                                bind_session: String::new(),
                                permission_group: Some(group.clone()),
                            },
                        )
                        .map_err(|error| StoreError::Backend(error.to_string()))?;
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

/// Refuse a ceremony that would bind a machine id another roster row holds.
///
/// Every row counts, whatever its provenance: a `Local(Pending)` or revoked
/// row still holds its id, and the repair for a stale row is to retire it.
/// Two live keys claiming one id is either a clone (one `adopt` run on two
/// machines; the repair is a new machine id on one of them) or a re-key whose
/// old row was never retired. The refusal is an error, so the transaction
/// rolls back and the ceremony writes nothing. The unique index would also
/// refuse, but only with a raw constraint message.
pub(super) fn refuse_machine_id_clone_tx(
    transaction: &rusqlite::Transaction<'_>,
    peer_pubkey_hex: &str,
    machine_id: &MachineId,
) -> Result<(), StoreError> {
    let holder: Option<String> = transaction
        .query_row(
            "SELECT peer_pubkey_hex FROM roster
             WHERE peer_machine_id = ?1 AND peer_pubkey_hex != ?2",
            rusqlite::params![machine_id.as_str(), peer_pubkey_hex],
            |row| row.get(0),
        )
        .optional()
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
    retire_roster_entry(path, peer_pubkey_hex, Some(version), peer_is_configured)
}

pub fn rdv_cli_unpair_device(
    path: &Path,
    peer: PublicKey,
) -> Result<RosterRetirementOutcome, StoreError> {
    retire_roster_entry(path, &peer.to_hex(), None, false)
}

fn retire_roster_entry(
    path: &Path,
    peer_pubkey_hex: &str,
    expected_roster_version: Option<i64>,
    legacy_peer_is_configured: bool,
) -> Result<RosterRetirementOutcome, StoreError> {
    let store_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut journal = lock_roster_retirement_journal(store_dir)?;
    let mut conn = open_daemon_migrated_store(path)?;
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(format!("begin roster retirement: {error}")))?;
    let store_error =
        |error: rusqlite::Error| StoreError::Backend(format!("update paired device: {error}"));
    let remove_device = expected_roster_version.is_none();
    let (removed, still_configured) =
        if table_exists(&transaction, "paired_devices").map_err(store_error)? {
            if remove_device {
                let removed = transaction
                    .execute(
                        "DELETE FROM paired_devices WHERE public_key_hex = ?1",
                        [peer_pubkey_hex],
                    )
                    .map_err(store_error)?
                    != 0;
                if removed {
                    super::paired_devices::bump_revision(&transaction).map_err(store_error)?;
                }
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
        None if removed => RosterRetirementOutcome::Retired,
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
                transaction
                    .execute(
                        "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
                        rusqlite::params![peer_pubkey_hex],
                    )
                    .map_err(|error| {
                        StoreError::Backend(format!("delete retired roster row: {error}"))
                    })?;
                // A supersession watermark for a key with no roster row is an
                // orphan that no later pairing or roster operation will clean up.
                transaction
                    .execute(
                        "DELETE FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
                        rusqlite::params![peer_pubkey_hex],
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
                if table_exists(&transaction, "peer_keys").map_err(|error| {
                    StoreError::Backend(format!("inspect peer keys table: {error}"))
                })? {
                    transaction
                        .execute(
                            "DELETE FROM peer_keys WHERE peer_pubkey_hex = ?1",
                            rusqlite::params![peer_pubkey_hex],
                        )
                        .map_err(|error| {
                            StoreError::Backend(format!("delete retired peer keys: {error}"))
                        })?;
                }
                if table_exists(&transaction, "peer_facts").map_err(|error| {
                    StoreError::Backend(format!("inspect peer facts table: {error}"))
                })? {
                    transaction
                        .execute(
                            "DELETE FROM peer_facts WHERE peer_pubkey_hex = ?1",
                            rusqlite::params![peer_pubkey_hex],
                        )
                        .map_err(|error| {
                            StoreError::Backend(format!("delete retired peer facts: {error}"))
                        })?;
                }

                delete_peer_projections_conn(&transaction, peer_pubkey_hex).map_err(|error| {
                    StoreError::Backend(format!("delete retired projections: {error}"))
                })?;

                append_locked_roster_retirement_journal(
                    &mut journal,
                    &RosterJournalEntry::Retire {
                        peer_pubkey_hex: peer_pubkey_hex.to_string(),
                        roster_version_retired: expected,
                        retired_at_ms: now_unix_ms(),
                    },
                )?;

                // Prove the journal append and fsync must occur before the
                // commit: the fault fires in that window, so a crash between
                // the two leaves an extra journal entry rather than a lost
                // retirement.
                #[cfg(test)]
                run_roster_retirement_before_commit_hook(peer_pubkey_hex)?;

                RosterRetirementOutcome::Retired
            }
        }
    };
    transaction
        .commit()
        .map_err(|error| StoreError::Backend(format!("commit roster retirement: {error}")))?;
    Ok(outcome)
}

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
#[cfg(test)]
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
pub(super) fn roster_cli_compare_and_grant_tx(
    transaction: &rusqlite::Transaction<'_>,
    peer_pubkey_hex: &str,
    expected_enrollment_id: Option<&str>,
    expected_roster_version: u64,
    machine_id: Option<&MachineId>,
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
                // Local trust is account-indifferent by design — it is why a
                // device that moves between rendezvous accounts keeps its
                // pairing — and a local row carrying an account id breaks that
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
                    next_version,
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
        // A phone's config-approval key belongs to the pairing this grant
        // replaces; the phone registers again under the new one. A store
        // migrated before the table existed has nothing to clear.
        if table_exists(transaction, "consent_keys")
            .map_err(|error| StoreError::Backend(format!("inspect consent keys table: {error}")))?
        {
            transaction
                .execute(
                    "DELETE FROM consent_keys WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer_pubkey_hex],
                )
                .map_err(|error| {
                    StoreError::Backend(format!("clear re-paired consent keys: {error}"))
                })?;
        }
    }
    Ok(changed == 1)
}

/// Return pending roster entries whose authoritative generation strictly
/// supersedes a local tombstone. This is the CLI's re-pair-required surface.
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
    let peers = {
        let mut statement = snapshot
            .prepare(
                "SELECT r.peer_pubkey_hex
                 FROM roster r
                 JOIN rdv_supersession s ON s.peer_pubkey_hex = r.peer_pubkey_hex
                 WHERE r.provenance = 'local_pending'
                   AND r.reenrollment_enrollment_id = s.reenrollment_enrollment_id
                   AND r.reenrollment_enrollment_id != ''
                   AND EXISTS (
                       SELECT 1 FROM rdv_tombstones t
                        WHERE t.x25519_pubkey_hex = r.peer_pubkey_hex
                   )
                 ORDER BY r.peer_pubkey_hex",
            )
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
