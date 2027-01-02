use super::*;

// Count statement issuance at the SQL boundary even when a prepared statement
// is reused. SQLite's authorizer only observes preparation, not each execution.
#[inline]
pub(super) fn counted_sql(sql: &str) -> &str {
    #[cfg(test)]
    tests::ISSUED_SQL.with(|trace| trace.borrow_mut().push(sql.to_owned()));
    sql
}

/// Store the cloud-reported platform hint for a registry peer.
///
/// An empty, over-long or non-printable-ASCII hint is ignored: a hint
/// already stored for the peer stays. The row also carries the peer's
/// registry name, which the pairing device list reads, so a peer with no row
/// yet still gets one, with `''` (unknown) as its platform. Without that row
/// the name would have nowhere to land and the device would vanish from
/// pairing selection.
pub(super) fn upsert_registry_platform_tx(
    conn: &rusqlite::Connection,
    peer: PublicKey,
    platform: &str,
) -> rusqlite::Result<()> {
    if platform.is_empty()
        || platform.len() > 64
        || !platform.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    {
        tracing::debug!(target: "store", peer_id = %peer.fingerprint(),
            "ignoring invalid cloud-reported registry platform");
        conn.execute(
            "INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms)
             VALUES (?1, '', ?2)
             ON CONFLICT(peer_pubkey_hex) DO NOTHING",
            rusqlite::params![peer.to_hex(), sql_seq(now_unix_ms(), "now_unix_ms")?],
        )?;
        return Ok(());
    }
    conn.execute(
        "INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
             platform = excluded.platform, updated_ms = excluded.updated_ms",
        rusqlite::params![
            peer.to_hex(),
            platform,
            sql_seq(now_unix_ms(), "now_unix_ms")?
        ],
    )?;
    Ok(())
}

pub(super) fn trust_error(message: impl Into<String>) -> StoreError {
    StoreError::Backend(message.into())
}

pub(super) fn trust_store_descriptor(store_path: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: TRUST_STORE_MODULE_ID.to_string(),
        storage_namespace: TRUST_STORE_NAMESPACE.to_string(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: store_path.to_string_lossy().into_owned(),
        },
    }
}

pub(super) fn trust_digest(document: &TrustDocument) -> Result<String, StoreError> {
    let canonical = serde_json::to_vec(&TrustDigestInput {
        machine_id: document.machine_id.as_ref(),
        schema_version: document.schema_version,
        source_incarnation: &document.source_incarnation,
        tables: &document.tables,
    })
    .map_err(|error| trust_error(format!("serialize trust digest input: {error}")))?;
    Ok(blake3::hash(&canonical).to_hex().to_string())
}

pub fn is_trust_export(reader: impl std::io::Read) -> bool {
    serde_json::from_reader::<_, TrustDocument>(reader)
        .is_ok_and(|document| trust_digest(&document).is_ok_and(|digest| digest == document.digest))
}

pub fn current_schema_version(conn: &rusqlite::Connection) -> rusqlite::Result<u32> {
    let version_table_exists = table_exists(conn, "cortexkit_schema_version")?;
    if !version_table_exists {
        return Ok(0);
    }
    conn.query_row(
        "SELECT COALESCE(MAX(version), 0)
           FROM cortexkit_schema_version
          WHERE namespace = 'fed'",
        [],
        |row| row.get(0),
    )
}

pub(super) fn table_exists(conn: &rusqlite::Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1
         )",
        [table],
        |row| row.get(0),
    )
}

/// The machine id recorded in `fed_identity`, or `None` when none is recorded
/// or the store predates the column (a backup taken before it existed).
fn recorded_machine_id_conn(conn: &rusqlite::Connection) -> Result<Option<MachineId>, StoreError> {
    if !table_has_column(conn, "fed_identity", "machine_id")? {
        return Ok(None);
    }
    let recorded: Option<String> = conn
        .query_row(
            "SELECT machine_id FROM fed_identity WHERE id = 0",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| trust_error(format!("read fed_identity.machine_id: {error}")))?
        .flatten();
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

pub(super) fn open_read_only_store(path: &Path) -> Result<rusqlite::Connection, StoreError> {
    if !path.is_file() {
        return Err(trust_error(format!(
            "store '{}' does not exist",
            path.display()
        )));
    }
    rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| {
        trust_error(format!(
            "open store '{}' read-only: {error}",
            path.display()
        ))
    })
}

impl Drop for SharedLeaseFile {
    fn drop(&mut self) {
        // Closing only this descriptor can leave the flock held by a sibling
        // process that inherited it at fork and has not reached exec yet.
        // Unlock the shared open file description before closing our copy.
        let _ = self.file.unlock();
    }
}

pub(super) fn shared_lease_files(
    directory: &Path,
    skip_filename: Option<&OsStr>,
) -> Result<Vec<SharedLeaseFile>, StoreError> {
    let entries = fs::read_dir(directory).map_err(|error| {
        trust_error(format!(
            "enumerate co-located leases in '{}': {error}",
            directory.display()
        ))
    })?;
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|error| {
                trust_error(format!(
                    "read co-located lease entry in '{}': {error}",
                    directory.display()
                ))
            })?
            .path();
        if path.extension() != Some(OsStr::new("lease")) {
            continue;
        }
        if skip_filename
            .zip(path.file_name())
            .is_some_and(|(skip, name)| skip == name)
        {
            continue;
        }
        paths.push(path);
    }
    paths.sort();

    let mut handles = Vec::with_capacity(paths.len());
    for path in paths {
        // Read access is enough for a shared lock, and asking for write
        // access would refuse an export from a directory whose lease files
        // the exporting user cannot write.
        let file = OpenOptions::new().read(true).open(&path).map_err(|error| {
            trust_error(format!(
                "open co-located lease '{}': {error}",
                path.display()
            ))
        })?;
        match file.try_lock_shared() {
            Ok(()) => handles.push(SharedLeaseFile { file }),
            Err(std::fs::TryLockError::WouldBlock) => {
                let name = path
                    .file_name()
                    .unwrap_or_else(|| path.as_os_str())
                    .to_string_lossy();
                return Err(trust_error(format!(
                    "lease '{name}' is held by a running Connected Devices; stop it before trust export/import"
                )));
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(trust_error(format!(
                    "acquire shared lease '{}': {error}",
                    path.display()
                )))
            }
        }
    }
    Ok(handles)
}

fn fnv1a_hex(input: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// The lease file cortexkit-store derives for this store. The derivation
/// (FNV-1a over the key identity) is private to cortexkit-lease, so this is a
/// COPY of it; `trust_store_lease_filename_matches_cortexkit_store` pins the
/// copy against the file a real open creates, so drift in the lease crate
/// reddens one test by name instead of turning every import into a refusal
/// that names a lease file which does not exist.
pub(super) fn trust_store_lease_filename() -> String {
    let identity = format!("{TRUST_STORE_MODULE_ID}\u{1f}sqlite\u{1f}{TRUST_STORE_NAMESPACE}");
    format!("{}.lease", fnv1a_hex(&identity))
}

fn export_table_rows(
    conn: &rusqlite::Connection,
    spec: TrustTableSpec,
    source_schema: u32,
) -> Result<Vec<TrustRow>, StoreError> {
    if !table_exists(conn, spec.name)
        .map_err(|error| trust_error(format!("inspect source table '{}': {error}", spec.name)))?
    {
        // A backup taken before migration 58 has no sharing switches, so it
        // exports none rather than refusing.
        if spec.name == "peer_sharing" {
            return Ok(Vec::new());
        }
        // Older backups lack fed_enrollment_state because their public fields
        // still live beside the token. Export no rows for that missing table.
        if spec.name == "fed_enrollment_state" && source_schema < 72 {
            return Ok(Vec::new());
        }
        if is_remote_pair_trust_table(spec.name) && source_schema < 75 {
            return Ok(Vec::new());
        }
        if spec.name == "hub_joined" && source_schema < HUB_JOINED_SCHEMA {
            return Ok(Vec::new());
        }
        if spec.name == "declared_operation_off" && source_schema < DECLARED_OPERATION_OFF_SCHEMA {
            return Ok(Vec::new());
        }
        return Err(trust_error(format!(
            "source store is missing trust table '{}'",
            spec.name
        )));
    }
    // A backup taken before roster rows carried a machine id has no such
    // column; its rows are unbound, so export them as NULL rather than refuse.
    let roster_unbound =
        spec.name == "roster" && !table_has_column(conn, "roster", "peer_machine_id")?;
    let class_missing = spec.name == "roster" && !table_has_column(conn, "roster", "device_class")?;
    let gone_missing =
        spec.name == "roster" && !table_has_column(conn, "roster", "gone_from_account")?;
    let approval_missing =
        spec.name == "peer_sharing" && !table_has_column(conn, "peer_sharing", "approval_kind")?;
    let computer_missing = spec.name == "remote_pair_permissions"
        && !table_has_column(conn, "remote_pair_permissions", "computer")?;
    let one_app_missing = spec.name == "remote_pair_permissions"
        && !table_has_column(conn, "remote_pair_permissions", "one_app")?;
    let one_app_without_hold_missing = spec.name == "remote_pair_permissions"
        && !table_has_column(conn, "remote_pair_permissions", "one_app_without_hold")?;
    let mut attest_missing = Vec::new();
    if spec.name == "roster" {
        for column in ["attest_public_key", "attest_counter", "build_class"] {
            if !table_has_column(conn, "roster", column)? {
                attest_missing.push(column);
            }
        }
    }
    // An Android proof stays behind, because the export has no place for its
    // serial numbers and a restored phone proves itself again. A document's
    // key is always App Attest.
    let names_format = spec.name == "roster" && table_has_column(conn, "roster", "attest_format")?;
    let selected = spec
        .columns
        .iter()
        .map(|column| {
            if approval_missing && *column == "approval_kind" {
                "'snapshot'"
            } else if (gone_missing && *column == "gone_from_account")
                || (computer_missing && *column == "computer")
                || (one_app_missing && *column == "one_app")
                || (one_app_without_hold_missing && *column == "one_app_without_hold")
            {
                "0"
            } else if (roster_unbound && *column == "peer_machine_id")
                || (class_missing && *column == "device_class")
                || attest_missing.contains(column)
            {
                "NULL"
            } else if names_format {
                match *column {
                    "attest_public_key" => {
                        "CASE WHEN attest_format IS NULL THEN attest_public_key END"
                    }
                    "attest_counter" => "CASE WHEN attest_format IS NULL THEN attest_counter END",
                    "build_class" => "CASE WHEN attest_format IS NULL THEN build_class END",
                    column => column,
                }
            } else {
                column
            }
        })
        .collect::<Vec<_>>();
    let sql = format!(
        "SELECT {} FROM {} ORDER BY {}",
        selected.join(", "),
        spec.name,
        spec.order_by
    );
    let mut statement = conn
        .prepare(&sql)
        .map_err(|error| trust_error(format!("prepare source table '{}': {error}", spec.name)))?;
    let rows = statement
        .query_map([], |row| {
            let mut exported = TrustRow::new();
            for (index, column) in spec.columns.iter().enumerate() {
                let value: rusqlite::types::Value = row.get(index)?;
                let value = match value {
                    rusqlite::types::Value::Null => TrustSqlValue::Null,
                    rusqlite::types::Value::Integer(value) => TrustSqlValue::Integer(value),
                    rusqlite::types::Value::Real(value) => TrustSqlValue::Real(value),
                    rusqlite::types::Value::Text(value) => TrustSqlValue::Text(value),
                    rusqlite::types::Value::Blob(value) => TrustSqlValue::Blob(hex::encode(value)),
                };
                exported.insert((*column).to_string(), value);
            }
            Ok(exported)
        })
        .map_err(|error| trust_error(format!("read source table '{}': {error}", spec.name)))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|error| trust_error(format!("decode source table '{}': {error}", spec.name)))?;
    Ok(rows)
}

const LEGACY_OFF_TABLE: TrustTableSpec = TrustTableSpec {
    name: "declared_operation_off",
    columns: &["peer_pubkey_hex", "module", "surface", "name"],
    order_by: "peer_pubkey_hex, module, surface, name",
};

const LEGACY_APPROVAL_KEY_REMOVALS: TrustTableSpec = TrustTableSpec {
    name: "approval_key_removals",
    columns: &["fingerprint", "removed_ms"],
    order_by: "fingerprint",
};

#[cfg(test)]
pub(super) fn remove_paired_device_tables(document: &mut TrustDocument) {
    for table in [
        "permission_groups",
        "paired_devices",
        "remote_pair_groups",
        "fleet_record_keys_seen",
        "rdv_peer_accounts",
        "tap_key_removals",
        "introduction_marks",
        "introduced_computers",
    ] {
        document.tables.remove(table);
    }
}

fn trust_tables_at(schema: u32) -> impl Iterator<Item = TrustTableSpec> {
    TRUST_TABLES
        .iter()
        .copied()
        .filter(move |spec| {
            schema >= PAIRED_DEVICE_SCHEMA
                || !matches!(
                    spec.name,
                    "permission_groups" | "paired_devices" | "remote_pair_groups"
                )
        })
        .filter(move |spec| {
            schema >= DEVICE_ACCESS_SCHEMA
                || !matches!(
                    spec.name,
                    "device_access_choices" | "device_access_revisions"
                )
        })
        .filter(move |spec| schema >= FLEET_CARRIER_SCHEMA || spec.name != "approval_key_removals")
        .filter(move |spec| {
            schema >= FLEET_RECORD_KEYS_SEEN_SCHEMA || spec.name != "fleet_record_keys_seen"
        })
        // An older document doesn't say which account its removals and counters belong to. The
        // next start gives them to the account that the document names.
        .filter(move |spec| schema >= PEER_ACCOUNT_SCHEMA || spec.name != "rdv_peer_accounts")
        .filter(move |spec| schema >= TAP_KEY_SCHEMA || spec.name != "tap_key_removals")
        .filter(move |spec| {
            schema >= INTRODUCTIONS_SCHEMA
                || !matches!(spec.name, "introduction_marks" | "introduced_computers")
        })
        .map(move |mut spec| {
            if schema < TOMBSTONE_SELF_SCHEMA && spec.name == "rdv_tombstones" {
                spec.columns = &[
                    "x25519_pubkey_hex",
                    "enrollment_id",
                    "generation",
                    "issued_at_ms",
                    "record_json",
                    "created_ms",
                    "supersession_generation",
                ];
            }
            spec
        })
        .chain(
            (APPROVAL_KEY_REMOVALS_SCHEMA..FLEET_CARRIER_SCHEMA)
                .contains(&schema)
                .then_some(LEGACY_APPROVAL_KEY_REMOVALS),
        )
        .chain((schema < DEVICE_ACCESS_SCHEMA).then_some(LEGACY_OFF_TABLE))
}

fn omit_local_enrollment_workflow(tables: &mut BTreeMap<String, Vec<TrustRow>>) {
    if let Some(rows) = tables.get_mut("fed_enrollment_state") {
        // The account pin travels; join records refer to local
        // vault material and must not resume from a restore.
        // The record of a removal describes the credential this computer had
        // then: restored, it would sign out a later sign-in. The pairings it
        // left behind are named by ids that only this store issued. Whether it
        // stands outside the shared permissions, or is catching up after its
        // return, belongs to that removal, too. So do the groups it was in. Its membership marks this
        // store's history of removals, not portable trust. The device list isn't in the
        // document, so neither is whether it was whole or which local registration it named.
        // The known retirements
        // and their versions are lines of the journal beside this store, and the store's id and
        // what its held devices wait for belong to this file. A notice that still waits tells of
        // something that happened on this computer at that time, and so does the mark that a copy
        // of this computer took over.
        // Confirming work and moving the hub after that confirmation apply only here. A restore
        // must check the vault again instead of taking a previous computer's permission to move.
        rows.retain(|row| {
            !matches!(row.get("name"), Some(TrustSqlValue::Text(name)) if
                matches!(name.as_str(), crate::pair_join::ATTEMPT_FIELD | crate::pair_join::RESULT_FIELD
                    | crate::pair_join::LEAVE_FIELD | crate::pair_join::LEAVE_SIGN_IN_FIELD
                    | super::REMOVED_FROM_ACCOUNT
                    | super::enrollment::OWN_REMOVAL_ASKED
                    | super::OUTSIDE_SHARED_PERMISSIONS
                    | super::shared_permissions::CONFIRMED_ACCOUNT
                    | super::shared_permissions::ALLOWED_ACCOUNT
                    | super::shared_permissions::NOTIFIED_ACCOUNTS
                    | super::shared_permissions::SHARED_GROUPS
                    | super::enrollment::SIGN_IN_STAMP
                    | super::hub_move::ACCOUNT_HUB_MOVE
                    | super::shared_permissions::SHARED_MEMBERSHIP
                    | super::CATCHING_UP_AFTER_RETURN
                    | super::shared_permissions::RETURNED_COMPUTER_CARDS
                    | super::DEVICE_LIST_IS_WHOLE
                    | super::pairing::OWN_LISTED_ENROLLMENT
                    | super::replacement::COPY_NOT_TOLD
                    | super::waiting_notices::WAITING_NOTICES
                    | super::instance::STORE_INSTANCE
                    | super::pairing_cli::KNOWN_RETIREMENTS
                    | super::pairing_cli::RETIRED_VERSIONS
                    | HOLD_NEEDS_JOURNAL
                    | HOLD_NEEDS_ACCOUNT
                    | super::PAIRINGS_BEFORE_REJOIN))
        });
    }
}

/// Export the complete Trust and Peer-memory axes from one read transaction.
///
/// The document records the machine id stored in the exported store's
/// `fed_identity`, never the id of the machine running the export: a restore
/// exports from a backup copy on the restoring machine, and only the store
/// knows which machine the trust belongs to. A store with no recorded id
/// exports a document with no `machine_id`.
pub fn export_trust_document(store_path: &Path) -> Result<TrustExportArtifact, StoreError> {
    let directory = store_path.parent().unwrap_or_else(|| Path::new("."));
    let _shared_leases = shared_lease_files(directory, None)?;
    let mut connection = open_read_only_store(store_path)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|error| trust_error(format!("begin trust export snapshot: {error}")))?;
    let mut schema_version = current_schema_version(&transaction)
        .map_err(|error| trust_error(format!("read source schema_version: {error}")))?;
    // A newer program added steps that this one can go on without. This one writes only
    // what it knows, so the document may not claim more.
    if check_store_schema(&transaction)?.can_serve() {
        schema_version = schema_version.min(STORE_SCHEMA_VERSION as u32);
    }
    let source_incarnation = transaction
        .query_row(
            "SELECT incarnation FROM fed_identity WHERE id = 0",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(|error| trust_error(format!("read source incarnation: {error}")))?;
    let machine_id = recorded_machine_id_conn(&transaction)?;
    let mut tables = BTreeMap::new();
    for spec in trust_tables_at(schema_version) {
        tables.insert(
            spec.name.to_string(),
            export_table_rows(&transaction, spec, schema_version)?,
        );
    }
    omit_local_enrollment_workflow(&mut tables);
    transaction
        .commit()
        .map_err(|error| trust_error(format!("commit trust export snapshot: {error}")))?;

    let mut document = TrustDocument {
        schema_version,
        source_incarnation: source_incarnation.clone(),
        machine_id,
        tables,
        digest: String::new(),
    };
    document.digest = trust_digest(&document)?;
    let digest = document.digest.clone();
    let mut bytes = serde_json::to_vec_pretty(&document)
        .map_err(|error| trust_error(format!("serialize trust export: {error}")))?;
    bytes.push(b'\n');
    Ok(TrustExportArtifact {
        bytes,
        source_incarnation,
        digest,
    })
}

fn is_remote_pair_trust_table(name: &str) -> bool {
    matches!(name, "remote_pair_permissions" | "remote_pair_grants")
}

fn validate_trust_document(document: &TrustDocument) -> Result<(), StoreError> {
    let calculated = trust_digest(document)?;
    if calculated != document.digest {
        return Err(trust_error(format!(
            "document digest mismatch: expected {}, calculated {calculated}",
            document.digest
        )));
    }
    let binary_schema = MIGRATIONS.last().map_or(0, |migration| migration.version);
    if document.schema_version > binary_schema {
        return Err(trust_error(format!(
            "document schema_version {} is ahead of binary schema {binary_schema}",
            document.schema_version
        )));
    }
    for forbidden in NEVER_RESTORE_TABLES.iter().chain(DERIVED_TABLES) {
        if document.tables.contains_key(*forbidden) {
            return Err(trust_error(format!(
                "document contains forbidden table '{forbidden}'"
            )));
        }
    }
    for spec in trust_tables_at(document.schema_version) {
        let Some(rows) = document.tables.get(spec.name) else {
            if spec.name == "peer_sharing" && document.schema_version < 58 {
                continue;
            }
            if spec.name == "fed_enrollment_state" && document.schema_version < 72 {
                continue;
            }
            if is_remote_pair_trust_table(spec.name) && document.schema_version < 75 {
                continue;
            }
            if spec.name == "hub_joined" && document.schema_version < HUB_JOINED_SCHEMA {
                continue;
            }
            if spec.name == "declared_operation_off"
                && document.schema_version < DECLARED_OPERATION_OFF_SCHEMA
            {
                continue;
            }
            return Err(trust_error(format!(
                "document is missing trust table '{}'",
                spec.name
            )));
        };
        for (row_index, row) in rows.iter().enumerate() {
            // Older documents omit newer roster bindings or approval kinds.
            // Bindings import as NULL; pre-67 sharing is upgraded after validation.
            let optional = |column: &str| {
                (spec.name == "peer_sharing"
                    && column == "approval_kind"
                    && document.schema_version < 67)
                    || (spec.name == "remote_pair_permissions"
                        && ((column == "computer"
                            && document.schema_version < INTRODUCTIONS_SCHEMA)
                            || (matches!(column, "one_app" | "one_app_without_hold")
                                && document.schema_version < COMPUTER_APPROVALS_SCHEMA)))
                    || spec.name == "roster"
                        && matches!(
                            column,
                            "peer_machine_id"
                                | "device_class"
                                | "attest_public_key"
                                | "attest_counter"
                                | "build_class"
                                | "gone_from_account"
                        )
            };
            let expected_len = spec
                .columns
                .iter()
                .filter(|column| row.contains_key(**column) || !optional(column))
                .count();
            if row.len() != expected_len
                || spec
                    .columns
                    .iter()
                    .any(|column| !row.contains_key(*column) && !optional(column))
            {
                return Err(trust_error(format!(
                    "document table '{}' row {row_index} has inconsistent columns",
                    spec.name
                )));
            }
            for value in row.values() {
                if let TrustSqlValue::Blob(value) = value {
                    hex::decode(value).map_err(|error| {
                        trust_error(format!(
                            "document table '{}' row {row_index} has invalid blob: {error}",
                            spec.name
                        ))
                    })?;
                }
            }
        }
    }
    if let Some(unknown) = document.tables.keys().find(|name| {
        !trust_tables_at(document.schema_version).any(|spec| spec.name == name.as_str())
    }) {
        return Err(trust_error(format!(
            "document contains unsupported table '{unknown}'"
        )));
    }
    // Import is the one writer of a peer's machine id besides the ceremony.
    // The ceremony refuses a second row holding an id; refuse the same thing
    // here, by name and before any insert, so the store's unique index is a
    // backstop that never has to answer with a raw constraint error.
    let mut bound_ids: BTreeMap<String, String> = BTreeMap::new();
    for (row_index, row) in document.tables["roster"].iter().enumerate() {
        let peer = match row.get("peer_pubkey_hex") {
            Some(TrustSqlValue::Text(peer)) => peer.as_str(),
            _ => "<malformed key>",
        };
        let machine_id = match row.get("peer_machine_id") {
            None | Some(TrustSqlValue::Null) => continue,
            Some(TrustSqlValue::Text(value)) => MachineId::parse(value).map_err(|error| {
                trust_error(format!(
                    "document table 'roster' row {row_index} has a malformed peer_machine_id: {error}"
                ))
            })?,
            Some(_) => {
                return Err(trust_error(format!(
                    "document table 'roster' row {row_index} has a peer_machine_id that is not text"
                )))
            }
        };
        if let Some(first_peer) = bound_ids.insert(machine_id.to_string(), peer.to_string()) {
            return Err(trust_error(format!(
                "document binds peer_machine_id {machine_id} to two roster rows, fingerprints {} and {}; \
                 one machine id names one machine, so edit the document or re-export it after retiring the stale row",
                trust_row_fingerprint(&first_peer),
                trust_row_fingerprint(peer),
            )));
        }
    }
    Ok(())
}

fn upgrade_legacy_device_access(document: &mut TrustDocument) -> Result<(), StoreError> {
    let Some(legacy) = document.tables.remove(LEGACY_OFF_TABLE.name) else {
        return Ok(());
    };
    let peers: BTreeSet<_> = document.tables["roster"]
        .iter()
        .filter_map(|row| match &row["peer_pubkey_hex"] {
            TrustSqlValue::Text(peer) => Some(peer),
            _ => None,
        })
        .collect();
    let mut positions = BTreeMap::<String, i64>::new();
    let mut choices = Vec::new();
    for row in legacy {
        let text = |column: &str| match &row[column] {
            TrustSqlValue::Text(value) => Ok(value),
            _ => Err(trust_error(format!(
                "legacy operation switch has a non-text {column}"
            ))),
        };
        let peer = text("peer_pubkey_hex")?;
        if !peers.contains(peer) {
            continue;
        }
        let position = positions.entry(peer.clone()).or_default();
        *position += 1;
        let choice = serde_json::json!({"change": {
            "module": text("module")?, "surface": text("surface")?, "name": text("name")?, "enabled": false
        }}).to_string();
        choices.push(BTreeMap::from([
            ("peer_pubkey_hex".into(), TrustSqlValue::Text(peer.clone())),
            (
                "pairing_id".into(),
                TrustSqlValue::Text(format!("{}:0", document.source_incarnation)),
            ),
            ("position".into(), TrustSqlValue::Integer(*position)),
            ("choice".into(), TrustSqlValue::Text(choice)),
        ]));
    }
    let revisions = positions
        .into_keys()
        .map(|peer| {
            BTreeMap::from([
                ("peer_pubkey_hex".into(), TrustSqlValue::Text(peer)),
                ("revision".into(), TrustSqlValue::Integer(1)),
            ])
        })
        .collect();
    document
        .tables
        .insert("device_access_choices".into(), choices);
    document
        .tables
        .insert("device_access_revisions".into(), revisions);
    Ok(())
}

/// A roster row's fingerprint for an operator message, or the raw text when
/// the row's key does not parse (the message must still name the row).
pub(super) fn trust_row_fingerprint(peer_pubkey_hex: &str) -> String {
    PublicKey::from_hex(peer_pubkey_hex)
        .map(|key| key.fingerprint())
        .unwrap_or_else(|_| peer_pubkey_hex.to_string())
}

pub(super) fn nonempty_never_restore_table(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Option<&'static str>> {
    for table in NEVER_RESTORE_TABLES {
        if table_exists(conn, table)? && table_has_rows(conn, table)? {
            return Ok(Some(table));
        }
    }
    Ok(None)
}

/// Whether `table` holds at least one row.
///
/// The import gates only need "empty or not", so they stop at the first row.
/// `COUNT(*)` would walk every page of the table, and the tables these gates
/// inspect include the audit log and send log, which can hold hundreds of
/// thousands of rows on a store that has served.
fn table_has_rows(conn: &rusqlite::Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM {table})"),
        [],
        |row| row.get(0),
    )
}

/// The first trust table already carrying rows, if any.
///
/// The never-restore check answers "has this store SERVED"; this one answers
/// "does it already hold TRUST", and they are different questions with the
/// same shape. An import plain-INSERTs the document's trust rows, so without
/// this a second import over a disjoint roster succeeds and leaves the UNION:
/// the node trusts peers from two machines, neither document says so, and
/// nothing in the store records that it happened. An overlapping roster is no
/// better — it dies on a primary-key violation and shows the operator a raw
/// SQLite message where a named refusal belongs. The gate is the broader
/// "already holds trust" rather than "already imported", because a store that
/// was PAIRED and never served would union just as silently, and the import's
/// contract is a store that has neither served nor trusted.
pub(super) fn nonempty_trust_table(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Option<&'static str>> {
    for spec in TRUST_TABLES {
        // fed_migration_markers is a trust table only because the schema
        // version travels in it; a fresh store has rows there from its own
        // migrations, so its contents cannot mean "this store holds trust".
        if spec.name == "fed_migration_markers" {
            continue;
        }
        if !table_exists(conn, spec.name)? {
            continue;
        }
        // The id that a start gives every store says nothing about trust.
        let filled = if spec.name == "fed_enrollment_state" {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fed_enrollment_state WHERE name <> ?1)",
                [super::instance::STORE_INSTANCE],
                |row| row.get(0),
            )?
        } else {
            table_has_rows(conn, spec.name)?
        };
        if filled {
            return Ok(Some(spec.name));
        }
    }
    Ok(None)
}

fn already_holds_trust_error(table: &str) -> StoreError {
    trust_error(format!(
        "target trust table '{table}' is not empty; import restores into a store that has neither served nor paired, so move the directory aside and import into a fresh one"
    ))
}

fn check_trust_tables_empty(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    match nonempty_trust_table(conn)
        .map_err(|error| trust_error(format!("inspect trust tables: {error}")))?
    {
        Some(table) => Err(already_holds_trust_error(table)),
        None => Ok(()),
    }
}

fn check_never_restore_empty(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    match nonempty_never_restore_table(conn)
        .map_err(|error| trust_error(format!("inspect never-restore tables: {error}")))?
    {
        Some(table) => Err(trust_error(format!(
            "target never-restore table '{table}' is not empty"
        ))),
        None => Ok(()),
    }
}

fn check_import_not_committed(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    // Schema rollout markers also exist in fresh stores. Only a completed
    // import closes the target even when its portable tables remained empty.
    if table_exists(conn, "fed_migration_markers")?
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM fed_migration_markers WHERE name = ?1)",
            [TRUST_IMPORT_MARKER],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Err(rusqlite::Error::InvalidParameterName(
            "trust import already committed on this target; inspect it or import into a fresh store"
                .into(),
        ));
    }
    Ok(())
}

fn preflight_target(store_path: &Path) -> Result<(), StoreError> {
    if !store_path.exists() {
        return Ok(());
    }
    let connection = open_read_only_store(store_path)?;
    if current_schema_version(&connection)
        .map_err(|error| trust_error(format!("inspect target schema: {error}")))?
        >= PERMISSION_RECOVERY_SCHEMA
    {
        super::permission_recovery::check_trust_import(&connection)
            .map_err(|error| trust_error(error.to_string()))?;
    }
    check_never_restore_empty(&connection)?;
    check_trust_tables_empty(&connection)?;
    check_import_not_committed(&connection)
        .map_err(|error| trust_error(format!("check target import marker: {error}")))
}

fn prepared_trust_rows(
    document: &TrustDocument,
) -> Result<BTreeMap<String, Vec<Vec<rusqlite::types::Value>>>, StoreError> {
    let mut prepared = BTreeMap::new();
    // A document exported before the device-class rename spells a paired
    // computer's class `mac`. Import rewrites it the way the store migration
    // rewrites a stored row; a newer document carrying `mac` is left as it is
    // and the roster's CHECK refuses it.
    let legacy_device_class = |table: &str, column: &str, value: &str| {
        table == "roster"
            && column == "device_class"
            && value == "mac"
            && document.schema_version < DEVICE_CLASS_COMPUTER_SCHEMA
    };
    for spec in TRUST_TABLES {
        let rows = document
            .tables
            .get(spec.name)
            .into_iter()
            .flatten()
            .map(|row| {
                // Validation allows older roster documents to omit bindings;
                // each absent binding reads as NULL.
                spec.columns
                    .iter()
                    .map(
                        |column| match row.get(*column).unwrap_or(&TrustSqlValue::Null) {
                            // The restored roster starts every pairing at zero.
                            // Keep its consent and vault hold, not the source
                            // store's session generation.
                            TrustSqlValue::Integer(_)
                                if (is_remote_pair_trust_table(spec.name)
                                    || spec.name == "introduced_computers")
                                    && *column == "pairing_generation" =>
                            {
                                Ok(rusqlite::types::Value::Integer(0))
                            }
                            // An older document doesn't say it, so the first
                            // list after the restore does.
                            TrustSqlValue::Null if *column == "gone_from_account" => {
                                Ok(rusqlite::types::Value::Integer(0))
                            }
                            // Older documents grant neither introduction nor
                            // one-app permission by default.
                            TrustSqlValue::Null
                                if spec.name == "remote_pair_permissions"
                                    && matches!(
                                        *column,
                                        "computer" | "one_app" | "one_app_without_hold"
                                    ) =>
                            {
                                Ok(rusqlite::types::Value::Integer(0))
                            }
                            TrustSqlValue::Null => Ok(rusqlite::types::Value::Null),
                            TrustSqlValue::Integer(value) => {
                                Ok(rusqlite::types::Value::Integer(*value))
                            }
                            TrustSqlValue::Real(value) => Ok(rusqlite::types::Value::Real(*value)),
                            TrustSqlValue::Text(value)
                                if legacy_device_class(spec.name, column, value) =>
                            {
                                Ok(rusqlite::types::Value::Text("computer".into()))
                            }
                            TrustSqlValue::Text(value) => {
                                Ok(rusqlite::types::Value::Text(value.clone()))
                            }
                            TrustSqlValue::Blob(value) => hex::decode(value)
                                .map(rusqlite::types::Value::Blob)
                                .map_err(|error| {
                                    trust_error(format!(
                                        "decode document table '{}' column '{column}': {error}",
                                        spec.name
                                    ))
                                }),
                        },
                    )
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;
        prepared.insert(spec.name.to_string(), rows);
    }
    Ok(prepared)
}

/// Older backups need the same defaults for verified computers as an upgraded
/// store. Newer backups keep their recorded choices and approvals.
fn upgrade_legacy_trust(document: &mut TrustDocument) {
    if document.schema_version as usize >= STORE_SCHEMA_VERSION {
        return;
    }
    let text = |value: &str| TrustSqlValue::Text(value.to_string());
    let peers: Vec<_> = document.tables["roster"]
        .iter()
        .filter(|row| {
            matches!(row.get("provenance"), Some(TrustSqlValue::Text(provenance)) if matches!(provenance.as_str(), "local_verified" | "org_member"))
                && matches!(row.get("device_class"), Some(TrustSqlValue::Text(class)) if class == "computer" || (class == "mac" && document.schema_version < DEVICE_CLASS_COMPUTER_SCHEMA))
        })
        .filter_map(|row| row.get("peer_pubkey_hex").cloned())
        .collect();
    if document.schema_version < HUB_JOINED_SCHEMA {
        document.tables.insert(
            "hub_joined".into(),
            peers
                .iter()
                .map(|peer| TrustRow::from([("peer_key_hex".into(), peer.clone())]))
                .collect(),
        );
    }
    let rows = document.tables.entry("peer_sharing".into()).or_default();
    if document.schema_version < 67 {
        for row in rows.iter_mut() {
            let all_declared = match (row.get("module"), row.get("share")) {
                (Some(TrustSqlValue::Text(module)), Some(TrustSqlValue::Text(share))) => {
                    crate::sharing::automatic_share(module, share)
                        .is_some_and(crate::sharing::AutomaticShare::follows_declaration)
                }
                _ => false,
            };
            row.insert(
                "approval_kind".into(),
                text(if all_declared {
                    "all_declared"
                } else {
                    "snapshot"
                }),
            );
        }
    }
    let mut rollout_markers = Vec::new();
    for automatic in crate::sharing::AUTOMATIC_SHARES {
        if document.schema_version >= automatic.introduced_schema {
            continue;
        }
        let (operations, digest, kind) = match automatic.approval() {
            crate::sharing::Approval::AllDeclared => {
                ("[]".to_string(), String::new(), "all_declared")
            }
            crate::sharing::Approval::Snapshot(ops) => (
                serde_json::to_string(&ops).expect("operation set"),
                crate::sharing::operation_digest(&ops),
                "snapshot",
            ),
            crate::sharing::Approval::Off => unreachable!("automatic approval is enabled"),
        };
        for peer in &peers {
            if !rows.iter().any(|row| {
                row.get("peer_pubkey_hex") == Some(peer)
                    && row.get("module") == Some(&text(automatic.module))
                    && row.get("share") == Some(&text(automatic.share))
            }) {
                rows.push(TrustRow::from([
                    ("peer_pubkey_hex".into(), peer.clone()),
                    ("module".into(), text(automatic.module)),
                    ("share".into(), text(automatic.share)),
                    ("approved_operations".into(), text(&operations)),
                    ("approved_digest".into(), text(&digest)),
                    ("approval_kind".into(), text(kind)),
                ]));
            }
        }
        rollout_markers.push(automatic.rollout_marker);
    }
    let markers = document
        .tables
        .get_mut("fed_migration_markers")
        .expect("validated trust markers");
    for marker in rollout_markers {
        if !markers
            .iter()
            .any(|row| row.get("name") == Some(&text(marker)))
        {
            markers.push(TrustRow::from([
                ("name".into(), text(marker)),
                ("applied_ms".into(), TrustSqlValue::Integer(0)),
            ]));
        }
    }
}

fn insert_trust_tables(
    transaction: &rusqlite::Transaction<'_>,
    prepared: &BTreeMap<String, Vec<Vec<rusqlite::types::Value>>>,
) -> rusqlite::Result<()> {
    let skip_hub_joined = hub_local::blocks_joined_restore(transaction)?;
    for spec in TRUST_TABLES {
        // Old membership doesn't show that a peer aligned with this role.
        if spec.name == "hub_joined" && skip_hub_joined {
            continue;
        }
        let placeholders = (1..=spec.columns.len())
            .map(|index| format!("?{index}"))
            .collect::<Vec<_>>()
            .join(", ");
        let conflict = if spec.name == "fed_migration_markers" {
            " ON CONFLICT(name) DO UPDATE SET applied_ms = excluded.applied_ms"
        } else {
            ""
        };
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({}){}",
            spec.name,
            spec.columns.join(", "),
            placeholders,
            conflict
        );
        let mut statement = transaction.prepare_cached(&sql)?;
        for row in &prepared[spec.name] {
            statement.execute(rusqlite::params_from_iter(row.iter()))?;
        }
    }
    Ok(())
}

fn delete_ephemeral_tables(transaction: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    for table in EPHEMERAL_TABLES {
        if table_exists(transaction, table)? {
            transaction.execute(&format!("DELETE FROM {table}"), [])?;
        }
    }
    Ok(())
}

impl RosterJournalEntry {
    pub(super) fn peer_pubkey_hex(&self) -> &str {
        match self {
            Self::Retire {
                peer_pubkey_hex, ..
            } => peer_pubkey_hex,
            Self::Repair {
                peer_pubkey_hex, ..
            } => peer_pubkey_hex,
        }
    }
}

fn parse_journal_line(line_num: usize, line: &str) -> Result<RosterJournalEntry, StoreError> {
    if line.trim().is_empty() {
        return Err(trust_error(format!(
            "roster retirement journal line {line_num} is malformed: empty line"
        )));
    }
    let value: serde_json::Value = serde_json::from_str(line).map_err(|error| {
        trust_error(format!(
            "roster retirement journal line {line_num} is malformed: invalid JSON: {error}"
        ))
    })?;
    let obj = value.as_object().ok_or_else(|| {
        trust_error(format!(
            "roster retirement journal line {line_num} is malformed: expected JSON object"
        ))
    })?;
    let peer_pubkey_hex = obj
        .get("peer_pubkey_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            trust_error(format!(
                "roster retirement journal line {line_num} is malformed: missing or invalid 'peer_pubkey_hex'"
            ))
        })?;
    let peer = fed_core::identity::PublicKey::from_hex(peer_pubkey_hex).map_err(|_| {
        trust_error(format!(
            "roster retirement journal line {line_num} is malformed: 'peer_pubkey_hex' must be a 64-hex X25519 public key"
        ))
    })?;
    let canonical_hex = peer.to_hex();

    if let Some(repaired_value) = obj.get("repaired") {
        let is_repaired = repaired_value.as_bool().ok_or_else(|| {
            trust_error(format!(
                "roster retirement journal line {line_num} is malformed: 'repaired' must be a boolean"
            ))
        })?;
        if !is_repaired {
            return Err(trust_error(format!(
                "roster retirement journal line {line_num} is malformed: 'repaired' must be true"
            )));
        }
        let allowed_keys: &[&str] = &["peer_pubkey_hex", "repaired", "at_ms"];
        for key in obj.keys() {
            if !allowed_keys.contains(&key.as_str()) {
                return Err(trust_error(format!(
                    "roster retirement journal line {line_num} is malformed: unexpected field '{key}'"
                )));
            }
        }
        let at_ms = obj
            .get("at_ms")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                trust_error(format!(
                    "roster retirement journal line {line_num} is malformed: missing or invalid 'at_ms'"
                ))
            })?;
        Ok(RosterJournalEntry::Repair {
            peer_pubkey_hex: canonical_hex,
            at_ms,
        })
    } else {
        let allowed_keys: &[&str] = &["peer_pubkey_hex", "roster_version_retired", "retired_at_ms"];
        for key in obj.keys() {
            if !allowed_keys.contains(&key.as_str()) {
                return Err(trust_error(format!(
                    "roster retirement journal line {line_num} is malformed: unexpected field '{key}'"
                )));
            }
        }
        let roster_version_retired = obj
            .get("roster_version_retired")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                trust_error(format!(
                    "roster retirement journal line {line_num} is malformed: missing or invalid 'roster_version_retired'"
                ))
            })?;
        let retired_at_ms = obj
            .get("retired_at_ms")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                trust_error(format!(
                    "roster retirement journal line {line_num} is malformed: missing or invalid 'retired_at_ms'"
                ))
            })?;
        Ok(RosterJournalEntry::Retire {
            peer_pubkey_hex: canonical_hex,
            roster_version_retired,
            retired_at_ms,
        })
    }
}

/// Writes engram's backup catalog beside the store, so every machine callosum
/// runs on is backed up without a manual step. It's skipped when the file
/// already holds these exact bytes, and otherwise replaced atomically through
/// a temporary file in the same folder, owner-only like the rest of it.
pub fn ensure_engram_catalog(store_dir: &Path) -> std::io::Result<bool> {
    let path = store_dir.join(ENGRAM_CATALOG);
    match fs::read(&path) {
        Ok(current) if current == ENGRAM_CATALOG_BYTES.as_bytes() => return Ok(false),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    use fed_core::atomic_file::{AtomicFile, FileMode};

    let mut staged = AtomicFile::new(&path, FileMode::OwnerOnly)?;
    staged.write_all(ENGRAM_CATALOG_BYTES.as_bytes())?;
    staged.publish(false)?;
    Ok(true)
}

// Windows reads the journal through the handle that holds its lock instead
// (`read_locked_roster_retirement_journal`), because Windows byte-range locks
// are mandatory, so outside tests only non-Windows builds call this.
#[cfg(any(not(windows), test))]
pub(super) fn read_roster_retirement_journal(
    store_dir: &Path,
) -> Result<Vec<RosterJournalEntry>, StoreError> {
    let journal_path = store_dir.join(ROSTER_RETIREMENTS_JOURNAL);
    let raw = match fs::read(&journal_path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(trust_error(format!(
                "read roster retirement journal '{}': {error}",
                journal_path.display()
            )));
        }
    };
    parse_roster_retirement_journal(&raw)
}

/// Parse the journal's lines from its raw bytes.
///
/// A final line with no newline is an append a crash interrupted. It is kept
/// when it parses as a whole entry (only the newline was lost) and otherwise
/// treated as never written; its bytes are never decoded as text first, so
/// non-UTF-8 crash bytes cannot block a reader. Dropping either kind of line
/// only ever narrows trust:
///
/// - A Retire line is written and fsynced before the retirement's commit, so a
///   torn one belongs to a retirement that never committed; dropping it is
///   exact.
/// - A Repair line is written after the re-pair's commit, so a torn one can
///   belong to a committed re-pair. Dropping it leaves the key's earlier
///   Retire line as its last word, so a later restore retires the re-paired
///   device again. Nothing removed comes back; the person pairs it again.
///
/// The next append repairs the tail (`repair_journal_tail`).
pub fn parse_roster_retirement_journal(
    raw: impl AsRef<[u8]>,
) -> Result<Vec<RosterJournalEntry>, StoreError> {
    let raw = raw.as_ref();
    let (complete, tail) = raw
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or((&raw[..0], raw), |end| raw.split_at(end + 1));
    let complete = std::str::from_utf8(complete).map_err(|error| {
        trust_error(format!(
            "roster retirement journal has a complete line that is not UTF-8: {error}"
        ))
    })?;
    let mut entries = Vec::new();
    for (index, line) in complete.lines().enumerate() {
        entries.push(parse_journal_line(index + 1, line)?);
    }
    if let Some(entry) = parse_unterminated_journal_line(tail, entries.len() + 1) {
        entries.push(entry);
    }
    Ok(entries)
}

/// The entry a final line without a newline holds, when it holds a whole one.
fn parse_unterminated_journal_line(tail: &[u8], line_num: usize) -> Option<RosterJournalEntry> {
    if tail.is_empty() {
        return None;
    }
    std::str::from_utf8(tail)
        .ok()
        .and_then(|line| parse_journal_line(line_num, line).ok())
}

pub(super) fn read_locked_roster_retirement_journal(
    file: &mut File,
    store_dir: &Path,
) -> Result<Vec<RosterJournalEntry>, StoreError> {
    use std::io::{Read, Seek};

    let mut raw = Vec::new();
    file.rewind()
        .and_then(|_| file.read_to_end(&mut raw))
        .map_err(|error| {
            trust_error(format!(
                "read locked roster retirement journal '{}': {error}",
                store_dir.join(ROSTER_RETIREMENTS_JOURNAL).display()
            ))
        })?;
    parse_roster_retirement_journal(&raw)
}

/// Creates the retirement journal empty if it is absent, so it exists from
/// the first boot rather than from the first retirement. The backup planner
/// declares it as a portable file, and a portable path that is absent at
/// capture time fails the whole fleet generation; an empty journal is a true
/// statement ("no retirements") where a missing one is a refusal. fsync on
/// the file and the directory entry, so a power cut after boot does not
/// return the store to the failing state.
pub(super) fn ensure_roster_retirement_journal(store_dir: &Path) -> Result<(), StoreError> {
    let journal_path = store_dir.join(ROSTER_RETIREMENTS_JOURNAL);
    if journal_path.exists() {
        restrict_roster_retirement_journal_permissions(&journal_path)?;
        return Ok(());
    }
    let Some(file) = create_roster_retirement_journal_file(&journal_path, |path| {
        let mut options = OpenOptions::new();
        options.create_new(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)
    })?
    else {
        // Another creator won after the existence check. Its new file is the
        // empty journal this call was responsible for ensuring.
        return Ok(());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| {
                StoreError::Backend(format!(
                    "restrict roster retirement journal '{}': {error}",
                    journal_path.display()
                ))
            })?;
    }
    file.sync_all().map_err(|error| {
        StoreError::Backend(format!(
            "fsync roster retirement journal '{}': {error}",
            journal_path.display()
        ))
    })?;
    if let Ok(dir) = File::open(store_dir) {
        // Directory fsync is best-effort: some filesystems refuse it and the
        // file itself is already durable.
        let _ = dir.sync_all();
    }
    Ok(())
}

fn restrict_roster_retirement_journal_permissions(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let metadata = fs::symlink_metadata(path).map_err(|error| {
            StoreError::Backend(format!(
                "inspect roster retirement journal '{}': {error}",
                path.display()
            ))
        })?;
        if !metadata.file_type().is_file() {
            return Err(StoreError::Backend(format!(
                "roster retirement journal '{}' is not a regular file",
                path.display()
            )));
        }
        if metadata.permissions().mode() & 0o7777 != 0o600 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| {
                StoreError::Backend(format!(
                    "restrict roster retirement journal '{}': {error}",
                    path.display()
                ))
            })?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(super) fn create_roster_retirement_journal_file(
    journal_path: &Path,
    create: impl FnOnce(&Path) -> std::io::Result<File>,
) -> Result<Option<File>, StoreError> {
    match create(journal_path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
        Err(error) => Err(StoreError::Backend(format!(
            "create roster retirement journal '{}': {error}",
            journal_path.display()
        ))),
    }
}

pub(super) fn roster_retirement_journal_open_options(read_access: bool) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.create(true).read(read_access);
    // Windows grants an append-only handle no FILE_WRITE_DATA, and without it
    // the handle cannot repair a torn final line (`repair_journal_tail`).
    // Every writer holds the journal's exclusive lock, so there the handle is
    // opened for plain writing and each append seeks to the end first.
    #[cfg(windows)]
    options.write(true);
    #[cfg(not(windows))]
    options.append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

pub(super) fn lock_roster_retirement_journal(store_dir: &Path) -> Result<File, StoreError> {
    // Checks the directory, not a file name: `--store` may name any file in
    // it, and whether that file is a migrated store is the caller's check.
    // A mistyped path must not create directories here.
    if !store_dir.is_dir() {
        return Err(trust_error(format!(
            "the fed store directory {} does not exist; start Connected Devices once to create and migrate the store before pairing",
            store_dir.display()
        )));
    }
    ensure_roster_retirement_journal(store_dir)?;
    lock_roster_retirement_journal_file(store_dir)
}

pub(super) fn lock_roster_retirement_journal_file(store_dir: &Path) -> Result<File, StoreError> {
    let journal_path = store_dir.join(ROSTER_RETIREMENTS_JOURNAL);
    // Windows LockFileEx needs GENERIC_READ or GENERIC_WRITE; append-only
    // handles have neither. Read access is also needed to import the journal
    // through the same locked handle on every platform.
    let file = roster_retirement_journal_open_options(true)
        .create(false)
        .open(&journal_path)
        .map_err(|error| {
            StoreError::Backend(format!(
                "open roster retirement journal '{}': {error}",
                journal_path.display()
            ))
        })?;
    file.lock()
        .map_err(|error| StoreError::Backend(format!("lock roster retirement journal: {error}")))?;
    Ok(file)
}

#[cfg(test)]
pub(super) fn append_roster_retirement_journal(
    store_dir: &Path,
    entry: &RosterJournalEntry,
) -> Result<(), StoreError> {
    ensure_roster_retirement_journal(store_dir)?;
    let mut file = lock_roster_retirement_journal_file(store_dir)?;
    append_locked_roster_retirement_journal(&mut file, entry)
}

pub(super) fn append_locked_roster_retirement_journal(
    file: &mut File,
    entry: &RosterJournalEntry,
) -> Result<(), StoreError> {
    append_locked_roster_retirement_journal_with_start(file, entry, || ())
}

pub(super) fn append_locked_roster_retirement_journal_with_start(
    file: &mut File,
    entry: &RosterJournalEntry,
    start: impl FnOnce(),
) -> Result<(), StoreError> {
    let line = match entry {
        RosterJournalEntry::Retire {
            peer_pubkey_hex,
            roster_version_retired,
            retired_at_ms,
        } => serde_json::to_string(&JournalRetireRecord {
            peer_pubkey_hex,
            roster_version_retired: *roster_version_retired,
            retired_at_ms: *retired_at_ms,
        }),
        RosterJournalEntry::Repair {
            peer_pubkey_hex,
            at_ms,
        } => serde_json::to_string(&JournalRepairRecord {
            peer_pubkey_hex,
            repaired: true,
            at_ms: *at_ms,
        }),
    }
    .map_err(|error| StoreError::Backend(format!("serialize journal entry: {error}")))?;

    // ONE write for the whole line, newline included. An O_APPEND write of a
    // line-sized buffer lands whole, so concurrent appenders can interleave
    // only BETWEEN lines. Writing the body and the newline separately lets two
    // appenders produce `{a}{b}\n\n`, which the import refuses by line number
    // -- a torn journal fails the restore closed, but it still fails it.
    let mut line = line;
    line.push('\n');
    // A crash during an earlier append can have left a final line with no
    // newline; appending after it would merge the two into one unparsable line.
    repair_journal_tail(file)?;
    // Every journal write goes through here and lands at the end. Without an
    // append-mode handle (Windows, see `roster_retirement_journal_open_options`)
    // a write goes to the current position, which a read or the truncation
    // above may have moved; an append-mode handle ignores the position.
    {
        use std::io::Seek;
        file.seek(std::io::SeekFrom::End(0)).map_err(|error| {
            StoreError::Backend(format!(
                "seek to the end of the roster retirement journal: {error}"
            ))
        })?;
    }
    start();
    let mut write_and_sync = || {
        #[cfg(test)]
        if let Some(result) = super::phone_retirement::faults::journal_write(file, entry, &line) {
            return result;
        }
        file.write_all(line.as_bytes())?;
        file.sync_all()
    };
    write_and_sync().map_err(|error| {
        StoreError::Backend(format!(
            "append and fsync roster retirement journal: {error}"
        ))
    })
}

/// How many bytes `repair_journal_tail` reads at a time, walking back from the
/// end of the journal to its last newline.
const JOURNAL_TAIL_CHUNK: u64 = 4096;

/// The longest final line `repair_journal_tail` will try to parse. A real
/// entry is a few hundred bytes, so anything longer is crash debris.
const JOURNAL_MAX_LINE: u64 = 4096;

/// Make the journal end in a newline before an append, without reading the
/// complete lines before its tail.
///
/// A final line with no newline is an append a crash interrupted. When it
/// parses as a whole entry only its newline was lost, so the newline is
/// written now and the entry stays, as every reader already counts it (see
/// `parse_roster_retirement_journal`). Otherwise its bytes are cut off.
/// Either repair is logged once.
fn repair_journal_tail(file: &mut File) -> Result<(), StoreError> {
    use std::io::{Read, Seek, SeekFrom};

    let failed = |error: std::io::Error| {
        StoreError::Backend(format!(
            "repair the final line of the roster retirement journal: {error}"
        ))
    };
    let len = file.seek(SeekFrom::End(0)).map_err(failed)?;
    // Walk back in bounded chunks to the last newline; complete lines before
    // it are never read.
    let mut tail_start = 0;
    let mut end = len;
    let mut chunk = Vec::new();
    while end > 0 {
        let start = end.saturating_sub(JOURNAL_TAIL_CHUNK);
        chunk.resize((end - start) as usize, 0);
        file.seek(SeekFrom::Start(start))
            .and_then(|_| file.read_exact(&mut chunk))
            .map_err(failed)?;
        if let Some(newline) = chunk.iter().rposition(|byte| *byte == b'\n') {
            tail_start = start + newline as u64 + 1;
            break;
        }
        end = start;
    }
    let tail_len = len - tail_start;
    if tail_len == 0 {
        return Ok(());
    }
    let mut tail = Vec::new();
    if tail_len <= JOURNAL_MAX_LINE {
        tail.resize(tail_len as usize, 0);
        file.seek(SeekFrom::Start(tail_start))
            .and_then(|_| file.read_exact(&mut tail))
            .map_err(failed)?;
    }
    if parse_unterminated_journal_line(&tail, 0).is_some() {
        file.seek(SeekFrom::End(0))
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
            .map_err(failed)?;
        tracing::warn!(target: "store",
            "the roster retirement journal ended in a whole entry without its newline; kept the entry and wrote the newline");
        return Ok(());
    }
    file.set_len(tail_start)
        .and_then(|()| file.sync_all())
        .map_err(failed)?;
    tracing::warn!(target: "store", tail_bytes = tail_len,
        "removed an unterminated final line from the roster retirement journal: an append a crash interrupted, treated as never written");
    Ok(())
}

fn write_trust_import_sidecar(
    store_directory: &Path,
    source_incarnation: &str,
    digest: &str,
    retirements_reapplied: u64,
) -> Result<(), StoreError> {
    #[derive(serde::Serialize)]
    struct Sidecar<'a> {
        source_incarnation: &'a str,
        digest: &'a str,
        retirements_reapplied: u64,
    }

    let mut bytes = serde_json::to_vec_pretty(&Sidecar {
        source_incarnation,
        digest,
        retirements_reapplied,
    })
    .map_err(|error| trust_error(format!("serialize trust import sidecar: {error}")))?;
    bytes.push(b'\n');
    let path = store_directory.join(TRUST_IMPORT_SIDECAR);
    fs::write(&path, bytes).map_err(|error| {
        trust_error(format!(
            "write trust import sidecar '{}': {error}",
            path.display()
        ))
    })
}

fn imported_marker_count(document: &TrustDocument) -> usize {
    document.tables["fed_migration_markers"]
        .iter()
        .filter(|row| {
            row.get("name") != Some(&TrustSqlValue::Text(TRUST_IMPORT_MARKER.to_string()))
        })
        .count()
}

fn verify_trust_import(
    store_path: &Path,
    document: &TrustDocument,
    retired_keys: &BTreeSet<String>,
) -> Result<(), StoreError> {
    let connection = open_read_only_store(store_path)?;
    let skip_hub_joined = hub_local::blocks_joined_restore(&connection)
        .map_err(|error| trust_error(format!("read post-import hub role: {error}")))?;
    for spec in TRUST_TABLES {
        let actual: i64 = if spec.name == "fed_migration_markers" {
            connection.query_row(
                "SELECT COUNT(*) FROM fed_migration_markers WHERE name != ?1",
                [TRUST_IMPORT_MARKER],
                |row| row.get(0),
            )
        } else if spec.name == "fed_enrollment_state" {
            // The import itself adds what its held devices wait for.
            connection.query_row(
                "SELECT COUNT(*) FROM fed_enrollment_state WHERE name != ?1",
                [HOLD_NEEDS_ACCOUNT],
                |row| row.get(0),
            )
        } else {
            connection.query_row(&format!("SELECT COUNT(*) FROM {}", spec.name), [], |row| {
                row.get(0)
            })
        }
        .map_err(|error| {
            trust_error(format!("count post-import table '{}': {error}", spec.name))
        })?;
        let expected = if spec.name == "fed_migration_markers" {
            imported_marker_count(document)
        } else if spec.name == "hub_joined" && skip_hub_joined {
            0
        } else if matches!(
            spec.name,
            // Replaying a retirement deletes the roster row and its dependent rows.
            "roster"
                | "rdv_supersession"
                | "fed_exposure"
                | "peer_sharing"
                | "device_access_choices"
                | "remote_pair_permissions"
                | "remote_pair_grants"
                | "introduced_computers"
                | "hub_joined"
                | "paired_devices"
        ) {
            document
                .tables
                .get(spec.name)
                .into_iter()
                .flatten()
                .filter(|row| {
                    match row.get(match spec.name {
                        "hub_joined" => "peer_key_hex",
                        "paired_devices" => "public_key_hex",
                        _ => "peer_pubkey_hex",
                    }) {
                        Some(TrustSqlValue::Text(peer)) => !retired_keys.contains(peer),
                        _ => true,
                    }
                })
                .count()
        } else if spec.name == "introduction_marks" {
            // Replaying a retirement also marks its key.
            document
                .tables
                .get(spec.name)
                .into_iter()
                .flatten()
                .filter_map(|row| match row.get("device_key") {
                    Some(TrustSqlValue::Text(key)) => Some(key),
                    _ => None,
                })
                .chain(retired_keys)
                .collect::<BTreeSet<_>>()
                .len()
        } else if spec.name == "device_access_revisions" {
            // Legacy or untouched devices may not yet have a revision row.
            let peers = ["device_access_revisions", "roster"]
                .into_iter()
                .flat_map(|table| {
                    document
                        .tables
                        .get(table)
                        .into_iter()
                        .flatten()
                        .filter_map(|row| match row.get("peer_pubkey_hex") {
                            Some(TrustSqlValue::Text(peer)) => Some(peer),
                            _ => None,
                        })
                })
                .collect::<BTreeSet<_>>();
            peers.len()
        } else {
            document.tables.get(spec.name).map_or(0, Vec::len)
        };
        if actual != expected as i64 {
            return Err(trust_error(format!(
                "post-import verification failed for table '{}': expected {expected} rows, found {actual}",
                spec.name
            )));
        }
    }

    let inconsistent_peer = connection
        .query_row(
            "SELECT history.x25519_pubkey_hex
               FROM (SELECT DISTINCT x25519_pubkey_hex FROM rdv_tombstones) AS history
               LEFT JOIN rdv_tombstone_summary AS summary
                 ON summary.peer_pubkey_hex = history.x25519_pubkey_hex
               LEFT JOIN rdv_tombstone_revision AS revision
                 ON revision.peer_pubkey_hex = history.x25519_pubkey_hex
              WHERE summary.peer_pubkey_hex IS NULL
                 OR revision.peer_pubkey_hex IS NULL
                 OR summary.history_revision != revision.history_revision
              ORDER BY history.x25519_pubkey_hex
              LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| trust_error(format!("verify tombstone summaries: {error}")))?;
    if let Some(peer) = inconsistent_peer {
        return Err(trust_error(format!(
            "post-import tombstone verification failed for peer '{peer}'"
        )));
    }
    check_never_restore_empty(&connection)?;
    let incarnation: String = connection
        .query_row(
            "SELECT incarnation FROM fed_identity WHERE id = 0",
            [],
            |row| row.get(0),
        )
        .map_err(|error| trust_error(format!("verify imported identity: {error}")))?;
    if incarnation == document.source_incarnation {
        return Err(trust_error(
            "post-import identity verification found the source incarnation",
        ));
    }
    Ok(())
}

/// Refuse a document recorded on a different machine than the one importing it.
///
/// Trust belongs to a machine: every peer that paired with the exporting
/// machine trusts that machine, so restoring its trust onto another one would
/// silently transfer that trust. A document with no recorded id predates the
/// field and is not compared. A recorded id is compared with this machine's id
/// and a mismatch or a missing local id both refuse: skipping the comparison
/// when the local id is unknown would let exactly the wrong-machine restore
/// through.
fn check_trust_document_machine(
    recorded: Option<&MachineId>,
    local: Option<&MachineId>,
) -> Result<(), StoreError> {
    let Some(recorded) = recorded else {
        return Ok(());
    };
    let found = match local {
        Some(local) if local == recorded => return Ok(()),
        Some(local) => format!("this machine's id is {local}"),
        None => {
            "this machine has no machine id (the CortexKit service's machine-id file is missing or malformed)"
                .to_string()
        }
    };
    Err(trust_error(format!(
        "document was exported on machine {recorded} but {found}; if this machine is \
         the restore of {recorded}, run `ck machine adopt {recorded}`, re-run the \
         import, then start Connected Devices"
    )))
}

#[cfg(test)]
fn run_trust_import_after_empty_check_hook(store_directory: &Path) {
    let hook = {
        let mut pending = TRUST_IMPORT_AFTER_EMPTY_CHECK_HOOK
            .lock()
            .expect("trust-import test hook mutex poisoned");
        if pending
            .as_ref()
            .is_some_and(|(directory, _)| directory == store_directory)
        {
            pending.take()
        } else {
            None
        }
    };
    if let Some((_, hook)) = hook {
        hook();
    }
}

/// Arm one fault for the import that next writes `store_directory`.
#[cfg(test)]
pub(crate) fn arm_trust_import_fault(
    store_directory: &Path,
    point: TrustImportFaultPoint,
    fault: impl FnOnce() -> Option<StoreError> + Send + 'static,
) {
    let slot = match point {
        TrustImportFaultPoint::AfterLease => &TRUST_IMPORT_AFTER_LEASE_HOOK,
        TrustImportFaultPoint::AfterCommit => &TRUST_IMPORT_AFTER_COMMIT_HOOK,
        TrustImportFaultPoint::LeaseReleased => &TRUST_IMPORT_AFTER_LEASE_RELEASE_HOOK,
    };
    let mut pending = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    assert!(
        !pending
            .iter()
            .any(|(directory, _)| directory == store_directory),
        "an import fault is already armed for {}",
        store_directory.display()
    );
    pending.push((store_directory.to_path_buf(), Box::new(fault)));
}

/// Run the armed fault for `store_directory` at `point`, if there is one.
#[cfg(test)]
fn run_trust_import_fault(
    slot: &Mutex<Vec<TrustImportFaultHook>>,
    store_directory: &Path,
) -> Option<StoreError> {
    let hook = {
        let mut pending = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let index = pending
            .iter()
            .position(|(directory, _)| directory == store_directory)?;
        pending.swap_remove(index)
    };
    (hook.1)()
}

/// Arm the fault between a roster retirement's journal append and its commit
/// for the next retirement of `peer_pubkey_hex`.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn arm_roster_retirement_before_commit_fault(peer_pubkey_hex: &str) {
    ROSTER_RETIREMENT_BEFORE_COMMIT_PEERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(peer_pubkey_hex.to_owned());
}

/// Fail the retirement of `peer_pubkey_hex` with the armed fault, if one is.
#[cfg(any(test, feature = "fault-hooks"))]
pub(super) fn run_roster_retirement_before_commit_hook(
    peer_pubkey_hex: &str,
) -> Result<(), StoreError> {
    let armed = {
        let mut peers = ROSTER_RETIREMENT_BEFORE_COMMIT_PEERS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        peers
            .iter()
            .position(|peer| peer == peer_pubkey_hex)
            .map(|index| peers.remove(index))
    };
    match armed {
        Some(_) => Err(StoreError::Backend(
            "injected fault after journal append and before commit".into(),
        )),
        None => Ok(()),
    }
}

/// Fail the next pairing confirmation of `peer_pubkey_hex` between its ceremony
/// bookkeeping and its commit, so a test can check that the failed attempt left
/// the window, the ceremony and the roster as they were. The fault is keyed by
/// peer so a pairing in a concurrently running test never consumes it.
#[cfg(test)]
pub(crate) fn arm_pairing_before_commit_fault(peer_pubkey_hex: &str) {
    PAIRING_BEFORE_COMMIT_PEERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(peer_pubkey_hex.to_owned());
}

/// Whether a pairing fault is armed for `peer_pubkey_hex`, consuming it.
#[cfg(test)]
pub(super) fn run_pairing_before_commit_hook(peer_pubkey_hex: &str) -> bool {
    let mut peers = PAIRING_BEFORE_COMMIT_PEERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    peers
        .iter()
        .position(|peer| peer == peer_pubkey_hex)
        .map(|index| peers.remove(index))
        .is_some()
}

/// Import a validated trust document into a never-served canonical store directory.
///
/// `local_machine_id` is the importing machine's id from the daemon's file, or
/// `None` when that file is missing or malformed. It is compared with the id
/// the document records before anything is written.
pub fn import_trust_document(
    raw_document: &[u8],
    store_directory: &Path,
    local_machine_id: Option<&MachineId>,
) -> Result<TrustImportReceipt, StoreError> {
    import_trust_document_with_clock(raw_document, store_directory, local_machine_id, now_unix_ms)
}

// An explicit clock lets receipt tests cover an import behind the old store's
// last admission without changing the computer's clock.
pub(super) fn import_trust_document_with_clock(
    raw_document: &[u8],
    store_directory: &Path,
    local_machine_id: Option<&MachineId>,
    clock: impl FnOnce() -> u64,
) -> Result<TrustImportReceipt, StoreError> {
    let mut document: TrustDocument = serde_json::from_slice(raw_document)
        .map_err(|error| trust_error(format!("parse trust document: {error}")))?;
    validate_trust_document(&document)?;
    check_trust_document_machine(document.machine_id.as_ref(), local_machine_id)?;
    omit_local_enrollment_workflow(&mut document.tables);
    upgrade_legacy_trust(&mut document);
    upgrade_legacy_device_access(&mut document)?;
    // Import clears the active keys and copies no join notices, so neither
    // one-time step has anything to do for this document. Keep the target's
    // completion markers in the plan.
    let markers = document
        .tables
        .get_mut("fed_migration_markers")
        .expect("validated trust markers");
    for marker in [
        APPROVAL_KEY_VOUCHER_BACKFILL,
        PAIRED_JOINS_ACKNOWLEDGED_MARKER,
    ] {
        let name = TrustSqlValue::Text(marker.into());
        if !markers.iter().any(|row| row.get("name") == Some(&name)) {
            markers.push(TrustRow::from([
                ("name".into(), name),
                ("applied_ms".into(), TrustSqlValue::Integer(0)),
            ]));
        }
    }
    let prepared = prepared_trust_rows(&document)?;
    fs::create_dir_all(store_directory).map_err(|error| {
        trust_error(format!(
            "create target store directory '{}': {error}",
            store_directory.display()
        ))
    })?;
    let store_path = store_directory.join("store.db");
    preflight_target(&store_path)?;

    let own_lease_filename = trust_store_lease_filename();
    let shared_leases = shared_lease_files(
        store_directory,
        Some(OsStr::new(own_lease_filename.as_str())),
    )?;
    let descriptor = trust_store_descriptor(&store_path);
    let store = FedStore::open(&descriptor).map_err(|error| match error {
        StoreError::Lease(_) => trust_error(format!(
            "lease '{own_lease_filename}' is held by a running Connected Devices; stop it before trust import"
        )),
        other => other,
    })?;
    // A test point while this import holds the target's lease: whatever it
    // does with the store, it happens before the import reads or writes it.
    #[cfg(test)]
    if let Some(fault) = run_trust_import_fault(&TRUST_IMPORT_AFTER_LEASE_HOOK, store_directory) {
        return Err(fault);
    }

    // Pairing holds this same journal lock through its roster commit. Keeping
    // it until this import is verified prevents a pairing row from appearing
    // between the empty-target check and the imported snapshot's commit.
    let mut journal = lock_roster_retirement_journal(store_directory)?;
    let journal_entries = read_locked_roster_retirement_journal(&mut journal, store_directory)?;

    let (retirements_reapplied, retired_keys) = store.store.with_conn(|connection| {
        let transaction =
            rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
        super::permission_recovery::check_trust_import(&transaction)?;
        check_never_restore_empty_conn(&transaction)?;
        check_trust_tables_empty_conn(&transaction)?;
        check_import_not_committed(&transaction)?;
        #[cfg(test)]
        run_trust_import_after_empty_check_hook(store_directory);
        delete_ephemeral_tables(&transaction)?;
        super::instance::forget_for_import_tx(&transaction, store_directory)?;
        insert_trust_tables(&transaction, &prepared)?;
        if document.schema_version >= PAIRED_DEVICE_SCHEMA {
            super::paired_devices::bump_revision(&transaction)?;
        }
        let incarnation = uuid::Uuid::new_v4().to_string();
        transaction.execute(
            "UPDATE device_access_choices SET pairing_id = ?1 || ':' || (
                 SELECT ceremony_counter FROM roster WHERE roster.peer_pubkey_hex = device_access_choices.peer_pubkey_hex
             )",
            [&incarnation],
        )?;
        transaction.execute("UPDATE device_access_revisions SET revision = revision + 1", [])?;
        transaction.execute(
            "INSERT OR IGNORE INTO device_access_revisions (peer_pubkey_hex, revision)
             SELECT peer_pubkey_hex, 1 FROM roster",
            [],
        )?;

        // Fold journal entries in order to the per-key last decision.
        let mut last_decisions = BTreeMap::new();
        for entry in &journal_entries {
            match entry {
                RosterJournalEntry::Retire {
                    peer_pubkey_hex, ..
                } => {
                    last_decisions.insert(peer_pubkey_hex.clone(), true);
                }
                RosterJournalEntry::Repair {
                    peer_pubkey_hex, ..
                } => {
                    last_decisions.insert(peer_pubkey_hex.clone(), false);
                }
            }
        }

        let mut reapplied = 0_u64;
        let mut retired_keys = BTreeSet::new();
        for (peer_pubkey_hex, is_retired) in last_decisions {
            if is_retired {
                let deleted_roster = transaction.execute(
                    "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
                    [&peer_pubkey_hex],
                )?;
                let deleted_supersession = transaction.execute(
                    "DELETE FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
                    [&peer_pubkey_hex],
                )?;
                let deleted_device = transaction.execute(
                    "DELETE FROM paired_devices WHERE public_key_hex = ?1", [&peer_pubkey_hex],
                )?;
                delete_peer_projections_conn(&transaction, &peer_pubkey_hex)?;
                // The backup may be from before the unpairing. The journal
                // remembers it, so a computer unpaired since then asks again.
                transaction.execute(
                    "INSERT OR IGNORE INTO introduction_marks (device_key, marked_ms) VALUES (?1, 0)",
                    [&peer_pubkey_hex],
                )?;
                if deleted_roster > 0 || deleted_supersession > 0 || deleted_device > 0 {
                    reapplied += 1;
                }
                retired_keys.insert(peer_pubkey_hex);
            }
        }

        rebuild_rdv_tombstone_summaries_conn(&transaction)?;
        let imported_at = sql_seq(clock(), "trust import time")?;
        // A device the account removed after the backup would come back
        // trusted, because account removals are delivered once and this store
        // has forgotten the ones it received. Every restored device therefore
        // waits for a signed registry snapshot to list it, or for a new
        // pairing. Every device is marked whatever the backup's enrollment
        // state: an older backup carries its account only in a credential
        // file that the daemon reads after the import. A daemon that finds
        // this computer is not signed in to any account releases the marks at
        // startup (`trust_restore_release_when_not_signed_in`), unless the
        // folder's file says that an account has removed a device here: the
        // backup may be from before that account.
        hold_paired_devices_tx(&transaction, imported_at)?;
        if super::instance::removed_devices_noted(store_directory) {
            let waits = serde_json::Value::Bool(true);
            super::enrollment::write_fields(&transaction, &[(HOLD_NEEDS_ACCOUNT, waits)])?;
        }
        let ledger_epoch = uuid::Uuid::new_v4().to_string();
        // The identity is fresh, including its machine id: the document's id
        // named the exporting machine and is only compared, never copied, and
        // any id the target recorded before the import is cleared. The next
        // daemon start writes this machine's own id.
        transaction.execute(
            "INSERT INTO fed_identity (id, incarnation, ledger_epoch, machine_id)
             VALUES (0, ?1, ?2, NULL)
             ON CONFLICT(id) DO UPDATE SET
                 incarnation = excluded.incarnation,
                 ledger_epoch = excluded.ledger_epoch,
                 effect_incarnation = NULL,
                 machine_id = NULL",
            rusqlite::params![incarnation, ledger_epoch],
        )?;
        transaction.execute(
            "INSERT INTO fed_migration_markers (name, applied_ms) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET applied_ms = excluded.applied_ms",
            rusqlite::params![TRUST_IMPORT_MARKER, imported_at],
        )?;
        transaction.commit()?;
        Ok((reapplied, retired_keys))
    })?;

    // The window between the commit below and the verification that follows
    // has no public seam, so a test arms one here: whatever it changes in the
    // committed store must make the verification refuse the import.
    #[cfg(test)]
    if let Some(fault) = run_trust_import_fault(&TRUST_IMPORT_AFTER_COMMIT_HOOK, store_directory) {
        return Err(fault);
    }

    let committed_failure = |step, error| {
        trust_error(format!(
            "trust import committed, but {step} failed: {error}; do not retry on this target. Inspect the result or move the target directory aside and import into a fresh one"
        ))
    };
    // Verify BEFORE writing the sidecar. The commit above is durable either
    // way, so the sidecar is the only thing on disk that says what happened;
    // writing it first made a refused verification leave a file shaped exactly
    // like a successful import's, and the next reader cannot tell a verified
    // store from one the verification rejected. Ordered this way, the sidecar's
    // presence means verified and its absence means look at the exit code.
    //
    // Verify while this import still holds the store's lease, on its own read
    // connection. A daemon can start the moment the lease is free, and the
    // rows it writes first (counters, audit) are exactly what the
    // verification refuses, so verifying after the release could report a
    // correct import as failed.
    //
    // A crash anywhere in this tail is recoverable without reading the sidecar
    // at all: the commit already wrote trust, so the target now fails the
    // preflight trust gate and the next import refuses it by name with the
    // remedy. That is why there is no resume path here -- the recovery is to
    // import into a fresh directory, and the store's own state is what
    // enforces it.
    let verified = verify_trust_import(&store_path, &document, &retired_keys);
    drop(store);
    drop(shared_leases);
    // A test point at the first moment a daemon could start on the directory.
    #[cfg(test)]
    if let Some(fault) =
        run_trust_import_fault(&TRUST_IMPORT_AFTER_LEASE_RELEASE_HOOK, store_directory)
    {
        return Err(fault);
    }
    verified.map_err(|error| committed_failure("verification", error))?;
    write_trust_import_sidecar(
        store_directory,
        &document.source_incarnation,
        &document.digest,
        retirements_reapplied,
    )
    .map_err(|error| committed_failure("writing the receipt", error))?;
    Ok(TrustImportReceipt {
        source_incarnation: document.source_incarnation,
        digest: document.digest,
        retirements_reapplied,
    })
}

fn check_never_restore_empty_conn(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    match nonempty_never_restore_table(conn)? {
        Some(table) => Err(rusqlite::Error::InvalidParameterName(format!(
            "target never-restore table '{table}' is not empty"
        ))),
        None => Ok(()),
    }
}

/// Reject an import target that already has rows in a trust table.
///
/// The importer calls this with its `BEGIN IMMEDIATE` transaction so no writer
/// can change the checked state before the imported snapshot commits.
fn check_trust_tables_empty_conn(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    match nonempty_trust_table(conn)? {
        Some(table) => Err(rusqlite::Error::InvalidParameterName(
            already_holds_trust_error(table).to_string(),
        )),
        None => Ok(()),
    }
}

/// Kept in the enrollment state table while the held devices also wait for the
/// journal of unpairings: an older copy of the store was put back while the
/// journal couldn't be read. The account knows nothing of a person's unpairing
/// here, so its list can't release such a device.
pub(super) const HOLD_NEEDS_JOURNAL: &str = "hold_needs_retirement_journal";

/// Kept in the enrollment state table as long as devices of an older copy of
/// the store or of a trust import are held, if an account has ever removed a
/// device here. Being signed out is no proof then that none of the held ones
/// was removed.
pub(super) const HOLD_NEEDS_ACCOUNT: &str = "hold_needs_account";

/// Refuse every paired device until the account's list names it or the person
/// pairs it again. For a store that may not know the latest removals.
pub(super) fn hold_paired_devices_tx(
    conn: &rusqlite::Connection,
    restored_at_ms: i64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO trust_restore_unconfirmed (peer_pubkey_hex, restored_at_ms)
         SELECT peer_pubkey_hex, ?1 FROM roster
         UNION SELECT public_key_hex, ?1 FROM paired_devices",
        [restored_at_ms],
    )?;
    Ok(())
}

pub(super) fn held_device_count(conn: &rusqlite::Connection) -> rusqlite::Result<u64> {
    conn.query_row(
        "SELECT COUNT(*) FROM trust_restore_unconfirmed",
        [],
        |row| sql_unsigned(row, 0),
    )
}

fn hold_needs_account(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    Ok(super::enrollment::read_field(conn, HOLD_NEEDS_ACCOUNT)?.is_some())
}

pub(super) fn hold_needs_journal(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    Ok(super::enrollment::read_field(conn, HOLD_NEEDS_JOURNAL)?.is_some())
}

/// Release a restored device the person has just paired again, in the
/// pairing's own transaction.
pub(super) fn release_repaired_device_tx(
    conn: &rusqlite::Connection,
    peer_pubkey_hex: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM trust_restore_unconfirmed WHERE peer_pubkey_hex = ?1",
        [peer_pubkey_hex],
    )?;
    Ok(())
}

/// Whether this computer is signed in to an account, as far as startup can
/// tell. Only `NotSignedIn` releases restored devices: no account can remove
/// a device from a computer that is not signed in to one. It may have been
/// signed in after an older copy of the store was made, which the start checks
/// apart from this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountPresence {
    SignedIn,
    /// Rendezvous is off in the settings, or no device sign-in is recorded.
    NotSignedIn,
    /// The sign-in could not be read (for example the vault did not answer).
    Unknown,
}

impl FedStore {
    /// Record `peer` as restored and unconfirmed, as a trust import does.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn hold_restored_device_for_test(&self, peer: PublicKey) {
        self.store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT OR IGNORE INTO trust_restore_unconfirmed (peer_pubkey_hex, restored_at_ms)
                     VALUES (?1, 0)",
                    [peer.to_hex()],
                )
            })
            .unwrap();
    }

    /// Devices that a trust import or an older copy of the store brought back,
    /// that no signed account registry snapshot has listed since and that have
    /// not been paired again. A row whose key does not parse names no device
    /// that could connect.
    pub fn trust_restore_unconfirmed_keys(
        &self,
    ) -> Result<std::collections::HashSet<PublicKey>, StoreError> {
        self.store.with_conn(|conn| {
            let mut rows = conn.prepare("SELECT peer_pubkey_hex FROM trust_restore_unconfirmed")?;
            let keys = rows
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(keys
                .iter()
                .filter_map(|key| PublicKey::from_hex(key).ok())
                .collect())
        })
    }

    /// At startup, release every restored device when this computer is
    /// definitely not signed in to an account, logging each one once, and
    /// return the devices still held. An `Unknown` presence releases nothing,
    /// and neither does any while the journal of unpairings is needed, or if
    /// an account had ever removed a device here when these were restored.
    pub fn trust_restore_release_when_not_signed_in(
        &self,
        presence: AccountPresence,
    ) -> Result<std::collections::HashSet<PublicKey>, StoreError> {
        if presence != AccountPresence::NotSignedIn {
            return self.trust_restore_unconfirmed_keys();
        }
        let released = with_write_transaction(self, |tx| {
            if hold_needs_journal(tx)? || hold_needs_account(tx)? {
                return Ok(None);
            }
            let mut rows =
                tx.prepare("DELETE FROM trust_restore_unconfirmed RETURNING peer_pubkey_hex")?;
            let released = rows
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Some(released))
        })?;
        let Some(released) = released else {
            return self.trust_restore_unconfirmed_keys();
        };
        for key in released {
            tracing::warn!(target: "store", peer_id = %trust_row_fingerprint(&key),
                "released a restored device: this computer is not signed in to an account, so no account can have removed it");
        }
        Ok(std::collections::HashSet::new())
    }

    /// Release the restored devices a signed account registry snapshot
    /// lists, and return them. It releases nothing unless the snapshot's
    /// account binding is the one this store is signed in to, the same check
    /// `pairing::snapshot` makes before it stores the account's device list.
    /// Every listed key counts, including one whose row the client could not
    /// accept, and the release does not depend on the rest of the snapshot
    /// being stored. While the journal of unpairings is needed, no list
    /// releases anything.
    pub fn trust_restore_release_listed(
        &self,
        binding: Option<&str>,
        listed: &[PublicKey],
    ) -> Result<Vec<PublicKey>, StoreError> {
        // Almost every snapshot finds nothing held, and it then costs one read
        // and no write transaction.
        let held = self.trust_restore_unconfirmed_keys()?;
        let candidates: Vec<PublicKey> = listed
            .iter()
            .filter(|key| held.contains(*key))
            .copied()
            .collect();
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let released = with_write_transaction(self, |tx| {
            if !super::pairing::binding_matches(tx, binding)? || hold_needs_journal(tx)? {
                return Ok(Vec::new());
            }
            let mut release = tx.prepare_cached(
                "DELETE FROM trust_restore_unconfirmed WHERE peer_pubkey_hex = ?1",
            )?;
            let mut released = Vec::new();
            for key in candidates {
                if release.execute([key.to_hex()])? > 0 {
                    released.push(key);
                }
            }
            Ok(released)
        })?;
        if !released.is_empty() {
            // A held computer is offered for a new pairing, and a released one isn't.
            self.management_signals.pairing_changed();
        }
        Ok(released)
    }
}
