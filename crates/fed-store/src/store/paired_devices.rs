use super::*;

#[cfg(test)]
pub(in crate::store) fn undo_paired_device_schema_fixture(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<()> {
    // Both legacy fixtures begin with the current schema, then rewind the
    // migration log. Undo the schema changes their replay will reapply.
    conn.execute_batch(
        "DROP TABLE computer_add_journal;
         DROP TABLE computer_add_runs;
         DROP TABLE computer_add_introduced;
         DROP TABLE new_computer_guesses;
         DROP TRIGGER computer_approvals_roster_delete;
         DROP TABLE computer_approvals;
         ALTER TABLE remote_pair_permissions DROP COLUMN one_app_without_hold;
         ALTER TABLE remote_pair_permissions DROP COLUMN one_app;
         DROP TRIGGER own_app_keys_permission_update;
         DROP TRIGGER own_app_keys_permission_delete;
         DROP TRIGGER own_app_keys_account_departure;
         DROP TABLE own_app_keys;
         DROP VIEW own_app_keys_paired_roster;
         DROP TABLE fleet_settings_kept;
         DROP TABLE device_removal_other_operations;
         DROP TABLE permission_recovery_questions;
         DROP TABLE permission_recovery_debts;
         DROP TABLE permission_recovery_conflict_overflow;
         DROP TABLE permission_recovery_conflicts;
         DROP TABLE permission_recovery_skip_overflow;
         DROP TABLE permission_recovery_skips;
         DROP TABLE permission_recovery_intents;
         DROP TABLE permission_recovery_acks;
         DROP TABLE permission_recovery_guards;
         DROP TABLE permission_recovery_holds;
         DROP TABLE permission_recovery_overrides;
         DROP TABLE permission_recovery_done;
         DROP TABLE permission_recovery_containers;
         DROP TABLE permission_recovery_receipts;
         DROP TABLE permission_recovery_pages;
         DROP TABLE permission_recovery_starts;
         DROP TABLE permission_recovery_incidents;
         DROP TABLE permission_recovery_schema;
         ALTER TABLE rdv_tombstones DROP COLUMN removal_self;
         ALTER TABLE rdv_tombstones DROP COLUMN removal_binding;
         DROP TRIGGER direct_phone_pairing_roster_delete;
         DROP TRIGGER direct_phone_pairing_roster_change;
         DROP TABLE direct_phone_pairings;
         DROP TABLE hub_local_pin;
         DROP TABLE hub_detachment;
         DROP TABLE hub_leave_intent;
         DROP TABLE hub_local_state;
         DROP TABLE hub_move_binding;
         DROP TABLE hub_move_pending;
         DROP TABLE unpaired_devices;
         DROP TRIGGER unpaired_computers_roster_delete;
         DROP TABLE unpaired_computers;
         DROP TABLE replacements;
         DROP TRIGGER app_version_roster_delete;
         DROP TRIGGER app_version_roster_change;
         DROP TRIGGER app_version_tombstone;
         DROP TABLE app_versions;
         ALTER TABLE hub DROP COLUMN after_pairing;
         DROP TRIGGER introductions_roster_delete;
         DROP TRIGGER introductions_roster_repair;
         DROP TRIGGER introductions_roster_withdrawn;
         DROP TRIGGER introductions_tombstone;
         DROP TABLE introductions_made;
         DROP TABLE introductions_received;
         DROP TABLE introduction_questions;
         DROP TABLE introduction_marks;
         DROP TABLE introduced_computers;
         ALTER TABLE remote_pair_permissions DROP COLUMN computer;
         DROP TABLE waiting_cards;
         DROP TRIGGER tap_key_first_replaced;
         DROP TABLE tap_key_removals;
         ALTER TABLE consent_keys DROP COLUMN tap_android_security_level;
         ALTER TABLE consent_keys DROP COLUMN tap_android_serials;
         ALTER TABLE consent_keys DROP COLUMN tap_registered_ms;
         ALTER TABLE consent_keys DROP COLUMN tap_public_key;
         ALTER TABLE roster DROP COLUMN gone_from_account;
         DROP TABLE rdv_peer_accounts;
        ALTER TABLE consent_keys DROP COLUMN android_security_level;
        ALTER TABLE consent_keys DROP COLUMN android_serials;
        DROP TRIGGER android_proof_roster_delete;
        DROP TRIGGER android_proof_repair;
        DROP TRIGGER android_proof_tombstone;
        DROP TRIGGER android_proof_window_end;
        DROP TABLE android_proofs;
        DROP TABLE android_key_list;
        ALTER TABLE roster DROP COLUMN attest_format;
        ALTER TABLE qr_pairing_windows DROP COLUMN android_proof;
        DROP TRIGGER presence_opt_in_roster_delete;
        DROP TRIGGER presence_opt_in_roster_change;
        DROP TRIGGER presence_opt_in_tombstone_insert;
        DROP TRIGGER presence_opt_in_tombstone_update;
        DROP TRIGGER presence_opt_in_key_delete;
        DROP TRIGGER presence_opt_in_key_replace;
        DROP TABLE presence_opt_ins;
        DROP TABLE fleet_record_keys_seen;
        DROP TABLE fleet_removals;
        DROP TABLE fleet_outbox;
        DROP TABLE fleet_answers;
        DROP TABLE fleet_containers_seen;
        DROP TABLE approval_key_removals;
        DELETE FROM fed_migration_markers WHERE name = 'consent_keys_voucher_from_audit';
        ALTER TABLE fed_identity DROP COLUMN effect_incarnation;
        DROP TRIGGER fed_roster_revision_roster_insert;
        DROP TRIGGER fed_roster_revision_roster_update;
        DROP TRIGGER fed_roster_revision_roster_delete;
        DROP TRIGGER fed_roster_revision_hold_insert;
        DROP TRIGGER fed_roster_revision_hold_update;
        DROP TRIGGER fed_roster_revision_hold_delete;
        DROP TRIGGER fed_roster_revision_tombstone_insert;
        DROP TRIGGER fed_roster_revision_supersession_insert;
        DROP TRIGGER fed_roster_revision_supersession_update;
        DROP TRIGGER fed_roster_revision_supersession_delete;
        DROP TRIGGER fed_roster_revision_grant_insert;
        DROP TRIGGER fed_roster_revision_grant_update;
        DROP TRIGGER fed_roster_revision_grant_delete;
        DROP INDEX roster_next_grace; DROP TABLE fed_roster_revision;
        ALTER TABLE device_removed_outbox DROP COLUMN enqueued_at_ms;
        DROP INDEX rdv_ack_outbox_publication_order; DROP INDEX cpair_windows_terminal_age;",
    )?;
    conn.execute_batch("DROP TABLE remote_pair_groups;
        DROP TABLE paired_devices; DROP TABLE permission_groups; DROP TABLE device_configuration_state;
        ALTER TABLE rdv_pairing_ceremonies DROP COLUMN device_name;
        ALTER TABLE rdv_pairing_ceremonies DROP COLUMN device_group;
        ALTER TABLE rdv_pairing_ceremonies DROP COLUMN device_class;
        ALTER TABLE qr_credential_selector DROP COLUMN vault;")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedDevice {
    pub public_key: PublicKey,
    pub name: String,
    pub address: Option<String>,
    pub bind_session: String,
    pub permission_group: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PermissionGroup {
    pub expose: Vec<serde_json::Value>,
    pub share_operations: Vec<serde_json::Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceConfiguration {
    pub revision: u64,
    pub devices: Vec<PairedDevice>,
    pub groups: BTreeMap<String, PermissionGroup>,
    pub remote_pair_groups: BTreeMap<String, String>,
}

impl DeviceConfiguration {
    pub fn from_profile(profile: &fed_core::profile::Profile) -> Self {
        Self {
            revision: 0,
            devices: profile
                .peers
                .iter()
                .map(|peer| PairedDevice {
                    public_key: peer.public_key,
                    name: peer.name.clone(),
                    address: peer.address.clone(),
                    bind_session: peer.bind_identity.session.clone(),
                    permission_group: peer.expose_profile.clone(),
                })
                .collect(),
            groups: profile
                .expose_profiles
                .iter()
                .map(|(name, expose)| {
                    let values = |entries: &[fed_core::profile::ExposeEntry]| {
                        entries
                            .iter()
                            .map(|entry| {
                                serde_json::to_value(entry).expect("exposure entry serializes")
                            })
                            .collect()
                    };
                    (
                        name.clone(),
                        PermissionGroup {
                            expose: values(expose),
                            share_operations: profile
                                .share_operations
                                .get(name)
                                .map_or_else(Vec::new, |entries| values(entries)),
                        },
                    )
                })
                .collect(),
            remote_pair_groups: [
                ("phone", &profile.remote_pairing.phone),
                ("app", &profile.remote_pairing.app),
            ]
            .into_iter()
            .filter_map(|(class, group)| Some((class.to_owned(), group.clone()?)))
            .collect(),
        }
    }

    /// Validate stored policy with the same class and exposure checks as the
    /// runtime. A nullable database column is absence, not an explicit null
    /// group assignment in the policy validator.
    pub fn policy(
        &self,
        own: PublicKey,
        class: impl Fn(PublicKey) -> fed_core::profile::PeerExposureClass,
    ) -> Result<fed_core::profile::Profile, String> {
        let peers = self.devices.iter().map(|device| {
            let mut peer = serde_json::json!({"name":device.name,"public_key_hex":device.public_key.to_hex(),"bind_identity":{"session":device.bind_session}});
            if let Some(address) = &device.address {
                peer["address"] = serde_json::json!(address);
            }
            if let Some(group) = &device.permission_group {
                peer["expose_profile"] = serde_json::json!(group);
            }
            peer
        }).collect::<Vec<_>>();
        let groups = self
            .groups
            .iter()
            .map(|(name, group)| {
                (
                    name.clone(),
                    serde_json::json!({
                        "expose":group.expose,"share_operations":group.share_operations,
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let raw = serde_json::json!({
            "peers":peers,
            "expose_profiles":groups,
            "remote_pairing":{"profiles": self.remote_pair_groups},
        });
        fed_core::profile::Profile::parse_with_roster_classes(&raw.to_string(), own, class)
            .map_err(|error| error.to_string())
    }
}

fn decode_error(column: usize, error: impl std::fmt::Display) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        column,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            error.to_string(),
        )),
    )
}

pub(super) fn revision(conn: &rusqlite::Connection) -> rusqlite::Result<u64> {
    conn.query_row(
        "SELECT revision FROM device_configuration_state WHERE id = 0",
        [],
        |row| sql_unsigned(row, 0),
    )
}

pub(super) fn read(conn: &rusqlite::Connection) -> rusqlite::Result<DeviceConfiguration> {
    let revision = revision(conn)?;
    let mut statement = conn.prepare(
        "SELECT public_key_hex, name, address, bind_session, permission_group
           FROM paired_devices ORDER BY public_key_hex",
    )?;
    let devices = statement
        .query_map([], |row| {
            let hex: String = row.get(0)?;
            Ok(PairedDevice {
                public_key: PublicKey::from_hex(&hex).map_err(|error| decode_error(0, error))?,
                name: row.get(1)?,
                address: row.get(2)?,
                bind_session: row.get(3)?,
                permission_group: row.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut statement =
        conn.prepare("SELECT name, expose, share_operations FROM permission_groups")?;
    let groups = statement
        .query_map([], |row| {
            let expose: String = row.get(1)?;
            let share: String = row.get(2)?;
            Ok((
                row.get(0)?,
                PermissionGroup {
                    expose: serde_json::from_str(&expose)
                        .map_err(|error| decode_error(1, error))?,
                    share_operations: serde_json::from_str(&share)
                        .map_err(|error| decode_error(2, error))?,
                },
            ))
        })?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
    let mut statement = conn.prepare("SELECT class, permission_group FROM remote_pair_groups")?;
    let remote_pair_groups = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
    Ok(DeviceConfiguration {
        revision,
        devices,
        groups,
        remote_pair_groups,
    })
}

fn write(conn: &rusqlite::Connection, state: &DeviceConfiguration) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM remote_pair_groups", [])?;
    conn.execute("DELETE FROM paired_devices", [])?;
    conn.execute("DELETE FROM permission_groups", [])?;
    for (name, group) in &state.groups {
        conn.execute(
            "INSERT INTO permission_groups (name, expose, share_operations) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                name,
                serde_json::to_string(&group.expose).map_err(|error| decode_error(1, error))?,
                serde_json::to_string(&group.share_operations)
                    .map_err(|error| decode_error(2, error))?
            ],
        )?;
    }
    for device in &state.devices {
        conn.execute(
            "INSERT INTO paired_devices (public_key_hex, name, address, bind_session, permission_group)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![device.public_key.to_hex(), device.name, device.address, device.bind_session, device.permission_group],
        )?;
    }
    for (class, group) in &state.remote_pair_groups {
        conn.execute(
            "INSERT INTO remote_pair_groups (class, permission_group) VALUES (?1, ?2)",
            rusqlite::params![class, group],
        )?;
    }
    bump_revision(conn)
}

/// Drop the device saved by a pairing that a new one replaces, before
/// [`record_paired_device`] stores the new one. Otherwise the old address,
/// local session name and display name would stay with the new pairing.
pub(super) fn forget_replaced_device(
    tx: &rusqlite::Connection,
    peer: PublicKey,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM paired_devices WHERE public_key_hex = ?1",
        [peer.to_hex()],
    )?;
    Ok(())
}

/// Store a confirmed peer with its grant. A retry or re-pair preserves the
/// configured address, local session name and user-selected display name.
pub(super) fn record_paired_device(
    tx: &rusqlite::Transaction<'_>,
    own: PublicKey,
    mut peer: PairedDevice,
) -> rusqlite::Result<()> {
    if paired_device_name_conn(tx, peer.public_key)?.is_none() {
        free_name_of_departed_devices(tx, peer.public_key, &peer.name)?;
    }
    let mut policy = read(tx)?;
    if let Some(old) = policy
        .devices
        .iter_mut()
        .find(|old| old.public_key == peer.public_key)
    {
        old.permission_group = peer.permission_group;
    } else {
        peer.name = available_name(&peer.name, |name| {
            Ok(policy.devices.iter().any(|other| other.name == name))
        })?;
        peer.bind_session = format!("fed-peer-{}", peer.name);
        // A renamed device keeps its session name, so another one may hold this one.
        if policy
            .devices
            .iter()
            .any(|other| other.bind_session == peer.bind_session)
        {
            peer.bind_session = format!("fed-peer-{}", peer.public_key.fingerprint());
        }
        policy.devices.push(peer);
    }
    let classes = super::roster::roster_entries_conn(tx)?
        .into_iter()
        .filter_map(|(key, entry)| Some((key, entry.device_class?.exposure_class())))
        .collect::<BTreeMap<_, _>>();
    policy
        .policy(own, |key| classes.get(&key).copied().unwrap_or_default())
        .map_err(|error| decode_error(0, error))?;
    write(tx, &policy)
}

fn available_name(
    base: &str,
    mut taken: impl FnMut(&str) -> rusqlite::Result<bool>,
) -> rusqlite::Result<String> {
    let mut name = base.to_owned();
    let mut suffix = 2;
    while taken(&name)? {
        name = format!("{base}-{suffix}");
        suffix += 1;
    }
    Ok(name)
}

/// Give `name` up for `peer` if it's held by a device that was removed from the account and
/// whose pairing is still here. The name of a removed device is free in the account, so a new
/// computer can carry it there, and all computers have to show the same name for it. The
/// removed one keeps its name with the beginning of its fingerprint.
fn free_name_of_departed_devices(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    name: &str,
) -> rusqlite::Result<()> {
    let holders = tx
        .prepare_cached(
            "SELECT public_key_hex FROM paired_devices WHERE name = ?1 AND public_key_hex <> ?2",
        )?
        .query_map(rusqlite::params![name, peer.to_hex()], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    for holder in holders {
        if !rendezvous::rdv_is_tombstoned_conn(tx, &holder)? && !gone_device::is_gone(tx, &holder)?
        {
            continue;
        }
        let key = PublicKey::from_hex(&holder).map_err(|error| decode_error(0, error))?;
        let free = available_name(
            &format!("{name}-{}", &key.fingerprint()[..4]),
            |candidate| name_is_taken(tx, candidate, &holder),
        )?;
        tx.execute(
            "UPDATE paired_devices SET name = ?2 WHERE public_key_hex = ?1",
            rusqlite::params![holder, free],
        )?;
        bump_revision(tx)?;
        append_audit_rows_tx(
            tx,
            &[rename_event(key, "gave_name_to_new_device", name, &free)],
        )?;
    }
    Ok(())
}

fn name_is_taken(
    tx: &rusqlite::Connection,
    name: &str,
    except_hex: &str,
) -> rusqlite::Result<bool> {
    tx.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM paired_devices WHERE name = ?1 AND public_key_hex <> ?2)",
    )?
    .query_row(rusqlite::params![name, except_hex], |row| row.get(0))
}

fn rename_event(peer: PublicKey, decision: &str, previous: &str, name: &str) -> AuditEvent {
    AuditEvent {
        ts_unix_ms: fed_core::time::now_ms(),
        peer_fingerprint: peer.fingerprint(),
        incarnation: String::new(),
        seq: 0,
        module: "callosum".into(),
        tool: "rename".into(),
        decision: decision.into(),
        outcome: Some("renamed".into()),
        duration_ms: None,
        detail: Some(serde_json::json!({"previous_name": previous, "name": name}).to_string()),
    }
}

pub(super) fn computer_display_name(peer: PublicKey, name: &str) -> String {
    let name = fed_core::pairing::display_safe(name);
    if name.trim().is_empty() {
        format!("computer-{}", &peer.fingerprint()[..8])
    } else {
        name
    }
}

/// A registry name is display data only. Do not change the local bind session
/// or the peer's grants when the name changes.
pub(super) fn follow_computer_name(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    name: &str,
) -> rusqlite::Result<Option<String>> {
    let hex = peer.to_hex();
    let previous: Option<String> = tx
        .query_row(
            "SELECT d.name FROM paired_devices d JOIN roster r ON r.peer_pubkey_hex = d.public_key_hex
             WHERE d.public_key_hex = ?1 AND r.device_class = 'computer'",
            [&hex],
            |row| row.get(0),
        )
        .optional()?;
    let Some(previous) = previous else {
        return Ok(None);
    };
    let wanted = computer_display_name(peer, name);
    free_name_of_departed_devices(tx, peer, &wanted)?;
    let name = available_name(&wanted, |candidate| name_is_taken(tx, candidate, &hex))?;
    if name == previous {
        return Ok(None);
    }
    tx.execute(
        "UPDATE paired_devices SET name = ?2 WHERE public_key_hex = ?1",
        rusqlite::params![hex, name],
    )?;
    bump_revision(tx)?;
    append_audit_rows_tx(
        tx,
        &[rename_event(
            peer,
            "followed_registry_name",
            &previous,
            &name,
        )],
    )?;
    Ok(Some(name))
}

impl FedStore {
    pub fn paired_device_name(&self, peer: PublicKey) -> Result<Option<String>, StoreError> {
        self.store
            .with_conn(|conn| paired_device_name_conn(conn, peer))
    }
}

pub(super) fn paired_device_name_conn(
    conn: &rusqlite::Connection,
    peer: PublicKey,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT name FROM paired_devices WHERE public_key_hex = ?1",
        [peer.to_hex()],
        |row| row.get(0),
    )
    .optional()
}

pub(super) fn bump_revision(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE device_configuration_state SET revision = revision + 1 WHERE id = 0",
        [],
    )?;
    Ok(())
}

fn require_schema(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    if current_schema_version(conn).map_err(|error| StoreError::Backend(error.to_string()))?
        < PAIRED_DEVICE_SCHEMA
    {
        return Err(StoreError::Backend("this store predates stored paired devices; start this version of Connected Devices once to migrate it".into()));
    }
    Ok(())
}

pub fn device_configuration_cli_read(path: &Path) -> Result<DeviceConfiguration, StoreError> {
    let mut conn = open_daemon_migrated_store_read_only(path)?;
    require_schema(&conn)?;
    let tx = conn
        .transaction()
        .map_err(|error| StoreError::Backend(error.to_string()))?;
    read(&tx).map_err(|error| StoreError::Backend(error.to_string()))
}

#[cfg(any(test, feature = "fault-hooks"))]
pub fn device_configuration_cli_write<T>(
    path: &Path,
    edit: impl FnOnce(&mut DeviceConfiguration) -> Result<T, String>,
) -> Result<T, StoreError> {
    device_configuration_cli_write_with_roster(path, |_, state| edit(state))
}

fn device_configuration_cli_write_with_roster<T>(
    path: &Path,
    edit: impl FnOnce(&rusqlite::Connection, &mut DeviceConfiguration) -> Result<T, String>,
) -> Result<T, StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    require_schema(&conn)?;
    conn.pragma_update(None, "foreign_keys", true)
        .map_err(|error| StoreError::Backend(error.to_string()))?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(error.to_string()))?;
    let result = edit_transaction(&tx, |state| edit(&tx, state))
        .map_err(|error| StoreError::Backend(error.to_string()))?;
    tx.commit()
        .map_err(|error| StoreError::Backend(error.to_string()))?;
    Ok(result)
}

pub fn add_unpaired_device(
    path: &Path,
    own: PublicKey,
    device: PairedDevice,
) -> Result<(), StoreError> {
    device_configuration_cli_write_with_roster(path, |tx, state| {
        let rows = super::roster::roster_entries_conn(tx).map_err(|error| error.to_string())?;
        if rows
            .iter()
            .any(|(key, row)| *key == device.public_key && row.effective_verified())
        {
            return Err(
                "that key is already verified; use a pairing command to update a trusted device"
                    .into(),
            );
        }
        if state.devices.iter().any(|peer| peer.name == device.name) {
            return Err(format!("already has a peer named '{}'", device.name));
        }
        if state
            .devices
            .iter()
            .any(|peer| peer.public_key == device.public_key)
        {
            return Err(format!(
                "already has a peer pinned to public key {}",
                device.public_key.to_hex()
            ));
        }
        state.devices.push(PairedDevice {
            permission_group: None,
            ..device
        });
        state.policy(own, |key| {
            rows.iter()
                .find(|(peer, _)| *peer == key)
                .and_then(|(_, row)| row.device_class)
                .map(DeviceClass::exposure_class)
                .unwrap_or_default()
        })?;
        Ok(())
    })
}

fn edit_transaction<T>(
    tx: &rusqlite::Connection,
    edit: impl FnOnce(&mut DeviceConfiguration) -> Result<T, String>,
) -> rusqlite::Result<T> {
    let mut state = read(tx)?;
    let before = state.clone();
    let result = edit(&mut state).map_err(|error| decode_error(0, error))?;
    if state != before {
        write(tx, &state)?;
    }
    Ok(result)
}

impl FedStore {
    pub fn inspect_trust_edit<T>(
        &self,
        inspect: impl FnOnce(DeviceConfiguration, Vec<(PublicKey, RosterEntry)>) -> T,
    ) -> Result<T, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            Ok(inspect(
                read(&tx)?,
                super::roster::roster_entries_conn(&tx)?,
            ))
        })
    }

    pub fn commit_trust_edit<T, E>(
        &self,
        edit: impl FnOnce(
            &mut DeviceConfiguration,
            Vec<(PublicKey, RosterEntry)>,
        ) -> Result<(T, Option<(PublicKey, DeviceClass)>), E>,
    ) -> Result<Result<T, E>, StoreError> {
        let (result, changed) = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let mut state = read(&tx)?;
            let before = state.clone();
            let (result, class) = match edit(&mut state, super::roster::roster_entries_conn(&tx)?) {
                Ok(edit) => edit,
                Err(refusal) => return Ok((Err(refusal), false)),
            };
            if let Some((peer, class)) = class {
                let version: i64 = tx.query_row(
                    "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1 AND device_class IS NULL",
                    [peer.to_hex()], |row| row.get(0),
                )?;
                let next = version.checked_add(1).ok_or_else(|| decode_error(0, "roster version overflow"))?;
                tx.execute(
                    "UPDATE roster SET device_class = ?2, roster_version = ?3 WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer.to_hex(), class.as_str(), next],
                )?;
            }
            let configuration_changed = state != before;
            if configuration_changed {
                write(&tx, &state)?;
            }
            tx.commit()?;
            Ok((Ok(result), configuration_changed || class.is_some()))
        })?;
        if changed {
            self.management_signals.pairing_changed();
            self.management_signals.notify_device_configuration();
        }
        Ok(result)
    }

    pub fn device_configuration(&self) -> Result<DeviceConfiguration, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            read(&tx)
        })
    }

    pub fn device_configuration_revision(&self) -> Result<u64, StoreError> {
        self.store.with_conn(revision)
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn edit_device_configuration<T>(
        &self,
        edit: impl FnOnce(&mut DeviceConfiguration) -> Result<T, String>,
    ) -> Result<T, StoreError> {
        let result = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let result = edit_transaction(&tx, edit)?;
            tx.commit()?;
            Ok(result)
        })?;
        self.management_signals.notify_device_configuration();
        Ok(result)
    }
}
