use super::*;

impl WanReachabilityVerdict {
    pub(super) fn as_sql(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::UnreachableFromProbeVantage => "unreachable_from_probe_vantage",
        }
    }

    fn from_sql(value: &str) -> rusqlite::Result<Self> {
        match value {
            "reachable" => Ok(Self::Reachable),
            "unreachable_from_probe_vantage" => Ok(Self::UnreachableFromProbeVantage),
            other => Err(rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Text,
                format!("unknown WAN reachability verdict '{other}'").into(),
            )),
        }
    }
}

pub(super) fn row_to_wan_reachability_verdict(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<WanReachabilityVerdictRow> {
    let fingerprint: Vec<u8> = row.get(0)?;
    let fingerprint: [u8; 32] = fingerprint.try_into().map_err(|value: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            format!(
                "WAN reachability fingerprint is {} bytes, expected 32",
                value.len()
            )
            .into(),
        )
    })?;
    let verdict: String = row.get(1)?;
    let port = nonnegative_i64(row.get(3)?, "wan_reachability_verdicts.port")?;
    Ok(WanReachabilityVerdictRow {
        fingerprint,
        verdict: WanReachabilityVerdict::from_sql(&verdict)?,
        observed_ip: row.get(2)?,
        port: u16::try_from(port).map_err(|_| {
            rusqlite::Error::IntegralValueOutOfRange(3, i64::try_from(port).unwrap_or(i64::MAX))
        })?,
        verified_unix_ms: nonnegative_i64(row.get(4)?, "verified_unix_ms")?,
        expires_unix_ms: nonnegative_i64(row.get(5)?, "wan_reachability_verdicts.expires_unix_ms")?,
    })
}

pub(super) fn row_to_tombstone_predicate(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<TombstonePredicateRow> {
    Ok(TombstonePredicateRow {
        history_exists: row.get::<_, i64>(0)? != 0,
        summary_exists: row.get::<_, i64>(1)? != 0,
        revision_exists: row.get::<_, i64>(2)? != 0,
        maximum: row.get(3)?,
        permanent: row.get(4)?,
        summary_revision: row.get(5)?,
        history_revision: row.get(6)?,
        superseded_through: row.get(7)?,
    })
}

pub(super) fn row_to_tombstone_summary(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<TombstoneSummarySqlRow> {
    Ok(TombstoneSummarySqlRow {
        history_exists: row.get::<_, i64>(0)? != 0,
        summary_exists: row.get::<_, i64>(1)? != 0,
        revision_exists: row.get::<_, i64>(2)? != 0,
        classification: row.get(3)?,
        maximum: row.get(4)?,
        max_enrollment_id: row.get(5)?,
        legacy_enrollment_id: row.get(6)?,
        validation_failure: row.get(7)?,
        permanent: row.get(8)?,
        summary_revision: row.get(9)?,
        history_revision: row.get(10)?,
    })
}

/// Read the join notices that the person hasn't answered yet, oldest first, from
/// a separate CLI process without taking the daemon's single-writer lease. The
/// daemon has already applied the `fed` migrations.
///
/// A notice whose acknowledgement still waits for the service is answered, so it
/// is left out although `acked_at_ms` is set only when the service confirms it.
///
/// A join from before this computer was in the present account was reported by a former
/// account, so it's left out, too, unless the present account lists the device.
pub fn rdv_cli_unanswered_join_notices(
    path: &Path,
) -> Result<Vec<DeviceJoinedNoticeRow>, StoreError> {
    let mut conn = open_read_only_store(path)?;
    let conn = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|error| StoreError::Backend(format!("begin fed join notices: {error}")))?;
    let joined_ms = pairing::joined_present_account_ms(&conn).map_err(|error| {
        StoreError::Backend(format!("read the account of join notices: {error}"))
    })?;
    let mut statement = conn
        .prepare(
            "SELECT join_event_id, device_pubkey, device_name, platform,
                    issued_at_ms, acked_at_ms
             FROM rdv_join_notices n
             WHERE acked_at_ms IS NULL
               AND NOT EXISTS (SELECT 1 FROM rdv_ack_outbox o WHERE o.join_event_id = n.join_event_id)
               AND (?1 IS NULL OR CAST(issued_at_ms AS INTEGER) >= ?1
                    OR EXISTS (SELECT 1 FROM qr_account_devices d WHERE d.peer_pubkey_hex = n.device_pubkey))
             ORDER BY length(issued_at_ms) ASC, issued_at_ms ASC, join_event_id ASC",
        )
        .map_err(|error| StoreError::Backend(format!("read fed join notices: {error}")))?;
    let rows = statement
        .query_map([joined_ms.map(|ms| ms as i64)], |row| {
            Ok(DeviceJoinedNoticeRow {
                join_event_id: row.get(0)?,
                device_pubkey: row.get(1)?,
                device_name: row.get(2)?,
                platform: row.get(3)?,
                issued_at_ms: row.get(4)?,
                acked_at_ms: row
                    .get::<_, Option<i64>>(5)?
                    .map(|value| nonnegative_i64(value, "acked_at_ms"))
                    .transpose()?,
            })
        })
        .map_err(|error| StoreError::Backend(format!("read fed join notices: {error}")))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|error| StoreError::Backend(format!("read fed join notices: {error}")))?;
    Ok(rows)
}

/// Registry labels select a key to compare, not a key to trust. Only names
/// present in the latest verified registry snapshot or delta are listed.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn rdv_cli_registry_pairing_devices(
    path: &Path,
) -> Result<Vec<RegistryPairingDevice>, StoreError> {
    let mut conn = open_daemon_migrated_store_read_only(path)?;
    if !table_has_column(&conn, "rdv_registry_platform", "registry_name")? {
        return Err(StoreError::Backend(
            "registry names are unavailable; start Connected Devices once so it migrates and syncs the store, then re-run pairing".into(),
        ));
    }
    // One read transaction, so the listing and every device's tombstone
    // status come from the same snapshot even while the daemon writes.
    let snapshot = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|error| StoreError::Backend(format!("begin registry device read: {error}")))?;
    let mut statement = snapshot
        .prepare(
            "SELECT p.peer_pubkey_hex, p.registry_name, p.platform,
                COALESCE(r.provenance IN ('local_revoked', 'org_tombstoned', 'org_dissolved'), 0)
         FROM rdv_registry_platform p LEFT JOIN roster r USING (peer_pubkey_hex)
         WHERE p.registry_name IS NOT NULL ORDER BY p.registry_name, p.peer_pubkey_hex",
        )
        .map_err(|error| StoreError::Backend(format!("read registry devices: {error}")))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, bool>(3)?,
            ))
        })
        .map_err(|error| StoreError::Backend(format!("read registry devices: {error}")))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|error| StoreError::Backend(format!("read registry devices: {error}")))?;
    drop(statement);
    rows.into_iter()
        .map(|(hex, name, platform, revoked)| {
            let public_key = PublicKey::from_hex(&hex)
                .map_err(|error| StoreError::Backend(format!("invalid registry key: {error}")))?;
            let unavailable = revoked
                || rdv_is_tombstoned_conn(&snapshot, &hex).map_err(|error| {
                    StoreError::Backend(format!("read registry tombstone: {error}"))
                })?;
            Ok(RegistryPairingDevice {
                public_key,
                name,
                platform,
                unavailable,
            })
        })
        .collect()
}

/// Registry platforms eligible for computer pairing; phones pair through the QR flow.
pub const COMPUTER_PLATFORMS: [&str; 3] = ["macos", "windows", "linux"];

/// Where one registry computer stands on this computer's roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingCandidateState {
    /// It can be paired: no trust is held for it yet, or its pairing here ended
    /// when a computer was removed from the account and joined it again.
    Available,
    /// Its roster row is effectively verified.
    Paired,
    /// It is revoked, tombstoned, dissolved or suspended, so it can't be
    /// paired from here.
    Unavailable,
}

impl PairingCandidateState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Paired => "paired",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingCandidate {
    pub public_key: PublicKey,
    /// The registry name exactly as stored; callers make it display-safe.
    pub name: String,
    pub platform: String,
    pub state: PairingCandidateState,
    /// Whether a new pairing may replace the one saved here with this key,
    /// because that one is over or the computer is held back since the store
    /// was restored. Then a saved device doesn't rule out a new pairing.
    pub may_pair_again: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingCandidates {
    /// False until this computer holds a signed account device list; the
    /// device list is then always empty.
    pub registry_synced: bool,
    pub devices: Vec<PairingCandidate>,
}

/// The account registry's serving or already-paired computers, other than
/// `own`, each classified against the roster in one snapshot. Without a signed
/// account device list nothing is offered, because the registry rows can't yet
/// be tied to this account.
pub fn rdv_cli_pairing_candidates(
    path: &Path,
    own: PublicKey,
) -> Result<PairingCandidates, StoreError> {
    read_pairing_candidates(path, own, None)
}

/// The one candidate [`rdv_cli_pairing_candidates`] would list with
/// `fingerprint`, classified on its own: the registry's computer keys are
/// read to find it, but no other computer's roster, tombstone or capability
/// rows. `None` when it wouldn't be listed or no device list is held yet.
pub fn rdv_cli_pairing_candidate(
    path: &Path,
    own: PublicKey,
    fingerprint: &str,
) -> Result<Option<PairingCandidate>, StoreError> {
    Ok(read_pairing_candidates(path, own, Some(fingerprint))?
        .devices
        .into_iter()
        .next())
}

fn read_pairing_candidates(
    path: &Path,
    own: PublicKey,
    only: Option<&str>,
) -> Result<PairingCandidates, StoreError> {
    let mut conn = open_daemon_migrated_store_read_only(path)?;
    if !table_has_column(&conn, "rdv_registry_platform", "registry_name")? {
        return Err(StoreError::Backend(
            "registry names are unavailable; start Connected Devices once so it migrates and syncs the store".into(),
        ));
    }
    let snapshot = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|error| StoreError::Backend(format!("begin pairing candidates read: {error}")))?;
    let read = (|| -> rusqlite::Result<PairingCandidates> {
        if !pairing::bound(&snapshot)? {
            return Ok(PairingCandidates {
                registry_synced: false,
                devices: Vec::new(),
            });
        }
        let row = |row: &rusqlite::Row<'_>| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                super::rendezvous::registry_row_serves(row, 3)?,
            ))
        };
        let rows = match only {
            None => snapshot
                .prepare(
                    "SELECT peer_pubkey_hex, registry_name, platform, capabilities FROM rdv_registry_platform
                     WHERE registry_name IS NOT NULL AND platform IN (?1, ?2, ?3)
                     ORDER BY registry_name, peer_pubkey_hex",
                )?
                .query_map(rusqlite::params_from_iter(COMPUTER_PLATFORMS), row)?
                .collect::<rusqlite::Result<Vec<_>>>()?,
            Some(fingerprint) => {
                let keys = snapshot
                    .prepare(
                        "SELECT peer_pubkey_hex FROM rdv_registry_platform
                         WHERE registry_name IS NOT NULL AND platform IN (?1, ?2, ?3)",
                    )?
                    .query_map(rusqlite::params_from_iter(COMPUTER_PLATFORMS), |row| {
                        row.get::<_, String>(0)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let Some(hex) = keys.into_iter().find(|hex| {
                    PublicKey::from_hex(hex).is_ok_and(|key| key.fingerprint() == fingerprint)
                }) else {
                    return Ok(PairingCandidates {
                        registry_synced: true,
                        devices: Vec::new(),
                    });
                };
                snapshot
                    .prepare(
                        "SELECT peer_pubkey_hex, registry_name, platform, capabilities FROM rdv_registry_platform
                         WHERE peer_pubkey_hex = ?1",
                    )?
                    .query_map([hex], row)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            }
        };
        let mut devices = Vec::with_capacity(rows.len());
        for (hex, name, platform, serves) in rows {
            let public_key = PublicKey::from_hex(&hex).map_err(|error| {
                rusqlite::Error::ToSqlConversionFailure(Box::new(StoreError::Backend(format!(
                    "invalid registry key {hex}: {error}"
                ))))
            })?;
            if public_key == own {
                continue;
            }
            let entry = super::roster::roster_entry_conn(&snapshot, &hex)?;
            if !serves && !entry.as_ref().is_some_and(RosterEntry::effective_verified) {
                continue;
            }
            let may_pair_again =
                super::cpair::computer_may_be_paired_again(&snapshot, &hex, entry.as_ref())?;
            let state = if rdv_is_tombstoned_conn(&snapshot, &hex)?
                || entry
                    .as_ref()
                    .is_some_and(|entry| entry.device_class == Some(DeviceClass::App))
            {
                PairingCandidateState::Unavailable
            } else if may_pair_again && serves {
                // A window opens only for a computer that serves.
                PairingCandidateState::Available
            } else {
                match entry.map(|entry| entry.provenance) {
                    None | Some(Provenance::Local(LocalTrust::Pending)) => {
                        PairingCandidateState::Available
                    }
                    Some(Provenance::Local(LocalTrust::Verified))
                    | Some(Provenance::OrgGrant(OrgMembership::Member)) => {
                        PairingCandidateState::Paired
                    }
                    Some(Provenance::Local(LocalTrust::Revoked))
                    | Some(Provenance::OrgGrant(
                        OrgMembership::Suspended
                        | OrgMembership::Dissolved
                        | OrgMembership::Tombstoned,
                    )) => PairingCandidateState::Unavailable,
                }
            };
            devices.push(PairingCandidate {
                public_key,
                name,
                platform,
                state,
                may_pair_again,
            });
        }
        Ok(PairingCandidates {
            registry_synced: true,
            devices,
        })
    })();
    read.map_err(|error| StoreError::Backend(format!("read pairing candidates: {error}")))
}

/// Read a removal comparison card only from the currently selected account's
/// verified full-key projection, in one snapshot with its revocation state.
pub fn rdv_cli_registry_removal_card(
    path: &Path,
    peer: PublicKey,
    binding: &str,
) -> Result<Option<RegistryRemovalCard>, StoreError> {
    let mut conn = open_daemon_migrated_store_read_only(path)?;
    if !table_has_column(&conn, "rdv_registry_approval_keys", "binding")? {
        return Ok(None);
    }
    // A store that an older Connected Devices still serves can lack the column.
    let capabilities = if table_has_column(&conn, "rdv_registry_platform", "capabilities")? {
        "p.capabilities"
    } else {
        "NULL"
    };
    let snapshot = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|e| StoreError::Backend(format!("begin removal card read: {e}")))?;
    let read = (|| -> rusqlite::Result<Option<RegistryRemovalCard>> {
        if !pairing::approval_binding_matches(&snapshot, binding)?
            || rdv_is_tombstoned_conn(&snapshot, &peer.to_hex())?
        {
            return Ok(None);
        }
        let query = format!(
            "SELECT k.ed25519_pubkey_hex, p.registry_name, p.platform, {capabilities}
             FROM rdv_registry_approval_keys k JOIN qr_account_devices d USING(peer_pubkey_hex)
             JOIN rdv_registry_platform p USING(peer_pubkey_hex)
             LEFT JOIN roster r USING(peer_pubkey_hex)
             WHERE k.peer_pubkey_hex = ?1 AND k.binding = ?2 AND p.registry_name IS NOT NULL
             AND COALESCE(r.provenance IN ('local_revoked','org_tombstoned','org_dissolved'), 0) = 0"
        );
        let row = snapshot
            .query_row(&query, rusqlite::params![peer.to_hex(), binding], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    // It only chooses a hint, so an unreadable value doesn't stop a removal.
                    super::rendezvous::registry_row_serves(r, 3).unwrap_or(false),
                ))
            })
            .optional()?;
        let Some((ed25519_pubkey_hex, name, platform, serves)) = row else {
            return Ok(None);
        };
        if ed25519_pubkey_hex
            .parse::<fed_core::rdv::device_approval::Ed25519PublicKey>()
            .is_err()
        {
            return Ok(None);
        }
        Ok(Some(RegistryRemovalCard {
            public_key: peer,
            ed25519_pubkey_hex,
            name,
            platform,
            serves,
        }))
    })();
    read.map_err(|e| StoreError::Backend(format!("read removal card: {e}")))
}

impl RegistryRemovalCard {
    /// A phone has another platform, and Alfonso on a computer doesn't serve.
    pub fn is_computer(&self) -> bool {
        self.serves && COMPUTER_PLATFORMS.contains(&self.platform.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryAccountDevice {
    pub public_key: PublicKey,
    /// Name in the signed list as stored; callers make it display-safe to print.
    pub name: Option<String>,
    pub platform: String,
    pub this_computer: bool,
    pub serves: bool,
    /// The machine id in the running module's inventory: local identity for
    /// self, the pairing-bound roster identity for peers.
    pub machine_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryAccountDeviceList {
    /// False when this computer has no selected account credential (signed out).
    pub signed_in: bool,
    /// False until a verified signed list for the selected credential's account
    /// and signing key is held; `devices` is then empty.
    pub synced: bool,
    /// The account and signing-key binding of the verified list, if held.
    pub binding: Option<String>,
    pub account_id: Option<String>,
    pub devices: Vec<RegistryAccountDevice>,
}

/// The account's devices from the synced signed device list in the local store,
/// read without asking the cloud. Only rows bound to the selected credential's
/// account and signing key count: after a sign-out or account change, leftover
/// rows from an earlier list are not reported. Tombstoned and revoked devices
/// are omitted.
pub fn rdv_cli_registry_account_devices(
    path: &Path,
) -> Result<RegistryAccountDeviceList, StoreError> {
    read_registry_account_devices(path, false)
}

impl FedStore {
    /// The verified account inventory, including this computer even if an
    /// older list didn't name it.
    pub fn registry_account_devices(&self) -> Result<RegistryAccountDeviceList, StoreError> {
        read_registry_account_devices(&self.database_path, true)
    }
}

fn read_registry_account_devices(
    path: &Path,
    inventory: bool,
) -> Result<RegistryAccountDeviceList, StoreError> {
    let mut conn = open_daemon_migrated_store_read_only(path)?;
    let snapshot = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|e| StoreError::Backend(format!("begin account device list read: {e}")))?;
    let has_own_name_table = table_has_column(&snapshot, "rdv_own_registry_name", "name")?;
    // The CLI can read a store still served by an older Connected Devices.
    let capabilities = if table_has_column(&snapshot, "rdv_registry_platform", "capabilities")? {
        "p.capabilities"
    } else {
        "NULL"
    };
    let own_machine_id = if table_has_column(&snapshot, "fed_identity", "machine_id")? {
        "machine_id"
    } else {
        "NULL"
    };
    let read = (|| -> rusqlite::Result<RegistryAccountDeviceList> {
        let selected = pairing::selected_binding(&snapshot)?;
        let bound = snapshot
            .query_row(
                "SELECT binding FROM qr_account_snapshot WHERE id = 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let binding = bound.filter(|binding| selected.as_ref() == Some(binding));
        let Some(binding) = binding else {
            return Ok(RegistryAccountDeviceList {
                signed_in: selected.is_some(),
                synced: false,
                binding: None,
                account_id: None,
                devices: Vec::new(),
            });
        };
        // The selected binding was computed from this field in the same snapshot.
        let account_id = super::enrollment::read_field(&snapshot, "account_id")?
            .and_then(|value| value.as_str().map(str::to_owned));
        let (own_key, own_id) = snapshot
            .query_row(
                &format!("SELECT public_key_hex, {own_machine_id} FROM fed_identity WHERE id = 0"),
                [],
                |row| {
                    let hex: String = row.get(0)?;
                    Ok((
                        PublicKey::from_hex(&hex).ok(),
                        row.get::<_, Option<String>>(1)?,
                    ))
                },
            )
            .optional()?
            .unwrap_or_default();
        if inventory && own_key.is_none() {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        let own_name: Option<String> = match (has_own_name_table, &own_key) {
            (true, Some(own_key)) => snapshot
                .query_row(
                    "SELECT name FROM rdv_own_registry_name
                     WHERE id = 1 AND binding = ?1 AND own_pubkey_hex = ?2",
                    rusqlite::params![binding, own_key.to_hex()],
                    |row| row.get(0),
                )
                .optional()?,
            _ => None,
        };
        let mut statement = snapshot.prepare(&format!(
            "SELECT d.peer_pubkey_hex, d.name, p.registry_name, p.platform, {capabilities}
             FROM qr_account_devices d
             LEFT JOIN rdv_registry_platform p USING(peer_pubkey_hex)
             LEFT JOIN roster r USING(peer_pubkey_hex)
             WHERE COALESCE(r.provenance IN ('local_revoked','org_tombstoned','org_dissolved'), 0) = 0
             ORDER BY d.peer_pubkey_hex",
        ))?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?.is_some()
                        && super::rendezvous::registry_row_serves(row, 4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(statement);
        let mut devices = Vec::with_capacity(rows.len());
        for (hex, device_name, registry_name, platform, serves) in rows {
            if rdv_is_tombstoned_conn(&snapshot, &hex)? {
                continue;
            }
            let public_key = PublicKey::from_hex(&hex).map_err(|error| {
                rusqlite::Error::ToSqlConversionFailure(Box::new(StoreError::Backend(format!(
                    "invalid account device key {hex}: {error}"
                ))))
            })?;
            let this_computer = own_key == Some(public_key);
            let machine_id = if !inventory {
                None
            } else if this_computer {
                own_id.clone()
            } else {
                roster::pairing_roster_identity(&snapshot, public_key)
                    .optional()?
                    .and_then(|(_, bound_id)| bound_id)
            };
            // Own registry labels are kept apart from peer labels so own's row
            // never lands in the pairing picker; prefer that label for own.
            let name = if this_computer {
                own_name.clone().or(device_name).or(registry_name)
            } else {
                device_name.or(registry_name)
            };
            let platform = platform
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| {
                    if this_computer {
                        std::env::consts::OS.to_owned()
                    } else {
                        String::new()
                    }
                });
            devices.push(RegistryAccountDevice {
                public_key,
                name,
                platform,
                this_computer,
                serves: this_computer || serves,
                machine_id,
            });
        }
        if let Some(public_key) =
            own_key.filter(|_| inventory && !devices.iter().any(|device| device.this_computer))
        {
            devices.push(RegistryAccountDevice {
                public_key,
                name: own_name,
                platform: std::env::consts::OS.to_owned(),
                this_computer: true,
                serves: true,
                machine_id: own_id,
            });
        }
        Ok(RegistryAccountDeviceList {
            signed_in: true,
            synced: true,
            binding: Some(binding),
            account_id,
            devices,
        })
    })();
    read.map_err(|e| StoreError::Backend(format!("read account device list: {e}")))
}

/// Request all unacknowledged join events for a fingerprint from a separate
/// CLI process. Only ACK-OUTBOX rows are written; receipt handling remains in
/// the control session.
pub fn rdv_cli_request_join_acks(
    path: &Path,
    fingerprint: &str,
    requested_at_ms: u64,
) -> Result<usize, StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    // The control session marks notices acknowledged as receipts arrive. The
    // selection and the outbox writes share one immediate transaction, and
    // each write re-checks the notice is still unacknowledged, so an ack that
    // lands while this runs cannot have its notice re-requested.
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(format!("begin fed ack transaction: {error}")))?;
    let rows = {
        let mut statement = transaction
            .prepare(
                "SELECT join_event_id, device_pubkey
                 FROM rdv_join_notices WHERE acked_at_ms IS NULL ORDER BY join_event_id",
            )
            .map_err(|error| StoreError::Backend(format!("read pending join notices: {error}")))?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| StoreError::Backend(format!("read pending join notices: {error}")))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|error| StoreError::Backend(format!("read pending join notices: {error}")))?;
        rows
    };
    let mut requested = 0;
    for (join_event_id, device_pubkey) in rows {
        let Ok(pubkey) = PublicKey::from_hex(&device_pubkey) else {
            continue;
        };
        if pubkey.fingerprint() == fingerprint {
            requested += transaction
                .execute(
                    "INSERT OR IGNORE INTO rdv_ack_outbox (join_event_id, requested_at_ms)
                     SELECT join_event_id, ?2 FROM rdv_join_notices
                      WHERE join_event_id = ?1 AND acked_at_ms IS NULL",
                    rusqlite::params![
                        join_event_id,
                        decimal_sql_value(requested_at_ms, "join ack request time")?
                    ],
                )
                .map_err(|error| StoreError::Backend(format!("write fed ack outbox: {error}")))?;
        }
    }
    transaction
        .commit()
        .map_err(|error| StoreError::Backend(format!("commit fed ack transaction: {error}")))?;
    Ok(requested)
}

/// Open or replace one peer's pairing window from the separate CLI process.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn rdv_cli_upsert_pairing_window(
    path: &Path,
    peer: PublicKey,
    expires_at_ms: u64,
) -> Result<(), StoreError> {
    let expires_at_ms = i64::try_from(expires_at_ms)
        .map_err(|_| StoreError::Backend("pairing-window expiry exceeds SQLite INTEGER".into()))?;
    let conn = open_daemon_migrated_store(path)?;
    conn.execute(
        "INSERT INTO rdv_pairing_windows (peer_pubkey_hex, expires_at_ms)
         VALUES (?1, ?2)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET expires_at_ms = excluded.expires_at_ms",
        rusqlite::params![peer.to_hex(), expires_at_ms],
    )
    .map_err(|error| StoreError::Backend(format!("write fed pairing window: {error}")))?;
    Ok(())
}

/// List roster rows from a separate CLI process without taking the daemon's
/// single-writer lease. The daemon applies migrations before operators use this
/// command, so this deliberately reads the durable schema as it stands.
pub fn rdv_cli_roster_list(path: &Path) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
    let conn = open_read_only_store(path)?;
    roster_entries_conn(&conn)
        .map_err(|error| StoreError::Backend(format!("read roster list: {error}")))
}

/// Delete one peer's pairing window from the separate CLI process. The window
/// and its ceremony go together in one transaction: a window left without its
/// ceremony, or a ceremony without its window, is never visible.
#[cfg(test)]
pub fn rdv_cli_delete_pairing_window(path: &Path, peer: PublicKey) -> Result<(), StoreError> {
    let peer_pubkey_hex = peer.to_hex();
    let mut conn = open_daemon_migrated_store(path)?;
    refuse_pre_ceremony_schema(&conn)?;
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(format!("begin pairing-window delete: {error}")))?;
    transaction
        .execute(
            "DELETE FROM rdv_pairing_windows WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
        )
        .map_err(|error| StoreError::Backend(format!("delete fed pairing window: {error}")))?;
    transaction
        .execute(
            "DELETE FROM rdv_pairing_ceremonies WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
        )
        .map_err(|error| StoreError::Backend(format!("delete pairing ceremony: {error}")))?;
    transaction
        .commit()
        .map_err(|error| StoreError::Backend(format!("commit pairing-window delete: {error}")))
}
