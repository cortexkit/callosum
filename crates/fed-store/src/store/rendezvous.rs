use super::*;
use fed_core::rdv::FED_SERVE_CAPABILITY;

pub struct RegistrySnapshotApplied {
    pub reconciliations: Vec<RdvSupersessionReconciliation>,
    pub renamed: Vec<(PublicKey, String)>,
    /// Devices whose ban from another account ended here, with the entry that makes them wait
    /// for a new pairing.
    pub reset: Vec<(PublicKey, RosterEntry)>,
    /// Paired devices that this list stopped naming or names again.
    pub standing: Vec<(PublicKey, RosterEntry)>,
}

pub struct RegistryRowApplied {
    pub reconciliation: Option<RdvSupersessionReconciliation>,
    pub renamed: Option<String>,
    /// As in [`RegistrySnapshotApplied::reset`].
    pub reset: Option<RosterEntry>,
    /// The row of a paired device that the account lists again.
    pub standing: Option<RosterEntry>,
}

pub(super) fn registry_row_serves(
    row: &rusqlite::Row<'_>,
    column: usize,
) -> rusqlite::Result<bool> {
    let Some(capabilities) = row.get::<_, Option<String>>(column)? else {
        // Keep migrated computers eligible until registry sync fills in the column.
        return Ok(true);
    };
    let capabilities: Vec<String> = serde_json::from_str(&capabilities).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })?;
    Ok(capabilities.iter().any(|cap| cap == FED_SERVE_CAPABILITY))
}

fn write_remote_pair_coordinates(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    row: &fed_core::rdv::RegistryRow,
) -> rusqlite::Result<()> {
    let capabilities = serde_json::to_string(&row.capabilities)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    // Legacy signed rows can omit coordinates. They are not sufficient to
    // pin an enrollment through a remote pairing grant.
    let supersession = row
        .supersession_generation
        .as_ref()
        .map(DecimalString::as_str);
    tx.execute(
        "UPDATE rdv_registry_platform SET enrollment_id = ?2, supersession_generation = ?3,
            capabilities = ?4 WHERE peer_pubkey_hex = ?1",
        rusqlite::params![
            peer.to_hex(),
            (!row.enrollment_id.is_empty()).then_some(row.enrollment_id.as_str()),
            supersession,
            capabilities
        ],
    )?;
    Ok(())
}

pub struct DeviceMetadata {
    pub key: PublicKey,
    pub platform: Option<String>,
    pub pairing: Option<&'static str>,
    pub confirm_classes: Vec<&'static str>,
    pub one_app: bool,
    pub confirmed_devices: Vec<String>,
    pub vault_held: bool,
    pub pairing_release_build: bool,
    /// Only for a phone that sent an Android proof in its current pairing.
    pub android_proof: Option<crate::android_proof::ProofState>,
    /// What the device said about itself last. Never decide anything by it.
    pub app_version: Option<SeenAppVersion>,
    /// Unix milliseconds of this device's current enrollment in the account,
    /// read from its enrollment ULID; `None` when unknown or not in the list.
    pub account_joined_ms: Option<u64>,
    /// Another computer that the account lists, whose pairing ended because the computer with
    /// this store was removed from the account and joined it again. The row still says verified,
    /// because only the other computer saw the removal, but that one refuses until the two are
    /// paired again.
    pub needs_pairing_again: bool,
    /// The current local computer pairing, if still verified.
    pub computer_pairing_generation: Option<u64>,
}

pub struct DevicesMetadataBatch {
    pub devices: Vec<DeviceMetadata>,
    /// When this computer joined the account, from its own row in the list or,
    /// without that row, from its stored device credential's join record.
    pub own_account_joined_ms: Option<u64>,
}

/// Fallback for `self` when the account's signed device list has no row for this
/// computer. Only an active computer-join result belonging to the account of
/// the stored credential names the current enrollment; an ended or foreign
/// record says nothing about this credential. Never guesses an id.
fn own_credential_joined_ms(conn: &rusqlite::Connection) -> rusqlite::Result<Option<u64>> {
    let Some(account) = enrollment::read_field(conn, "account_id")?
        .and_then(|value| value.as_str().map(str::to_owned))
    else {
        return Ok(None);
    };
    let Some(result) = enrollment::read_field(conn, crate::pair_join::RESULT_FIELD)? else {
        return Ok(None);
    };
    if result.get("state").and_then(|state| state.as_str()) != Some("active")
        || result.get("account").and_then(|owner| owner.as_str()) != Some(account.as_str())
    {
        return Ok(None);
    }
    Ok(result
        .get("enrollment_id")
        .and_then(|id| id.as_str())
        .and_then(fed_core::time::ulid_time_ms))
}

fn approved_here_mark(peer_hex: &str, enrollment_id: &str) -> String {
    format!("approved-here:{peer_hex}:{enrollment_id}")
}

/// Whether a person at this computer approved this enrollment of the device.
fn approved_here(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    enrollment_id: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM rdv_device_notice_seen
             WHERE family = 'approval' AND operation_id = ?1 AND notice_id = ?2)",
        rusqlite::params![enrollment_id, approved_here_mark(peer_hex, enrollment_id)],
        |row| row.get(0),
    )
}

/// Whether the device is paired with this computer now, in whatever way.
pub(super) fn is_paired_now(conn: &rusqlite::Connection, peer_hex: &str) -> rusqlite::Result<bool> {
    let verified = super::roster::roster_entry_conn(conn, peer_hex)?
        .is_some_and(|entry| entry.effective_verified());
    Ok(verified && !rdv_is_tombstoned_conn(conn, peer_hex)?)
}

/// Whether the device is paired with this computer now, and a person here
/// confirmed this very device. Membership of an organization or a removed
/// device's old pairing doesn't count, and neither does a pairing that another
/// computer made, because it may add devices here.
fn confirmed_here(conn: &rusqlite::Connection, peer_hex: &str) -> rusqlite::Result<bool> {
    let paired = super::roster::roster_entry_conn(conn, peer_hex)?.is_some_and(|entry| {
        entry.provenance == Provenance::Local(LocalTrust::Verified) && entry.effective_verified()
    }) && !rdv_is_tombstoned_conn(conn, peer_hex)?;
    if !paired {
        return Ok(false);
    }
    let brought_along: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM remote_pair_grants g JOIN roster r USING (peer_pubkey_hex)
                 WHERE g.peer_pubkey_hex = ?1 AND g.pairing_generation = r.ceremony_counter)
             OR EXISTS(SELECT 1 FROM introduced_computers i JOIN roster r USING (peer_pubkey_hex)
                 WHERE i.peer_pubkey_hex = ?1 AND i.pairing_generation = r.ceremony_counter
                   AND NOT EXISTS(SELECT 1 FROM introductions_received a
                       WHERE a.introducer_key = i.introducer_key
                         AND a.introduction_id = i.introduction_id AND a.person_said_yes = 1))",
        [peer_hex],
        |row| row.get(0),
    )?;
    Ok(!brought_along)
}

/// If the person knows the device, acknowledge every join notice that waits for
/// it, exactly as `ck callosum devices ack` does. Returns how many were queued.
///
/// This runs inside the transactions that pair a device or store a notice, so a
/// failure is only logged: the notice then stays until the person acknowledges it.
pub(super) fn acknowledge_known_device_tx(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    known: rusqlite::Result<bool>,
) -> usize {
    let queued = known.and_then(|known| {
        if !known {
            return Ok(0);
        }
        tx.execute(
            "INSERT OR IGNORE INTO rdv_ack_outbox (join_event_id, requested_at_ms)
             SELECT join_event_id, ?2 FROM rdv_join_notices
              WHERE device_pubkey = ?1 AND acked_at_ms IS NULL",
            rusqlite::params![peer_hex, sql_integer(now_unix_ms())?],
        )
    });
    queued.unwrap_or_else(|error| {
        tracing::warn!(target: "store", %error,
            "could not acknowledge that a known device joined the account; `ck callosum devices` keeps showing it");
        0
    })
}

/// Pairing a device didn't always acknowledge its join notices. Do it once for
/// the devices that are paired already, when the store is first opened with
/// this version.
pub(super) fn acknowledge_joins_of_paired_devices(store: &SqliteStore) -> Result<(), StoreError> {
    store.with_conn(|conn| {
        let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        if tx.execute(
            "INSERT OR IGNORE INTO fed_migration_markers (name, applied_ms) VALUES (?1, ?2)",
            rusqlite::params![
                PAIRED_JOINS_ACKNOWLEDGED_MARKER,
                sql_integer(now_unix_ms())?
            ],
        )? == 0
        {
            return Ok(());
        }
        let devices = tx
            .prepare(
                "SELECT DISTINCT device_pubkey FROM rdv_join_notices WHERE acked_at_ms IS NULL",
            )?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for peer_hex in devices {
            acknowledge_known_device_tx(&tx, &peer_hex, confirmed_here(&tx, &peer_hex));
        }
        tx.commit()
    })
}

impl FedStore {
    /// Seen-marks affect presentation only. Local time can cause a duplicate log,
    /// but cannot grant access or decide an approval's state.
    pub fn rdv_prune_device_notice_marks(&self, now_ms: u64) -> Result<(), StoreError> {
        let cutoff = now_ms
            .saturating_sub(7 * 24 * 60 * 60 * 1000)
            .min(i64::MAX as u64) as i64;
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM rdv_device_notice_seen WHERE received_at_ms < ?1",
                [cutoff],
            )?;
            Ok(())
        })
    }

    /// Commit log-once state before the control client sends a receipt. The
    /// latest retained operation version suppresses stale cards, even when an
    /// active outcome is later cancelled. No ack outbox is created: reconnect
    /// replay from the server is the retry for a lost notice receipt.
    pub fn rdv_record_device_notice(
        &self,
        binding: &str,
        notice: fed_core::rdv::NoticeContext<'_>,
        received_at_ms: u64,
    ) -> Result<bool, StoreError> {
        self.rdv_record_device_notice_with(binding, notice, received_at_ms, || {})
    }

    pub fn rdv_record_device_notice_with(
        &self,
        binding: &str,
        notice: fed_core::rdv::NoticeContext<'_>,
        received_at_ms: u64,
        present: impl FnOnce(),
    ) -> Result<bool, StoreError> {
        let received = i64::try_from(received_at_ms).map_err(|_| {
            StoreError::Backend("notice receipt time exceeds SQLite INTEGER".into())
        })?;
        let cutoff = received.saturating_sub(7 * 24 * 60 * 60 * 1000);
        let changed = with_write_transaction(self, |tx| {
            tx.execute(
                "DELETE FROM rdv_device_notice_seen WHERE received_at_ms < ?1",
                [cutoff],
            )?;
            let latest: Option<String> = tx
                .query_row(
                    "SELECT state_version FROM rdv_device_notice_seen
                 WHERE binding = ?1 AND family = ?2 AND operation_id = ?3
                 ORDER BY length(state_version) DESC, state_version DESC LIMIT 1",
                    rusqlite::params![binding, notice.family.as_str(), notice.operation_id],
                    |row| row.get(0),
                )
                .optional()?;
            if latest.as_deref().is_some_and(|version| {
                (version.len(), version) >= (notice.state_version.len(), notice.state_version)
            }) {
                return Ok(false);
            }
            if notice.resolved {
                tx.execute(
                    "DELETE FROM rdv_device_notice_seen
                     WHERE binding = ?1 AND notice_id = ?2 AND resolved = 0",
                    rusqlite::params![binding, notice.notice_id],
                )?;
            }
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO rdv_device_notice_seen
                 (binding,notice_id,state_version,family,operation_id,resolved,received_at_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,?7)",
                rusqlite::params![
                    binding,
                    notice.notice_id,
                    notice.state_version,
                    notice.family.as_str(),
                    notice.operation_id,
                    notice.resolved,
                    received
                ],
            )?;
            if inserted != 0 {
                // Logging precedes commit so a crash can duplicate a warning,
                // but never persist a seen-mark for a warning not emitted.
                // The control client acknowledges only after this commits.
                present();
            }
            Ok(inserted != 0)
        })?;
        if changed {
            self.management_signals.approvals_changed();
        }
        Ok(changed)
    }

    /// Persist the rendezvous registry's cloud-reported peer device platform hint,
    /// never an admission or trust input.
    pub fn rdv_upsert_registry_platform(
        &self,
        peer: PublicKey,
        platform: &str,
    ) -> Result<(), StoreError> {
        with_registry_write_transaction(self, Some(peer), |tx| {
            upsert_registry_platform_tx(tx, peer, platform)
        })
    }

    /// Read the rendezvous registry's cloud-reported peer device platform hint;
    /// absence means unknown. A row kept only for the peer's registry name
    /// stores `''`, which reads as absent too.
    pub fn rdv_registry_platform(&self, peer: PublicKey) -> Result<Option<String>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT platform FROM rdv_registry_platform
                 WHERE peer_pubkey_hex = ?1 AND platform <> ''",
                rusqlite::params![peer.to_hex()],
                |row| row.get::<_, String>(0),
            )
            .optional()
        })
    }

    /// Advisory registry labels and local ceremony evidence for one inventory
    /// snapshot. Batch the reads so large rosters need only one store checkout.
    /// `own` names this computer's key, whose join time follows `self` rules.
    pub fn devices_metadata_many(
        &self,
        peers: &[PublicKey],
        own: PublicKey,
    ) -> Result<DevicesMetadataBatch, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            // The account's device list membership lives in `qr_account_devices`,
            // which a snapshot replaces and a withdrawal updates, bound to the
            // selected credential's account. Read it once for all peers rather
            // than once per device: `rdv_registry_platform.enrollment_id` is also
            // kept for roster rows the list no longer names.
            let mut listed: std::collections::HashMap<
                String,
                (Option<String>, Option<String>),
            > = std::collections::HashMap::new();
            if pairing::bound(&snapshot)? {
                let mut statement = snapshot.prepare(
                    "SELECT d.peer_pubkey_hex, p.enrollment_id, s.reenrollment_enrollment_id
                     FROM qr_account_devices d
                     LEFT JOIN rdv_registry_platform p USING (peer_pubkey_hex)
                     LEFT JOIN rdv_supersession s USING (peer_pubkey_hex)",
                )?;
                let rows = statement.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                })?;
                for row in rows {
                    let (key, platform_enrollment, supersession_enrollment) = row?;
                    listed.insert(key, (platform_enrollment, supersession_enrollment));
                }
            }
            let own_hex = own.to_hex();
            let own_account_joined_ms = match listed.get(&own_hex) {
                // Peers carry their list `enrollment_id` in `rdv_registry_platform`.
                // Snapshot sync does not write own's enrollment id to that
                // table, so own's list `enrollment_id` comes from its
                // supersession lineage row.
                Some((platform_enrollment, supersession_enrollment)) => platform_enrollment
                    .as_deref()
                    .filter(|id| !id.is_empty())
                    .or(supersession_enrollment.as_deref())
                    .and_then(fed_core::time::ulid_time_ms),
                None => own_credential_joined_ms(&snapshot)?,
            };
            let ended_by_return = super::cpair::computers_ended_by_own_rejoin(&snapshot)?;
            let mut platform = snapshot.prepare_cached(
                "SELECT platform FROM rdv_registry_platform
                 WHERE peer_pubkey_hex = ?1 AND platform <> ''",
            )?;
            let mut pairing = snapshot.prepare_cached(
                "SELECT e.peer_granted FROM cpair_peer_evidence e
                 JOIN roster r USING (peer_pubkey_hex)
                 WHERE e.peer_pubkey_hex = ?1 AND e.roster_version = r.roster_version
                   AND r.device_class = 'computer'",
            )?;
            let mut permission = snapshot.prepare_cached(
                "SELECT p.phone, p.app, p.computer, p.one_app FROM remote_pair_permissions p JOIN roster r USING (peer_pubkey_hex)
                 WHERE p.peer_pubkey_hex = ?1 AND p.pairing_generation = r.ceremony_counter",
            )?;
            let mut confirmed = snapshot.prepare_cached(
                "SELECT g.peer_pubkey_hex FROM remote_pair_grants g JOIN roster r USING (peer_pubkey_hex)
                 WHERE g.confirmer = ?1 AND g.pairing_generation = r.ceremony_counter ORDER BY g.peer_pubkey_hex",
            )?;
            let mut held = snapshot.prepare_cached(
                "SELECT g.vault_held FROM remote_pair_grants g JOIN roster r USING (peer_pubkey_hex)
                 WHERE g.peer_pubkey_hex = ?1 AND g.pairing_generation = r.ceremony_counter",
            )?;
            let mut attested = snapshot.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM roster WHERE peer_pubkey_hex = ?1
                 AND device_class = 'phone' AND build_class = 'production')",
            )?;
            let devices = peers
                .iter()
                .map(|peer| {
                    let hex = peer.to_hex();
                    let account_joined_ms = if *peer == own {
                        own_account_joined_ms
                    } else {
                        listed
                            .get(&hex)
                            .and_then(|(platform_enrollment, _)| platform_enrollment.as_deref())
                            .and_then(fed_core::time::ulid_time_ms)
                    };
                    let platform = platform.query_row([&hex], |row| row.get(0)).optional()?;
                    let pairing = pairing
                        .query_row([&hex], |row| row.get::<_, bool>(0))
                        .optional()?
                        .map(|confirmed| {
                            if confirmed {
                                "confirmed_both"
                            } else {
                                "granted_here"
                            }
                        });
                    let (phone, app, computer, one_app) = permission.query_row([&hex], |row| Ok((row.get::<_, bool>(0)?, row.get::<_, bool>(1)?, row.get::<_, bool>(2)?, row.get::<_, bool>(3)?)))
                        .optional()?.unwrap_or_default();
                    let needs_pairing_again = listed.contains_key(&hex) && ended_by_return.contains(&hex);
                    let computer_pairing_generation = super::remote_pair::verified_generation(
                        &snapshot, *peer, "computer",
                    )?;
                    Ok(DeviceMetadata {
                        key: *peer,
                        platform,
                        pairing,
                        confirm_classes: [phone.then_some("phone"), app.then_some("app"), computer.then_some("computer")].into_iter().flatten().collect(),
                        one_app: one_app && computer_pairing_generation.is_some() && !needs_pairing_again,
                        confirmed_devices: {
                            let keys = confirmed.query_map([&hex], |row| row.get::<_, String>(0))?
                                .collect::<rusqlite::Result<Vec<_>>>()?;
                            keys.into_iter().filter_map(|hex| PublicKey::from_hex(&hex).ok().map(|key| key.fingerprint())).collect()
                        },
                        vault_held: held.query_row([&hex], |row| row.get(0)).optional()?.unwrap_or(false),
                        pairing_release_build: attested.query_row([&hex], |row| row.get(0))?,
                        android_proof: super::android_proof::stored_proof_conn(&snapshot, &hex)?
                            .map(|proof| proof.state),
                        app_version: super::app_version::seen_conn(&snapshot, &hex)?,
                        account_joined_ms,
                        needs_pairing_again,
                        computer_pairing_generation,
                    })
                })
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(DevicesMetadataBatch {
                devices,
                own_account_joined_ms,
            })
        })
    }

    /// This computer's name in the account's signed device list, exactly as
    /// stored (callers make it display-safe). `None` when this computer holds
    /// no signed list for its selected credential, or the list does not name
    /// `own`. Both reads share one snapshot.
    pub fn rdv_own_registry_name(&self, own: PublicKey) -> Result<Option<String>, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            own_registry_name_conn(&snapshot, own)
        })
    }

    /// This computer's account display name: the signed registry name above,
    /// passed through display filtering. `callosum.devices_read` serves it as
    /// `self.account_name`, and `callosum.identity_read` serves the same value
    /// as `account_name`; both read through this one method so the two
    /// replies cannot disagree on the source or the filtering.
    pub fn rdv_own_account_display_name(
        &self,
        own: PublicKey,
    ) -> Result<Option<String>, StoreError> {
        Ok(self
            .rdv_own_registry_name(own)?
            .map(|name| fed_core::pairing::display_safe(&name)))
    }

    /// Store only this computer's signed label: a named registry platform row
    /// would also offer this computer in the registry pairing picker.
    pub fn rdv_apply_own_registry_name_bound(
        &self,
        own: PublicKey,
        name: &str,
        binding: Option<&str>,
    ) -> Result<(), StoreError> {
        with_registry_write_transaction(self, Some(own), |tx| {
            replace_own_registry_name_tx(tx, Some((own, name)), binding)
        })
    }

    /// Withdraw a peer that a registry delta reports as removed.
    ///
    /// This follows the same rule as a snapshot that no longer lists the peer
    /// (`purge_candidates_absent_from` plus the name reset): candidates and
    /// account membership go, and so does the registry name, so the device
    /// stops being offered for pairing. The platform hint of any peer that
    /// still has a roster row is kept, whatever its trust state, because the
    /// snapshot purge keeps it too; an unrostered peer's hint row is deleted.
    pub fn rdv_withdraw_registry_peer(&self, peer: PublicKey) -> Result<(), StoreError> {
        self.rdv_withdraw_registry_peer_bound(peer, None).map(drop)
    }

    /// [`Self::rdv_withdraw_registry_peer`] for a change that was verified for the account of
    /// `binding`. Returns the device's roster row if the change took its trust.
    pub fn rdv_withdraw_registry_peer_bound(
        &self,
        peer: PublicKey,
        binding: Option<&str>,
    ) -> Result<Option<RosterEntry>, StoreError> {
        let mut renamed = false;
        let gone = with_registry_write_transaction(self, Some(peer), |tx| {
            peer_account::refuse_former_list(tx, binding)?;
            let peer_hex = peer.to_hex();
            tx.execute(
                "DELETE FROM rdv_own_registry_name WHERE own_pubkey_hex = ?1",
                [&peer_hex],
            )?;
            for table in [
                "rdv_candidates",
                "qr_account_devices",
                "rdv_registry_approval_keys",
            ] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE peer_pubkey_hex = ?1"),
                    [&peer_hex],
                )?;
            }
            tx.execute(
                "DELETE FROM rdv_registry_platform WHERE peer_pubkey_hex = ?1
                 AND peer_pubkey_hex NOT IN (SELECT peer_pubkey_hex FROM roster)",
                [&peer_hex],
            )?;
            tx.execute(
                "UPDATE rdv_registry_platform SET registry_name = NULL WHERE peer_pubkey_hex = ?1",
                [&peer_hex],
            )?;
            let gone = gone_device::judge_change_tx(tx, &peer_hex, binding, false)?;
            renamed = gone.is_some()
                && self.renew_instance_tx(tx, instance::Renewal::RemovedByAccount)?;
            Ok(gone)
        })?;
        if renamed {
            self.name_only_this_instance();
        }
        Ok(gone)
    }

    /// Replace the latest rendezvous-discovered candidate set for a peer.
    ///
    /// A candidate key intentionally excludes generation: a fresh generation
    /// replaces the old address row rather than growing one row per refresh.
    pub fn rdv_upsert_candidates(
        &self,
        peer_pubkey: PublicKey,
        candidates: &[Candidate],
    ) -> Result<(), StoreError> {
        let row = prepare_candidate_row(peer_pubkey, candidates)?;
        with_write_transaction(self, |tx| replace_candidate_row(tx, &row))?;
        Ok(())
    }

    /// Atomically replace candidate overlays from one authoritative registry snapshot.
    ///
    /// `authoritative_present` includes every valid registry row, while `rows`
    /// contains only peers whose candidate overlays should be persisted. Keeping
    /// these lists separate lets the local device remain present without storing
    /// its own candidates.
    pub fn rdv_apply_registry_snapshot(
        &self,
        rows: &[(PublicKey, &[Candidate])],
        authoritative_present: &[PublicKey],
    ) -> Result<(), StoreError> {
        let rows = rows
            .iter()
            .map(|(peer, candidates)| prepare_candidate_row(*peer, candidates))
            .collect::<Result<Vec<_>, _>>()?;
        with_write_transaction(self, |tx| {
            purge_candidates_absent_from(tx, authoritative_present)?;
            for row in &rows {
                replace_candidate_row(tx, row)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// [`Self::rdv_apply_authoritative_registry_snapshot_bound`] with no
    /// platform hints, names or account binding; only tests need this shape.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn rdv_apply_authoritative_registry_snapshot(
        &self,
        rows: &[RdvAuthoritativeRegistryRow<'_>],
        authoritative_server_seq: u64,
    ) -> Result<Vec<RdvSupersessionReconciliation>, StoreError> {
        self.rdv_apply_authoritative_registry_snapshot_bound(
            rows,
            authoritative_server_seq,
            &[],
            &[],
            None,
            &[],
        )
    }

    /// [`Self::rdv_apply_authoritative_registry_snapshot_bound`] with no
    /// account binding; only tests need this shape.
    #[cfg(test)]
    pub fn rdv_apply_authoritative_registry_snapshot_with_names(
        &self,
        rows: &[RdvAuthoritativeRegistryRow<'_>],
        authoritative_server_seq: u64,
        platforms: &[(PublicKey, &str)],
        names: &[(PublicKey, &str)],
    ) -> Result<Vec<RdvSupersessionReconciliation>, StoreError> {
        self.rdv_apply_authoritative_registry_snapshot_bound(
            rows,
            authoritative_server_seq,
            platforms,
            names,
            None,
            &[],
        )
    }

    /// Apply a verified snapshot and classify each generated row against its
    /// tombstone history in the same durable transaction.
    ///
    /// The cloud-reported platform hints and display names commit with the
    /// membership update, so an absent device cannot remain selectable from
    /// an older label; neither is ever used for trust. `binding` names the
    /// account the snapshot was verified for, which QR pairing membership
    /// follows.
    pub fn rdv_apply_authoritative_registry_snapshot_bound(
        &self,
        rows: &[RdvAuthoritativeRegistryRow<'_>],
        authoritative_server_seq: u64,
        platforms: &[(PublicKey, &str)],
        names: &[(PublicKey, &str)],
        binding: Option<&str>,
        ed25519_keys: &[(PublicKey, &str)],
    ) -> Result<Vec<RdvSupersessionReconciliation>, StoreError> {
        self.rdv_apply_authoritative_registry_snapshot_retaining(
            rows,
            authoritative_server_seq,
            platforms,
            names,
            binding,
            ed25519_keys,
            None,
            None,
            None,
            &Default::default(),
        )
        .map(|applied| applied.reconciliations)
    }

    /// [`Self::rdv_apply_authoritative_registry_snapshot_retaining`] for a
    /// list without unreadable rows; only tests need this shape.
    #[cfg(any(test, feature = "fault-hooks"))]
    #[allow(clippy::too_many_arguments)]
    pub fn rdv_apply_authoritative_registry_snapshot_with_own_name_bound(
        &self,
        rows: &[RdvAuthoritativeRegistryRow<'_>],
        authoritative_server_seq: u64,
        platforms: &[(PublicKey, &str)],
        names: &[(PublicKey, &str)],
        binding: Option<&str>,
        ed25519_keys: &[(PublicKey, &str)],
        own: Option<PublicKey>,
        verified_rows: Option<&std::collections::HashMap<PublicKey, fed_core::rdv::RegistryRow>>,
    ) -> Result<RegistrySnapshotApplied, StoreError> {
        self.rdv_apply_authoritative_registry_snapshot_retaining(
            rows,
            authoritative_server_seq,
            platforms,
            names,
            binding,
            ed25519_keys,
            own,
            None,
            verified_rows,
            &Default::default(),
        )
    }

    /// Commit the local label and exact enrollment id with the signed snapshot
    /// without adding this computer to the peer metadata. `retained` names the
    /// devices that the list has, but whose rows couldn't be read.
    #[allow(clippy::too_many_arguments)]
    pub fn rdv_apply_authoritative_registry_snapshot_retaining(
        &self,
        rows: &[RdvAuthoritativeRegistryRow<'_>],
        authoritative_server_seq: u64,
        platforms: &[(PublicKey, &str)],
        names: &[(PublicKey, &str)],
        binding: Option<&str>,
        ed25519_keys: &[(PublicKey, &str)],
        own: Option<PublicKey>,
        own_enrollment_id: Option<&str>,
        verified_rows: Option<&std::collections::HashMap<PublicKey, fed_core::rdv::RegistryRow>>,
        retained: &std::collections::HashSet<PublicKey>,
    ) -> Result<RegistrySnapshotApplied, StoreError> {
        #[cfg(feature = "fault-hooks")]
        if self
            .fault_hooks
            .fail(FaultPoint::RdvApplyAuthoritativeSnapshot)
        {
            return Err(StoreError::Backend(
                "fault hook rejected authoritative registry snapshot".into(),
            ));
        }
        let prepared = rows
            .iter()
            .map(
                |(pubkey, candidates, generation, enrollment_id, reenrolled_after_tombstone)| {
                    let candidate_row = prepare_candidate_row(*pubkey, candidates)?;
                    validate_authoritative_reenrollment_shape(
                        *generation,
                        *enrollment_id,
                        *reenrolled_after_tombstone,
                    )?;
                    Ok((
                        *pubkey,
                        candidate_row,
                        *generation,
                        *enrollment_id,
                        *reenrolled_after_tombstone,
                    ))
                },
            )
            .collect::<Result<Vec<_>, _>>()?;
        let present = rows.iter().map(|(pubkey, ..)| *pubkey).collect::<Vec<_>>();
        let mut renamed_store = false;
        let mut approvals_woke = false;
        let applied = with_registry_write_transaction(self, None, |tx| {
            peer_account::refuse_former_list(tx, binding)?;
            let mut reset = Vec::new();
            for (pubkey, _, generation, enrollment_id, reenrolled_after_tombstone) in &prepared {
                // Without a generation the row can't say which enrollment it is about.
                let (Some(_), Some(enrollment_id)) = (generation, enrollment_id) else {
                    continue;
                };
                if Some(*pubkey) == own {
                    peer_account::claim_own_tx(tx, &pubkey.to_hex(), binding)?;
                    continue;
                }
                let lineage = peer_account::Lineage {
                    enrollment_id,
                    rejoined: *reenrolled_after_tombstone,
                };
                if let Some(entry) =
                    peer_account::claim_tx(tx, &pubkey.to_hex(), binding, Some(lineage))?
                {
                    reset.push((*pubkey, entry));
                }
            }
            pairing::snapshot(tx, rows, names, binding, own.zip(own_enrollment_id))?;
            if pairing::binding_matches(tx, binding)? {
                shared_permissions::note_device_list(tx, retained.is_empty())?;
                approvals_woke = super::computer_approvals::any_waiting_conn(tx)?;
            }
            let own_name = own
                .filter(|own| present.contains(own))
                .and_then(|own| names.iter().find(|(key, _)| *key == own).copied());
            replace_own_registry_name_tx(tx, own_name, binding)?;
            tx.execute("DELETE FROM rdv_registry_approval_keys", [])?;
            purge_candidates_absent_from(tx, &present)?;
            tx.execute(
                "UPDATE rdv_registry_platform SET registry_name = NULL,
                enrollment_id = NULL, supersession_generation = NULL, capabilities = NULL",
                [],
            )?;
            for (peer, platform) in platforms {
                upsert_registry_platform_tx(tx, *peer, platform)?;
            }
            for (peer, name) in names {
                if Some(*peer) != own {
                    tx.execute("UPDATE rdv_registry_platform SET registry_name = ?2 WHERE peer_pubkey_hex = ?1", rusqlite::params![peer.to_hex(), name])?;
                }
            }
            if let Some(verified_rows) = verified_rows {
                for (peer, row) in verified_rows {
                    write_remote_pair_coordinates(tx, *peer, row)?;
                }
            }
            let mut reconciliations = Vec::new();
            let mut renamed = Vec::new();
            for (pubkey, candidate_row, generation, enrollment_id, reenrolled_after_tombstone) in
                &prepared
            {
                replace_candidate_row(tx, candidate_row)?;
                if let Some(generation) = generation {
                    let Some(enrollment_id) = enrollment_id else {
                        return Err(domain_error(
                            StoreDomain::Rendezvous,
                            "authoritative supersession row has no enrollment_id",
                        ));
                    };
                    let disposition = reconcile_authoritative_supersession_tx(
                        tx,
                        &candidate_row.peer_hex,
                        *generation,
                        enrollment_id,
                        authoritative_server_seq,
                        *reenrolled_after_tombstone,
                    )?;
                    reconciliations.push(RdvSupersessionReconciliation {
                        pubkey: *pubkey,
                        disposition,
                    });
                }
                if !rdv_is_tombstoned_conn(tx, &pubkey.to_hex())? {
                    let ed25519 = ed25519_keys
                        .iter()
                        .find(|(key, _)| key == pubkey)
                        .map(|(_, ed)| *ed);
                    pairing::approval_key(tx, *pubkey, ed25519, binding)?;
                    if let Some(row) = verified_rows.and_then(|rows| rows.get(pubkey)) {
                        if let Some(name) =
                            paired_devices::follow_computer_name(tx, *pubkey, &row.name)?
                        {
                            renamed.push((*pubkey, name));
                        }
                    }
                }
            }
            let named = present
                .iter()
                .chain(retained)
                .chain(&own)
                .copied()
                .collect();
            let standing = gone_device::judge_list_tx(tx, binding, &named)?;
            // Only devices that this list is the first to leave out. One new id does for all.
            renamed_store = standing.iter().any(|(_, entry)| entry.gone_from_account)
                && self.renew_instance_tx(tx, instance::Renewal::RemovedByAccount)?;
            Ok(RegistrySnapshotApplied {
                reconciliations,
                renamed,
                reset,
                standing,
            })
        })?;
        if renamed_store {
            self.name_only_this_instance();
        }
        if approvals_woke {
            self.management_signals.introductions_changed();
        }
        Ok(applied)
    }

    /// [`Self::rdv_apply_authoritative_registry_row_bound`] with no platform
    /// hint, name or account binding. Production calls the bound form; this
    /// shape stays public only because integration tests call it.
    #[doc(hidden)]
    pub fn rdv_apply_authoritative_registry_row(
        &self,
        peer: PublicKey,
        candidates: &[Candidate],
        supersession_generation: Option<u64>,
        enrollment_id: Option<&str>,
        authoritative_server_seq: u64,
        reenrolled_after_tombstone: bool,
    ) -> Result<Option<RdvSupersessionReconciliation>, StoreError> {
        self.rdv_apply_authoritative_registry_row_bound(
            (
                peer,
                candidates,
                supersession_generation,
                enrollment_id,
                reenrolled_after_tombstone,
            ),
            authoritative_server_seq,
            None,
            None,
            None,
            None,
            None,
        )
    }

    /// [`Self::rdv_apply_authoritative_registry_row_bound`] with no account
    /// binding. Production calls the bound form; this shape stays public only
    /// because integration tests call it.
    #[doc(hidden)]
    pub fn rdv_apply_authoritative_registry_row_with_name(
        &self,
        row: RdvAuthoritativeRegistryRow<'_>,
        authoritative_server_seq: u64,
        platform: Option<&str>,
        name: Option<&str>,
    ) -> Result<Option<RdvSupersessionReconciliation>, StoreError> {
        self.rdv_apply_authoritative_registry_row_bound(
            row,
            authoritative_server_seq,
            platform,
            name,
            None,
            None,
            None,
        )
    }

    /// Apply one verified delta row without changing peers absent from the
    /// delta, and classify its supersession in the same durable transaction.
    ///
    /// The optional platform hint and name commit with the row and remain
    /// display hints: pairing still requires an out-of-band code comparison.
    #[allow(clippy::too_many_arguments)]
    pub fn rdv_apply_authoritative_registry_row_bound(
        &self,
        row: RdvAuthoritativeRegistryRow<'_>,
        authoritative_server_seq: u64,
        platform: Option<&str>,
        name: Option<&str>,
        binding: Option<&str>,
        ed25519_pubkey_hex: Option<&str>,
        verified_row: Option<&fed_core::rdv::RegistryRow>,
    ) -> Result<Option<RdvSupersessionReconciliation>, StoreError> {
        self.rdv_apply_authoritative_registry_row_with_rename(
            row,
            authoritative_server_seq,
            platform,
            name,
            binding,
            ed25519_pubkey_hex,
            verified_row,
            false,
        )
        .map(|applied| applied.reconciliation)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn rdv_apply_authoritative_registry_row_with_rename(
        &self,
        row: RdvAuthoritativeRegistryRow<'_>,
        authoritative_server_seq: u64,
        platform: Option<&str>,
        name: Option<&str>,
        binding: Option<&str>,
        ed25519_pubkey_hex: Option<&str>,
        verified_row: Option<&fed_core::rdv::RegistryRow>,
        follow_name: bool,
    ) -> Result<RegistryRowApplied, StoreError> {
        let (peer, candidates, supersession_generation, enrollment_id, reenrolled_after_tombstone) =
            row;
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RdvApplyAuthoritativeRow) {
            return Err(StoreError::Backend(
                "fault hook rejected authoritative registry row".into(),
            ));
        }
        let candidate_row = prepare_candidate_row(peer, candidates)?;
        validate_authoritative_reenrollment_shape(
            supersession_generation,
            enrollment_id,
            reenrolled_after_tombstone,
        )?;
        with_registry_write_transaction(self, Some(peer), |tx| {
            peer_account::refuse_former_list(tx, binding)?;
            let reset = match (supersession_generation, enrollment_id) {
                (Some(_), Some(enrollment_id)) => peer_account::claim_tx(
                    tx,
                    &candidate_row.peer_hex,
                    binding,
                    Some(peer_account::Lineage {
                        enrollment_id,
                        rejoined: reenrolled_after_tombstone,
                    }),
                )?,
                _ => None,
            };
            replace_candidate_row(tx, &candidate_row)?;
            pairing::registry_row(tx, peer, name, binding)?;
            if let Some(platform) = platform {
                upsert_registry_platform_tx(tx, peer, platform)?;
            }
            if let Some(name) = name {
                tx.execute("UPDATE rdv_registry_platform SET registry_name = ?2 WHERE peer_pubkey_hex = ?1", rusqlite::params![peer.to_hex(), name])?;
            }
            if let Some(row) = verified_row {
                write_remote_pair_coordinates(tx, peer, row)?;
            } else {
                tx.execute(
                    "UPDATE rdv_registry_platform SET enrollment_id = NULL,
                    supersession_generation = NULL, capabilities = NULL WHERE peer_pubkey_hex = ?1",
                    [peer.to_hex()],
                )?;
            }
            pairing::approval_key(tx, peer, None, binding)?;
            let reconciliation = if let Some(generation) = supersession_generation {
                let Some(enrollment_id) = enrollment_id else {
                    return Err(domain_error(
                        StoreDomain::Rendezvous,
                        "authoritative supersession row has no enrollment_id",
                    ));
                };
                let disposition = reconcile_authoritative_supersession_tx(
                    tx,
                    &candidate_row.peer_hex,
                    generation,
                    enrollment_id,
                    authoritative_server_seq,
                    reenrolled_after_tombstone,
                )?;
                Some(RdvSupersessionReconciliation {
                    pubkey: peer,
                    disposition,
                })
            } else {
                None
            };
            let mut renamed = None;
            if !rdv_is_tombstoned_conn(tx, &peer.to_hex())? {
                pairing::approval_key(tx, peer, ed25519_pubkey_hex, binding)?;
                if let Some(row) = verified_row.filter(|_| follow_name) {
                    renamed = paired_devices::follow_computer_name(tx, peer, &row.name)?;
                }
            }
            Ok(RegistryRowApplied {
                reconciliation,
                renamed,
                reset,
                standing: gone_device::judge_change_tx(tx, &candidate_row.peer_hex, binding, true)?,
            })
        })
    }

    /// Remove rendezvous candidate overlays for peers absent from an authoritative
    /// registry snapshot. Profile addresses are not stored in this table, so a
    /// static peer's profile configuration remains untouched.
    pub fn rdv_purge_candidates_absent_from(
        &self,
        present: &[PublicKey],
    ) -> Result<(), StoreError> {
        self.store
            .with_conn(|conn| purge_candidates_absent_from(conn, present))?;
        Ok(())
    }

    /// Load the locally persisted rendezvous candidate overlay for one peer.
    ///
    /// Unit tests only: production needs the receipt-time anchors beside each
    /// candidate, which `rdv_candidates_with_timing` returns.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn rdv_candidates(&self, peer_pubkey: PublicKey) -> Result<Vec<Candidate>, StoreError> {
        self.rdv_candidates_with_timing(peer_pubkey)
            .map(|rows| rows.into_iter().map(|(candidate, _)| candidate).collect())
    }

    /// Load candidates together with the local receipt-time anchor used for
    /// server-clock expiry approximation at dial time. One that this version
    /// can't decode, as a later version may have stored it, is left out.
    pub fn rdv_candidates_with_timing(
        &self,
        peer_pubkey: PublicKey,
    ) -> Result<Vec<(Candidate, u64)>, StoreError> {
        let peer_hex = peer_pubkey.to_hex();
        let rows = self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT candidate_json, received_at_ms FROM rdv_candidates
                 WHERE peer_pubkey_hex = ?1
                 ORDER BY updated_ms DESC, candidate_key ASC",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![peer_hex], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        nonnegative_i64(row.get(1)?, "received_at_ms")?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })?;
        Ok(rows
            .into_iter()
            .filter_map(|(raw, received_at_ms)| {
                match serde_json::from_str::<Candidate>(&raw) {
                    Ok(candidate) => Some((candidate, received_at_ms)),
                    Err(error) => {
                        tracing::warn!(target: "store", peer_id = %peer_pubkey.fingerprint(), %error,
                            "left out a stored address of a peer that can't be decoded");
                        None
                    }
                }
            })
            .collect())
    }

    /// Open or replace the durable pairing window for one full peer public key.
    pub fn rdv_upsert_pairing_window(
        &self,
        peer_pubkey_hex: &str,
        expires_at_ms: u64,
    ) -> Result<(), StoreError> {
        let expires_at_ms = i64::try_from(expires_at_ms).map_err(|_| {
            StoreError::Backend("pairing-window expiry exceeds SQLite INTEGER".into())
        })?;
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT INTO rdv_pairing_windows (peer_pubkey_hex, expires_at_ms)
                 VALUES (?1, ?2)
                 ON CONFLICT(peer_pubkey_hex) DO UPDATE SET expires_at_ms = excluded.expires_at_ms",
                rusqlite::params![peer_pubkey_hex, expires_at_ms],
            )?;
            Ok(())
        })
    }

    /// Delete the pairing window after verification-code comparison succeeds or fails.
    pub fn rdv_delete_pairing_window(&self, peer_pubkey_hex: &str) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM rdv_pairing_windows WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer_pubkey_hex],
            )?;
            Ok(())
        })
    }

    /// Check the per-peer window at offer time. Expiry equal to the current time is closed.
    pub fn rdv_pairing_window_open(
        &self,
        peer_pubkey_hex: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let now_ms = i64::try_from(now_ms)
            .map_err(|_| StoreError::Backend("current time exceeds SQLite INTEGER".into()))?;
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM rdv_pairing_windows
                    WHERE peer_pubkey_hex = ?1 AND expires_at_ms > ?2
                 )",
                rusqlite::params![peer_pubkey_hex, now_ms],
                |row| row.get(0),
            )
        })
    }

    /// Persist one join notice exactly once. A rematerialized evidence delivery
    /// has the same join_event_id and therefore becomes a no-op.
    ///
    /// The notice asks the person whether they know the device. If they have
    /// already answered that at this computer, by pairing the device or by
    /// approving this very enrollment, it is acknowledged at once.
    pub fn rdv_insert_join_notice(
        &self,
        join_event_id: &str,
        device_pubkey: PublicKey,
        device_name: &str,
        platform: &str,
        issued_at_ms: &str,
        enrollment_id: &str,
    ) -> Result<(), StoreError> {
        let peer_hex = device_pubkey.to_hex();
        let acknowledged = with_write_transaction(self, |tx| {
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO rdv_join_notices
                 (join_event_id, device_pubkey, device_name, platform, issued_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![join_event_id, peer_hex, device_name, platform, issued_at_ms,],
            )?;
            if inserted == 0 {
                return Ok(0);
            }
            let known = approved_here(tx, &peer_hex, enrollment_id)
                .and_then(|approved| Ok(approved || confirmed_here(tx, &peer_hex)?));
            Ok(acknowledge_known_device_tx(tx, &peer_hex, known))
        })?;
        if acknowledged != 0 {
            self.management_signals.join_ack_outbox_changed();
        }
        Ok(())
    }

    /// Remember that a person at this computer let `device` into the account,
    /// and acknowledge the join notices about it that are here already. The
    /// notice of the approved join itself usually comes later, once the device
    /// has collected its sign-in, and is recognized by the enrollment then.
    ///
    /// The mark shares the retention of the other notice marks. A device that
    /// takes longer than those seven days to join is asked about again.
    pub fn rdv_join_approved_here(
        &self,
        account: &str,
        device: PublicKey,
        enrollment_id: &str,
    ) -> Result<(), StoreError> {
        let peer_hex = device.to_hex();
        let acknowledged = with_write_transaction(self, |tx| {
            // The service numbers the versions of an approval from 1, so
            // version 0 never hides one of its notices.
            tx.execute(
                "INSERT OR IGNORE INTO rdv_device_notice_seen
                 (binding,notice_id,state_version,family,operation_id,resolved,received_at_ms)
                 VALUES (?1,?2,'0','approval',?3,1,?4)",
                rusqlite::params![
                    account,
                    approved_here_mark(&peer_hex, enrollment_id),
                    enrollment_id,
                    sql_integer(now_unix_ms())?
                ],
            )?;
            Ok(acknowledge_known_device_tx(tx, &peer_hex, Ok(true)))
        })?;
        if acknowledged != 0 {
            self.management_signals.join_ack_outbox_changed();
        }
        Ok(())
    }

    pub fn rdv_join_notices(&self) -> Result<Vec<DeviceJoinedNoticeRow>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT join_event_id, device_pubkey, device_name, platform,
                        issued_at_ms, acked_at_ms
                 FROM rdv_join_notices ORDER BY length(issued_at_ms) ASC, issued_at_ms ASC, join_event_id ASC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(DeviceJoinedNoticeRow {
                        join_event_id: row.get(0)?,
                        device_pubkey: row.get(1)?,
                        device_name: row.get(2)?,
                        platform: row.get(3)?,
                        issued_at_ms: row.get(4)?,
                        acked_at_ms: row.get::<_, Option<i64>>(5)?.map(|value| nonnegative_i64(value, "acked_at_ms")).transpose()?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// Read the stored reachability verdict for one network, identified by its
    /// composite fingerprint; `None` means none has been recorded for it.
    pub fn wan_reachability_verdict(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<WanReachabilityVerdictRow>, StoreError> {
        self.store.with_conn(|conn| {
            let query = format!(
                "SELECT {WAN_REACHABILITY_VERDICT_COLUMNS}\n                   FROM wan_reachability_verdicts WHERE fingerprint = ?1"
            );
            conn.query_row(&query, [fingerprint.as_slice()], row_to_wan_reachability_verdict)
                .optional()
        })
    }

    pub fn wan_upsert_reachability_verdict(
        &self,
        row: &WanReachabilityVerdictRow,
    ) -> Result<(), StoreError> {
        let WanReachabilityVerdictRow {
            fingerprint,
            verdict,
            observed_ip,
            port,
            verified_unix_ms,
            expires_unix_ms,
        } = row;
        let port = i64::from(*port);
        let verified_unix_ms = decimal_sql_value(*verified_unix_ms, "verified_unix_ms")?;
        let expires_unix_ms = decimal_sql_value(*expires_unix_ms, "expires_unix_ms")?;
        // One day past expiry: a restart within a day still finds the row.
        const WAN_VERDICT_EXPIRED_RETENTION_MS: i64 = 24 * 60 * 60 * 1000;
        // An expired verdict is still read for a while: after a restart its
        // lifetime tells the mapping controller how many probes had already
        // missed. Past that use it is dead weight, one row per network ever
        // joined, so each upsert deletes rows that expired more than
        // `WAN_VERDICT_EXPIRED_RETENTION_MS` before this verdict. The table is
        // tiny, so the unindexed scan costs nothing.
        let stale_before = verified_unix_ms.saturating_sub(WAN_VERDICT_EXPIRED_RETENTION_MS);
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM wan_reachability_verdicts
                 WHERE expires_unix_ms < ?1 AND fingerprint != ?2",
                rusqlite::params![stale_before, fingerprint.as_slice()],
            )?;
            conn.execute(
                "INSERT INTO wan_reachability_verdicts
                    (fingerprint, verdict, observed_ip, port, verified_unix_ms, expires_unix_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(fingerprint) DO UPDATE SET
                    verdict = excluded.verdict,
                    observed_ip = excluded.observed_ip,
                    port = excluded.port,
                    verified_unix_ms = ?5,
                    expires_unix_ms = ?6",
                rusqlite::params![
                    fingerprint.as_slice(),
                    verdict.as_sql(),
                    observed_ip,
                    port,
                    verified_unix_ms,
                    expires_unix_ms,
                ],
            )?;
            Ok(())
        })
    }

    /// Start one relay attempt when the control socket receives its grant.
    ///
    /// Each call appends rather than upserts by pipe or session: a new grant is
    /// evidence of a new redemption attempt, even when a retry happens to reuse
    /// a pipe id. A caller treats errors as diagnostic loss and continues dialing.
    pub fn rdv_begin_relay_attempt(
        &self,
        pipe_id: &str,
        service_issued_at_ms: &str,
        local_grant_received_at_ms: u64,
    ) -> Result<i64, StoreError> {
        let local_grant_received_at_ms = decimal_sql_value(
            local_grant_received_at_ms,
            "relay grant local receipt timestamp",
        )?;
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RdvRelayAttemptWrite) {
            return Err(StoreError::Backend(
                "fault injected at relay-attempt stamp write".to_string(),
            ));
        }
        let row_id = with_write_transaction(self, |tx| {
            tx.execute(
                "INSERT INTO rdv_relay_attempts
                    (pipe_id, service_issued_at_ms, local_grant_received_at_ms)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    bounded_relay_attempt_text(pipe_id),
                    bounded_relay_attempt_text(service_issued_at_ms),
                    local_grant_received_at_ms,
                ],
            )?;
            Ok(tx.last_insert_rowid())
        })?;
        {
            let mut schedule = crate::lock_poison::lock(&self.relay_retention);
            // Invalidate after commit; pruning may have counted the insertion
            // between commit and this lock, so incrementing could double-count.
            schedule.row_count = None;
            schedule.dirty = true;
        }
        self.notify_audit_prune_wake();
        self.management_signals.diagnostics_changed();
        Ok(row_id)
    }

    /// Record the locally started dial and its monotonic delay from receipt.
    pub fn rdv_mark_relay_attempt_dial_started(
        &self,
        row_id: i64,
        local_dial_started_at_ms: u64,
        receipt_to_dial_monotonic_ms: u64,
    ) -> Result<(), StoreError> {
        let local_dial_started_at_ms =
            decimal_sql_value(local_dial_started_at_ms, "relay dial local timestamp")?;
        let receipt_to_dial_monotonic_ms = decimal_sql_value(
            receipt_to_dial_monotonic_ms,
            "relay receipt-to-dial monotonic interval",
        )?;
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RdvRelayAttemptWrite) {
            return Err(StoreError::Backend(
                "fault injected at relay-attempt stamp write".to_string(),
            ));
        }
        with_write_transaction(self, |tx| {
            let changed = tx.execute(
                "UPDATE rdv_relay_attempts
                    SET local_dial_started_at_ms = ?2,
                        receipt_to_dial_monotonic_ms = ?3
                  WHERE row_id = ?1
                    AND local_dial_started_at_ms IS NULL
                    AND outcome IS NULL",
                rusqlite::params![
                    row_id,
                    local_dial_started_at_ms,
                    receipt_to_dial_monotonic_ms,
                ],
            )?;
            if changed == 1 {
                Ok(())
            } else {
                Err(rusqlite::Error::QueryReturnedNoRows)
            }
        })
    }

    /// Record when a relay dial reached `stage`. Writes only while the column
    /// is still NULL and the attempt has no outcome, so an earlier timestamp
    /// for the same stage is never overwritten.
    pub fn rdv_mark_relay_attempt_stage(
        &self,
        row_id: i64,
        stage: RelayAttemptStage,
        local_at_ms: u64,
    ) -> Result<(), StoreError> {
        let local_at_ms = decimal_sql_value(local_at_ms, "relay setup local timestamp")?;
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RdvRelayAttemptWrite) {
            return Err(StoreError::Backend(
                "fault injected at relay-attempt stamp write".to_string(),
            ));
        }
        let sql = match stage {
            RelayAttemptStage::PipeOpen => {
                "UPDATE rdv_relay_attempts SET local_pipe_open_at_ms = ?2
                  WHERE row_id = ?1 AND local_pipe_open_at_ms IS NULL AND outcome IS NULL"
            }
            RelayAttemptStage::RelayReady => {
                "UPDATE rdv_relay_attempts SET local_relay_ready_at_ms = ?2
                  WHERE row_id = ?1 AND local_relay_ready_at_ms IS NULL AND outcome IS NULL"
            }
        };
        with_write_transaction(self, |tx| {
            if tx.execute(sql, rusqlite::params![row_id, local_at_ms])? == 1 {
                Ok(())
            } else {
                Err(rusqlite::Error::QueryReturnedNoRows)
            }
        })
    }

    /// Finish one relay attempt without replacing an earlier terminal outcome.
    pub fn rdv_finish_relay_attempt(
        &self,
        row_id: i64,
        outcome: RelayAttemptOutcome,
    ) -> Result<(), StoreError> {
        let (outcome, failure_class, relay_close_code, relay_refusal_site, relay_close_stage) =
            match outcome {
                RelayAttemptOutcome::Success => ("success", None, None, None, None),
                RelayAttemptOutcome::Failure {
                    class,
                    relay_close_code,
                    relay_refusal_site,
                    relay_close_stage,
                } => (
                    "failure",
                    Some(bounded_relay_attempt_text(&class)),
                    relay_close_code.map(i64::from),
                    relay_refusal_site
                        .as_deref()
                        .map(bounded_relay_attempt_text),
                    relay_close_stage.as_deref().map(bounded_relay_attempt_text),
                ),
            };
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RdvRelayAttemptWrite) {
            return Err(StoreError::Backend(
                "fault injected at relay-attempt stamp write".to_string(),
            ));
        }
        with_write_transaction(self, |tx| {
            let changed = tx.execute(
                "UPDATE rdv_relay_attempts
                    SET outcome = ?2,
                        failure_class = ?3,
                        relay_close_code = ?4,
                        relay_refusal_site = ?5,
                        relay_close_stage = ?6
                  WHERE row_id = ?1 AND outcome IS NULL",
                rusqlite::params![
                    row_id,
                    outcome,
                    failure_class,
                    relay_close_code,
                    relay_refusal_site,
                    relay_close_stage,
                ],
            )?;
            if changed == 1 {
                Ok(())
            } else {
                Err(rusqlite::Error::QueryReturnedNoRows)
            }
        })?;
        crate::lock_poison::lock(&self.relay_retention).dirty = true;
        self.notify_audit_prune_wake();
        self.management_signals.diagnostics_changed();
        Ok(())
    }

    /// Return every relay-attempt row in oldest local-receipt order.
    pub fn rdv_relay_attempts(&self) -> Result<Vec<RelayAttemptRow>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT row_id, pipe_id, service_issued_at_ms,
                        local_grant_received_at_ms, local_dial_started_at_ms,
                        receipt_to_dial_monotonic_ms, outcome, failure_class,
                        relay_close_code, relay_refusal_site, relay_close_stage,
                        local_pipe_open_at_ms, local_relay_ready_at_ms
                   FROM rdv_relay_attempts
                  ORDER BY local_grant_received_at_ms ASC, row_id ASC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(RelayAttemptRow {
                        row_id: row.get(0)?,
                        pipe_id: row.get(1)?,
                        service_issued_at_ms: row.get(2)?,
                        local_grant_received_at_ms: nonnegative_i64(
                            row.get(3)?,
                            "local_grant_received_at_ms",
                        )?,
                        local_dial_started_at_ms: row
                            .get::<_, Option<i64>>(4)?
                            .map(|value| nonnegative_i64(value, "local_dial_started_at_ms"))
                            .transpose()?,
                        receipt_to_dial_monotonic_ms: row
                            .get::<_, Option<i64>>(5)?
                            .map(|value| nonnegative_i64(value, "receipt_to_dial_monotonic_ms"))
                            .transpose()?,
                        outcome: row.get(6)?,
                        failure_class: row.get(7)?,
                        relay_close_code: row
                            .get::<_, Option<i64>>(8)?
                            .map(|value| {
                                u16::try_from(value).map_err(|_| {
                                    domain_error(
                                        StoreDomain::Rendezvous,
                                        "invalid relay close code",
                                    )
                                })
                            })
                            .transpose()?,
                        relay_refusal_site: row.get(9)?,
                        relay_close_stage: row.get(10)?,
                        local_pipe_open_at_ms: row
                            .get::<_, Option<i64>>(11)?
                            .map(|value| nonnegative_i64(value, "local_pipe_open_at_ms"))
                            .transpose()?,
                        local_relay_ready_at_ms: row
                            .get::<_, Option<i64>>(12)?
                            .map(|value| nonnegative_i64(value, "local_relay_ready_at_ms"))
                            .transpose()?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// Remove at most `batch_rows` terminal or expired prior-process diagnostics.
    /// Attempts without an outcome are only eligible by age and only if they
    /// predate this process. Live attempts remain protected even under cap pressure. Audit-worker
    /// wakeups issue no relay SQL while the cached count is within the cap and
    /// the oldest terminal receipt is within the age window. Inserting or
    /// completing an attempt invalidates that schedule; an advancing age cutoff
    /// or changed cap policy also makes maintenance due.
    pub fn rdv_relay_attempt_prune_batch(
        &self,
        cutoff_unix_ms: i64,
        max_rows: u64,
        low_water: u64,
        batch_rows: u64,
    ) -> Result<u64, StoreError> {
        if batch_rows == 0 {
            return Err(StoreError::Backend(
                "rdv_relay_attempt_prune_batch: batch_rows must be > 0".to_string(),
            ));
        }
        let max_rows = decimal_sql_value(max_rows, "relay-attempt max_rows")?;
        let low_water = decimal_sql_value(low_water, "relay-attempt low_water")?;
        let batch_rows = decimal_sql_value(batch_rows, "relay-attempt batch_rows")?;
        {
            let schedule = crate::lock_poison::lock(&self.relay_retention);
            if schedule.policy == Some((max_rows, low_water))
                && !schedule.dirty
                && schedule.row_count.is_some_and(|count| {
                    count <= max_rows || count <= low_water || schedule.oldest_terminal_ms.is_none()
                })
                && !schedule
                    .oldest_terminal_ms
                    .is_some_and(|stamp| stamp < cutoff_unix_ms)
                && !schedule
                    .oldest_abandoned_ms
                    .is_some_and(|stamp| stamp < cutoff_unix_ms)
            {
                return Ok(0);
            }
        }
        self.store.with_conn(|conn| {
            let mut schedule = crate::lock_poison::lock(&self.relay_retention);
            let cap_due = schedule
                .row_count
                .is_some_and(|count| count > max_rows && count > low_water)
                && schedule.oldest_terminal_ms.is_some();
            let age_due = schedule
                .oldest_terminal_ms
                .is_some_and(|stamp| stamp < cutoff_unix_ms);
            let abandoned_due = schedule
                .oldest_abandoned_ms
                .is_some_and(|stamp| stamp < cutoff_unix_ms);
            if schedule.policy == Some((max_rows, low_water))
                && !schedule.dirty
                && schedule.row_count.is_some()
                && !cap_due
                && !age_due
                && !abandoned_due
            {
                return Ok(0);
            }
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let count = match schedule.row_count {
                Some(count) => count,
                None => tx.query_row(
                    counted_sql("SELECT COUNT(*) FROM rdv_relay_attempts"),
                    [],
                    |row| row.get::<_, i64>(0),
                )?,
            };
            let oldest_abandoned = || -> rusqlite::Result<Option<i64>> {
                if self.relay_attempt_boot_boundary == 0 {
                    return Ok(None);
                }
                tx.query_row(
                    counted_sql(
                        "SELECT MIN(local_grant_received_at_ms) FROM rdv_relay_attempts
                                  WHERE row_id <= ?1 AND outcome IS NULL",
                    ),
                    [self.relay_attempt_boot_boundary],
                    |row| row.get(0),
                )
            };
            let mut oldest_abandoned_ms = if schedule.policy.is_none() {
                oldest_abandoned()?
            } else {
                schedule.oldest_abandoned_ms
            };
            let abandoned_deleted = if oldest_abandoned_ms
                .is_some_and(|stamp| stamp < cutoff_unix_ms)
            {
                let deleted = tx.execute(
                    "DELETE FROM rdv_relay_attempts WHERE row_id IN (
                        SELECT row_id FROM rdv_relay_attempts WHERE row_id <= ?1
                         AND outcome IS NULL AND local_grant_received_at_ms < ?2
                         ORDER BY row_id LIMIT ?3)",
                    rusqlite::params![self.relay_attempt_boot_boundary, cutoff_unix_ms, batch_rows],
                )?;
                oldest_abandoned_ms = oldest_abandoned()?;
                deleted
            } else {
                0
            };
            let abandoned_rows =
                i64::try_from(abandoned_deleted).map_err(|_| rusqlite::Error::InvalidQuery)?;
            let terminal_batch = batch_rows - abandoned_rows;
            let terminal_count = count - abandoned_rows;
            let cap_limit = if terminal_count > max_rows && terminal_count > low_water {
                (terminal_count - low_water).min(terminal_batch)
            } else {
                0
            };
            // Both age and cap sets are prefixes of the same receipt ordering.
            // Limiting each prefix before their union bounds work by the batch,
            // not by the number of retained terminal diagnostics.
            let deleted = tx.execute(
                counted_sql(
                    "WITH age_candidates AS (
                    SELECT row_id, local_grant_received_at_ms FROM rdv_relay_attempts
                     WHERE outcome IS NOT NULL AND local_grant_received_at_ms < ?1
                     ORDER BY local_grant_received_at_ms, row_id LIMIT ?3
                 ), cap_candidates AS (
                    SELECT row_id, local_grant_received_at_ms FROM rdv_relay_attempts
                     WHERE outcome IS NOT NULL
                     ORDER BY local_grant_received_at_ms, row_id LIMIT ?2
                 ), batch AS (
                    SELECT row_id, local_grant_received_at_ms FROM age_candidates
                    UNION SELECT row_id, local_grant_received_at_ms FROM cap_candidates
                    ORDER BY local_grant_received_at_ms, row_id LIMIT ?3
                 )
                 DELETE FROM rdv_relay_attempts WHERE row_id IN (SELECT row_id FROM batch)",
                ),
                rusqlite::params![cutoff_unix_ms, cap_limit, terminal_batch],
            )? + abandoned_deleted;
            let oldest_terminal_ms = tx
                .query_row(
                    counted_sql(
                        "SELECT local_grant_received_at_ms FROM rdv_relay_attempts
                 WHERE outcome IS NOT NULL ORDER BY local_grant_received_at_ms, row_id LIMIT 1",
                    ),
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;
            if deleted > 0 {
                tx.commit()?;
                #[cfg(any(test, feature = "fault-hooks"))]
                self.durable_transaction_commits
                    .fetch_add(1, Ordering::SeqCst);
            }
            // A delete never removes more rows than the counted table holds,
            // so these conversions keep their meaning; they are checked only
            // so a broken assumption cannot wrap the cached count.
            let deleted = u64::try_from(deleted).map_err(|_| {
                domain_error(
                    StoreDomain::Rendezvous,
                    "relay-attempt batch deleted more rows than u64",
                )
            })?;
            let deleted_sql = sql_seq(deleted, "relay-attempt batch deleted rows")?;
            *schedule = RelayRetentionSchedule {
                row_count: Some(count - deleted_sql),
                oldest_terminal_ms,
                oldest_abandoned_ms,
                policy: Some((max_rows, low_water)),
                dirty: false,
            };
            Ok(deleted)
        })
    }

    /// Write ACK-OUTBOX rows for every currently unacknowledged enrollment of
    /// one fingerprint. This intentionally does not set acked_at_ms.
    pub fn rdv_request_join_acks_for_fingerprint(
        &self,
        fingerprint: &str,
        requested_at_ms: u64,
    ) -> Result<usize, StoreError> {
        let requested_at_ms = decimal_sql_value(requested_at_ms, "requested_at_ms")?;
        let requested = with_write_transaction(self, |tx| {
            let notices = {
                let mut stmt = tx.prepare("SELECT join_event_id, device_pubkey FROM rdv_join_notices WHERE acked_at_ms IS NULL")?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows
            };
            let mut requested = 0;
            for (event, peer) in notices {
                let Ok(pubkey) = PublicKey::from_hex(&peer) else {
                    continue;
                };
                if pubkey.fingerprint() == fingerprint {
                    requested += tx.execute("INSERT OR IGNORE INTO rdv_ack_outbox (join_event_id, requested_at_ms) VALUES (?1, ?2)",
                        rusqlite::params![event, requested_at_ms])?;
                }
            }
            Ok(requested)
        })?;
        if requested != 0 {
            self.management_signals.join_ack_outbox_changed();
        }
        Ok(requested)
    }

    pub fn rdv_ack_outbox(&self) -> Result<Vec<JoinAckOutboxRow>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT join_event_id, requested_at_ms
                 FROM rdv_ack_outbox ORDER BY requested_at_ms ASC, join_event_id ASC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(JoinAckOutboxRow {
                        join_event_id: row.get(0)?,
                        requested_at_ms: nonnegative_i64(row.get(1)?, "requested_at_ms")?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    pub fn rdv_ack_outbox_pending(&self) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row("SELECT EXISTS(SELECT 1 FROM rdv_ack_outbox)", [], |row| {
                row.get(0)
            })
        })
    }

    /// A receipt is the only operation that clears an ACK-OUTBOX row.
    pub fn rdv_mark_join_receipt(
        &self,
        join_event_id: &str,
        acked_at_ms: u64,
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            tx.execute(
                "UPDATE rdv_join_notices SET acked_at_ms = ?2
                 WHERE join_event_id = ?1 AND acked_at_ms IS NULL",
                rusqlite::params![join_event_id, sql_seq(acked_at_ms, "acked_at_ms")?],
            )?;
            tx.execute(
                "DELETE FROM rdv_ack_outbox WHERE join_event_id = ?1",
                rusqlite::params![join_event_id],
            )?;
            Ok(())
        })?;
        self.management_signals.diagnostics_changed();
        Ok(())
    }

    pub fn next_relay_diagnostics_ms(&self, retention_ms: u64) -> Option<u64> {
        let schedule = crate::lock_poison::lock(&self.relay_retention);
        [schedule.oldest_terminal_ms, schedule.oldest_abandoned_ms]
            .into_iter()
            .flatten()
            .min()
            .map(|oldest| {
                (oldest.max(0) as u64)
                    .saturating_add(retention_ms)
                    .saturating_add(1)
            })
    }

    /// Append a locally enforced tombstone fact. The table is append-only:
    /// replaying the same tombstone is a no-op, while a conflicting payload
    /// for the same public-key and revoke generation fails closed and keeps
    /// the first stored record. The summary update shares the append
    /// transaction so the hot-path predicate never observes history without
    /// its durable O(1) projection.
    ///
    /// Every refusal is an error here. Callers that must tell a permanent
    /// refusal from a storage failure use [`Self::rdv_append_tombstone_classified`].
    pub fn rdv_append_tombstone(&self, record: &LocalTombstoneRecord) -> Result<(), StoreError> {
        match self.rdv_append_tombstone_classified(record)? {
            TombstoneAppend::Stored => Ok(()),
            TombstoneAppend::Refused(refusal) => Err(StoreError::Backend(refusal.to_string())),
        }
    }

    /// Append a tombstone and say whether a refusal is permanent.
    ///
    /// `Ok(TombstoneAppend::Refused(..))` means retrying the same record can
    /// never succeed: the record is malformed, or a different tombstone is
    /// already stored for this public key and revoke generation. `Err` means
    /// the storage itself failed and the same record may succeed later.
    pub fn rdv_append_tombstone_classified(
        &self,
        record: &LocalTombstoneRecord,
    ) -> Result<TombstoneAppend, StoreError> {
        self.rdv_append_tombstone_bound(record, None)
    }

    /// [`Self::rdv_append_tombstone_classified`] for a removal that was verified for the account
    /// of `binding`. Two accounts can use the same revoke generation for different removals, so
    /// the removal is compared only after the device has been moved to its account. A removal
    /// from an account that this computer left, about a device that belongs to another one
    /// since, is settled without storing anything.
    pub fn rdv_append_tombstone_bound(
        &self,
        record: &LocalTombstoneRecord,
        binding: Option<&str>,
    ) -> Result<TombstoneAppend, StoreError> {
        self.rdv_append_tombstone_with_origin(record, binding, None)
    }

    /// Append a tombstone with the optional `self` value from its verified account frame.
    pub fn rdv_append_tombstone_with_origin(
        &self,
        record: &LocalTombstoneRecord,
        binding: Option<&str>,
        removal_self: Option<bool>,
    ) -> Result<TombstoneAppend, StoreError> {
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RdvAppendTombstone) {
            return Err(StoreError::Backend(
                "fault hook rejected rendezvous tombstone append".to_string(),
            ));
        }
        let supersession_generation = match validate_tombstone(record) {
            Ok(generation) => generation,
            Err(error) => return Ok(TombstoneAppend::Refused(error)),
        };
        let record_json = serde_json::to_string(record)
            .map_err(|e| StoreError::Backend(format!("tombstone serialization: {e}")))?;
        // A replay without `self` usually needs no write. A verified `self`
        // can fill in a missing value or contradict one already stored.
        let peer_hex = &record.x25519_pubkey_hex;
        if let Some(outcome) = self.store.with_conn(|conn| {
            if peer_account::is_former(conn, peer_hex, binding)? {
                return Ok(Some(TombstoneAppend::Stored));
            }
            if (binding.is_some() && removal_self.is_some())
                || peer_account::moves(conn, peer_hex, binding)?
            {
                return Ok(None);
            }
            stored_tombstone_outcome(conn, record)
        })? {
            return Ok(outcome);
        }

        let created_ms = now_unix_ms();
        let mut renamed = false;
        let mut insert = || {
            with_maybe_write_transaction(self, |tx| {
                if peer_account::is_former(tx, peer_hex, binding)? {
                    return Ok(((TombstoneAppend::Stored, false), false));
                }
                if !peer_account::moves(tx, peer_hex, binding)? {
                    if let Some(outcome) = stored_tombstone_outcome(tx, record)? {
                        let changed = matches!(outcome, TombstoneAppend::Stored)
                            && removal_self.is_some()
                            && merge_tombstone_self_tx(tx, record, binding, removal_self, false)?;
                        return Ok(((outcome, false), changed));
                    }
                }
                super::consent_key::deleting_android_proof(tx, peer_hex, created_ms, || {
                    peer_account::claim_tx(tx, peer_hex, binding, None)?;
                    let stored = self.insert_tombstone_tx(
                        tx,
                        record,
                        &record_json,
                        supersession_generation,
                        created_ms,
                    )?;
                    if stored.1 {
                        merge_tombstone_self_tx(tx, record, binding, removal_self, true)?;
                    }
                    // A copy of the store from before this moment doesn't know the removal, and
                    // the account doesn't send it again.
                    renamed = stored.1
                        && self.renew_instance_tx(tx, instance::Renewal::RemovedByAccount)?;
                    Ok(stored)
                })
            })
        };
        let (outcome, outbox_inserted) = match PublicKey::from_hex(peer_hex) {
            Ok(peer) => self
                .management_signals
                .android_proofs()
                .noticing_a_lost_key(self, peer, insert),
            Err(_) => insert(),
        }?;
        if renamed {
            self.name_only_this_instance();
        }
        if outbox_inserted {
            self.management_signals.device_removed_changed();
        }
        self.management_signals.pairing_changed();
        Ok(outcome)
    }

    /// Whether the device has joined the account again since `record` removed it, so that the
    /// removal takes nothing from it any more. A computer that was off gets the account's list
    /// first and the old removal after it, and a removal can be delivered twice.
    ///
    /// `false` unless everything says so: the list has named a newer enrollment, no stored
    /// removal counts, the stored one with the same number is this very one, and a pairing that
    /// exists was made for the newer enrollment. An error isn't an answer, so the caller goes on
    /// refusing the device then.
    pub fn rdv_removal_is_superseded(
        &self,
        record: &LocalTombstoneRecord,
        binding: Option<&str>,
    ) -> Result<bool, StoreError> {
        let Ok(Some(generation)) = validate_tombstone(record) else {
            return Ok(false);
        };
        let peer_hex = &record.x25519_pubkey_hex;
        self.store.with_read(|conn| {
            if peer_account::moves(conn, peer_hex, binding)?
                || matches!(
                    stored_tombstone_outcome(conn, record)?,
                    Some(TombstoneAppend::Refused(_))
                )
                || rdv_is_tombstoned_conn(conn, peer_hex)?
            {
                return Ok(false);
            }
            let Some((superseded_through, enrollment_id)) =
                supersession_tuple_conn(conn, peer_hex)?
            else {
                return Ok(false);
            };
            if generation >= superseded_through {
                return Ok(false);
            }
            Ok(roster_entry_conn(conn, peer_hex)?.is_none_or(|entry| {
                !entry.effective_verified()
                    || (enrollment_id.is_some()
                        && entry.reenrollment_enrollment_id == enrollment_id)
            }))
        })
    }

    /// The write-transaction half of [`Self::rdv_append_tombstone_classified`].
    /// The returned flag says whether the transaction must commit; it is false
    /// when a row was already stored and nothing was written.
    /// The value also carries whether the outbox gained a row, so its revision
    /// can be signalled only after the transaction has committed.
    pub(super) fn insert_tombstone_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        record: &LocalTombstoneRecord,
        record_json: &str,
        supersession_generation: Option<u64>,
        created_ms: u64,
    ) -> rusqlite::Result<((TombstoneAppend, bool), bool)> {
        // Re-check inside the write lock: another writer may have stored this
        // public-key generation since the fast path looked. Both checks go
        // through one helper, so a conflict is classified the same way
        // whichever of them finds it.
        if let Some(outcome) = stored_tombstone_outcome(tx, record)? {
            return Ok(((outcome, false), false));
        }
        let before = super::consent_key::voucher_before(tx, &record.x25519_pubkey_hex)?;
        // Read before the insert: afterwards no key of this device counts, and
        // its removal would be recorded as that of a key that never did.
        let eligible_keys =
            super::consent_key::eligible_keys_before_removal(tx, &record.x25519_pubkey_hex)?;
        let known_computer: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM roster WHERE peer_pubkey_hex = ?1 AND device_class = 'computer')",
            [&record.x25519_pubkey_hex],
            |row| row.get(0),
        )?;
        let previous = if known_computer {
            current_account_tombstone_conn(tx, &record.x25519_pubkey_hex)?
        } else {
            None
        };
        tx.execute(
            "INSERT INTO rdv_tombstones
                 (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                  record_json, created_ms, supersession_generation)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                record.x25519_pubkey_hex,
                record.enrollment_id,
                record.generation.as_str(),
                record.issued_at_ms.as_str(),
                record_json,
                sql_seq(created_ms, "send-log created_ms")?,
                record
                    .supersession_generation
                    .as_ref()
                    .map(DecimalString::as_str),
            ],
        )?;
        #[cfg(feature = "fault-hooks")]
        self.fault_hooks
            .check(FaultPoint::AfterRdvTombstoneBeforeSummary);
        update_tombstone_summary_tx(tx, record, supersession_generation)?;
        super::consent_key::voucher_after(tx, &record.x25519_pubkey_hex, before)?;
        // A durably tombstoned key's approval key, serving ledger and answers
        // to our own calls go in this same write; see
        // `retire_serving_ledger_conn` and `forget_answers_conn`. Only a tombstone that
        // applies to the key's current enrollment retires them: superseded
        // history (a late retry, an older generation arriving after the
        // re-enrollment) must not touch a device that was paired again.
        if rdv_is_tombstoned_conn(tx, &record.x25519_pubkey_hex)? {
            super::consent_key::delete_peer_keys_with_eligibility(
                tx,
                &record.x25519_pubkey_hex,
                None,
                sql_integer(now_unix_ms())?,
                &eligible_keys,
            )?;
            if let Ok(key) = PublicKey::from_hex(&record.x25519_pubkey_hex) {
                super::ledger::retire_serving_ledger_conn(tx, &key.fingerprint())?;
                super::send_log::forget_answers_conn(tx, &key.fingerprint())?;
            }
        }
        let mut outbox_inserted = false;
        if known_computer {
            if let Some(current) = current_account_tombstone_conn(tx, &record.x25519_pubkey_hex)? {
                let key = PublicKey::from_hex(&record.x25519_pubkey_hex)
                    .map_err(|error| domain_error(StoreDomain::Tombstone, &error.to_string()))?;
                let event = crate::paired_devices_read::PairedTombstone::from_record(key, &current);
                let previous = previous.as_ref().map(|record| {
                    crate::paired_devices_read::PairedTombstone::from_record(key, record)
                });
                // Computers can receive history in different orders. Emit the
                // selected identity when it changes so they converge on the
                // same final message id; non-selected history adds no noise.
                if previous.as_ref() != Some(&event) {
                    outbox_inserted = tx.execute(
                        "INSERT OR IGNORE INTO device_removed_outbox (fingerprint, removal_id, box_id, enqueued_at_ms)
                         VALUES (?1, ?2, (SELECT peer_machine_id FROM roster
                             WHERE peer_pubkey_hex = ?3 AND device_class = 'computer'), ?4)",
                        rusqlite::params![event.fingerprint, event.removal_id, record.x25519_pubkey_hex,
                            sql_seq(created_ms, "removal enqueued_at_ms")?],
                    )? != 0;
                }
            }
        }
        tx.execute(
            "DELETE FROM rdv_registry_approval_keys WHERE peer_pubkey_hex = ?1",
            [&record.x25519_pubkey_hex],
        )?;
        Ok(((TombstoneAppend::Stored, outbox_inserted), true))
    }

    pub fn device_removed_outbox(
        &self,
    ) -> Result<Vec<crate::paired_devices_read::DeviceRemovedEvent>, StoreError> {
        self.store.with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT fingerprint, removal_id, box_id FROM device_removed_outbox ORDER BY fingerprint, removal_id LIMIT 64",
            )?;
            let rows = statement.query_map([], |row| {
                Ok(crate::paired_devices_read::DeviceRemovedEvent::new(
                    crate::paired_devices_read::PairedTombstone {
                        fingerprint: row.get(0)?,
                        removal_id: row.get(1)?,
                    },
                    row.get(2)?,
                ))
            })?.collect();
            rows
        })
    }

    /// Aggregate delivery obligations without disclosing keys or event ids.
    pub fn outbox_backlog_health(&self, now_ms: u64) -> Result<serde_json::Value, StoreError> {
        self.store.with_conn(|conn| {
            let (joins, oldest_join, removals, oldest_removal, unknown): (
                u64,
                Option<u64>,
                u64,
                Option<u64>,
                bool,
            ) = conn.query_row(
                "SELECT (SELECT COUNT(*) FROM rdv_ack_outbox),
                        (SELECT MIN(requested_at_ms) FROM rdv_ack_outbox),
                        (SELECT COUNT(*) FROM device_removed_outbox),
                        (SELECT MIN(enqueued_at_ms) FROM device_removed_outbox),
                        EXISTS(SELECT 1 FROM device_removed_outbox WHERE enqueued_at_ms IS NULL)",
                [],
                |row| {
                    Ok((
                        sql_unsigned(row, 0)?,
                        row.get::<_, Option<i64>>(1)?
                            .map(|value| nonnegative_i64(value, "join ACK timestamp"))
                            .transpose()?,
                        sql_unsigned(row, 2)?,
                        row.get::<_, Option<i64>>(3)?
                            .map(|value| nonnegative_i64(value, "device removal timestamp"))
                            .transpose()?,
                        row.get(4)?,
                    ))
                },
            )?;
            let age = |stamp| now_ms.saturating_sub(stamp);
            Ok(serde_json::json!({
                "join_ack": {"pending": joins, "oldest_pending_age_ms": oldest_join.map(age)},
                "device_removed": {
                    "pending": removals,
                    "oldest_pending_age_ms": if unknown { None } else { oldest_removal.map(age) },
                },
            }))
        })
    }

    pub fn device_removed_acked(
        &self,
        event: &crate::paired_devices_read::DeviceRemovedEvent,
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            tx.execute(
                "DELETE FROM device_removed_outbox WHERE fingerprint = ?1 AND removal_id = ?2",
                rusqlite::params![event.fingerprint, event.removal_id],
            )?;
            Ok(())
        })
    }

    /// Latest local tombstone for a pubkey, if any.
    pub fn rdv_tombstone_for(
        &self,
        pubkey: PublicKey,
    ) -> Result<Option<LocalTombstoneRecord>, StoreError> {
        let rows = self.rdv_tombstone_rows(pubkey)?;
        Ok(rows.into_iter().next_back().map(|(record, _)| record))
    }

    /// Return every append-only tombstone in insertion order. The durable
    /// predicate summary is derived from this history, not registry-row generations.
    pub fn rdv_tombstones(
        &self,
        pubkey: PublicKey,
    ) -> Result<Vec<LocalTombstoneRecord>, StoreError> {
        self.rdv_tombstone_rows(pubkey)
            .map(|rows| rows.into_iter().map(|(record, _)| record).collect())
    }

    /// [`Self::rdv_reenrollment_reset_requirement`] for a row that was verified for the account
    /// of `binding`. What is stored about a device of another account isn't compared: the
    /// transaction that stores the row drops it.
    pub fn rdv_reenrollment_reset_requirement_bound(
        &self,
        pubkey: PublicKey,
        supersession_generation: u64,
        reenrollment_enrollment_id: &str,
        reenrolled_after_tombstone: bool,
        binding: Option<&str>,
    ) -> Result<RdvReenrollmentResetRequirement, StoreError> {
        let peer_hex = pubkey.to_hex();
        let other_account = self.store.with_conn(|conn| {
            if !peer_account::moves(conn, &peer_hex, binding)? {
                return Ok(None);
            }
            peer_account::ends_ban(conn, &peer_hex).map(Some)
        })?;
        if let Some(ends_ban) = other_account {
            return Ok(RdvReenrollmentResetRequirement::OtherAccount { ends_ban });
        }
        self.rdv_reenrollment_reset_requirement(
            pubkey,
            supersession_generation,
            reenrollment_enrollment_id,
            reenrolled_after_tombstone,
        )
    }

    /// Determine whether trust must be durably reset before an authoritative
    /// row may advance the supersession watermark. The sticky worker signal is
    /// independent of local tombstone delivery: an offline recipient may see
    /// the replacement lineage before its queued tombstone. Tombstone corruption
    /// is a peer-local result that the authoritative transaction revalidates.
    pub fn rdv_reenrollment_reset_requirement(
        &self,
        pubkey: PublicKey,
        supersession_generation: u64,
        reenrollment_enrollment_id: &str,
        reenrolled_after_tombstone: bool,
    ) -> Result<RdvReenrollmentResetRequirement, StoreError> {
        self.store.with_conn(|conn| {
            let pubkey_hex = pubkey.to_hex();
            let history = tombstone_summary_conn(conn, &pubkey_hex, false)?;
            let maximum = match history {
                ValidatedTombstoneHistory::ValidationFailed(reason) => {
                    return Ok(RdvReenrollmentResetRequirement::ValidationFailed { reason });
                }
                ValidatedTombstoneHistory::Generational { max_generation, .. } => {
                    Some(max_generation)
                }
                ValidatedTombstoneHistory::Empty | ValidatedTombstoneHistory::Legacy { .. } => None,
            };
            let current = supersession_tuple_conn(conn, &pubkey_hex)?;
            let roster = roster_entry_conn(conn, &pubkey_hex)?;
            let sticky_artifact_is_current =
                current
                    .as_ref()
                    .is_none_or(|(stored_generation, stored_enrollment_id)| {
                        supersession_generation > *stored_generation
                            || (supersession_generation == *stored_generation
                                && stored_enrollment_id.as_deref()
                                    == Some(reenrollment_enrollment_id))
                    });
            let sticky_requires_reset = reenrolled_after_tombstone
                && sticky_artifact_is_current
                && roster.as_ref().is_none_or(|entry| {
                    entry.reenrollment_enrollment_id.as_deref() != Some(reenrollment_enrollment_id)
                });
            let history_requires_reset = if let Some(maximum) = maximum {
                supersession_generation > maximum
                    && reenrollment_reset_required(
                        maximum,
                        current.as_ref(),
                        supersession_generation,
                        reenrollment_enrollment_id,
                    )
            } else {
                false
            };
            Ok(if sticky_requires_reset || history_requires_reset {
                RdvReenrollmentResetRequirement::Required
            } else {
                RdvReenrollmentResetRequirement::NotRequired
            })
        })
    }

    fn rdv_tombstone_rows(
        &self,
        pubkey: PublicKey,
    ) -> Result<Vec<(LocalTombstoneRecord, Option<String>)>, StoreError> {
        let rows = self.store.with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT record_json, supersession_generation
                 FROM rdv_tombstones
                 WHERE x25519_pubkey_hex = ?1
                 ORDER BY row_id ASC",
            )?;
            let rows = statement
                .query_map(rusqlite::params![pubkey.to_hex()], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>();
            rows
        })?;
        rows.into_iter()
            .map(|(raw, column_generation)| {
                let record: LocalTombstoneRecord = serde_json::from_str(&raw).map_err(|error| {
                    StoreError::Backend(format!("tombstone deserialization: {error}"))
                })?;
                let record_generation = record
                    .supersession_generation
                    .as_ref()
                    .map(|value| value.as_str());
                if record_generation != column_generation.as_deref() {
                    return Err(StoreError::Backend(
                        "tombstone supersession metadata disagrees with its durable column".into(),
                    ));
                }
                Ok((record, column_generation))
            })
            .collect()
    }

    /// The single durable supersession predicate. Legacy or malformed history
    /// is represented by a permanent fail-closed summary marker. An absent or
    /// stale summary opens admission only when the append-only history and its
    /// durable revision are also absent; every other inconsistency remains banned.
    pub fn rdv_is_tombstoned(&self, pubkey: PublicKey) -> Result<bool, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        RDV_TOMBSTONE_CHECKOUTS.with(|count| count.set(count.get() + 1));
        self.store
            .with_conn(|conn| rdv_is_tombstoned_conn(conn, &pubkey.to_hex()))
    }

    /// [`Self::rdv_is_tombstoned`] for many keys under one connection checkout,
    /// so an inventory of N devices takes the store mutex once instead of N
    /// times. Each key keeps its own result: one key whose history cannot be
    /// evaluated must not hide the answer for the others, and the caller
    /// decides how that key fails closed. The outer error means the connection
    /// itself was unusable and no key was evaluated. No keys, no checkout.
    pub fn rdv_tombstoned_many(
        &self,
        pubkeys: &[PublicKey],
    ) -> Result<RdvTombstoneLookups, StoreError> {
        if pubkeys.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(any(test, feature = "fault-hooks"))]
        RDV_TOMBSTONE_CHECKOUTS.with(|count| count.set(count.get() + 1));
        self.store.with_conn(|conn| {
            Ok(pubkeys
                .iter()
                .map(|pubkey| {
                    let tombstoned = rdv_is_tombstoned_conn(conn, &pubkey.to_hex())
                        .map_err(|error| StoreError::Backend(error.to_string()));
                    (*pubkey, tombstoned)
                })
                .collect())
        })
    }

    /// How many connection checkouts this thread's tombstone lookups
    /// ([`Self::rdv_is_tombstoned`] and [`Self::rdv_tombstoned_many`]) have
    /// made. Per thread, so tests running in parallel do not count each
    /// other's lookups.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn rdv_tombstone_checkouts_for_test() -> usize {
        RDV_TOMBSTONE_CHECKOUTS.with(std::cell::Cell::get)
    }

    /// Leave `peer` with a tombstone history whose supersession watermark is
    /// not a number, so every tombstone lookup for that key returns an error
    /// while lookups for other keys still succeed.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn corrupt_rdv_supersession_for_test(&self, peer: PublicKey) {
        self.rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: "old".to_string(),
            generation: fed_core::rdv::DecimalString::from(1),
            supersession_generation: Some(fed_core::rdv::DecimalString::from(2)),
            issued_at_ms: fed_core::rdv::DecimalString::from(1_000),
        })
        .unwrap();
        self.store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO rdv_supersession
                     (peer_pubkey_hex, superseded_through_generation,
                      reenrollment_enrollment_id, authoritative_server_seq)
                     VALUES (?1, 'not-decimal', 'new', '1')",
                    rusqlite::params![peer.to_hex()],
                )
            })
            .unwrap();
    }

    /// Persist a supersession watermark from a verified authoritative registry
    /// row.  Equal-generation updates are replay/idempotency checks; server_seq
    /// never participates in generation ordering.
    pub fn rdv_record_supersession(
        &self,
        pubkey: PublicKey,
        superseded_through_generation: u64,
        reenrollment_enrollment_id: &str,
        authoritative_server_seq: u64,
    ) -> Result<bool, StoreError> {
        if reenrollment_enrollment_id.is_empty() {
            return Err(StoreError::Backend(
                "authoritative supersession enrollment_id is empty".into(),
            ));
        }
        with_registry_write_transaction(self, Some(pubkey), |tx| {
            upsert_supersession_tx(
                tx,
                &pubkey.to_hex(),
                superseded_through_generation,
                reenrollment_enrollment_id,
                authoritative_server_seq,
            )
        })
    }

    /// Read the persisted supersession watermark used by roster pairing.
    pub fn rdv_supersession_for(
        &self,
        pubkey: PublicKey,
    ) -> Result<Option<RdvSupersessionState>, StoreError> {
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RdvSupersessionRead) {
            return Err(StoreError::Backend(
                "fault injected before rdv supersession read".to_string(),
            ));
        }
        let row = self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT superseded_through_generation, reenrollment_enrollment_id,
                        authoritative_server_seq
                 FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
                rusqlite::params![pubkey.to_hex()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
        })?;
        row.map(|(generation, enrollment_id, server_seq)| {
            Ok(RdvSupersessionState {
                pubkey,
                superseded_through_generation: parse_sql_u64(
                    &generation,
                    "superseded_through_generation",
                )?,
                reenrollment_enrollment_id: enrollment_id,
                authoritative_server_seq: parse_sql_u64(&server_seq, "authoritative_server_seq")?,
            })
        })
        .transpose()
    }

    /// Compare-and-clear the durable supersession watermark.  The write is
    /// serialized with tombstone publication by the same immediate transaction;
    /// a tombstone at a newer generation therefore always wins.
    pub fn clear_tombstone(
        &self,
        pubkey: PublicKey,
        authoritative_supersession_generation: u64,
        authoritative_server_seq: u64,
    ) -> Result<bool, StoreError> {
        with_registry_write_transaction(self, Some(pubkey), |tx| {
            let tombstone_rows = load_tombstone_sql_rows(tx, &pubkey.to_hex())?;
            let mut latest = None;
            for (record_json, column_generation) in tombstone_rows {
                let record: LocalTombstoneRecord =
                    serde_json::from_str(&record_json).map_err(|error| {
                        domain_error(
                            StoreDomain::Tombstone,
                            &format!("tombstone deserialization: {error}"),
                        )
                    })?;
                if record_generation_text(&record) != column_generation.as_deref() {
                    return Err(domain_error(
                        StoreDomain::Tombstone,
                        "tombstone supersession metadata disagrees with its durable column",
                    ));
                }
                let Some(value) = record.supersession_generation else {
                    return Ok(false);
                };
                let value = value.parse_u64().map_err(|error| {
                    domain_error(
                        StoreDomain::Tombstone,
                        &format!("tombstone supersession generation is invalid: {error}"),
                    )
                })?;
                latest = Some(latest.map_or(value, |current: u64| current.max(value)));
            }
            if latest.is_some_and(|value| value >= authoritative_supersession_generation) {
                return Ok(false);
            }
            let current: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT superseded_through_generation, reenrollment_enrollment_id,
                            authoritative_server_seq
                     FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![pubkey.to_hex()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if let Some((current_generation, _, _)) = current.as_ref() {
                let current_generation =
                    parse_sql_u64(current_generation, "supersession generation").map_err(
                        |error| domain_error(StoreDomain::Tombstone, &error.to_string()),
                    )?;
                if current_generation >= authoritative_supersession_generation {
                    return Ok(false);
                }
            }
            let enrollment_id = if let Some((_, enrollment_id, _)) = current.as_ref() {
                enrollment_id.clone()
            } else {
                let Some(enrollment_id) = latest_tombstone_enrollment(tx, &pubkey.to_hex())? else {
                    return Ok(false);
                };
                enrollment_id
            };
            upsert_supersession_tx(
                tx,
                &pubkey.to_hex(),
                authoritative_supersession_generation,
                &enrollment_id,
                authoritative_server_seq,
            )
        })
    }
}

/// [`FedStore::rdv_own_registry_name`] on a caller's connection.
pub(super) fn own_registry_name_conn(
    conn: &rusqlite::Connection,
    own: PublicKey,
) -> rusqlite::Result<Option<String>> {
    if !super::pairing::bound(conn)? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT name FROM rdv_own_registry_name
         WHERE own_pubkey_hex = ?1
           AND binding = (SELECT binding FROM qr_account_snapshot WHERE id = 1)",
        rusqlite::params![own.to_hex()],
        |row| row.get::<_, String>(0),
    )
    .optional()
}

/// [`FedStore::rdv_is_tombstoned`] on a caller's connection, so a transaction
/// can evaluate it alongside the rows it re-reads.
pub(super) fn rdv_is_tombstoned_conn(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
) -> rusqlite::Result<bool> {
    let row = conn.query_row(
        RDV_TOMBSTONE_PREDICATE_QUERY,
        rusqlite::params![pubkey_hex],
        row_to_tombstone_predicate,
    )?;
    if !row.history_exists && !row.summary_exists && !row.revision_exists {
        return Ok(false);
    }
    if !row.history_exists
        || !row.summary_exists
        || !row.revision_exists
        || row.summary_revision != row.history_revision
    {
        return Ok(true);
    }
    if row.permanent != Some(0) {
        return Ok(true);
    }
    let Some(maximum) = row.maximum else {
        return Ok(true);
    };
    let Ok(maximum) = maximum.parse::<u64>() else {
        // Still tombstoned (fail closed), but say so: a summary maximum that
        // is not a u64 is store corruption, and an unparsable supersession
        // generation below is already reported as an error.
        tracing::warn!(target: "store", peer_id = %trust_row_fingerprint(pubkey_hex),
            detail = ?maximum,
            "tombstone summary has an invalid maximum generation; treating the key as tombstoned");
        return Ok(true);
    };
    let Some(superseded_through) = row.superseded_through else {
        return Ok(true);
    };
    let superseded_through = superseded_through.parse::<u64>().map_err(|error| {
        domain_error(
            StoreDomain::Supersession,
            &format!("supersession generation is invalid: {error}"),
        )
    })?;
    Ok(maximum >= superseded_through)
}

/// Whether a device that is removed now ([`rdv_is_tombstoned_conn`]) stays so even if the
/// account lists it again. True also if the store can't tell.
pub(super) fn rdv_removal_is_permanent_conn(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM rdv_tombstone_summary
                            WHERE peer_pubkey_hex = ?1 AND permanently_tombstoned = 0)",
        [pubkey_hex],
        |row| row.get(0),
    )
}

/// Whether a device that is removed now stays removed for this enrollment, too: its own
/// removal is among those saved here, or one of them is permanent. Otherwise the removals
/// are of earlier enrollments, and the account ends them when it lists the device again.
/// Without an enrollment nobody can tell, so it stays removed.
pub(super) fn rdv_removal_covers_enrollment_conn(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
    enrollment_id: Option<&str>,
) -> rusqlite::Result<bool> {
    let Some(enrollment_id) = enrollment_id else {
        return Ok(true);
    };
    if rdv_removal_is_permanent_conn(conn, pubkey_hex)? {
        return Ok(true);
    }
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM rdv_tombstones
                        WHERE x25519_pubkey_hex = ?1 AND enrollment_id = ?2)",
        [pubkey_hex, enrollment_id],
        |row| row.get(0),
    )
}

/// Select a stable removal identity for each key admission currently bans.
/// Selection uses payload fields, not arrival order, because cloud replay can
/// deliver the same history in a different order on another computer.
pub(super) fn current_account_tombstones_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Vec<(PublicKey, LocalTombstoneRecord)>> {
    let mut tombstones = Vec::new();
    for key_hex in account_tombstone_keys_conn(conn)? {
        if let Some(record) = current_account_tombstone_conn(conn, &key_hex)? {
            let invalid = |reason: String| domain_error(StoreDomain::Tombstone, &reason);
            let key = PublicKey::from_hex(&key_hex)
                .map_err(|error| invalid(format!("tombstone public key is invalid: {error}")))?;
            tombstones.push((key, record));
        }
    }
    Ok(tombstones)
}

pub(super) fn account_tombstone_keys_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Vec<String>> {
    let mut statement = conn.prepare_cached(
        "SELECT x25519_pubkey_hex FROM rdv_tombstones
         UNION SELECT peer_pubkey_hex FROM rdv_tombstone_summary
         UNION SELECT peer_pubkey_hex FROM rdv_tombstone_revision",
    )?;
    let keys = statement.query_map([], |row| row.get(0))?.collect();
    keys
}

fn current_account_tombstone_conn(
    conn: &rusqlite::Connection,
    key_hex: &str,
) -> rusqlite::Result<Option<LocalTombstoneRecord>> {
    if !rdv_is_tombstoned_conn(conn, key_hex)? {
        return Ok(None);
    }
    controlling_tombstone_conn(conn, key_hex)?
        .ok_or_else(|| {
            domain_error(
                StoreDomain::Tombstone,
                "tombstoned key has no durable removal payload",
            )
        })
        .map(Some)
}

/// The last removal of a device that the account, or another one that this computer moved to,
/// let in anew afterwards. `None` while the device counts as removed, and if this store never
/// saw a removal of it.
pub(super) fn ended_account_tombstone_conn(
    conn: &rusqlite::Connection,
    key_hex: &str,
) -> rusqlite::Result<Option<LocalTombstoneRecord>> {
    if rdv_is_tombstoned_conn(conn, key_hex)? {
        return Ok(None);
    }
    peer_account::newer_removal(
        controlling_tombstone_conn(conn, key_hex)?,
        peer_account::ended_removal(conn, key_hex)?,
    )
}

/// The one removal that stands for all stored removals of a key, whether or not they still count.
pub(super) fn controlling_tombstone_conn(
    conn: &rusqlite::Connection,
    key_hex: &str,
) -> rusqlite::Result<Option<LocalTombstoneRecord>> {
    let invalid = |reason: String| domain_error(StoreDomain::Tombstone, &reason);
    let mut records = Vec::new();
    for (raw, column_generation) in load_tombstone_sql_rows(conn, key_hex)? {
        let record: LocalTombstoneRecord = serde_json::from_str(&raw)
            .map_err(|error| invalid(format!("tombstone deserialization: {error}")))?;
        if record.x25519_pubkey_hex != key_hex
            || record_generation_text(&record) != column_generation.as_deref()
        {
            return Err(invalid(
                "tombstone payload disagrees with its durable columns".into(),
            ));
        }
        let supersession = record
            .supersession_generation
            .as_ref()
            .map(DecimalString::parse_u64)
            .transpose()
            .map_err(|error| invalid(format!("tombstone supersession is invalid: {error}")))?;
        let issued = record
            .issued_at_ms
            .parse_u64()
            .map_err(|error| invalid(format!("tombstone issue time is invalid: {error}")))?;
        let generation = record
            .generation
            .parse_u64()
            .map_err(|error| invalid(format!("tombstone generation is invalid: {error}")))?;
        // A permanent removal dominates generational history. Otherwise
        // the highest supersession generation controls the key; issue time
        // and revoke generation break ties independently of insertion order.
        let rank = (
            supersession.is_some(),
            std::cmp::Reverse(supersession.unwrap_or(0)),
            issued,
            generation,
        );
        records.push((rank, record));
    }
    records.sort_by_key(|(rank, _)| *rank);
    Ok(records.into_iter().next().map(|(_, record)| record))
}

fn replace_own_registry_name_tx(
    tx: &rusqlite::Transaction<'_>,
    own_name: Option<(PublicKey, &str)>,
    binding: Option<&str>,
) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM rdv_own_registry_name", [])?;
    if let (Some((own, name)), Some(binding)) = (own_name, binding) {
        if pairing::approval_binding_matches(tx, binding)? {
            tx.execute(
                "INSERT INTO rdv_own_registry_name (id, own_pubkey_hex, name, binding)
                 VALUES (1, ?1, ?2, ?3)",
                rusqlite::params![own.to_hex(), name, binding],
            )?;
        }
    }
    Ok(())
}

fn bounded_relay_attempt_text(value: &str) -> String {
    let mut end = value.len().min(MAX_RELAY_ATTEMPT_TEXT_BYTES);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

pub(super) fn validate_tombstone(
    record: &LocalTombstoneRecord,
) -> Result<Option<u64>, TombstoneRefusal> {
    record.generation.parse_u64().map_err(|error| {
        TombstoneRefusal::Invalid(format!("tombstone generation is invalid: {error}"))
    })?;
    let supersession = record
        .supersession_generation
        .as_ref()
        .map(DecimalString::parse_u64)
        .transpose()
        .map_err(|error| {
            TombstoneRefusal::Invalid(format!(
                "tombstone supersession generation is invalid: {error}"
            ))
        })?;
    if supersession.is_some() && record.enrollment_id.is_empty() {
        return Err(TombstoneRefusal::Invalid(
            "supersession tombstone enrollment_id is empty".into(),
        ));
    }
    Ok(supersession)
}

fn record_generation_text(record: &LocalTombstoneRecord) -> Option<&str> {
    record
        .supersession_generation
        .as_ref()
        .map(DecimalString::as_str)
}

pub(super) fn backfill_rdv_tombstone_summaries(store: &SqliteStore) -> Result<(), StoreError> {
    store.with_conn(|conn| {
        let marker_exists = |conn: &rusqlite::Connection| {
            conn.query_row(
                "SELECT 1 FROM fed_migration_markers WHERE name = ?1",
                rusqlite::params![RDV_TOMBSTONE_SUMMARY_BACKFILL_MARKER],
                |_| Ok(()),
            )
            .optional()
            .map(|marker| marker.is_some())
        };
        if marker_exists(conn)? {
            return Ok(());
        }
        let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        if marker_exists(&tx)? {
            tx.commit()?;
            return Ok(());
        }

        rebuild_rdv_tombstone_summaries_conn(&tx)?;
        tx.execute(
            "INSERT INTO fed_migration_markers (name, applied_ms) VALUES (?1, ?2)",
            rusqlite::params![
                RDV_TOMBSTONE_SUMMARY_BACKFILL_MARKER,
                sql_seq(now_unix_ms(), "now_unix_ms")?
            ],
        )?;
        tx.commit()?;
        Ok(())
    })
}

pub(super) fn rebuild_rdv_tombstone_summaries_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<()> {
    let peer_keys = {
        let mut statement = conn.prepare(
            "SELECT DISTINCT x25519_pubkey_hex
               FROM rdv_tombstones
              ORDER BY x25519_pubkey_hex",
        )?;
        let keys = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        keys
    };
    conn.execute("DELETE FROM rdv_tombstone_summary", [])?;
    conn.execute("DELETE FROM rdv_tombstone_revision", [])?;
    for peer_key in peer_keys {
        let history = validate_tombstone_history_conn(conn, &peer_key)?;
        conn.execute(
            "INSERT INTO rdv_tombstone_revision (peer_pubkey_hex, history_revision)
             VALUES (?1, 0)",
            rusqlite::params![peer_key],
        )?;
        write_tombstone_summary_conn(conn, &peer_key, 0, &history)?;
    }
    Ok(())
}

impl fmt::Display for TombstoneRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => f.write_str(reason),
            Self::Conflict => {
                f.write_str("conflicting tombstone payload for the same public-key generation")
            }
        }
    }
}

/// Classify `record` against the row already stored for its public key and
/// revoke generation: `None` when no row exists, `Stored` for a replay of the
/// same tombstone, `Refused(Conflict)` for a different one.
///
/// Two records are the same tombstone when their identity fields match:
/// enrollment id, revoke generation, issue time and supersession generation.
/// The stored JSON is decoded and compared field by field rather than byte for
/// byte, so a later change to how a record serializes (a new field that is
/// written by default, a different field order) cannot turn a replay of an
/// already-stored tombstone into a conflict. A stored row whose JSON no longer
/// decodes is treated as a conflict: the row is kept and the new record is not
/// written over it.
fn stored_tombstone_outcome(
    conn: &rusqlite::Connection,
    record: &LocalTombstoneRecord,
) -> rusqlite::Result<Option<TombstoneAppend>> {
    let existing: Option<(String, String)> = conn
        .query_row(
            "SELECT record_json, COALESCE(supersession_generation, '')
               FROM rdv_tombstones
              WHERE x25519_pubkey_hex = ?1 AND generation = ?2",
            rusqlite::params![record.x25519_pubkey_hex, record.generation.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((existing_json, existing_column_generation)) = existing else {
        return Ok(None);
    };
    let expected_column_generation = record
        .supersession_generation
        .as_ref()
        .map_or("", DecimalString::as_str);
    let same = existing_column_generation == expected_column_generation
        && serde_json::from_str::<LocalTombstoneRecord>(&existing_json).is_ok_and(|stored| {
            stored.x25519_pubkey_hex == record.x25519_pubkey_hex
                && stored.enrollment_id == record.enrollment_id
                && stored.generation == record.generation
                && stored.issued_at_ms == record.issued_at_ms
                && stored.supersession_generation == record.supersession_generation
        });
    Ok(Some(if same {
        TombstoneAppend::Stored
    } else {
        TombstoneAppend::Refused(TombstoneRefusal::Conflict)
    }))
}

/// Called only after inserting the row or matching all of its identity fields.
/// A former or different account cannot supply `self` for that row. Once two
/// verified `self` values disagree, no later replay can make either authoritative.
/// A preexisting, unbound permanent removal may have survived an account move,
/// so the device's current account cannot establish which account supplied it.
fn merge_tombstone_self_tx(
    tx: &rusqlite::Transaction<'_>,
    record: &LocalTombstoneRecord,
    binding: Option<&str>,
    removal_self: Option<bool>,
    inserted: bool,
) -> rusqlite::Result<bool> {
    let Some(binding) = binding else {
        return Ok(false);
    };
    Ok(tx.execute(
        "UPDATE rdv_tombstones SET removal_binding = ?4,
             removal_self = CASE
                 WHEN removal_self IS NULL THEN ?5
                 ELSE 2 END
         WHERE x25519_pubkey_hex = ?1 AND enrollment_id = ?2 AND generation = ?3
           AND (removal_binding = ?4 OR (removal_binding IS NULL
                AND (?6 OR supersession_generation IS NOT NULL)))
           AND (removal_self IS NULL OR (removal_self IN (0, 1) AND removal_self != ?5))
           AND EXISTS (SELECT 1 FROM rdv_peer_accounts
                       WHERE peer_pubkey_hex = ?1 AND binding = ?4)",
        rusqlite::params![
            record.x25519_pubkey_hex,
            record.enrollment_id,
            record.generation.as_str(),
            binding,
            removal_self,
            inserted,
        ],
    )? != 0)
}

fn update_tombstone_summary_tx(
    tx: &rusqlite::Transaction<'_>,
    record: &LocalTombstoneRecord,
    appended_generation: Option<u64>,
) -> rusqlite::Result<()> {
    let peer_pubkey_hex = &record.x25519_pubkey_hex;
    let current = tombstone_summary_conn(tx, peer_pubkey_hex, true)?;
    let updated = match current {
        ValidatedTombstoneHistory::Empty => match appended_generation {
            Some(max_generation) => ValidatedTombstoneHistory::Generational {
                max_generation,
                enrollment_id: record.enrollment_id.clone(),
            },
            None => ValidatedTombstoneHistory::Legacy {
                enrollment_id: record.enrollment_id.clone(),
            },
        },
        ValidatedTombstoneHistory::Generational {
            max_generation,
            enrollment_id,
        } => match appended_generation {
            Some(generation) if generation > max_generation => {
                ValidatedTombstoneHistory::Generational {
                    max_generation: generation,
                    enrollment_id: record.enrollment_id.clone(),
                }
            }
            Some(_) => ValidatedTombstoneHistory::Generational {
                max_generation,
                enrollment_id,
            },
            None => ValidatedTombstoneHistory::Legacy {
                enrollment_id: record.enrollment_id.clone(),
            },
        },
        ValidatedTombstoneHistory::Legacy { enrollment_id } => {
            ValidatedTombstoneHistory::Legacy { enrollment_id }
        }
        ValidatedTombstoneHistory::ValidationFailed(reason) => {
            ValidatedTombstoneHistory::ValidationFailed(reason)
        }
    };
    let history_revision = tx.query_row(
        "SELECT history_revision FROM rdv_tombstone_revision
          WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer_pubkey_hex],
        |row| row.get::<_, i64>(0),
    )?;
    write_tombstone_summary_conn(tx, peer_pubkey_hex, history_revision, &updated)
}

fn load_tombstone_sql_rows(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
) -> rusqlite::Result<Vec<(String, Option<String>)>> {
    let mut statement = conn.prepare(
        "SELECT record_json, supersession_generation
         FROM rdv_tombstones
         WHERE x25519_pubkey_hex = ?1
         ORDER BY row_id ASC",
    )?;
    let rows = statement
        .query_map(rusqlite::params![pubkey_hex], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect();
    rows
}

fn tombstone_summary_failure(reason: impl Into<String>) -> ValidatedTombstoneHistory {
    ValidatedTombstoneHistory::ValidationFailed(reason.into())
}

fn summary_text(value: &rusqlite::types::Value) -> Result<Option<&str>, ()> {
    match value {
        rusqlite::types::Value::Null => Ok(None),
        rusqlite::types::Value::Text(value) => Ok(Some(value)),
        _ => Err(()),
    }
}

fn summary_integer(value: &rusqlite::types::Value) -> Result<Option<i64>, ()> {
    match value {
        rusqlite::types::Value::Null => Ok(None),
        rusqlite::types::Value::Integer(value) => Ok(Some(*value)),
        _ => Err(()),
    }
}

fn decode_tombstone_summary_shape(row: &TombstoneSummarySqlRow) -> ValidatedTombstoneHistory {
    let decoded = (|| {
        let classification = summary_text(&row.classification)
            .map_err(|_| "tombstone summary classification is not text")?
            .ok_or("tombstone summary classification is missing")?;
        let maximum =
            summary_text(&row.maximum).map_err(|_| "tombstone summary maximum is not text")?;
        let max_enrollment_id = summary_text(&row.max_enrollment_id)
            .map_err(|_| "tombstone summary maximum enrollment is not text")?;
        let legacy_enrollment_id = summary_text(&row.legacy_enrollment_id)
            .map_err(|_| "tombstone summary legacy enrollment is not text")?;
        let validation_failure = summary_text(&row.validation_failure)
            .map_err(|_| "tombstone summary validation diagnostic is not text")?;
        let permanent = summary_integer(&row.permanent)
            .map_err(|_| "tombstone summary permanent marker is not an integer")?
            .ok_or("tombstone summary permanent marker is missing")?;

        match classification {
            "generational" => {
                let maximum = maximum.ok_or("generational summary has no maximum")?;
                let max_generation = maximum
                    .parse::<u64>()
                    .map_err(|_| "generational summary maximum is not decimal")?;
                if max_generation.to_string() != maximum {
                    return Err("generational summary maximum is not canonical decimal");
                }
                let enrollment_id =
                    max_enrollment_id.ok_or("generational summary has no maximum enrollment")?;
                if legacy_enrollment_id.is_some() || validation_failure.is_some() || permanent != 0
                {
                    return Err("generational summary has impossible class fields");
                }
                Ok(ValidatedTombstoneHistory::Generational {
                    max_generation,
                    enrollment_id: enrollment_id.to_string(),
                })
            }
            "legacy" => {
                let enrollment_id =
                    legacy_enrollment_id.ok_or("legacy summary has no retained enrollment")?;
                if maximum.is_some()
                    || max_enrollment_id.is_some()
                    || validation_failure.is_some()
                    || permanent != 1
                {
                    return Err("legacy summary has impossible class fields");
                }
                Ok(ValidatedTombstoneHistory::Legacy {
                    enrollment_id: enrollment_id.to_string(),
                })
            }
            "validation_failed" => {
                let reason = validation_failure
                    .filter(|reason| !reason.is_empty())
                    .ok_or("validation-failed summary has no diagnostic")?;
                if maximum.is_some()
                    || max_enrollment_id.is_some()
                    || legacy_enrollment_id.is_some()
                    || permanent != 1
                {
                    return Err("validation-failed summary has impossible class fields");
                }
                Ok(ValidatedTombstoneHistory::ValidationFailed(
                    reason.to_string(),
                ))
            }
            _ => Err("tombstone summary classification is unknown"),
        }
    })();
    decoded.unwrap_or_else(tombstone_summary_failure)
}

pub(super) fn tombstone_summary_conn(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
    before_append: bool,
) -> rusqlite::Result<ValidatedTombstoneHistory> {
    let row = conn.query_row(
        RDV_TOMBSTONE_RECONCILIATION_QUERY,
        rusqlite::params![pubkey_hex],
        row_to_tombstone_summary,
    )?;
    if !row.history_exists && !row.summary_exists && !row.revision_exists {
        return Ok(ValidatedTombstoneHistory::Empty);
    }
    if before_append && row.history_exists && !row.summary_exists && row.revision_exists {
        return Ok(match summary_integer(&row.history_revision) {
            Ok(Some(1)) => ValidatedTombstoneHistory::Empty,
            _ => tombstone_summary_failure(
                "first tombstone append has an incoherent history revision",
            ),
        });
    }
    if !row.history_exists || !row.summary_exists || !row.revision_exists {
        return Ok(tombstone_summary_failure(
            "tombstone history, summary, and revision presence disagree",
        ));
    }
    let summary_revision = summary_integer(&row.summary_revision);
    let history_revision = summary_integer(&row.history_revision);
    let revision_matches = match (summary_revision, history_revision, before_append) {
        (Ok(Some(summary)), Ok(Some(history)), false) => summary >= 0 && summary == history,
        (Ok(Some(summary)), Ok(Some(history)), true) => {
            summary >= 0
                && summary
                    .checked_add(1)
                    .is_some_and(|expected| expected == history)
        }
        _ => false,
    };
    if !revision_matches {
        return Ok(tombstone_summary_failure(
            "tombstone summary history revision is stale or malformed",
        ));
    }
    Ok(decode_tombstone_summary_shape(&row))
}

pub(super) fn write_tombstone_summary_conn(
    conn: &rusqlite::Connection,
    peer_pubkey_hex: &str,
    history_revision: i64,
    history: &ValidatedTombstoneHistory,
) -> rusqlite::Result<()> {
    let (classification, maximum, max_enrollment, legacy_enrollment, failure, permanent) =
        match history {
            ValidatedTombstoneHistory::Empty => {
                return Err(counter_error(
                    "cannot persist an empty tombstone summary for present history",
                ));
            }
            ValidatedTombstoneHistory::Generational {
                max_generation,
                enrollment_id,
            } => (
                "generational",
                Some(max_generation.to_string()),
                Some(enrollment_id.as_str()),
                None,
                None,
                0_i64,
            ),
            ValidatedTombstoneHistory::Legacy { enrollment_id } => (
                "legacy",
                None,
                None,
                Some(enrollment_id.as_str()),
                None,
                1_i64,
            ),
            ValidatedTombstoneHistory::ValidationFailed(reason) => (
                "validation_failed",
                None,
                None,
                None,
                Some(reason.as_str()),
                1_i64,
            ),
        };
    conn.execute(
        "INSERT INTO rdv_tombstone_summary
            (peer_pubkey_hex, max_supersession_generation,
             permanently_tombstoned, history_revision, classification,
             max_enrollment_id, legacy_enrollment_id, validation_failure)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
            max_supersession_generation = excluded.max_supersession_generation,
            permanently_tombstoned = excluded.permanently_tombstoned,
            history_revision = excluded.history_revision,
            classification = excluded.classification,
            max_enrollment_id = excluded.max_enrollment_id,
            legacy_enrollment_id = excluded.legacy_enrollment_id,
            validation_failure = excluded.validation_failure",
        rusqlite::params![
            peer_pubkey_hex,
            maximum,
            permanent,
            history_revision,
            classification,
            max_enrollment,
            legacy_enrollment,
            failure,
        ],
    )?;
    Ok(())
}

pub(super) fn validate_tombstone_history_conn(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
) -> rusqlite::Result<ValidatedTombstoneHistory> {
    let rows = load_tombstone_sql_rows(conn, pubkey_hex)?;
    let mut maximum: Option<(u64, String)> = None;
    let mut legacy_enrollment = None;
    for (record_json, column_generation) in rows {
        let record: LocalTombstoneRecord = match serde_json::from_str(&record_json) {
            Ok(record) => record,
            Err(error) => {
                return Ok(ValidatedTombstoneHistory::ValidationFailed(format!(
                    "tombstone deserialization: {error}"
                )));
            }
        };
        if record_generation_text(&record) != column_generation.as_deref() {
            return Ok(ValidatedTombstoneHistory::ValidationFailed(
                "tombstone supersession metadata disagrees with its durable column".into(),
            ));
        }
        let Some(generation) = record.supersession_generation else {
            legacy_enrollment.get_or_insert(record.enrollment_id);
            continue;
        };
        let generation = match generation.parse_u64() {
            Ok(generation) => generation,
            Err(error) => {
                return Ok(ValidatedTombstoneHistory::ValidationFailed(format!(
                    "tombstone supersession generation is invalid: {error}"
                )));
            }
        };
        if maximum
            .as_ref()
            .is_none_or(|(current, _)| generation > *current)
        {
            maximum = Some((generation, record.enrollment_id));
        }
    }
    if let Some(enrollment_id) = legacy_enrollment {
        return Ok(ValidatedTombstoneHistory::Legacy { enrollment_id });
    }
    Ok(match maximum {
        Some((max_generation, enrollment_id)) => ValidatedTombstoneHistory::Generational {
            max_generation,
            enrollment_id,
        },
        None => ValidatedTombstoneHistory::Empty,
    })
}

fn supersession_tuple_conn(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
) -> rusqlite::Result<Option<(u64, Option<String>)>> {
    conn.query_row(
        "SELECT superseded_through_generation, reenrollment_enrollment_id
         FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
        rusqlite::params![pubkey_hex],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
    )
    .optional()?
    .map(|(generation, enrollment_id)| {
        let generation = generation.parse::<u64>().map_err(|error| {
            domain_error(
                StoreDomain::Supersession,
                &format!("supersession generation is invalid: {error}"),
            )
        })?;
        Ok((generation, enrollment_id))
    })
    .transpose()
}

fn supersession_generation_conn(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
) -> rusqlite::Result<Option<u64>> {
    Ok(supersession_tuple_conn(conn, pubkey_hex)?.map(|(generation, _)| generation))
}

fn reenrollment_reset_required(
    max_tombstone_generation: u64,
    current: Option<&(u64, Option<String>)>,
    incoming_generation: u64,
    incoming_enrollment_id: &str,
) -> bool {
    let Some((stored_generation, Some(stored_enrollment_id))) = current else {
        return true;
    };
    if stored_enrollment_id.is_empty() {
        return true;
    }
    if incoming_generation <= *stored_generation {
        return false;
    }
    if *stored_generation <= max_tombstone_generation {
        return true;
    }
    stored_enrollment_id != incoming_enrollment_id
}

fn validate_authoritative_reenrollment_shape(
    generation: Option<u64>,
    enrollment_id: Option<&str>,
    reenrolled_after_tombstone: bool,
) -> Result<(), StoreError> {
    if generation.is_some() && enrollment_id.is_none_or(str::is_empty) {
        return Err(StoreError::Backend(
            "authoritative supersession row has no enrollment_id".into(),
        ));
    }
    if reenrolled_after_tombstone && generation.is_none() {
        return Err(StoreError::Backend(
            "sticky re-enrollment row has no supersession generation".into(),
        ));
    }
    Ok(())
}

fn durable_reenrollment_authority_matches(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
    incoming_enrollment_id: &str,
    allow_verified: bool,
) -> rusqlite::Result<bool> {
    let roster = conn
        .query_row(
            "SELECT provenance, reenrollment_enrollment_id
             FROM roster WHERE peer_pubkey_hex = ?1",
            rusqlite::params![pubkey_hex],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .optional()?;
    Ok(roster.is_some_and(|(provenance, enrollment_id)| {
        (provenance == "local_pending" || (allow_verified && provenance == "local_verified"))
            && enrollment_id.as_deref() == Some(incoming_enrollment_id)
    }))
}

fn reconcile_authoritative_supersession_tx(
    tx: &rusqlite::Transaction<'_>,
    pubkey_hex: &str,
    generation: u64,
    enrollment_id: &str,
    server_seq: u64,
    reenrolled_after_tombstone: bool,
) -> rusqlite::Result<RdvSupersessionDisposition> {
    if reenrolled_after_tombstone
        && !durable_reenrollment_authority_matches(tx, pubkey_hex, enrollment_id, true)?
    {
        return Err(domain_error(
            StoreDomain::Supersession,
            "sticky re-enrollment lineage changed after trust-reset preflight",
        ));
    }
    let history = tombstone_summary_conn(tx, pubkey_hex, false)?;
    if let ValidatedTombstoneHistory::Generational { max_generation, .. } = &history {
        if generation > *max_generation {
            let current = supersession_tuple_conn(tx, pubkey_hex)?;
            if reenrollment_reset_required(
                *max_generation,
                current.as_ref(),
                generation,
                enrollment_id,
            ) && !durable_reenrollment_authority_matches(
                tx,
                pubkey_hex,
                enrollment_id,
                reenrolled_after_tombstone,
            )? {
                // The preflight and this IMMEDIATE transaction are separate. A
                // concurrent lineage advance can change the tuple between them,
                // so commit revalidates that every reset-requiring advance still
                // has its matching durable Pending downgrade.
                return Err(domain_error(
                    StoreDomain::Supersession,
                    "authoritative supersession lineage changed after trust-reset preflight",
                ));
            }
        }
    }
    upsert_supersession_tx(tx, pubkey_hex, generation, enrollment_id, server_seq)?;
    let actual_generation = supersession_generation_conn(tx, pubkey_hex)?.ok_or_else(|| {
        domain_error(
            StoreDomain::Supersession,
            "authoritative supersession upsert did not leave a durable watermark",
        )
    })?;
    Ok(match history {
        ValidatedTombstoneHistory::Empty => RdvSupersessionDisposition::Clearable {
            superseded_through_generation: actual_generation,
        },
        ValidatedTombstoneHistory::Generational {
            max_generation,
            enrollment_id,
        } if max_generation >= actual_generation => RdvSupersessionDisposition::Tombstoned {
            supersession_generation: Some(max_generation),
            enrollment_id,
        },
        ValidatedTombstoneHistory::Generational { .. } => RdvSupersessionDisposition::Clearable {
            superseded_through_generation: actual_generation,
        },
        ValidatedTombstoneHistory::Legacy { enrollment_id } => {
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: None,
                enrollment_id,
            }
        }
        ValidatedTombstoneHistory::ValidationFailed(reason) => {
            RdvSupersessionDisposition::ValidationFailed { reason }
        }
    })
}

fn latest_tombstone_enrollment(
    tx: &rusqlite::Transaction<'_>,
    pubkey_hex: &str,
) -> rusqlite::Result<Option<String>> {
    tx.query_row(
        "SELECT enrollment_id FROM rdv_tombstones
         WHERE x25519_pubkey_hex = ?1 ORDER BY row_id DESC LIMIT 1",
        rusqlite::params![pubkey_hex],
        |row| row.get(0),
    )
    .optional()
}

fn upsert_supersession_tx(
    tx: &rusqlite::Transaction<'_>,
    pubkey_hex: &str,
    generation: u64,
    enrollment_id: &str,
    server_seq: u64,
) -> rusqlite::Result<bool> {
    let generation_sql = generation.to_string();
    let server_seq_sql = server_seq.to_string();
    let current: Option<(String, String, String)> = tx
        .query_row(
            "SELECT superseded_through_generation, reenrollment_enrollment_id,
                    authoritative_server_seq
             FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
            rusqlite::params![pubkey_hex],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((current_generation, current_enrollment, current_seq)) = current {
        let current_generation = current_generation.parse::<u64>().map_err(|error| {
            domain_error(
                StoreDomain::Supersession,
                &format!("supersession generation is invalid: {error}"),
            )
        })?;
        let current_seq = current_seq.parse::<u64>().map_err(|error| {
            domain_error(
                StoreDomain::Supersession,
                &format!("authoritative server_seq is invalid: {error}"),
            )
        })?;
        if current_generation > generation {
            return Ok(false);
        }
        if current_generation == generation {
            if current_enrollment != enrollment_id {
                return Err(domain_error(
                    StoreDomain::Supersession,
                    "conflicting authoritative enrollment at the same supersession generation",
                ));
            }
            if current_seq >= server_seq {
                return Ok(false);
            }
        }
    }
    let before = super::consent_key::voucher_before(tx, pubkey_hex)?;
    let changed = tx.execute(
        "INSERT INTO rdv_supersession
             (peer_pubkey_hex, superseded_through_generation,
              reenrollment_enrollment_id, authoritative_server_seq)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
             superseded_through_generation = excluded.superseded_through_generation,
             reenrollment_enrollment_id = excluded.reenrollment_enrollment_id,
             authoritative_server_seq = excluded.authoritative_server_seq",
        rusqlite::params![pubkey_hex, generation_sql, enrollment_id, server_seq_sql],
    )?;
    super::consent_key::voucher_after(tx, pubkey_hex, before)?;
    Ok(changed == 1)
}

/// The `rdv_candidates` key of one candidate: its kind's wire spelling and
/// its address. The kind is spelled out here rather than taken from `Debug`,
/// so renaming a Rust variant cannot change stored keys; the spellings match
/// the lowercase wire names that migration v10 also used.
fn candidate_key(candidate: &Candidate) -> String {
    use fed_core::rdv::CandidateKind;
    let kind = match candidate.kind {
        CandidateKind::Lan => "lan",
        CandidateKind::Public => "public",
        CandidateKind::Relay => "relay",
    };
    format!("{kind}|{}", candidate.addr.as_deref().unwrap_or(""))
}

fn prepare_candidate_row(
    peer: PublicKey,
    candidates: &[Candidate],
) -> Result<PreparedCandidateRow, StoreError> {
    let mut generation = None;
    let candidates = candidates
        .iter()
        .map(|candidate| {
            let candidate_generation = candidate
                .generation
                .parse_u64()
                .map_err(|error| StoreError::Backend(format!("candidate generation: {error}")))?;
            generation = generation.max(Some(candidate_generation));
            let candidate_json = serde_json::to_string(candidate)
                .map_err(|e| StoreError::Backend(format!("candidate serialization: {e}")))?;
            Ok((candidate_key(candidate), candidate_json))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    Ok(PreparedCandidateRow {
        peer_hex: peer.to_hex(),
        received_at_ms: decimal_sql_value(now_unix_ms(), "candidate receipt timestamp")?,
        generation,
        candidates,
    })
}

fn replace_candidate_row(
    conn: &rusqlite::Connection,
    row: &PreparedCandidateRow,
) -> rusqlite::Result<()> {
    // rdv-wire §5 gives every accepted set a candidate generation; §5.1
    // includes a relay candidate even for offline devices. An empty set carries
    // no version, so only explicit withdrawal/snapshot absence removes stored candidates.
    let Some(incoming_generation) = row.generation else {
        tracing::debug!(target: "store", peer_id = %trust_row_fingerprint(&row.peer_hex),
            "empty registry set carries no candidate information");
        return Ok(());
    };
    let mut stmt = conn
        .prepare_cached("SELECT candidate_json FROM rdv_candidates WHERE peer_pubkey_hex = ?1")?;
    let mut current_generation = None;
    for candidate in stmt.query_map([&row.peer_hex], |row| row.get::<_, String>(0))? {
        // One that can't be decoded must not keep new ones out.
        let Ok(candidate) = serde_json::from_str::<Candidate>(&candidate?) else {
            continue;
        };
        let generation = candidate.generation.parse_u64().map_err(|error| {
            domain_error(
                StoreDomain::Rendezvous,
                &format!("candidate generation: {error}"),
            )
        })?;
        current_generation =
            Some(current_generation.map_or(generation, |current: u64| current.max(generation)));
    }
    if current_generation.is_some_and(|current| incoming_generation <= current) {
        return Ok(());
    }
    drop(stmt);
    conn.prepare_cached("DELETE FROM rdv_candidates WHERE peer_pubkey_hex = ?1")?
        .execute(rusqlite::params![row.peer_hex])?;
    // The stored rows were deleted above, so this conflict clause never
    // compares against an older set: it only settles two candidates in this
    // one incoming set that share a key, keeping the higher generation.
    // Protection against an older set replacing a newer one is the
    // generation check before the delete.
    let mut insert = conn.prepare_cached(
        "INSERT INTO rdv_candidates
             (peer_pubkey_hex, candidate_key, candidate_json, updated_ms, received_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(peer_pubkey_hex, candidate_key) DO UPDATE SET
                 candidate_json = excluded.candidate_json,
                 updated_ms = excluded.updated_ms,
                 received_at_ms = excluded.received_at_ms
             WHERE length(json_extract(excluded.candidate_json, '$.generation'))
                       > length(json_extract(rdv_candidates.candidate_json, '$.generation'))
                OR (length(json_extract(excluded.candidate_json, '$.generation'))
                       = length(json_extract(rdv_candidates.candidate_json, '$.generation'))
                    AND json_extract(excluded.candidate_json, '$.generation')
                        >= json_extract(rdv_candidates.candidate_json, '$.generation'))",
    )?;
    for (candidate_key, candidate_json) in &row.candidates {
        insert.execute(rusqlite::params![
            row.peer_hex,
            candidate_key,
            candidate_json,
            row.received_at_ms,
            row.received_at_ms
        ])?;
    }
    Ok(())
}

fn purge_candidates_absent_from(
    conn: &rusqlite::Connection,
    present: &[PublicKey],
) -> rusqlite::Result<()> {
    if present.is_empty() {
        conn.execute("DELETE FROM rdv_candidates", [])?;
        conn.execute("DELETE FROM rdv_registry_approval_keys", [])?;
        conn.execute("DELETE FROM rdv_registry_platform WHERE peer_pubkey_hex NOT IN (SELECT peer_pubkey_hex FROM roster)", [])?;
        return Ok(());
    }
    let placeholders = std::iter::repeat_n("?", present.len())
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("DELETE FROM rdv_candidates WHERE peer_pubkey_hex NOT IN ({placeholders})");
    let values = present
        .iter()
        .map(|pubkey| rusqlite::types::Value::Text(pubkey.to_hex()))
        .collect::<Vec<_>>();
    conn.execute(&sql, rusqlite::params_from_iter(&values))?;
    conn.execute(
        &format!(
            "DELETE FROM rdv_registry_approval_keys WHERE peer_pubkey_hex NOT IN ({placeholders})"
        ),
        rusqlite::params_from_iter(&values),
    )?;
    conn.execute(&format!("DELETE FROM rdv_registry_platform WHERE peer_pubkey_hex NOT IN ({placeholders}) AND peer_pubkey_hex NOT IN (SELECT peer_pubkey_hex FROM roster)"), rusqlite::params_from_iter(&values))?;
    Ok(())
}
