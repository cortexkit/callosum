use super::{shared_permissions::with_membership_snapshot, *};

/// Only an accepted release-build proof can earn a build class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildClass {
    Production,
}

/// Durable proof state, separate from the operator's device-class projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterAttestation {
    pub public_key: Option<[u8; 65]>,
    pub counter: Option<u32>,
    pub build_class: Option<BuildClass>,
}

/// The roster's proof for a check of a session: the kind that the row names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionProofRow {
    Absent,
    /// The key with its counter, which a damaged row may lack.
    AppAttest([u8; 65], Option<u32>),
    Android([u8; 65], crate::android_proof::ProofState),
}

/// The accepted proof of the genuine app that came with a phone's current
/// pairing. Every new pairing replaces or clears the stored proof, so a proof
/// of an earlier one never shows up here. Two reads are equal only if neither
/// the pairing nor its proof was replaced in between.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingProof {
    /// Lets the caller see that the roster entry it holds is of this pairing.
    pub roster_version: u64,
    ceremony_counter: u64,
    public_key: [u8; 65],
}

/// What the store holds about the proof of a phone's current pairing.
#[derive(Debug)]
pub enum StoredPairingProof {
    /// None, or one that doesn't count.
    Absent,
    /// An Android proof that is right so far, but no copy of Google's list of
    /// withdrawn keys was there to check it. It allows nothing yet.
    Waiting,
    Accepted(PairingProof),
}

pub(super) fn pairing_roster_identity(
    conn: &rusqlite::Connection,
    key: PublicKey,
) -> rusqlite::Result<(u64, Option<String>)> {
    conn.prepare_cached(
        "SELECT ceremony_counter, peer_machine_id FROM roster WHERE peer_pubkey_hex = ?1",
    )?
    .query_row([key.to_hex()], |row| {
        Ok((
            nonnegative_i64(row.get(0)?, "ceremony_counter")?,
            row.get(1)?,
        ))
    })
}

fn account_fact(read: rusqlite::Result<bool>) -> Option<bool> {
    read.map_err(|error| {
        tracing::warn!(target: "store", %error,
            "could not look up which computers are on this account; leaving that out of the answer");
    })
    .ok()
}

pub(super) fn paired_devices_snapshot_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Vec<PairedDeviceState>> {
    let mut devices = Vec::new();
    for (key, entry) in roster_entries_conn(conn)? {
        let (ceremony_counter, machine_id) = pairing_roster_identity(conn, key)?;
        devices.push(PairedDeviceState {
            key,
            entry,
            ceremony_counter,
            machine_id,
            tombstoned: rdv_is_tombstoned_conn(conn, &key.to_hex())?,
        });
    }
    Ok(devices)
}

/// One paired peer's key, declared class and stored display name, read from a
/// single store snapshot.
pub struct PairedDeviceNameRow {
    pub key: PublicKey,
    pub class: Option<DeviceClass>,
    pub name: Option<String>,
}

impl FedStore {
    /// Publish only observations of the still-verified computer incarnation.
    /// The version check prevents an in-flight catalog resurrecting revoked data.
    pub fn save_peer_catalog(
        &self,
        peer: PublicKey,
        roster_version: u64,
        catalog: &[u8],
        observed_ms: u64,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            let entry = roster_entry_conn(tx, &peer.to_hex())?;
            if !entry.is_some_and(|entry| {
                entry.roster_version == roster_version
                    && entry.effective_verified()
                    && entry.device_class == Some(DeviceClass::Computer)
            }) || rdv_is_tombstoned_conn(tx, &peer.to_hex())?
            {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO peer_catalogs (peer_pubkey_hex, roster_version, catalog, observed_ms)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                 roster_version = excluded.roster_version, catalog = excluded.catalog,
                 observed_ms = excluded.observed_ms, away_since_ms = NULL",
                rusqlite::params![
                    peer.to_hex(),
                    sql_integer(roster_version)?,
                    catalog,
                    sql_integer(observed_ms)?
                ],
            )?;
            Ok(true)
        })
    }

    pub fn peer_catalog(&self, peer: PublicKey) -> Result<Option<(Vec<u8>, u64)>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let entry = roster_entry_conn(&tx, &peer.to_hex())?;
            if !entry.is_some_and(|entry| {
                entry.effective_verified() && entry.device_class == Some(DeviceClass::Computer)
            }) || rdv_is_tombstoned_conn(&tx, &peer.to_hex())?
            {
                return Ok(None);
            }
            tx.query_row(
                "SELECT catalog, COALESCE(away_since_ms, ?2) FROM peer_catalogs WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex(), sql_integer(now_unix_ms())?],
                |row| {
                    Ok((
                        row.get(0)?,
                        nonnegative_i64(row.get(1)?, "catalog observed_ms")?,
                    ))
                },
            )
            .optional()
        })
    }

    pub fn delete_peer_catalog(&self, peer: PublicKey) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            tx.execute(
                "DELETE FROM peer_catalogs WHERE peer_pubkey_hex = ?1",
                [peer.to_hex()],
            )?;
            Ok(())
        })
    }

    pub fn mark_peer_catalog_away(&self, peer: PublicKey, since: u64) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            tx.execute("UPDATE peer_catalogs SET away_since_ms = COALESCE(away_since_ms, ?2) WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex(), sql_integer(since)?])?;
            Ok(())
        })
    }

    /// What the store knows about one pairing, from a single snapshot.
    ///
    /// Every call to a module that needs the caller's scope reads this first, so
    /// it uses the read pool: it doesn't wait for the disk flush of a write that
    /// has nothing to do with it. An unpairing that was committed before the
    /// read begins is always seen.
    pub fn paired_device_snapshot(
        &self,
        key: PublicKey,
    ) -> Result<Option<PairedDeviceState>, StoreError> {
        self.store.with_read(|conn| {
            let Some(entry) = roster_entry_conn(conn, &key.to_hex())? else {
                return Ok(None);
            };
            let (ceremony_counter, machine_id) = pairing_roster_identity(conn, key)?;
            Ok(Some(PairedDeviceState {
                key,
                entry,
                ceremony_counter,
                machine_id,
                tombstoned: rdv_is_tombstoned_conn(conn, &key.to_hex())?,
            }))
        })
    }

    pub fn federated_scope_known_peers(&self) -> Result<Vec<PublicKey>, StoreError> {
        self.store.with_conn(|conn| {
            conn.prepare("SELECT peer_pubkey_hex FROM federated_scope_epochs")?
                .query_map([], |row| {
                    let key: String = row.get(0)?;
                    PublicKey::from_hex(&key)
                        .map_err(|error| domain_error(StoreDomain::Roster, &error.to_string()))
                })?
                .collect()
        })
    }

    /// Keep scope epochs monotone even across unpairing, re-pairing and restarts.
    /// The facts include verification, so loss and return each retire old routes.
    pub fn federated_scope_epoch(&self, peer: PublicKey, facts: &str) -> Result<u64, StoreError> {
        self.scope_epoch(peer, facts, false)
    }

    /// The epoch to use after the CortexKit service refused the stored one because
    /// it knows a later one. It is a new one even if the facts are the same.
    pub fn federated_scope_epoch_after_refusal(
        &self,
        peer: PublicKey,
        facts: &str,
    ) -> Result<u64, StoreError> {
        self.scope_epoch(peer, facts, true)
    }

    /// A new epoch is at least the time in ms. The service remembers the highest
    /// epoch of each scope while it runs, but this database can go back to an older
    /// copy, and counting on from there would name epochs that are over.
    fn scope_epoch(
        &self,
        peer: PublicKey,
        facts: &str,
        stored_is_refused: bool,
    ) -> Result<u64, StoreError> {
        with_write_transaction(self, |tx| {
            let previous: Option<(i64, String)> = tx
                .query_row(
                    "SELECT epoch, facts FROM federated_scope_epochs WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer.to_hex()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let next = match previous {
                Some((epoch, previous_facts)) if previous_facts == facts && !stored_is_refused => {
                    return nonnegative_i64(epoch, "federated scope epoch")
                }
                Some((epoch, _)) => epoch.checked_add(1).ok_or_else(|| {
                    domain_error(StoreDomain::Roster, "federated scope epoch overflow")
                })?,
                None => 1,
            };
            let epoch = next.max(i64::try_from(now_unix_ms()).unwrap_or(0));
            tx.execute(
                "INSERT INTO federated_scope_epochs (peer_pubkey_hex, epoch, facts)
                 VALUES (?1, ?2, ?3) ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                 epoch = excluded.epoch, facts = excluded.facts",
                rusqlite::params![peer.to_hex(), epoch, facts],
            )?;
            nonnegative_i64(epoch, "federated scope epoch")
        })
    }

    /// Read proof state without publishing it into runtime/session projections.
    /// A missing roster row is distinct from an existing row with NULL proof.
    pub fn roster_attestation(
        &self,
        peer: PublicKey,
    ) -> Result<Option<RosterAttestation>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT attest_public_key, attest_counter, build_class FROM roster WHERE peer_pubkey_hex = ?1",
                [peer.to_hex()],
                |row| {
                    let bytes: Option<Vec<u8>> = row.get(0)?;
                    let public_key = bytes.map(|bytes| bytes.try_into().map_err(|_| rusqlite::Error::InvalidQuery)).transpose()?;
                    let class: Option<String> = row.get(2)?;
                    let build_class = match class.as_deref() {
                        None => None,
                        Some("production") => Some(BuildClass::Production),
                        Some(_) => return Err(rusqlite::Error::InvalidQuery),
                    };
                    Ok(RosterAttestation { public_key, counter: row.get(1)?, build_class })
                },
            ).optional()
        })
    }

    /// What a session of this phone has to be checked against. The row's own
    /// format decides, so a frame can't choose the kind of its check.
    pub fn session_proof_row(&self, peer: PublicKey) -> Result<SessionProofRow, StoreError> {
        self.store.with_conn(|conn| {
            let peer_hex = peer.to_hex();
            let row = conn
                .query_row(
                    "SELECT attest_format IS NULL, attest_public_key, attest_counter
                     FROM roster WHERE peer_pubkey_hex = ?1",
                    [&peer_hex],
                    |row| {
                        Ok((
                            row.get::<_, bool>(0)?,
                            row.get::<_, Option<Vec<u8>>>(1)?,
                            row.get::<_, Option<u32>>(2)?,
                        ))
                    },
                )
                .optional()?;
            let Some((app_attest, Some(key), counter)) = row else {
                return Ok(SessionProofRow::Absent);
            };
            let key = key.try_into().map_err(|_| rusqlite::Error::InvalidQuery)?;
            if app_attest {
                return Ok(SessionProofRow::AppAttest(key, counter));
            }
            Ok(
                match super::android_proof::stored_proof_conn(conn, &peer_hex)? {
                    Some(proof) if proof.public_key == Some(key) => {
                        SessionProofRow::Android(key, proof.state)
                    }
                    _ => SessionProofRow::Absent,
                },
            )
        })
    }

    /// The proof of the genuine app that belongs to the phone's current pairing.
    pub fn pairing_proof(&self, peer: PublicKey) -> Result<StoredPairingProof, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let peer_hex = peer.to_hex();
            let Some(entry) = roster_entry_conn(&tx, &peer_hex)?
                .filter(|entry| entry.device_class == Some(DeviceClass::Phone))
            else {
                return Ok(StoredPairingProof::Absent);
            };
            let android = super::android_proof::stored_proof_conn(&tx, &peer_hex)?;
            let (app_attest, key, build_class) = tx.query_row(
                "SELECT attest_format IS NULL, attest_public_key, build_class
                 FROM roster WHERE peer_pubkey_hex = ?1",
                [&peer_hex],
                |row| {
                    Ok((
                        row.get::<_, bool>(0)?,
                        row.get::<_, Option<Vec<u8>>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                },
            )?;
            let Some(key) = key.filter(|_| build_class.as_deref() == Some("production")) else {
                let waits = android
                    .is_some_and(|proof| proof.state == crate::android_proof::ProofState::Waiting);
                return Ok(if waits {
                    StoredPairingProof::Waiting
                } else {
                    StoredPairingProof::Absent
                });
            };
            let public_key = key.try_into().map_err(|_| rusqlite::Error::InvalidQuery)?;
            if !app_attest
                && !android.is_some_and(|proof| {
                    proof.state == crate::android_proof::ProofState::Accepted
                        && proof.public_key == Some(public_key)
                })
            {
                return Ok(StoredPairingProof::Absent);
            }
            Ok(StoredPairingProof::Accepted(PairingProof {
                roster_version: entry.roster_version,
                ceremony_counter: pairing_roster_identity(&tx, peer)?.0,
                public_key,
            }))
        })
    }

    /// Replace or clear proof at enrollment. QR grants share the transactional
    /// implementation below so trust and its proof become visible together.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn roster_set_attestation(
        &self,
        peer: PublicKey,
        key: Option<&fed_core::app_attest::AttestedKey>,
    ) -> Result<bool, StoreError> {
        self.store
            .with_conn(|conn| roster_set_attestation_conn(conn, peer, key))
    }

    /// Persist a verified assertion only if both its key and prior counter still
    /// match. Including the key fences an assertion racing with re-enrollment.
    pub fn roster_advance_attest_counter(
        &self,
        peer: PublicKey,
        public_key: &[u8; 65],
        previous: u32,
        next: u32,
    ) -> Result<bool, StoreError> {
        if next <= previous {
            return Ok(false);
        }
        self.store.with_conn(|conn| {
            conn.execute(
                "UPDATE roster SET attest_counter = ?4
                 WHERE peer_pubkey_hex = ?1 AND attest_public_key = ?2 AND attest_counter = ?3 AND attest_counter < ?4",
                rusqlite::params![peer.to_hex(), public_key.as_slice(), previous, next],
            ).map(|changed| changed == 1)
        })
    }

    /// Load every durable roster row in a stable order for the startup replay
    /// barrier. The full entry is returned so runtime publication cannot lose
    /// provenance or version information.
    pub fn roster_entries(&self) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        self.roster_entries_reads.fetch_add(1, Ordering::SeqCst);
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RosterRead) {
            return Err(StoreError::Backend(
                "fault hook rejected roster read".to_string(),
            ));
        }
        self.store.with_conn(roster_entries_conn)
    }

    /// Load one peer's current roster projection.
    pub fn roster_entry(&self, peer: PublicKey) -> Result<Option<RosterEntry>, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        self.roster_entry_reads.fetch_add(1, Ordering::SeqCst);
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RosterRead) {
            return Err(StoreError::Backend(
                "fault hook rejected roster read".to_string(),
            ));
        }
        let peer_hex = peer.to_hex();
        self.store
            .with_conn(|conn| roster_entry_conn(conn, &peer_hex))
    }

    /// CRUD aliases keep the store surface explicit for callers that do not
    /// need to know that every update is a versioned commit.
    pub fn roster_get(&self, peer: PublicKey) -> Result<Option<RosterEntry>, StoreError> {
        self.roster_entry(peer)
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn roster_read_counts(&self) -> (usize, usize) {
        (
            self.roster_entries_reads.load(Ordering::SeqCst),
            self.roster_entry_reads.load(Ordering::SeqCst),
        )
    }

    pub fn roster_delete(&self, peer: PublicKey) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            // The row's learned facts go in the same transaction, by explicit
            // DELETE rather than relying on the foreign-key cascade: the
            // per-kind key rows first, then the facts row they hang from.
            let transaction =
                rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let hex = peer.to_hex();
            let before = super::consent_key::voucher_before(&transaction, &hex)?;
            delete_peer_projections_conn(&transaction, &hex)?;
            transaction.execute(
                "DELETE FROM peer_keys WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex()],
            )?;
            transaction.execute(
                "DELETE FROM peer_facts WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex()],
            )?;
            super::pairing_cli::note_retired_version_tx(&transaction, &hex)?;
            transaction.execute(
                "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex()],
            )?;
            super::consent_key::voucher_after(&transaction, &hex, before)?;
            if hub_local::hello_role_state(&transaction)?.1 {
                self.commit_hub_hello(transaction)
            } else {
                transaction.commit()
            }
        })?;
        self.management_signals.pairing_changed();
        Ok(())
    }

    /// The row's `ceremony_counter`, which the session path captures before it
    /// reads the peer's hello, or `None` without a row. A later session write
    /// is skipped if a pairing ceremony has stamped the row since.
    pub fn roster_ceremony_counter(&self, peer: PublicKey) -> Result<Option<i64>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex()],
                |row| row.get(0),
            )
            .optional()
        })
    }

    /// Read eligibility and the pairing fence from one fresh SQLite snapshot,
    /// so a concurrent re-pair cannot combine a new ceremony counter with an old class.
    pub fn paired_devices_snapshot(&self) -> Result<Vec<PairedDeviceState>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let devices = paired_devices_snapshot_conn(&tx)?;
            tx.commit()?;
            Ok(devices)
        })
    }

    /// `account_for` is the local key when the caller can see account details.
    pub fn paired_computers(
        &self,
        includes: impl Fn(&str) -> bool,
        account_for: Option<PublicKey>,
    ) -> Result<Computers, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let bound = account_for.is_some() && account_fact(pairing::bound(&tx)) == Some(true);
            let mut paired = Vec::new();
            let mut paired_ids = std::collections::HashSet::new();
            let mut introduced = super::introduce::introduced_computers_conn(&tx)?;
            let ended_by_return = if account_for.is_some() {
                super::cpair::computers_ended_by_own_rejoin(&tx)?
            } else {
                Default::default()
            };
            for device in paired_devices_snapshot_conn(&tx)? {
                if device.tombstoned
                    || !device.entry.effective_verified()
                    || device.entry.device_class != Some(DeviceClass::Computer)
                {
                    continue;
                }
                let Some(machine_id) = device.machine_id else {
                    continue;
                };
                paired_ids.insert(machine_id.clone());
                if !includes(&machine_id) {
                    continue;
                }
                let introduced_by = introduced.remove(device.key.as_bytes());
                let same_account = if bound {
                    account_fact(
                        super::pairing::live_device_on_bound_list(&tx, device.key)
                            .map(|member| member.is_some()),
                    )
                } else {
                    None
                };
                paired.push(PairedComputer {
                    key: device.key,
                    machine_id,
                    name: super::paired_devices::paired_device_name_conn(&tx, device.key)?,
                    paired_by_person: device.entry.provenance
                        == Provenance::Local(LocalTrust::Verified)
                        && device.ceremony_counter > 0
                        // With an approval by code or from a phone, a person confirmed
                        // this computer on one of their own devices.
                        && introduced_by
                            .as_ref()
                            .is_none_or(|by| by.kind != super::IntroducerKind::Computer),
                    introduced_by,
                    same_account,
                    // A computer outside the account didn't see this one's removal.
                    ended_by_return: same_account == Some(true)
                        && ended_by_return.contains(&device.key.to_hex()),
                });
            }
            let mut removed = Vec::new();
            if account_for.is_some() {
                // A computer that was started as a new one keeps its machine id and has a new
                // key. The removal of its former key says nothing about it.
                removed = removed_computers_conn(&tx)?;
                removed.retain(|computer| {
                    includes(&computer.machine_id) && !paired_ids.contains(&computer.machine_id)
                });
            }
            // While this computer stands outside the shared permissions, its work isn't
            // confirmed for the account that it's in now.
            let inside = super::shared_permissions::is_outside(&tx).is_ok_and(|outside| !outside);
            let own_enrollment_id = account_for.filter(|_| bound && inside).and_then(|own| {
                pairing::own_enrollment_on_bound_list(&tx, own)
                    .ok()
                    .flatten()
            });
            // Read the name here too, so it describes the same account as the id.
            let own_account_name = account_for
                .and_then(|own| match rendezvous::own_registry_name_conn(&tx, own) {
                    Ok(name) => name,
                    Err(error) => {
                        tracing::warn!(target: "store", %error,
                            "could not read this computer's account name; leaving the name out");
                        None
                    }
                })
                .map(|name| fed_core::pairing::display_safe(&name))
                .filter(|name| !name.is_empty());
            let (own_account, left_account) = match account_for {
                Some(_) => (
                    super::shared_permissions::current_account(&tx)?,
                    super::shared_permissions::left_account(&tx)?,
                ),
                None => (None, None),
            };
            tx.commit()?;
            Ok(Computers {
                paired,
                removed,
                own_account,
                left_account,
                own_enrollment_id,
                own_account_name,
            })
        })
    }

    /// Read key, class and stored display name of every paired peer now on one
    /// store snapshot: effectively verified on the roster and not tombstoned.
    /// A caller that matches names against a device list must not combine a
    /// retired roster row from one moment with a name from a later one.
    pub fn paired_device_name_rows(&self) -> Result<Vec<PairedDeviceNameRow>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut rows = Vec::new();
            for (key, entry) in roster_entries_conn(&tx)? {
                if !entry.effective_verified() || rdv_is_tombstoned_conn(&tx, &key.to_hex())? {
                    continue;
                }
                rows.push(PairedDeviceNameRow {
                    key,
                    class: entry.device_class,
                    name: super::paired_devices::paired_device_name_conn(&tx, key)?,
                });
            }
            tx.commit()?;
            Ok(rows)
        })
    }

    /// Keep removals, pairing eligibility, ceremony counters and approvals on
    /// one store snapshot. A re-pair resets the approvals with the counter.
    pub fn paired_devices_account_snapshot(
        &self,
        include_approvals: bool,
    ) -> Result<PairedDevicesSnapshot, StoreError> {
        with_membership_snapshot(self, include_approvals, |tx, outside, membership| {
            let devices = paired_devices_snapshot_conn(tx)?
                .into_iter()
                .map(|device| {
                    let approvals = if include_approvals
                        && device.entry.effective_verified()
                        && !device.tombstoned
                    {
                        sharing::sharing_approvals_conn(tx, device.key)?
                    } else {
                        SharingApprovals::new()
                    };
                    let approval_key = if include_approvals
                        && device.entry.effective_verified()
                        && !device.tombstoned
                        && matches!(
                            device.entry.device_class,
                            Some(
                                crate::roster::DeviceClass::App | crate::roster::DeviceClass::Phone
                            )
                        ) {
                        let pairing = pairing_id(self.incarnation(), device.ceremony_counter);
                        super::consent_key::read_key_identity(tx, &device.key.to_hex(), &pairing)?
                    } else {
                        None
                    };
                    let include_phone_facts = include_approvals
                        && device.entry.device_class == Some(crate::roster::DeviceClass::Phone);
                    let attested_by = if include_phone_facts {
                        Some(attested_by_conn(tx, device.key)?)
                    } else {
                        None
                    };
                    let direct_pairing = include_phone_facts
                        && device.entry.effective_verified()
                        && !device.tombstoned
                        && tx
                            .prepare_cached(
                                "SELECT EXISTS(SELECT 1 FROM direct_phone_pairings
                                WHERE peer_pubkey_hex = ?1 AND ceremony_counter = ?2)",
                            )?
                            .query_row(
                                rusqlite::params![
                                    device.key.to_hex(),
                                    sql_integer(device.ceremony_counter)?
                                ],
                                |row| row.get::<_, bool>(0),
                            )?;
                    let ended_removal = if include_approvals
                        && device.entry.effective_verified()
                        && !device.tombstoned
                    {
                        rendezvous::ended_account_tombstone_conn(tx, &device.key.to_hex())?
                    } else {
                        None
                    };
                    Ok(PairedDeviceAccountState {
                        device,
                        ended_removal,
                        approvals,
                        approval_key,
                        attested_by,
                        direct_pairing,
                    })
                })
                .collect::<rusqlite::Result<_>>()?;
            let tombstones = rendezvous::current_account_tombstones_conn(tx)?;
            let local_approval_key = super::consent_key::local_approval_key_identity(tx)?;
            Ok(PairedDevicesSnapshot {
                devices,
                own_app_keys: if include_approvals {
                    super::own_app_key::read_keys(tx, self.incarnation(), false)?
                } else {
                    Vec::new()
                },
                tombstones,
                local_approval_key,
                outside_shared_permissions: outside,
                membership,
                confirmed_account_id: if include_approvals && !outside {
                    super::shared_permissions::confirmed_account(tx)?
                } else {
                    None
                },
            })
        })
    }

    /// The durable half of the one accessor for a peer's name and key record:
    /// the bound machine id, the learned facts and the durable trust state of
    /// the row, read in one snapshot. `None` without a roster row. Nothing
    /// here is gated yet; the runtime's accessor applies the in-memory gate
    /// after this read and is the only caller.
    pub fn learned_facts_read(&self, peer: PublicKey) -> Result<Option<LearnedFacts>, StoreError> {
        let peer_hex = peer.to_hex();
        self.store.with_conn(|conn| {
            let transaction =
                rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Deferred)?;
            let facts = learned_facts_conn(&transaction, &peer_hex, self.incarnation())?;
            transaction.commit()?;
            Ok(facts)
        })
    }

    /// Read all candidate facts and optional platform hints in one store
    /// snapshot. The runtime then applies its in-memory admission check to each
    /// peer.
    pub fn learned_facts_many(
        &self,
        peers: impl IntoIterator<Item = PublicKey>,
    ) -> Result<LearnedFactsInventory, StoreError> {
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RosterRead) {
            return Err(StoreError::Backend(
                "fault hook rejected the read of the learned facts".to_string(),
            ));
        }
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            let mut rows = LearnedFactsInventory::new();
            {
                let mut platform = snapshot.prepare_cached(
                    "SELECT platform FROM rdv_registry_platform
                     WHERE peer_pubkey_hex = ?1 AND platform <> ''",
                )?;
                for peer in peers {
                    let hex = peer.to_hex();
                    let facts = match learned_facts_conn(&snapshot, &hex, self.incarnation()) {
                        Ok(Some(facts)) if facts.row_verified && !facts.row_tombstoned => facts,
                        Ok(_) => continue,
                        // The store itself can't be read, so the other peers
                        // would be missing, too.
                        Err(error @ rusqlite::Error::SqliteFailure(..)) => return Err(error),
                        Err(error) => {
                            tracing::warn!(target: "store", peer_id = %peer.fingerprint(), %error,
                                "reading the learned facts of a peer failed; serving none");
                            continue;
                        }
                    };
                    let platform = match platform.query_row([&hex], |row| row.get(0)).optional() {
                        Ok(platform) => platform,
                        Err(error) => {
                            tracing::warn!(target: "store", %error,
                                "reading cloud-reported registry platform failed; omitting hint");
                            None
                        }
                    };
                    rows.insert(peer, (facts, platform));
                }
            }
            snapshot.commit()?;
            Ok(rows)
        })
    }

    /// Sample durable eligibility and machine bindings for the whole inventory
    /// together. A poll does not need the peer's learned name policy or keys.
    pub fn remote_provider_computers(
        &self,
        candidates: &[PublicKey],
    ) -> Result<Vec<(PublicKey, Option<String>)>, StoreError> {
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut computers = Vec::new();
            {
                let mut statement = tx.prepare(
                    "SELECT provenance, device_class, peer_machine_id, gone_from_account FROM roster WHERE peer_pubkey_hex = ?1",
                )?;
                for &key in candidates {
                    let peer_hex = key.to_hex();
                    let Some((verified, class, machine_id)) = statement.query_row([&peer_hex], |row| {
                        let provenance = decode_provenance(&row.get::<_, String>(0)?)
                            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
                        let verified = RosterEntry {
                            provenance,
                            gone_from_account: row.get(3)?,
                            ..RosterEntry::local(LocalTrust::Pending, 0)
                        }.effective_verified();
                        Ok((verified, row.get::<_, Option<DeviceClass>>(1)?, row.get(2)?))
                    }).optional()? else {
                        continue;
                    };
                    if verified && class == Some(DeviceClass::Computer) && !rdv_is_tombstoned_conn(&tx, &peer_hex)? {
                        computers.push((key, machine_id));
                    }
                }
            }
            tx.commit()?;
            Ok(computers)
        })
    }

    /// The session writer: record what a peer's hello announced, in one
    /// `BEGIN IMMEDIATE` transaction that re-reads the roster row and writes
    /// nothing unless the row is present, verified, not tombstoned, and still
    /// carries the `ceremony_counter` the session captured before reading the
    /// hello. A ceremony since then (a re-pair) has already cleared the facts,
    /// and this session's are older than it, so they are not written back.
    ///
    /// The machine id is only CHECKED against the bound one: a contradiction
    /// withholds the row's name, and nothing here ever binds an id. The key
    /// record follows the generation table of the N1 design (§3.3).
    pub fn record_session_facts(
        &self,
        peer: PublicKey,
        captured_ceremony_counter: i64,
        hub_attempt: HubHelloAttempt,
        announced: &HelloAnnouncement,
        now_ms: u64,
    ) -> Result<SessionFactsOutcome, StoreError> {
        self.record_session_facts_with_barrier(
            peer,
            captured_ceremony_counter,
            hub_attempt,
            announced,
            now_ms,
            || {},
        )
    }

    /// [`Self::record_session_facts`] with `before_transaction` run first,
    /// before the write transaction begins. Every check that decides whether
    /// to write runs inside that transaction, after the closure returns, so
    /// tests use it to change the row between the session's capture and those
    /// checks; production passes a no-op.
    #[doc(hidden)]
    pub fn record_session_facts_with_barrier<F: FnOnce()>(
        &self,
        peer: PublicKey,
        captured_ceremony_counter: i64,
        hub_attempt: HubHelloAttempt,
        announced: &HelloAnnouncement,
        now_ms: u64,
        before_transaction: F,
    ) -> Result<SessionFactsOutcome, StoreError> {
        before_transaction();
        let peer_hex = peer.to_hex();
        let now_ms = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let (outcome, facts_changed) = with_hello_sensitive_write_transaction(self, |tx| {
            let Some(entry) = roster_entry_conn(tx, &peer_hex)? else {
                return Ok((
                    (
                        SessionFactsOutcome::Skipped(SessionFactsSkip::RowAbsent),
                        false,
                    ),
                    false,
                ));
            };
            if !entry.effective_verified() {
                return Ok((
                    (
                        SessionFactsOutcome::Skipped(SessionFactsSkip::NotVerified),
                        false,
                    ),
                    false,
                ));
            }
            if rdv_is_tombstoned_conn(tx, &peer_hex)? {
                return Ok((
                    (
                        SessionFactsOutcome::Skipped(SessionFactsSkip::Tombstoned),
                        false,
                    ),
                    false,
                ));
            }
            let (ceremony_counter, bound_machine_id): (i64, Option<String>) = tx.query_row(
                "SELECT ceremony_counter, peer_machine_id FROM roster WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer_hex],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if ceremony_counter != captured_ceremony_counter {
                return Ok((
                    (
                        SessionFactsOutcome::Skipped(SessionFactsSkip::CeremonySinceCapture),
                        false,
                    ),
                    false,
                ));
            }
            let stored_withheld = tx
                .query_row(
                    "SELECT name_withheld FROM peer_facts WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer_hex],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .is_some_and(|withheld| withheld != 0);
            let stored_keys = read_stored_keys(tx, &peer_hex)?;

            // An unbound row has no name to protect, and an absent or matching
            // announcement changes nothing; withholding is sticky until a
            // re-pair clears the facts.
            let name_conflict = match (&bound_machine_id, &announced.machine_id) {
                (Some(bound), Some(claimed)) if bound != claimed => Some(MachineIdConflict {
                    bound: bound.clone(),
                    announced: claimed.clone(),
                }),
                _ => None,
            };
            let name_withheld = stored_withheld || name_conflict.is_some();

            // Each announced kind is applied on its own; a kind the hello does
            // not name is left exactly as stored.
            let mut next_keys = stored_keys.clone();
            let mut outcomes = BTreeMap::new();
            // A calling-only app has no operational keys to publish. Use the
            // roster in this transaction rather than the session's cached class.
            if let Some(record) = announced
                .key_record
                .as_ref()
                .filter(|_| entry.device_class != Some(DeviceClass::App))
            {
                for (kind, key) in record.keys() {
                    let outcome = apply_announced_key(next_keys.get(kind), key, next_keys.len());
                    match outcome {
                        KeyOutcome::Stored | KeyOutcome::Replaced => {
                            next_keys.insert(kind.clone(), key.clone());
                        }
                        KeyOutcome::DroppedConflict => {
                            next_keys.remove(kind);
                        }
                        KeyOutcome::Unchanged
                        | KeyOutcome::KeptStored { .. }
                        | KeyOutcome::RefusedOverKindLimit => {}
                    }
                    outcomes.insert(kind.clone(), outcome);
                }
            }

            let facts_changed = name_withheld != stored_withheld || next_keys != stored_keys;
            if facts_changed {
                if next_keys.is_empty() && !name_withheld {
                    // Nothing left to hold: the row goes, and its key rows
                    // with it by explicit DELETE, not by cascade.
                    tx.execute(
                        "DELETE FROM peer_keys WHERE peer_pubkey_hex = ?1",
                        rusqlite::params![peer_hex],
                    )?;
                    tx.execute(
                        "DELETE FROM peer_facts WHERE peer_pubkey_hex = ?1",
                        rusqlite::params![peer_hex],
                    )?;
                } else {
                    // The facts row first: each key row references it.
                    tx.execute(
                        "INSERT INTO peer_facts (peer_pubkey_hex, name_withheld, updated_at_ms)
                         VALUES (?1, ?2, ?3)
                         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                            name_withheld = excluded.name_withheld,
                            updated_at_ms = excluded.updated_at_ms",
                        rusqlite::params![peer_hex, i64::from(name_withheld), now_ms],
                    )?;
                    for (kind, outcome) in &outcomes {
                        match outcome {
                            KeyOutcome::Stored | KeyOutcome::Replaced => {
                                let key = &next_keys[kind];
                                let version = i64::try_from(key.version).map_err(|_| {
                                    domain_error(
                                        StoreDomain::PeerKey,
                                        "key version exceeds SQLite INTEGER",
                                    )
                                })?;
                                tx.execute(
                                    "INSERT INTO peer_keys
                                        (peer_pubkey_hex, kind, pub, version, updated_at_ms)
                                     VALUES (?1, ?2, ?3, ?4, ?5)
                                     ON CONFLICT(peer_pubkey_hex, kind) DO UPDATE SET
                                        pub = excluded.pub,
                                        version = excluded.version,
                                        updated_at_ms = excluded.updated_at_ms",
                                    rusqlite::params![peer_hex, kind, key.public, version, now_ms],
                                )?;
                            }
                            KeyOutcome::DroppedConflict => {
                                tx.execute(
                                    "DELETE FROM peer_keys WHERE peer_pubkey_hex = ?1 AND kind = ?2",
                                    rusqlite::params![peer_hex, kind],
                                )?;
                            }
                            KeyOutcome::Unchanged
                            | KeyOutcome::KeptStored { .. }
                            | KeyOutcome::RefusedOverKindLimit => {}
                        }
                    }
                }
            }
            let mut fleet_key_learned = false;
            if let (Some(machine_id), Some(DeviceClass::Computer), false) =
                (&bound_machine_id, entry.device_class, name_withheld)
            {
                // An unchanged key may have been stored before its row became
                // a computer's, so it is recorded too if it is missing.
                let announced_anew = match outcomes.get(crate::fleet_carrier::FLEET_RECORD_KIND) {
                    Some(KeyOutcome::Stored | KeyOutcome::Replaced) => Some(true),
                    Some(KeyOutcome::Unchanged) => Some(false),
                    _ => None,
                };
                if let Some(announced_anew) = announced_anew {
                    fleet_key_learned = super::fleet_carrier::record_fleet_key_seen(
                        tx,
                        machine_id,
                        &next_keys[crate::fleet_carrier::FLEET_RECORD_KIND].public,
                        now_ms,
                        announced_anew,
                    )?;
                }
            }
            let (hub, alignment_changed, hub_peer_aligned) =
                if entry.device_class == Some(DeviceClass::Computer) {
                    let (revision, suppressed) = hub_local::hello_role_state(tx)?;
                    if revision != hub_attempt.role_revision
                        || (suppressed && hub_attempt.pairing != Some(ceremony_counter))
                    {
                        (hub::HubMerge::default(), false, false)
                    } else {
                        let was_aligned = suppressed && hub_local::peer_aligned(tx, &peer_hex)?;
                        let hub = hub::record_announcement(tx, peer, announced, suppressed)?;
                        let aligned = suppressed && hub_local::peer_aligned(tx, &peer_hex)?;
                        (hub, aligned != was_aligned, aligned && !was_aligned)
                    }
                } else {
                    (hub::HubMerge::default(), false, false)
                };
            Ok((
                (
                    SessionFactsOutcome::Applied {
                        name_conflict,
                        keys: outcomes,
                        hub_changed: hub.stored,
                        hub_announcement_changed: hub.announced,
                        hub_peer_aligned,
                        remote_hub_change: hub.remote_hub_change,
                    },
                    facts_changed || fleet_key_learned,
                ),
                hub.announced || alignment_changed,
            ))
        })?;
        if facts_changed {
            self.management_signals.pairing_changed();
        }
        if matches!(
            &outcome,
            SessionFactsOutcome::Applied {
                hub_changed: true,
                ..
            }
        ) {
            self.management_signals.hub_changed();
        }
        Ok(outcome)
    }

    /// Load the durable exposure projection for one peer. The absence of a row
    /// is the initial D0 state; a row with NULL exposure is an explicit Local
    /// fallback record and is still returned with its generation counters.
    pub fn exposure_record(
        &self,
        peer: PublicKey,
    ) -> Result<Option<DurableExposureRecord>, StoreError> {
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::ExposureRead) {
            return Err(StoreError::Backend(
                "fault hook rejected exposure read".to_string(),
            ));
        }
        let peer_hex = peer.to_hex();
        self.store
            .with_conn(|conn| exposure_record_conn(conn, &peer_hex))
    }

    /// Compare and swap the durable exposure authority. A missing row has
    /// generation zero, so the first accepted reconcile uses expected zero.
    /// The exposure, provenance, CAS generation, and authority generation are
    /// written together in one transaction. `false` means another writer owns
    /// the persisted generation and no row was changed.
    pub fn exposure_compare_and_swap(
        &self,
        peer: PublicKey,
        expected_generation: u64,
        record: &DurableExposureRecord,
    ) -> Result<bool, StoreError> {
        let next_generation = expected_generation
            .checked_add(1)
            .ok_or_else(|| StoreError::Backend("exposure_generation exhausted".to_string()))?;
        if record.exposure_generation != next_generation {
            return Err(StoreError::Backend(
                "exposure CAS record must advance exactly one generation".to_string(),
            ));
        }
        let exposure_json = record
            .org_grant_exposure
            .as_deref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|error| StoreError::Backend(format!("serialize exposure record: {error}")))?;
        let provenance = match record.exposure_provenance {
            ExposureProvenance::Local => "local",
            ExposureProvenance::OrgGrant => "org_grant",
        };
        let exposure_generation =
            decimal_sql_value(record.exposure_generation, "exposure_generation")?;
        let authority_generation =
            decimal_sql_value(record.authority_generation, "authority_generation")?;
        let peer_hex = peer.to_hex();
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::ExposureCas) {
            return Err(StoreError::Backend(
                "fault hook rejected exposure CAS".to_string(),
            ));
        }
        with_write_transaction(self, |tx| {
            let current: Option<i64> = tx
                .query_row(
                    "SELECT exposure_generation FROM fed_exposure WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer_hex],
                    |row| row.get(0),
                )
                .optional()?;
            let current = current
                .map(|value| nonnegative_i64(value, "exposure_generation"))
                .transpose()?
                .unwrap_or(0);
            if current != expected_generation {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO fed_exposure
                    (peer_pubkey_hex, org_grant_exposure, exposure_provenance,
                     exposure_generation, authority_generation)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                    org_grant_exposure = excluded.org_grant_exposure,
                    exposure_provenance = excluded.exposure_provenance,
                    exposure_generation = excluded.exposure_generation,
                    authority_generation = excluded.authority_generation",
                rusqlite::params![
                    peer_hex,
                    exposure_json,
                    provenance,
                    exposure_generation,
                    authority_generation,
                ],
            )?;
            Ok(true)
        })
    }

    /// Test-only direct write of the durable exposure projection, bypassing
    /// the generation CAS. Used to seed an arbitrary durable record (e.g. a
    /// pre-restart state with non-zero generations) so restart-reload tests
    /// can assert the in-memory reconstruction preserves the persisted
    /// generations. Not available outside test/feature builds.
    #[cfg(feature = "fault-hooks")]
    pub fn exposure_record_set_for_test(
        &self,
        peer: PublicKey,
        record: &DurableExposureRecord,
    ) -> Result<(), StoreError> {
        let exposure_json = record
            .org_grant_exposure
            .as_deref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|error| StoreError::Backend(format!("serialize exposure record: {error}")))?;
        let provenance = match record.exposure_provenance {
            ExposureProvenance::Local => "local",
            ExposureProvenance::OrgGrant => "org_grant",
        };
        let exposure_generation =
            decimal_sql_value(record.exposure_generation, "exposure_generation")?;
        let authority_generation =
            decimal_sql_value(record.authority_generation, "authority_generation")?;
        let peer_hex = peer.to_hex();
        with_write_transaction(self, |tx| {
            tx.execute(
                "INSERT INTO fed_exposure
                    (peer_pubkey_hex, org_grant_exposure, exposure_provenance,
                     exposure_generation, authority_generation)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                    org_grant_exposure = excluded.org_grant_exposure,
                    exposure_provenance = excluded.exposure_provenance,
                    exposure_generation = excluded.exposure_generation,
                    authority_generation = excluded.authority_generation",
                rusqlite::params![
                    peer_hex,
                    exposure_json,
                    provenance,
                    exposure_generation,
                    authority_generation,
                ],
            )?;
            Ok(())
        })
    }

    /// Commit a roster projection and allocate its per-peer monotone version.
    /// A caller may supply version zero or a stale version; the store always
    /// advances beyond the durable predecessor rather than accepting rollback.
    pub fn roster_commit(
        &self,
        peer: PublicKey,
        mut entry: RosterEntry,
    ) -> Result<RosterEntry, StoreError> {
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RosterCommit) {
            return Err(StoreError::Backend(
                "fault hook rejected roster commit".to_string(),
            ));
        }
        let peer_hex = peer.to_hex();
        let encoded = encode_provenance(entry.provenance);
        let result = with_pairing_write_transaction(self, |tx| {
            // The class is never written here (see `write_roster_entry_conn`);
            // return the stored one so the caller sees what the row holds.
            keep_stored_facts(&mut entry, roster_entry_conn(tx, &peer_hex)?.as_ref());
            let current: Option<i64> = tx
                .query_row(
                    "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer_hex],
                    |row| row.get(0),
                )
                .optional()?;
            let current = current
                .map(|value| nonnegative_i64(value, "roster_version"))
                .transpose()?;
            let next = match current {
                Some(current) => current
                    .checked_add(1)
                    .ok_or_else(|| domain_error(StoreDomain::Roster, "roster_version overflow"))?,
                None => super::pairing_cli::first_roster_version(tx, &peer_hex)?,
            };
            entry.roster_version = entry.roster_version.max(next);
            let before = super::consent_key::voucher_before(tx, &peer_hex)?;
            let ending_keys =
                super::consent_key::keys_ending_with_trust_reset(tx, &peer_hex, entry.provenance)?;
            tx.execute(
                "INSERT INTO roster
                    (peer_pubkey_hex, provenance, roster_version, device_epoch,
                     org, account, membership_epoch, grant_ref,
                     session_assertion_anchor_ms, reenrollment_enrollment_id,
                     resync_required)
                   VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                  ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                    provenance = excluded.provenance,
                    roster_version = excluded.roster_version,
                    device_epoch = excluded.device_epoch,
                    org = excluded.org,
                    account = excluded.account,
                    membership_epoch = excluded.membership_epoch,
                     grant_ref = excluded.grant_ref,
                     session_assertion_anchor_ms = excluded.session_assertion_anchor_ms,
                     reenrollment_enrollment_id = excluded.reenrollment_enrollment_id,
                     resync_required = excluded.resync_required",
                rusqlite::params![
                    peer_hex,
                    encoded,
                    i64::try_from(entry.roster_version).map_err(|_| domain_error(
                        StoreDomain::Roster,
                        "roster_version exceeds SQLite INTEGER"
                    ))?,
                    i64::try_from(entry.device_epoch).map_err(|_| domain_error(
                        StoreDomain::Roster,
                        "device_epoch exceeds SQLite INTEGER"
                    ))?,
                    entry.org,
                    entry.account,
                    entry
                        .membership_epoch
                        .map(i64::try_from)
                        .transpose()
                        .map_err(|_| domain_error(
                            StoreDomain::Roster,
                            "membership_epoch exceeds SQLite INTEGER"
                        ))?,
                    entry.grant_ref,
                    entry
                        .session_assertion_anchor_ms
                        .map(i64::try_from)
                        .transpose()
                        .map_err(|_| {
                            domain_error(
                                StoreDomain::Roster,
                                "session_assertion_anchor_ms exceeds SQLite INTEGER",
                            )
                        })?,
                    entry.reenrollment_enrollment_id,
                    i64::from(entry.resync_required),
                ],
            )?;
            super::consent_key::voucher_after(tx, &peer_hex, before)?;
            super::consent_key::end_keys(tx, &peer_hex, ending_keys)?;
            Ok(entry.clone())
        })?;
        Ok(result)
    }

    pub fn roster_upsert(
        &self,
        peer: PublicKey,
        entry: RosterEntry,
    ) -> Result<RosterEntry, StoreError> {
        self.roster_commit(peer, entry)
    }

    /// Co-commit a roster transition and its durable exposure projection.
    /// The exposure row is carried forward unchanged in the same transaction.
    pub fn roster_commit_with_exposure(
        &self,
        peer: PublicKey,
        mut entry: RosterEntry,
    ) -> Result<(RosterEntry, DurableExposureRecord), StoreError> {
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RosterCommit) {
            return Err(StoreError::Backend(
                "fault hook rejected roster commit".to_string(),
            ));
        }
        let peer_hex = peer.to_hex();
        with_pairing_write_transaction(self, |tx| {
            let current = roster_entry_conn(tx, &peer_hex)?;
            keep_stored_facts(&mut entry, current.as_ref());
            entry.roster_version =
                entry
                    .roster_version
                    .max(next_roster_version(tx, &peer_hex, current.as_ref())?);
            write_roster_entry_conn(tx, &peer_hex, &entry)?;
            let exposure = carry_forward_exposure_conn(tx, &peer_hex)?;
            Ok((entry.clone(), exposure))
        })
    }

    /// Commit only while the complete durable predecessor still matches.
    /// A mismatch returns the transaction-observed winner so a caller that
    /// published a fail-closed speculative latch can restore every authority surface.
    pub fn roster_commit_if_current_with_exposure(
        &self,
        peer: PublicKey,
        mut desired: RosterEntry,
        expected_predecessor: Option<&RosterEntry>,
    ) -> Result<RosterCasCommit, StoreError> {
        #[cfg(feature = "fault-hooks")]
        if self.fault_hooks.fail(FaultPoint::RosterCommit) {
            return Err(StoreError::Backend(
                "fault hook rejected roster commit".to_string(),
            ));
        }
        let peer_hex = peer.to_hex();
        with_pairing_write_transaction(self, |tx| {
            let current = roster_entry_conn(tx, &peer_hex)?;
            if current.as_ref() != expected_predecessor {
                return Ok(RosterCasCommit::Superseded { current });
            }
            desired.roster_version = next_roster_version(tx, &peer_hex, expected_predecessor)?;
            keep_stored_facts(&mut desired, current.as_ref());
            write_roster_entry_conn(tx, &peer_hex, &desired)?;
            let exposure = carry_forward_exposure_conn(tx, &peer_hex)?;
            Ok(RosterCasCommit::Applied {
                entry: desired.clone(),
                exposure,
            })
        })
    }

    /// Retry a failed roster transition only while its exact durable predecessor
    /// is still current. The full decoded entry is compared, including version,
    /// membership epoch, provenance, and grant identity. Any intervening roster
    /// commit makes the retry a terminal no-op, including a provenance change at
    /// the same membership epoch.
    pub fn roster_commit_retry_with_exposure(
        &self,
        peer: PublicKey,
        desired: RosterEntry,
        expected_predecessor: Option<&RosterEntry>,
    ) -> Result<RosterRetryCommit, StoreError> {
        match self.roster_commit_if_current_with_exposure(peer, desired, expected_predecessor)? {
            RosterCasCommit::Applied { entry, exposure } => {
                Ok(RosterRetryCommit::Applied { entry, exposure })
            }
            RosterCasCommit::Superseded { .. } => Ok(RosterRetryCommit::Superseded),
        }
    }

    /// Conditionally grant local trust to the enrollment ceremony that was
    /// pinned at its start.  The version and enrollment comparison, write, and
    /// version advance share one immediate transaction, so a later downgrade
    /// cannot be overtaken by a stale ceremony.
    ///
    /// TEST-ONLY. This checks lineage and version but NO PAIRING WINDOW, so on
    /// its own it can grant `Local(Verified)` with no live window and no
    /// ceremony to consume. The shipped grant is
    /// [`rdv_cli_confirm_pairing_ceremony`], which additionally requires the
    /// window to exist and still be live at the transaction's own clock
    /// reading, and consumes the ceremony in the same transaction.
    ///
    /// The two also read the pinned lineage from DIFFERENT TABLES -- this one
    /// from `roster`, the shipped path from `rdv_supersession` -- so they are
    /// not interchangeable even setting the window aside. This one writes a
    /// whole `RosterEntry`, which is what the tests below exercise.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn roster_compare_and_grant(
        &self,
        peer: PublicKey,
        expected_enrollment_id: &str,
        expected_roster_version: u64,
        mut new_entry: RosterEntry,
    ) -> Result<bool, StoreError> {
        let expected_version = decimal_sql_value(expected_roster_version, "roster_version")?;
        let next_version = expected_roster_version
            .checked_add(1)
            .ok_or_else(|| StoreError::Backend("roster_version overflow".into()))?;
        let next_version_sql = decimal_sql_value(next_version, "roster_version")?;
        new_entry.provenance = Provenance::Local(LocalTrust::Verified);
        new_entry.roster_version = next_version;
        new_entry.reenrollment_enrollment_id = Some(expected_enrollment_id.to_string());
        let encoded = encode_provenance(new_entry.provenance);
        with_pairing_write_transaction(self, |tx| {
            let current: Option<(Option<String>, i64)> = tx
                .query_row(
                    "SELECT reenrollment_enrollment_id, roster_version
                     FROM roster WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer.to_hex()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((current_enrollment_id, current_version)) = current else {
                return Ok(false);
            };
            let current_version = checked_nonnegative(current_version, "roster_version")?;
            if current_enrollment_id.as_deref() != Some(expected_enrollment_id)
                || current_version != expected_version
            {
                return Ok(false);
            }
            let changed = tx.execute(
                "UPDATE roster SET
                     provenance = ?2, roster_version = ?3, device_epoch = ?4,
                     org = ?5, account = ?6, membership_epoch = ?7, grant_ref = ?8,
                     session_assertion_anchor_ms = ?9,
                     reenrollment_enrollment_id = ?10, resync_required = ?11
                 WHERE peer_pubkey_hex = ?1
                   AND reenrollment_enrollment_id = ?12
                   AND roster_version = ?13",
                rusqlite::params![
                    peer.to_hex(),
                    encoded,
                    next_version_sql,
                    i64::try_from(new_entry.device_epoch).map_err(|_| domain_error(
                        StoreDomain::Roster,
                        "device_epoch exceeds SQLite INTEGER"
                    ))?,
                    new_entry.org,
                    new_entry.account,
                    new_entry
                        .membership_epoch
                        .map(i64::try_from)
                        .transpose()
                        .map_err(|_| domain_error(
                            StoreDomain::Roster,
                            "membership_epoch exceeds SQLite INTEGER"
                        ))?,
                    new_entry.grant_ref,
                    new_entry
                        .session_assertion_anchor_ms
                        .map(i64::try_from)
                        .transpose()
                        .map_err(|_| {
                            domain_error(
                                StoreDomain::Roster,
                                "session_assertion_anchor_ms exceeds SQLite INTEGER",
                            )
                        })?,
                    new_entry.reenrollment_enrollment_id,
                    i64::from(new_entry.resync_required),
                    expected_enrollment_id,
                    expected_version,
                ],
            )?;
            Ok(changed == 1)
        })
    }

    /// Record a successful fed-observed assertion refresh using fed's single
    /// writer clock. This preserves membership facts and clears a reconnect
    /// resync mark because the refresh itself is fresh authority.
    pub fn roster_record_assertion_refresh(
        &self,
        peer: PublicKey,
        anchor_ms: u64,
    ) -> Result<Option<RosterEntry>, StoreError> {
        self.roster_record_assertion_refresh_after_read(peer, anchor_ms, || {})
    }

    pub(super) fn roster_record_assertion_refresh_after_read(
        &self,
        peer: PublicKey,
        anchor_ms: u64,
        after_read: impl FnOnce(),
    ) -> Result<Option<RosterEntry>, StoreError> {
        let Some(mut entry) = self.roster_entry(peer)? else {
            return Ok(None);
        };
        after_read();
        if matches!(
            entry.provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        ) {
            let predecessor = entry.clone();
            entry.session_assertion_anchor_ms = Some(anchor_ms);
            entry.resync_required = false;
            return self
                .roster_commit_if_current_with_exposure(peer, entry, Some(&predecessor))
                .map(|commit| match commit {
                    RosterCasCommit::Applied { entry, .. } => Some(entry),
                    RosterCasCommit::Superseded { .. } => None,
                });
        }
        Ok(None)
    }

    /// Mark every org-grant identity as requiring a freshness confirmation
    /// after a control-WS reconnect. The durable mark survives process loss.
    pub fn roster_mark_resync_required(&self) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
        self.roster_set_resync_required_bulk(true)
    }

    /// Durably clear one subject's reconnect mark after an accepted epoch push.
    /// The expected epoch prevents a replay from clearing a concurrently newer row.
    pub fn roster_clear_resync_required(
        &self,
        peer: PublicKey,
        expected_membership_epoch: u64,
    ) -> Result<Option<RosterEntry>, StoreError> {
        let peer_hex = peer.to_hex();
        with_write_transaction(self, |tx| {
            let Some(mut entry) = roster_entry_conn(tx, &peer_hex)? else {
                return Ok(None);
            };
            if entry.membership_epoch != Some(expected_membership_epoch) {
                return Ok(None);
            }
            entry.roster_version = entry
                .roster_version
                .checked_add(1)
                .ok_or_else(|| domain_error(StoreDomain::Roster, "roster_version overflow"))?;
            entry.resync_required = false;
            write_roster_entry_conn(tx, &peer_hex, &entry)?;
            Ok(Some(entry))
        })
    }

    /// Clear reconnect resync marks after a verified bundle-freshness confirmation.
    /// Every applicable final row is returned, including already-clear rows, so
    /// the reconnect-generation admission backstop can reopen store-only peers.
    pub fn roster_confirm_bundle_freshness(
        &self,
    ) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let mut statement = tx.prepare(counted_sql(&format!(
                "SELECT provenance, roster_version, device_epoch, org, account,
                        membership_epoch, grant_ref, session_assertion_anchor_ms,
                        reenrollment_enrollment_id, resync_required, device_class,
                        gone_from_account, peer_pubkey_hex
                 FROM roster
                 WHERE provenance IN {ORG_PROVENANCES_SQL}
                 ORDER BY peer_pubkey_hex ASC"
            )))?;
            let projections = statement
                .query_map([], |row| {
                    Ok((row.get::<_, String>(12)?, row_to_roster_entry(row)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(statement);

            let mut changed = false;
            let mut entries = Vec::with_capacity(projections.len());
            for (peer_hex, mut entry) in projections {
                if entry.resync_required {
                    entry.roster_version =
                        entry.roster_version.checked_add(1).ok_or_else(|| {
                            domain_error(StoreDomain::Roster, "roster_version overflow")
                        })?;
                    entry.resync_required = false;
                    write_roster_entry_conn(tx, &peer_hex, &entry)?;
                    changed = true;
                }
                let peer = PublicKey::from_hex(&peer_hex).map_err(|error| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(StoreError::Backend(format!(
                        "roster peer key {peer_hex}: {error}"
                    ))))
                })?;
                entries.push((peer, entry));
            }
            Ok((entries, changed))
        })
    }

    /// Change every qualifying org-grant resync marker in one durable commit.
    /// Returned entries are the exact committed projections used for publication.
    fn roster_set_resync_required_bulk(
        &self,
        required: bool,
    ) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
        let changed = with_conditional_write_transaction(self, |tx| {
            let mut statement = tx.prepare(counted_sql(&format!(
                "SELECT provenance, roster_version, device_epoch, org, account,
                        membership_epoch, grant_ref, session_assertion_anchor_ms,
                        reenrollment_enrollment_id, resync_required, device_class,
                        gone_from_account, peer_pubkey_hex
                 FROM roster
                 WHERE provenance IN {ORG_PROVENANCES_SQL}
                   AND resync_required != ?1
                 ORDER BY peer_pubkey_hex ASC"
            )))?;
            let projections = statement
                .query_map(rusqlite::params![i64::from(required)], |row| {
                    Ok((row.get::<_, String>(12)?, row_to_roster_entry(row)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(statement);
            if projections.is_empty() {
                return Ok(None);
            }

            let mut entries = Vec::with_capacity(projections.len());
            let mut update = tx.prepare(
                "UPDATE roster SET roster_version = ?2, resync_required = ?3
                 WHERE peer_pubkey_hex = ?1 AND resync_required != ?3",
            )?;
            for (peer_hex, mut entry) in projections {
                entry.roster_version = entry
                    .roster_version
                    .checked_add(1)
                    .ok_or_else(|| domain_error(StoreDomain::Roster, "roster_version overflow"))?;
                entry.resync_required = required;
                let changed = update.execute(rusqlite::params![
                    peer_hex,
                    i64::try_from(entry.roster_version).map_err(|_| {
                        domain_error(StoreDomain::Roster, "roster_version exceeds SQLite INTEGER")
                    })?,
                    i64::from(required),
                ])?;
                if changed != 1 {
                    return Err(domain_error(
                        StoreDomain::Roster,
                        "bulk roster resync update did not change exactly one row",
                    ));
                }
                let peer = PublicKey::from_hex(&peer_hex).map_err(|error| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(StoreError::Backend(format!(
                        "roster peer key {peer_hex}: {error}"
                    ))))
                })?;
                entries.push((peer, entry));
            }

            #[cfg(feature = "fault-hooks")]
            if self
                .fault_hooks
                .fail(FaultPoint::BeforeRosterResyncBulkCommit)
            {
                return Err(fault_error(FaultPoint::BeforeRosterResyncBulkCommit));
            }
            Ok(Some(entries))
        })?;
        Ok(changed.unwrap_or_default())
    }

    /// Return org-grant rows whose established-session grace has expired.
    pub fn roster_grace_expired(
        &self,
        now_ms: u64,
    ) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
        let entries = self.roster_entries()?;
        Ok(entries
            .into_iter()
            .filter(|(_, entry)| crate::roster::org_session_grace_expired(entry, now_ms))
            .collect())
    }

    /// Connection-independent so commits from a separate CLI are visible.
    pub fn roster_revision(&self) -> Result<u64, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT revision FROM fed_roster_revision WHERE id = 1",
                [],
                |row| sql_unsigned(row, 0),
            )
        })
    }

    /// `0` makes a member with no assertion eligible for immediate suspension.
    pub fn next_assertion_grace_ms(&self) -> Result<Option<u64>, StoreError> {
        use fed_core::rdv::ASSERTION_GRACE_MS;
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT session_assertion_anchor_ms FROM roster WHERE provenance = 'org_member'
                 ORDER BY session_assertion_anchor_ms LIMIT 1",
                [],
                |row| {
                    let anchor = row
                        .get::<_, Option<i64>>(0)?
                        .map(|value| nonnegative_i64(value, "assertion grace anchor"))
                        .transpose()?;
                    Ok(anchor.map_or(0, |anchor| {
                        anchor.saturating_add(ASSERTION_TTL_MS + ASSERTION_GRACE_MS + 1)
                    }))
                },
            )
            .optional()
        })
    }

    /// Give a test rig's store its verified devices. Only the first call on a
    /// store has an effect, and only explicit true rows mint trust. Deployed
    /// builds don't contain this function: it would trust a device that was
    /// never paired.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn migrate_profile_verified(
        &self,
        peers: &[(PublicKey, bool)],
    ) -> Result<bool, StoreError> {
        with_pairing_write_transaction(self, |tx| migrate_profile_verified_conn(tx, peers))
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
fn migrate_profile_verified_conn(
    tx: &rusqlite::Connection,
    peers: &[(PublicKey, bool)],
) -> rusqlite::Result<bool> {
    const MARKER: &str = "profile_verified_to_roster_v1";
    let already_applied: Option<String> = tx
        .query_row(
            "SELECT name FROM fed_migration_markers WHERE name = ?1",
            rusqlite::params![MARKER],
            |row| row.get(0),
        )
        .optional()?;
    if already_applied.is_some() {
        return Ok(false);
    }
    for (peer, verified) in peers {
        if !verified {
            continue;
        }
        tx.execute(
            "INSERT OR IGNORE INTO roster
                        (peer_pubkey_hex, provenance, roster_version, device_epoch,
                         org, account, membership_epoch, grant_ref,
                         session_assertion_anchor_ms)
                     VALUES (?1, 'local_verified', 1, 0, NULL, NULL, NULL, NULL, NULL)",
            rusqlite::params![peer.to_hex()],
        )?;
    }
    tx.execute(
        "INSERT INTO fed_migration_markers (name, applied_ms) VALUES (?1, ?2)",
        rusqlite::params![MARKER, sql_seq(now_unix_ms(), "now_unix_ms")?],
    )?;
    Ok(true)
}

/// The kind comes from the check that was stored, never from the phone. Only a
/// row with a build class has a proof that counts.
fn attested_by_conn(conn: &rusqlite::Connection, peer: PublicKey) -> rusqlite::Result<AttestedBy> {
    let (production, format): (bool, Option<String>) = conn
        .prepare_cached(
            "SELECT build_class IS 'production', attest_format FROM roster
             WHERE peer_pubkey_hex = ?1",
        )?
        .query_row([peer.to_hex()], |row| Ok((row.get(0)?, row.get(1)?)))?;
    match (production, format.as_deref()) {
        (false, _) => Ok(AttestedBy::None),
        (true, None) => Ok(AttestedBy::AppAttest),
        (true, Some(fed_core::pairing::ANDROID_PROOF_FORMAT)) => Ok(AttestedBy::AndroidKey),
        (true, Some(_)) => Err(rusqlite::Error::InvalidQuery),
    }
}

/// Record an App Attest key, or no proof. Either way an Android proof that the
/// phone had is gone.
pub(super) fn roster_set_attestation_conn(
    conn: &rusqlite::Connection,
    peer: PublicKey,
    key: Option<&fed_core::app_attest::AttestedKey>,
) -> rusqlite::Result<bool> {
    let public_key = key.map(|key| key.public_key.as_slice());
    let counter = key.map(|key| key.counter);
    let build_class = key
        .filter(|key| key.environment == fed_core::app_attest::Environment::Production)
        .map(|_| "production");
    super::android_proof::delete_proof_conn(conn, &peer.to_hex())?;
    conn.execute(
        "UPDATE roster SET attest_public_key = ?2, attest_counter = ?3, build_class = ?4,
             attest_format = NULL WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer.to_hex(), public_key, counter, build_class],
    )
    .map(|changed| changed == 1)
}

pub(super) fn roster_entries_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Vec<(PublicKey, RosterEntry)>> {
    let mut statement = conn.prepare(
        "SELECT provenance, roster_version, device_epoch, org, account,
                membership_epoch, grant_ref, session_assertion_anchor_ms,
                reenrollment_enrollment_id, resync_required, device_class,
                gone_from_account, peer_pubkey_hex
         FROM roster ORDER BY peer_pubkey_hex ASC",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(12)?, row_to_roster_entry(row)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter()
        .map(|(peer_hex, entry)| {
            PublicKey::from_hex(&peer_hex)
                .map(|peer| (peer, entry))
                .map_err(|error| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(StoreError::Backend(format!(
                        "roster peer key {peer_hex}: {error}"
                    ))))
                })
        })
        .collect()
}

pub(super) fn delete_peer_projections_conn(
    conn: &rusqlite::Transaction<'_>,
    peer_hex: &str,
) -> rusqlite::Result<()> {
    for table in ["fed_exposure", "peer_sharing", "cpair_peer_evidence"]
        .into_iter()
        .chain(super::device_access::PAIRING_TABLES.iter().copied())
    {
        delete_peer_rows(conn, table, peer_hex)?;
    }
    // These two hold what the account says about the device, not what was
    // decided on this computer. While the account still lists the device, they
    // stay: without them it could be neither offered nor paired again until the
    // account service happens to send its row the next time.
    if !account_lists(conn, peer_hex)? {
        for table in ["rdv_registry_platform", "rdv_registry_approval_keys"] {
            delete_peer_rows(conn, table, peer_hex)?;
        }
    }
    super::consent_key::delete_peer_keys(conn, peer_hex, None, sql_integer(now_unix_ms())?)
}

/// Delete the peer's rows. A store from before the table has none.
fn delete_peer_rows(
    conn: &rusqlite::Connection,
    table: &str,
    peer_hex: &str,
) -> rusqlite::Result<()> {
    if table_exists(conn, table)? {
        conn.execute(
            &format!("DELETE FROM {table} WHERE peer_pubkey_hex = ?1"),
            [peer_hex],
        )?;
    }
    Ok(())
}

/// The computers whose removal from the account counts now and whose machine id this store knows
/// from a pairing, also from one that has ended since.
fn removed_computers_conn(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<RemovedComputer>> {
    let mut machine_id = conn.prepare(
        "SELECT COALESCE(
            (SELECT peer_machine_id FROM roster
             WHERE peer_pubkey_hex = ?1 AND device_class = 'computer'),
            (SELECT machine_id FROM unpaired_computers WHERE peer_pubkey_hex = ?1))",
    )?;
    let binding = pairing::selected_binding(conn)?;
    let mut origin = conn.prepare(
        "SELECT removal_self FROM rdv_tombstones
         WHERE x25519_pubkey_hex = ?1 AND enrollment_id = ?2 AND generation = ?3
           AND removal_binding = ?4 AND removal_self IN (0, 1)
           AND EXISTS (SELECT 1 FROM rdv_peer_accounts
                       WHERE peer_pubkey_hex = ?1 AND binding = ?4)",
    )?;
    let mut removed = Vec::new();
    for (key, removal) in rendezvous::current_account_tombstones_conn(conn)? {
        let id = machine_id.query_row([key.to_hex()], |row| row.get::<_, Option<String>>(0))?;
        if let Some(machine_id) = id {
            let removal_self = origin
                .query_row(
                    rusqlite::params![
                        key.to_hex(),
                        removal.enrollment_id,
                        removal.generation.as_str(),
                        binding
                    ],
                    |row| row.get::<_, bool>(0),
                )
                .optional()?;
            removed.push(RemovedComputer {
                key,
                machine_id,
                removal,
                removal_self,
            });
        }
    }
    Ok(removed)
}

/// Whether the account's signed device list, as saved here, has the device.
pub(super) fn account_lists(conn: &rusqlite::Connection, peer_hex: &str) -> rusqlite::Result<bool> {
    Ok(table_exists(conn, "qr_account_devices")?
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM qr_account_devices WHERE peer_pubkey_hex = ?1)",
            [peer_hex],
            |row| row.get(0),
        )?)
}

pub(super) fn roster_entry_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<Option<RosterEntry>> {
    conn.query_row(
        counted_sql(
            "SELECT provenance, roster_version, device_epoch, org, account,
                membership_epoch, grant_ref, session_assertion_anchor_ms,
                reenrollment_enrollment_id, resync_required, device_class,
                gone_from_account
         FROM roster WHERE peer_pubkey_hex = ?1",
        ),
        rusqlite::params![peer_hex],
        row_to_roster_entry,
    )
    .optional()
}

fn row_to_roster_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<RosterEntry> {
    let membership_epoch = row
        .get::<_, Option<i64>>(5)?
        .map(|value| nonnegative_i64(value, "membership_epoch"))
        .transpose()?;
    let session_assertion_anchor_ms = row
        .get::<_, Option<i64>>(7)?
        .map(|value| nonnegative_i64(value, "session_assertion_anchor_ms"))
        .transpose()?;
    decode_roster_entry(
        &row.get::<_, String>(0)?,
        nonnegative_i64(row.get(1)?, "roster_version")?,
        nonnegative_i64(row.get(2)?, "device_epoch")?,
        row.get(3)?,
        row.get(4)?,
        membership_epoch,
        row.get(6)?,
        session_assertion_anchor_ms,
        row.get(8)?,
        row.get::<_, i64>(9)? != 0,
        row.get(10)?,
        row.get(11)?,
    )
    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

/// Write every roster column a trust transition owns.
///
/// `device_class` is deliberately not written: the operator declares it at
/// pairing, and only the class setters (the CLI's set-once update and the
/// pairing writers) may change it, each under its own guard. The roster
/// commit paths copy the stored class into the entry they return, so the
/// returned value and the row agree. `gone_from_account` is treated the same
/// way: it says what the account's list says, whatever the trust of the pairing.
/// The destructuring below lists every field so that a new `RosterEntry` field
/// cannot be silently left out.
fn write_roster_entry_conn(
    conn: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    entry: &RosterEntry,
) -> rusqlite::Result<()> {
    let RosterEntry {
        provenance,
        roster_version,
        device_epoch,
        org,
        account,
        membership_epoch,
        grant_ref,
        session_assertion_anchor_ms,
        reenrollment_enrollment_id,
        resync_required,
        device_class: _,
        gone_from_account: _,
    } = entry;
    let before = super::consent_key::voucher_before(conn, peer_hex)?;
    let ending_keys =
        super::consent_key::keys_ending_with_trust_reset(conn, peer_hex, *provenance)?;
    conn.prepare_cached(
        "INSERT INTO roster
            (peer_pubkey_hex, provenance, roster_version, device_epoch,
             org, account, membership_epoch, grant_ref,
             session_assertion_anchor_ms, reenrollment_enrollment_id,
             resync_required)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
            provenance = excluded.provenance,
            roster_version = excluded.roster_version,
            device_epoch = excluded.device_epoch,
            org = excluded.org,
            account = excluded.account,
            membership_epoch = excluded.membership_epoch,
            grant_ref = excluded.grant_ref,
            session_assertion_anchor_ms = excluded.session_assertion_anchor_ms,
            reenrollment_enrollment_id = excluded.reenrollment_enrollment_id,
             resync_required = excluded.resync_required",
    )?
    .execute(rusqlite::params![
        peer_hex,
        encode_provenance(*provenance),
        i64::try_from(*roster_version).map_err(|_| domain_error(
            StoreDomain::Roster,
            "roster_version exceeds SQLite INTEGER"
        ))?,
        i64::try_from(*device_epoch).map_err(|_| domain_error(
            StoreDomain::Roster,
            "device_epoch exceeds SQLite INTEGER"
        ))?,
        org,
        account,
        membership_epoch
            .map(i64::try_from)
            .transpose()
            .map_err(|_| domain_error(
                StoreDomain::Roster,
                "membership_epoch exceeds SQLite INTEGER"
            ))?,
        grant_ref,
        session_assertion_anchor_ms
            .map(i64::try_from)
            .transpose()
            .map_err(|_| {
                domain_error(
                    StoreDomain::Roster,
                    "session_assertion_anchor_ms exceeds SQLite INTEGER",
                )
            })?,
        reenrollment_enrollment_id,
        i64::from(*resync_required),
    ])?;
    super::consent_key::voucher_after(conn, peer_hex, before)?;
    super::consent_key::end_keys(conn, peer_hex, ending_keys)
}

/// Copy what a trust transition doesn't write from the stored row.
fn keep_stored_facts(entry: &mut RosterEntry, stored: Option<&RosterEntry>) {
    entry.device_class = stored.and_then(|row| row.device_class);
    entry.gone_from_account = stored.is_some_and(|row| row.gone_from_account);
}

/// The version after `current`, or the first one of a key without a row.
fn next_roster_version(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    current: Option<&RosterEntry>,
) -> rusqlite::Result<u64> {
    match current {
        Some(current) => current
            .roster_version
            .checked_add(1)
            .ok_or_else(|| domain_error(StoreDomain::Roster, "roster_version overflow")),
        None => super::pairing_cli::first_roster_version(conn, peer_hex),
    }
}

/// Send a device back to waiting for a pairing, under the enrollment it has in the account now.
pub(super) fn reset_for_enrollment_tx(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    enrollment_id: &str,
) -> rusqlite::Result<RosterEntry> {
    let current = roster_entry_conn(tx, peer_hex)?;
    let version = next_roster_version(tx, peer_hex, current.as_ref())?;
    let mut pending = RosterEntry::local(LocalTrust::Pending, version);
    keep_stored_facts(&mut pending, current.as_ref());
    pending.reenrollment_enrollment_id = Some(enrollment_id.to_owned());
    write_roster_entry_conn(tx, peer_hex, &pending)?;
    carry_forward_exposure_conn(tx, peer_hex)?;
    Ok(pending)
}

pub(super) fn exposure_record_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<Option<DurableExposureRecord>> {
    conn.query_row(
        "SELECT org_grant_exposure, exposure_provenance,
                exposure_generation, authority_generation
         FROM fed_exposure WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer_hex],
        |row| {
            let exposure_json = row.get::<_, Option<String>>(0)?;
            let exposure = exposure_json
                .as_deref()
                .map(|json| {
                    parse_federation_exposure(json.as_bytes()).map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Text,
                            Box::new(error),
                        )
                    })
                })
                .transpose()?;
            let provenance = match row.get::<_, String>(1)?.as_str() {
                "local" => ExposureProvenance::Local,
                "org_grant" => ExposureProvenance::OrgGrant,
                value => {
                    return Err(rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unknown exposure provenance {value}"),
                        )),
                    ));
                }
            };
            Ok(DurableExposureRecord {
                org_grant_exposure: exposure,
                exposure_provenance: provenance,
                exposure_generation: nonnegative_i64(row.get(2)?, "exposure_generation")?,
                authority_generation: nonnegative_i64(row.get(3)?, "authority_generation")?,
            })
        },
    )
    .optional()
}

pub(super) fn carry_forward_exposure_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<DurableExposureRecord> {
    // Existing exposure is authority state, not a roster projection to rewrite.
    // In particular, preserve its stored JSON bytes rather than normalizing them.
    conn.execute(
        "INSERT INTO fed_exposure
            (peer_pubkey_hex, org_grant_exposure, exposure_provenance,
             exposure_generation, authority_generation)
         VALUES (?1, NULL, 'local', 0, 0)
         ON CONFLICT(peer_pubkey_hex) DO NOTHING",
        rusqlite::params![peer_hex],
    )?;
    exposure_record_conn(conn, peer_hex)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
}

pub(super) fn decode_provenance(stored: &str) -> Result<Provenance, StoreError> {
    PROVENANCES
        .into_iter()
        .find(|provenance| encode_provenance(*provenance) == stored)
        .ok_or_else(|| StoreError::Backend(format!("unknown roster provenance '{stored}'")))
}

pub(super) fn encode_provenance(provenance: Provenance) -> &'static str {
    match provenance {
        Provenance::Local(LocalTrust::Pending) => "local_pending",
        Provenance::Local(LocalTrust::Verified) => "local_verified",
        Provenance::Local(LocalTrust::Revoked) => "local_revoked",
        Provenance::OrgGrant(OrgMembership::Member) => "org_member",
        Provenance::OrgGrant(OrgMembership::Suspended) => "org_suspended",
        Provenance::OrgGrant(OrgMembership::Dissolved) => "org_dissolved",
        Provenance::OrgGrant(OrgMembership::Tombstoned) => "org_tombstoned",
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_roster_entry(
    provenance: &str,
    roster_version: u64,
    device_epoch: u64,
    org: Option<String>,
    account: Option<String>,
    membership_epoch: Option<u64>,
    grant_ref: Option<String>,
    session_assertion_anchor_ms: Option<u64>,
    reenrollment_enrollment_id: Option<String>,
    resync_required: bool,
    device_class: Option<DeviceClass>,
    gone_from_account: bool,
) -> Result<RosterEntry, StoreError> {
    let provenance = decode_provenance(provenance)?;
    Ok(RosterEntry {
        provenance,
        roster_version,
        device_epoch,
        org,
        account,
        membership_epoch,
        grant_ref,
        session_assertion_anchor_ms,
        reenrollment_enrollment_id,
        resync_required,
        device_class,
        gone_from_account,
    })
}

/// Read durable roster authority from the CLI without creating a store or schema.
pub fn roster_cli_effective_verified(
    path: &Path,
    peer_pubkey_hex: &str,
) -> Result<bool, StoreError> {
    let conn = open_read_only_store(path)?;
    roster_entry_conn(&conn, peer_pubkey_hex)
        .map(|entry| entry.is_some_and(|entry| entry.effective_verified()))
        .map_err(|error| StoreError::Backend(format!("read roster authority: {error}")))
}

impl KeyOutcome {
    /// Whether this outcome is one an operator should be warned about.
    pub fn warns(self) -> bool {
        matches!(
            self,
            Self::DroppedConflict
                | Self::KeptStored { keys_differ: true }
                | Self::RefusedOverKindLimit
        )
    }
}

/// The per-kind receive table: what happens to one kind announced as
/// `announced` while `stored` is held for it and `held_kinds` kinds are held
/// in all. Keys are compared by content; the version only orders two
/// different keys.
fn apply_announced_key(
    stored: Option<&VersionedKey>,
    announced: &VersionedKey,
    held_kinds: usize,
) -> KeyOutcome {
    let Some(stored) = stored else {
        if held_kinds >= KEY_RECORD_MAX_KINDS {
            return KeyOutcome::RefusedOverKindLimit;
        }
        return KeyOutcome::Stored;
    };
    let keys_differ = stored.public != announced.public;
    if announced.version > stored.version {
        KeyOutcome::Replaced
    } else if announced.version == stored.version {
        if keys_differ {
            KeyOutcome::DroppedConflict
        } else {
            KeyOutcome::Unchanged
        }
    } else {
        KeyOutcome::KeptStored { keys_differ }
    }
}

type LearnedFactsInventory = std::collections::HashMap<PublicKey, (LearnedFacts, Option<String>)>;

pub(super) fn learned_facts_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    incarnation: &str,
) -> rusqlite::Result<Option<LearnedFacts>> {
    let Some((entry, bound_machine_id, ceremony_counter)) = conn
        .prepare_cached(counted_sql(
            "SELECT provenance, roster_version, device_epoch, org, account,
         membership_epoch, grant_ref, session_assertion_anchor_ms,
         reenrollment_enrollment_id, resync_required, device_class, gone_from_account,
         peer_machine_id, ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
        ))?
        .query_row([peer_hex], |row| {
            Ok((
                row_to_roster_entry(row)?,
                row.get::<_, Option<String>>(12)?,
                row.get::<_, i64>(13)?,
            ))
        })
        .optional()?
    else {
        return Ok(None);
    };
    let name_withheld = conn
        .prepare_cached("SELECT name_withheld FROM peer_facts WHERE peer_pubkey_hex = ?1")?
        .query_row([peer_hex], |row| row.get::<_, i64>(0))
        .optional()?
        .is_some_and(|withheld| withheld != 0);
    let key_record = stored_key_record(read_stored_keys(conn, peer_hex)?)?;
    Ok(Some(LearnedFacts {
        bound_machine_id,
        name_withheld,
        key_record,
        device_class: entry.device_class,
        pairing_id: format!("{incarnation}:{ceremony_counter}"),
        row_verified: entry.effective_verified(),
        row_tombstoned: rdv_is_tombstoned_conn(conn, peer_hex)?,
    }))
}

/// A peer's stored keys, one row per kind, read on the caller's connection.
fn read_stored_keys(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<BTreeMap<String, VersionedKey>> {
    let mut statement =
        conn.prepare_cached("SELECT kind, pub, version FROM peer_keys WHERE peer_pubkey_hex = ?1")?;
    let rows = statement.query_map(rusqlite::params![peer_hex], |row| {
        let version = nonnegative_i64(row.get(2)?, "peer_keys.version")?;
        Ok((
            row.get::<_, String>(0)?,
            VersionedKey::new(row.get::<_, String>(1)?, version),
        ))
    })?;
    rows.collect()
}

/// The stored keys as a record, or `None` when none is held. Rows that could
/// not have been written from a bounded hello are store corruption.
fn stored_key_record(keys: BTreeMap<String, VersionedKey>) -> rusqlite::Result<Option<KeyRecord>> {
    if keys.is_empty() {
        return Ok(None);
    }
    KeyRecord::new(keys)
        .map(Some)
        .map_err(|error| domain_error(StoreDomain::PeerKey, &format!("stored peer keys: {error}")))
}
