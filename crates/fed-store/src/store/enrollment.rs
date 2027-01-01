//! Public enrollment state, kept separately from the daemon's bearer token.
use super::shared_permissions::{FormerDevices, SignInChange};
use super::*;

/// Kept in the enrollment state table: why this computer is signed out, until
/// its next sign-in. At most one of these exists at a time.
pub const DELETED_ACCOUNT: &str = "deleted_account";
pub const REMOVED_FROM_ACCOUNT: &str = "removed_from_account";
/// The sign-in that this computer asked the service to remove. Written before the request goes
/// out: its answer can get lost, and then the service only says that the computer is gone.
pub(super) const OWN_REMOVAL_ASKED: &str = "own_removal_asked";

/// A removal from the account that isn't over yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnRemoval {
    /// Whether this computer asked for it itself. `None` if the record is from a version that
    /// didn't write that down.
    pub asked_here: Option<bool>,
    /// When this computer learned of it, by its own clock.
    pub at_ms: u64,
}
pub(super) const SIGN_IN_STAMP: &str = "sign_in_stamp";

/// Kept in the enrollment state table: the devices that were paired here when
/// this computer joined an account again after a removal, each with the id of
/// that pairing. Entries are never deleted: a new pairing has a new id, so an
/// entry stops applying by itself.
pub(crate) const PAIRINGS_BEFORE_REJOIN: &str = "pairings_before_rejoin";

impl FedStore {
    pub fn mark_enrollment_submission(&self, public_hex: &str) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT INTO fed_enrollment_seal_intent (public_key_hex) VALUES (?1)
                 ON CONFLICT (public_key_hex) DO NOTHING",
                [public_hex],
            )?;
            Ok(())
        })
    }

    pub fn mark_challenged_enrollment_submission(
        &self,
        public_hex: &str,
        challenge_id: &str,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            // Only unresolved POSTs can make a later 401 ambiguous. A 400
            // saved nothing; a successful POST consumed the challenge and
            // hands custody to its pending record or install journal. Old
            // intents have no challenge id and could have used this one.
            let earlier = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fed_enrollment_seal_intent
                    WHERE challenge_id = ?1 OR challenge_id IS NULL)",
                [challenge_id],
                |row| row.get::<_, bool>(0),
            )?;
            tx.execute(
                "INSERT INTO fed_enrollment_seal_intent (public_key_hex, challenge_id)
                 VALUES (?1, ?2) ON CONFLICT (public_key_hex) DO NOTHING",
                [public_hex, challenge_id],
            )?;
            Ok(earlier)
        })
    }

    pub fn clear_enrollment_submission(&self, public_hex: &str) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM fed_enrollment_seal_intent WHERE public_key_hex = ?1",
                [public_hex],
            )?;
            Ok(())
        })
    }

    pub fn uncertain_enrollment_keys(&self) -> Result<Vec<String>, StoreError> {
        self.store.with_conn(|conn| {
            let mut rows = conn.prepare("SELECT public_key_hex FROM fed_enrollment_seal_intent")?;
            let keys = rows.query_map([], |row| row.get(0))?;
            keys.collect()
        })
    }

    /// No row means the staged set has not been classified by an install.
    pub fn previous_enrollment_seal(&self) -> Result<Option<Option<String>>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT public_key_hex FROM fed_enrollment_previous_seal WHERE id = 0",
                [],
                |row| row.get(0),
            )
            .optional()
        })
    }

    pub fn record_previous_enrollment_seal(
        &self,
        public_hex: Option<&str>,
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT INTO fed_enrollment_previous_seal (id, public_key_hex) VALUES (0, ?1)
                 ON CONFLICT (id) DO UPDATE SET public_key_hex = excluded.public_key_hex",
                [public_hex],
            )?;
            Ok(())
        })
    }

    pub fn recorded_public_identity(&self) -> Result<Option<String>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT public_key_hex FROM fed_identity WHERE id = 0",
                [],
                |row| row.get(0),
            )
        })
    }

    pub fn recorded_public_companion(&self) -> Result<Option<String>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT ed25519_public_key_hex FROM fed_identity WHERE id = 0",
                [],
                |row| row.get(0),
            )
        })
    }

    pub fn enrollment_tombstones(&self) -> Result<Vec<LocalTombstoneRecord>, StoreError> {
        self.store.with_conn(|conn| {
            let mut statement =
                conn.prepare("SELECT record_json FROM rdv_tombstones ORDER BY row_id")?;
            let rows = statement.query_map([], |row| {
                let raw: String = row.get(0)?;
                serde_json::from_str(&raw).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })
            })?;
            rows.collect()
        })
    }

    /// Record the public half of the process identity, never its private key.
    /// Identity is local to this database and intentionally absent from trust export.
    pub fn record_public_key(
        &self,
        public: PublicKey,
        signing: Option<String>,
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "UPDATE fed_identity SET public_key_hex = ?1, ed25519_public_key_hex = ?2 WHERE id = 0",
                rusqlite::params![public.to_hex(), signing],
            )?;
            Ok(())
        })
    }

    pub fn qr_account_binding(&self) -> Result<Option<String>, StoreError> {
        self.store.with_conn(account_binding)
    }

    pub fn enrollment_field(&self, name: &str) -> Result<Option<serde_json::Value>, StoreError> {
        self.store.with_conn(|conn| read_field(conn, name))
    }

    pub fn set_enrollment_field(
        &self,
        name: &str,
        value: &serde_json::Value,
    ) -> Result<(), StoreError> {
        self.set_enrollment_fields(&[(name, value.clone())])
    }

    pub fn set_enrollment_fields(
        &self,
        fields: &[(&str, serde_json::Value)],
    ) -> Result<(), StoreError> {
        if fields.iter().any(|(name, _)| *name == "account_id") {
            return self.set_sign_in_fields(fields);
        }
        with_write_transaction(self, |tx| write_fields(tx, fields))
    }

    pub fn set_sign_in_fields(
        &self,
        fields: &[(&str, serde_json::Value)],
    ) -> Result<(), StoreError> {
        self.set_sign_in_fields_with_removal_identity(fields, None)
            .map(drop)
    }

    /// Publish the account, token id and token version with the enrollment
    /// fields. Renewal preserves those three values and isn't a new sign-in.
    /// Missing claims aren't a sign-out: only a different readable account can
    /// establish that an operation's sign-in ended in that case.
    pub fn set_sign_in_fields_with_removal_identity(
        &self,
        fields: &[(&str, serde_json::Value)],
        identity: Option<&super::removal_other::RemovalOtherSignIn>,
    ) -> Result<Option<FormerDevices>, StoreError> {
        let changed = with_write_transaction(self, |tx| {
            self.write_sign_in_fields_tx(tx, fields, identity)
        })?;
        Ok(self.publish_sign_in_change(changed))
    }

    fn publish_sign_in_change(&self, changed: SignInChange) -> Option<FormerDevices> {
        if changed.standing {
            self.management_signals.shared_permissions_changed();
        }
        if changed.notice {
            self.management_signals.notice_waits();
        }
        if changed.former.is_some() {
            self.hub_move_wake.notify_one();
        }
        changed.former
    }

    fn write_sign_in_fields_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        fields: &[(&str, serde_json::Value)],
        identity: Option<&super::removal_other::RemovalOtherSignIn>,
    ) -> rusqlite::Result<SignInChange> {
        let join = crate::pair_join::RESULT_FIELD;
        // Only a new sign-in (enroll or login) comes through this writer, so an
        // active join result here names an enrollment it replaces. Device-token
        // renewal keeps the same enrollment and never calls this writer, so the
        // result survives it.
        if read_field(tx, join)?.is_some_and(|result| result["state"] == "active") {
            tx.execute("DELETE FROM fed_enrollment_state WHERE name = ?1", [join])?;
        }
        let was_removed = read_field(tx, REMOVED_FROM_ACCOUNT)?.is_some();
        if was_removed {
            let pairings = super::cpair::current_pairings(tx)?;
            write_fields(tx, &[(PAIRINGS_BEFORE_REJOIN, pairings)])?;
        }
        clear_sign_out_records(tx)?;
        let account = fields.iter().find(|(name, _)| *name == "account_id");
        let now = now_unix_ms();
        super::removal_other::note_sign_in(
            tx,
            account
                .and_then(|(_, value)| value.as_str())
                .filter(|id| !id.is_empty()),
            identity,
            now,
        )?;
        write_fields(tx, fields)?;
        if account.is_some() {
            let stamp = new_sign_in_stamp();
            write_fields(
                tx,
                &[
                    (SIGN_IN_STAMP, stamp.clone()),
                    (crate::pair_join::LEAVE_SIGN_IN_FIELD, stamp),
                ],
            )?;
        }
        let mut changed = super::shared_permissions::end_by_sign_in(
            tx,
            account.map(|(_, value)| value),
            &self.vault_group,
            now,
        )?;
        // The key book tells Fonsos and Projects about the removal, which is over now.
        changed.standing |= was_removed;
        Ok(changed)
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn record_deleted_account(
        &self,
        account_id: &str,
        deleted_at_ms: u64,
    ) -> Result<(), StoreError> {
        self.record_sign_out_of_deleted_account(account_id, &serde_json::Value::Null, deleted_at_ms)
    }

    /// Record that the account of this computer was deleted. `sign_in` says which sign-in this
    /// ended, so that a store from before a later sign-in can't end that one, too. `Null` if it
    /// isn't known.
    pub fn record_sign_out_of_deleted_account(
        &self,
        account_id: &str,
        sign_in: &serde_json::Value,
        deleted_at_ms: u64,
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            record_sign_out(
                tx,
                DELETED_ACCOUNT,
                serde_json::json!({"account_id": account_id, "deleted_at_ms": deleted_at_ms,
                    "sign_in": sign_in}),
            )
        })?;
        self.management_signals.introductions_changed();
        Ok(())
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn record_removed_computer(
        &self,
        account_id: &str,
        removed_at_ms: u64,
    ) -> Result<(), StoreError> {
        self.record_sign_out_of_removed_computer(
            account_id,
            &serde_json::Value::Null,
            removed_at_ms,
            None,
        )
        .map(|_| ())
    }

    /// Record that this computer was removed from an account, which it may join
    /// again. Because that account can come back, its signing key stays pinned
    /// here: a join of the same account must present the same key. From now on
    /// this computer stands outside the shared permissions
    /// (`store::shared_permissions`). `sign_in` is as in
    /// [`Self::record_sign_out_of_deleted_account`]. When the removal also named
    /// a replacement, its row is written in this same transaction; the returned
    /// boolean says whether a new row was inserted (`false` for a plain removal
    /// or when `at_ms` is not newer than the stored replacement).
    pub fn record_sign_out_of_removed_computer(
        &self,
        account_id: &str,
        sign_in: &serde_json::Value,
        removed_at_ms: u64,
        replacement: Option<&NewReplacement>,
    ) -> Result<bool, StoreError> {
        let inserted = with_write_transaction(self, |tx| {
            let mut record = serde_json::json!({"account_id": account_id,
                "removed_at_ms": removed_at_ms, "sign_in": sign_in});
            if let Some(pin) = read_field(tx, "account_signing_key")? {
                record["account_signing_key"] = pin;
            }
            let asked = read_field(tx, OWN_REMOVAL_ASKED)?;
            record["asked_here"] = (asked == Some(own_removal(account_id, sign_in))).into();
            record_sign_out(tx, REMOVED_FROM_ACCOUNT, record)?;
            super::shared_permissions::begin(tx, account_id, &self.vault_group)?;
            match replacement {
                Some(new) => super::replacement::insert_replacement_tx(tx, new),
                None => Ok(false),
            }
        })?;
        self.management_signals.introductions_changed();
        // Also if it stood outside the shared permissions already: the record is new.
        self.management_signals.shared_permissions_changed();
        if inserted {
            self.management_signals.replacement_changed();
        }
        Ok(inserted)
    }

    /// Note that this computer is about to ask the service for its own removal.
    pub fn note_own_removal(
        &self,
        account_id: &str,
        sign_in: &serde_json::Value,
    ) -> Result<(), StoreError> {
        self.set_enrollment_field(OWN_REMOVAL_ASKED, &own_removal(account_id, sign_in))
    }

    pub fn own_removal(&self) -> Result<Option<OwnRemoval>, StoreError> {
        let record = self.enrollment_field(REMOVED_FROM_ACCOUNT)?;
        Ok(record.and_then(|record| {
            Some(OwnRemoval {
                asked_here: record["asked_here"].as_bool(),
                at_ms: record["removed_at_ms"].as_u64()?,
            })
        }))
    }

    /// Forget the signing key that the record of a removal keeps, if the record
    /// still names this account and this key.
    pub fn forget_removed_account_key(
        &self,
        account_id: &str,
        pin: &fed_core::rdv::AccountSigningKeyPin,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            let Some(mut record) = read_field(tx, REMOVED_FROM_ACCOUNT)? else {
                return Ok(false);
            };
            if record["account_id"] != account_id
                || record["account_signing_key"] != serde_json::json!(pin)
            {
                return Ok(false);
            }
            if let Some(record) = record.as_object_mut() {
                record.remove("account_signing_key");
            }
            write_fields(tx, &[(REMOVED_FROM_ACCOUNT, record)])?;
            Ok(true)
        })
    }

    /// The same for the key that is saved with the account itself. The caller has made sure that
    /// no sign-in uses it.
    pub fn forget_unused_account_key(
        &self,
        account_id: &str,
        pin: &fed_core::rdv::AccountSigningKeyPin,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            if read_field(tx, "account_id")? != Some(serde_json::json!(account_id))
                || read_field(tx, "account_signing_key")? != Some(serde_json::json!(pin))
            {
                return Ok(false);
            }
            tx.execute(
                "DELETE FROM fed_enrollment_state WHERE name = 'account_signing_key'",
                [],
            )?;
            Ok(true)
        })
    }

    pub fn publish_join_material(
        &self,
        attempt: serde_json::Value,
        reserve: Option<&str>,
        release: Option<&str>,
    ) -> Result<(), StoreError> {
        self.publish_join_material_with_result(attempt, reserve, release, false)
    }

    pub fn publish_join_material_with_result(
        &self,
        attempt: serde_json::Value,
        reserve: Option<&str>,
        release: Option<&str>,
        keep_result: bool,
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            if let Some(public) = release {
                tx.execute(
                    "DELETE FROM fed_enrollment_seal_intent WHERE public_key_hex = ?1",
                    [public],
                )?;
            }
            if let Some(public) = reserve {
                tx.execute(
                    "INSERT INTO fed_enrollment_seal_intent (public_key_hex) VALUES (?1)
                     ON CONFLICT (public_key_hex) DO NOTHING",
                    [public],
                )?;
            }
            write_fields(tx, &[(crate::pair_join::ATTEMPT_FIELD, attempt)])?;
            if !keep_result {
                write_fields(
                    tx,
                    &[(crate::pair_join::RESULT_FIELD, serde_json::Value::Null)],
                )?;
            }
            Ok(())
        })
    }

    /// Import the public parts of a legacy credential in one transaction.
    /// Existing store values remain authoritative over a copied credential file.
    pub fn import_legacy_credential(
        &self,
        fields: &[(String, serde_json::Value)],
        tombstones: &[LocalTombstoneRecord],
    ) -> Result<(Vec<String>, Option<FormerDevices>), StoreError> {
        if fields.is_empty() && tombstones.is_empty() {
            return Ok((Vec::new(), None));
        }
        let mut prepared: Vec<(&LocalTombstoneRecord, String, Option<u64>)> = Vec::new();
        let mut seen: BTreeMap<_, usize> = BTreeMap::new();
        for record in tombstones {
            let supersession = super::rendezvous::validate_tombstone(record)
                .map_err(|error| StoreError::Backend(error.to_string()))?;
            let json = serde_json::to_string(record).map_err(|error| {
                StoreError::Backend(format!("tombstone serialization: {error}"))
            })?;
            let key = (
                record.x25519_pubkey_hex.as_str(),
                record.generation.as_str(),
            );
            if let Some(previous) = seen.get(&key) {
                if prepared[*previous].1 != json {
                    return Err(StoreError::Backend(
                        "legacy credential copies disagree on a tombstone generation".into(),
                    ));
                }
            } else {
                seen.insert(key, prepared.len());
                prepared.push((record, json, supersession));
            }
        }

        let created_ms = now_unix_ms();
        let (conflicts, refusals, outbox, appended, renamed, changed) =
            with_write_transaction(self, |tx| {
                let mut conflicts = Vec::new();
                let mut missing = Vec::new();
                for (name, value) in fields {
                    match read_field(tx, name)? {
                        Some(existing) if existing != *value => conflicts.push(name.clone()),
                        Some(_) => {}
                        None => missing.push((name.as_str(), value.clone())),
                    }
                }
                let changed = if missing.iter().any(|(name, _)| *name == "account_id") {
                    self.write_sign_in_fields_tx(tx, &missing, None)?
                } else {
                    write_fields(tx, &missing)?;
                    SignInChange::default()
                };
                let mut outbox = false;
                let mut appended = false;
                let mut refusals = Vec::new();
                for (record, json, supersession) in &prepared {
                    let ((outcome, added_outbox), inserted) =
                        super::consent_key::deleting_android_proof(
                            tx,
                            &record.x25519_pubkey_hex,
                            created_ms,
                            || {
                                self.insert_tombstone_tx(
                                    tx,
                                    record,
                                    json,
                                    *supersession,
                                    created_ms,
                                )
                            },
                        )?;
                    outbox |= added_outbox;
                    appended |= inserted;
                    if let TombstoneAppend::Refused(refusal) = outcome {
                        refusals.push(refusal);
                    }
                }
                let renamed = appended
                    && self.renew_instance_tx(tx, super::instance::Renewal::RemovedByAccount)?;
                Ok((conflicts, refusals, outbox, appended, renamed, changed))
            })?;
        if renamed {
            self.name_only_this_instance();
        }
        for refusal in refusals {
            tracing::warn!(target: "store", ?refusal, "legacy tombstone replay refused; keeping the store's history");
        }
        if outbox {
            self.management_signals.device_removed_changed();
        }
        if appended {
            self.management_signals.pairing_changed();
        }
        Ok((conflicts, self.publish_sign_in_change(changed)))
    }
}

fn clear_sign_out_records(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM fed_enrollment_state WHERE name IN (?1, ?2, ?3)",
        [DELETED_ACCOUNT, REMOVED_FROM_ACCOUNT, OWN_REMOVAL_ASKED],
    )?;
    Ok(())
}

fn own_removal(account_id: &str, sign_in: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({"account_id": account_id, "sign_in": sign_in})
}

/// A pending operator answer must not cross a sign-out and sign-in, even if the account at
/// both ends is the same. Renewal does not change this stamp.
fn new_sign_in_stamp() -> serde_json::Value {
    uuid::Uuid::new_v4().to_string().into()
}

/// Replace the public account state with the record of why it ended.
fn record_sign_out(
    conn: &rusqlite::Connection,
    name: &str,
    record: serde_json::Value,
) -> rusqlite::Result<()> {
    if let Some(account) = record["account_id"].as_str() {
        super::removal_other::note_sign_out(conn, account, now_unix_ms())?;
        super::computer_approvals::end_new_computer_join_tx(conn, account)?;
    }
    conn.execute(
        "DELETE FROM fed_enrollment_state WHERE name IN ('account_signing_key', 'account_id')",
        [],
    )?;
    let join = crate::pair_join::RESULT_FIELD;
    if read_field(conn, join)?.is_some_and(|result| result["state"] == "active") {
        conn.execute("DELETE FROM fed_enrollment_state WHERE name = ?1", [join])?;
    }
    clear_sign_out_records(conn)?;
    write_fields(
        conn,
        &[(SIGN_IN_STAMP, new_sign_in_stamp()), (name, record)],
    )
}

pub(super) fn write_fields(
    conn: &rusqlite::Connection,
    fields: &[(&str, serde_json::Value)],
) -> rusqlite::Result<()> {
    for (name, value) in fields {
        conn.execute(
            "INSERT INTO fed_enrollment_state (name, value_json) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET value_json = excluded.value_json",
            rusqlite::params![name, value.to_string()],
        )?;
    }
    Ok(())
}

pub(super) fn read_field(
    conn: &rusqlite::Connection,
    name: &str,
) -> rusqlite::Result<Option<serde_json::Value>> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value_json FROM fed_enrollment_state WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .optional()?;
    value
        .map(|value| {
            serde_json::from_str(&value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })
        })
        .transpose()
}

/// CLI reads only public state from the daemon-migrated store.
pub fn identity_cli_public_key(path: &Path) -> Result<PublicKey, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    let public: Option<String> = conn
        .query_row(
            "SELECT public_key_hex FROM fed_identity WHERE id = 0",
            [],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::Backend(format!("read public identity: {error}")))?;
    PublicKey::from_hex(public.as_deref().ok_or_else(|| {
        StoreError::Backend("identity is not recorded; start Connected Devices first".into())
    })?)
    .map_err(|error| StoreError::Backend(format!("stored public identity: {error}")))
}

pub fn identity_cli_signing_key(path: &Path) -> Result<String, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    let public: Option<String> = conn
        .query_row(
            "SELECT ed25519_public_key_hex FROM fed_identity WHERE id = 0",
            [],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::Backend(format!("read public signing identity: {error}")))?;
    public.ok_or_else(|| {
        StoreError::Backend(
            "public signing identity is not recorded; start callosum to import the identity into the vault".into(),
        )
    })
}

pub fn enrollment_cli_account_binding(path: &Path) -> Result<Option<String>, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    account_binding(&conn)
        .map_err(|error| StoreError::Backend(format!("read account binding: {error}")))
}

/// The pin and account id are public state; a token renewal does not change
/// this binding, and QR polling never opens the device-token storage.
pub(super) fn account_binding(conn: &rusqlite::Connection) -> rusqlite::Result<Option<String>> {
    let (Some(account), Some(pin)) = (
        read_field(conn, "account_id")?,
        read_field(conn, "account_signing_key")?,
    ) else {
        return Ok(None);
    };
    let account: String = serde_json::from_value(account).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let pin: fed_core::rdv::AccountSigningKeyPin =
        serde_json::from_value(pin).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
    Ok(Some(account_binding_for_pin(&account, &pin)))
}

use cortexkit_fed_client::control::account_binding_for_pin;
