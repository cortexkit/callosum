//! Hardware approval keys (`consent_keys`).
//!
//! A phone that may approve this computer's settings changes registers the
//! P-256 public key its hardware key store signs those approvals with. The key
//! belongs to one pairing of the phone: the row is keyed by the peer's static
//! key and the pairing id (`<store incarnation>:<ceremony counter>`), and the
//! unpair, re-pair and roster-retirement transactions delete it together with
//! the pairing. The table is never part of a trust export, and a trust import
//! clears it, so a restored store starts with no keys and phones register
//! again.

use super::*;
use crate::approval_public_key::{fingerprint, ApprovalKey};
use crate::roster::DeviceClass;
use fed_core::approval_key::{Outcome, Refusal, State};

/// What a registration changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsentKeyRegistration {
    /// The pairing had no key; it has this one now.
    Registered,
    /// The pairing already had exactly this key; nothing changed.
    AlreadyRegistered,
    /// The pairing had a different key, which this one replaced.
    Replaced,
}

impl From<ConsentKeyRegistration> for State {
    fn from(outcome: ConsentKeyRegistration) -> Self {
        match outcome {
            ConsentKeyRegistration::Registered => Self::Registered,
            ConsentKeyRegistration::AlreadyRegistered => Self::AlreadyRegistered,
            ConsentKeyRegistration::Replaced => Self::Replaced,
        }
    }
}

/// The pairing id of a roster row, in the form federated scopes and signed
/// approvals name it.
pub(crate) fn pairing_id(incarnation: &str, ceremony_counter: u64) -> String {
    format!("{incarnation}:{ceremony_counter}")
}

fn eligible_pairing_counter(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    admits: impl FnOnce(DeviceClass) -> bool,
) -> rusqlite::Result<Option<u64>> {
    let Some(entry) = super::roster::roster_entry_conn(conn, peer_hex)? else {
        return Ok(None);
    };
    if !entry.effective_verified()
        || !entry.device_class.is_some_and(admits)
        || super::rendezvous::rdv_is_tombstoned_conn(conn, peer_hex)?
    {
        return Ok(None);
    }
    conn.query_row(
        "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
        [peer_hex],
        |row| nonnegative_i64(row.get(0)?, "ceremony_counter"),
    )
    .map(Some)
}

pub(super) fn read_key(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    pairing: &str,
) -> rusqlite::Result<Option<Vec<u8>>> {
    conn.query_row(
        "SELECT public_key FROM consent_keys WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
        rusqlite::params![peer_hex, pairing],
        |row| row.get(0),
    )
    .optional()
}

pub(super) fn decode_key(stored: Option<Vec<u8>>) -> Result<Option<ApprovalKey>, StoreError> {
    stored
        .map(|bytes| {
            ApprovalKey::parse(&bytes)
                .ok_or_else(|| StoreError::Backend("stored consent key has an invalid form".into()))
        })
        .transpose()
}

fn write_key(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    pairing: &str,
    public_key: &[u8],
    now_ms: i64,
) -> rusqlite::Result<ConsentKeyRegistration> {
    tx.execute(
        "DELETE FROM consent_keys WHERE peer_pubkey_hex = ?1 AND pairing_id != ?2",
        rusqlite::params![peer_hex, pairing],
    )?;
    let existing = read_key(tx, peer_hex, pairing)?;
    if existing.as_deref() == Some(public_key) {
        return Ok(ConsentKeyRegistration::AlreadyRegistered);
    }
    tx.execute(
        "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms)
         VALUES (?1, ?2, ?3, ?4) ON CONFLICT(peer_pubkey_hex, pairing_id) DO UPDATE
         SET public_key = excluded.public_key, registered_ms = excluded.registered_ms",
        rusqlite::params![peer_hex, pairing, public_key, now_ms],
    )?;
    Ok(if existing.is_some() {
        ConsentKeyRegistration::Replaced
    } else {
        ConsentKeyRegistration::Registered
    })
}

impl FedStore {
    /// Register the validated public key for the pairing that admitted the
    /// session. The write transaction rechecks the counter and phone eligibility
    /// so old session work cannot recreate a key after a new pairing cleared it.
    pub(crate) fn consent_key_register(
        &self,
        peer: PublicKey,
        expected_counter: u64,
        public_key: &[u8; 65],
        now_ms: u64,
    ) -> Result<Option<(ConsentKeyRegistration, String)>, StoreError> {
        let peer_hex = peer.to_hex();
        let incarnation = self.incarnation().to_string();
        let now_ms = i64::try_from(now_ms)
            .map_err(|_| StoreError::Backend("current time exceeds SQLite INTEGER".into()))?;
        self.store.with_conn(|conn| {
            let transaction =
                rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if eligible_pairing_counter(&transaction, &peer_hex, |class| {
                class == DeviceClass::Phone
            })? != Some(expected_counter)
            {
                return Ok(None);
            }
            let pairing = pairing_id(&incarnation, expected_counter);
            let outcome = write_key(&transaction, &peer_hex, &pairing, public_key, now_ms)?;
            transaction.commit()?;
            Ok(Some((outcome, pairing)))
        })
    }

    /// A vouch may only write against the same snapshot that grants permission
    /// to the confirming computer and establishes the app's current pairing.
    /// No outcome means the confirming session itself is no longer admissible.
    pub(crate) fn approval_key_vouch(
        &self,
        confirmer: PublicKey,
        generation: u64,
        request_id: [u8; 16],
        device_key: [u8; 32],
        approval_key: Option<&ApprovalKey>,
        live: impl Fn() -> bool,
    ) -> Result<Option<Outcome>, StoreError> {
        let now = fed_core::time::now_ms();
        let sqlite_now = i64::try_from(now)
            .map_err(|_| StoreError::Backend("current time exceeds SQLite INTEGER".into()))?;
        let device_hex = hex::encode(device_key);
        let outcome = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if !live() {
                return Ok(None);
            }
            if super::remote_pair::verified_generation(&tx, confirmer, "computer")? != Some(generation) {
                return Ok(None);
            }
            let outcome = if !super::remote_pair::permission_conn(&tx, &confirmer.to_hex(), generation)?.app {
                Outcome::Refused(Refusal::NotAllowed)
            } else {
                match (eligible_pairing_counter(&tx, &device_hex, |class| class == DeviceClass::App)?, approval_key) {
                    (None, _) => Outcome::Refused(Refusal::NotPaired),
                    (_, None) => Outcome::Refused(Refusal::BadKey),
                    (Some(counter), Some(key)) => {
                        let pairing_id = pairing_id(self.incarnation(), counter);
                        let bytes = key.as_bytes();
                        let state = write_key(&tx, &device_hex, &pairing_id, bytes, sqlite_now)?.into();
                        Outcome::Stored { state, fingerprint: fingerprint(bytes), pairing_id }
                    }
                }
            };
            let (decision, state, reason) = match &outcome {
                Outcome::Stored { state, .. } => ("allowed", serde_json::json!(state), None),
                Outcome::Refused(reason) => ("refused", serde_json::json!("refused"), Some(reason)),
            };
            super::audit::append_audit_rows_tx(&tx, &[AuditEvent {
                ts_unix_ms: now,
                peer_fingerprint: confirmer.fingerprint(),
                incarnation: String::new(),
                seq: 0,
                module: "callosum".into(),
                tool: fed_core::approval_key::VOUCH.into(),
                decision: decision.into(),
                outcome: state.as_str().map(str::to_owned),
                duration_ms: None,
                detail: Some(serde_json::json!({"device_key": device_hex, "request_id": hex::encode(request_id), "reason": reason}).to_string()),
            }])?;
            // A retired session cannot leave behind a vouch it queued before retirement.
            if !live() {
                return Ok(None);
            }
            tx.commit()?;
            Ok(Some(outcome))
        })?;
        if outcome.is_some() {
            self.notify_audit_prune_wake();
        }
        if matches!(
            outcome,
            Some(Outcome::Stored {
                state: State::Registered | State::Replaced,
                ..
            })
        ) {
            self.management_signals.pairing_changed();
        }
        Ok(outcome)
    }

    /// Status for the session's pairing, or `None` if the pairing moved or
    /// is no longer an eligible phone or app. Read both parts in the same snapshot.
    pub(crate) fn consent_key_status(
        &self,
        peer: PublicKey,
        expected_counter: u64,
    ) -> Result<Option<Option<ApprovalKey>>, StoreError> {
        let peer_hex = peer.to_hex();
        let pairing = pairing_id(self.incarnation(), expected_counter);
        let stored = self.store.with_conn(|conn| {
            let transaction = conn.unchecked_transaction()?;
            if eligible_pairing_counter(&transaction, &peer_hex, |class| {
                matches!(class, DeviceClass::Phone | DeviceClass::App)
            })? != Some(expected_counter)
            {
                return Ok(None);
            }
            let key = read_key(&transaction, &peer_hex, &pairing)?;
            transaction.commit()?;
            Ok(Some(key))
        })?;
        stored.map(decode_key).transpose()
    }

    /// Delete only the key for the pairing that admitted the session. A stale
    /// session must not be able to remove a key from a newer pairing.
    pub(crate) fn consent_key_remove(
        &self,
        peer: PublicKey,
        expected_counter: u64,
    ) -> Result<Option<bool>, StoreError> {
        let peer_hex = peer.to_hex();
        let pairing = pairing_id(self.incarnation(), expected_counter);
        let removed = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if eligible_pairing_counter(&tx, &peer_hex, |class| {
                matches!(class, DeviceClass::Phone | DeviceClass::App)
            })? != Some(expected_counter)
            {
                return Ok(None);
            }
            let deleted = tx.execute(
                "DELETE FROM consent_keys WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
                rusqlite::params![peer_hex, pairing],
            )?;
            tx.commit()?;
            Ok(Some(deleted != 0))
        })?;
        if removed == Some(true) {
            self.management_signals.pairing_changed();
        }
        Ok(removed)
    }

    /// The key registered for exactly this pairing of the peer, if any.
    pub(crate) fn consent_key(
        &self,
        peer: PublicKey,
        pairing: &str,
    ) -> Result<Option<ApprovalKey>, StoreError> {
        let peer_hex = peer.to_hex();
        decode_key(
            self.store
                .with_conn(|conn| read_key(conn, &peer_hex, pairing))?,
        )
    }

    /// Every registered key's owner and pairing id, for deciding whether any
    /// phone can be asked at all. At most one row per pairing of a paired
    /// peer, so the list is bounded by the roster.
    pub(crate) fn consent_key_owners(&self) -> Result<Vec<(PublicKey, String)>, StoreError> {
        let rows: Vec<(String, String)> = self.store.with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT peer_pubkey_hex, pairing_id FROM consent_keys
                 ORDER BY peer_pubkey_hex, pairing_id",
            )?;
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })?;
        rows.into_iter()
            .map(|(peer_hex, pairing)| {
                PublicKey::from_hex(&peer_hex)
                    .map(|peer| (peer, pairing))
                    .map_err(|_| {
                        StoreError::Backend("stored consent key owner is not a key".into())
                    })
            })
            .collect()
    }
}
