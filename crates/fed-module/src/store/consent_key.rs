//! Phone config-approval keys (`consent_keys`).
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

/// The pairing id of a roster row, in the form federated scopes and signed
/// approvals name it.
pub(crate) fn pairing_id(incarnation: &str, ceremony_counter: u64) -> String {
    format!("{incarnation}:{ceremony_counter}")
}

fn eligible_pairing(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    expected: u64,
) -> rusqlite::Result<bool> {
    let Some(entry) = super::roster::roster_entry_conn(conn, peer_hex)? else {
        return Ok(false);
    };
    if !entry.effective_verified() || entry.device_class != Some(crate::roster::DeviceClass::Phone)
    {
        return Ok(false);
    }
    let current = conn.query_row(
        "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
        [peer_hex],
        |row| nonnegative_i64(row.get(0)?, "ceremony_counter"),
    )?;
    Ok(current == expected && !super::rendezvous::rdv_is_tombstoned_conn(conn, peer_hex)?)
}

fn read_key(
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

fn decode_key(stored: Option<Vec<u8>>) -> Result<Option<[u8; 65]>, StoreError> {
    stored
        .map(|bytes| {
            <[u8; 65]>::try_from(bytes.as_slice())
                .map_err(|_| StoreError::Backend("stored consent key is not 65 bytes".into()))
        })
        .transpose()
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
            if !eligible_pairing(&transaction, &peer_hex, expected_counter)? {
                return Ok(None);
            }
            let pairing = pairing_id(&incarnation, expected_counter);
            transaction.execute(
                "DELETE FROM consent_keys WHERE peer_pubkey_hex = ?1 AND pairing_id != ?2",
                rusqlite::params![peer_hex, pairing],
            )?;
            let existing = read_key(&transaction, &peer_hex, &pairing)?;
            let outcome = match existing {
                Some(existing) if existing == public_key.as_slice() => {
                    ConsentKeyRegistration::AlreadyRegistered
                }
                Some(_) => {
                    transaction.execute(
                        "UPDATE consent_keys SET public_key = ?3, registered_ms = ?4
                         WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
                        rusqlite::params![peer_hex, pairing, public_key.as_slice(), now_ms],
                    )?;
                    ConsentKeyRegistration::Replaced
                }
                None => {
                    transaction.execute(
                        "INSERT INTO consent_keys
                            (peer_pubkey_hex, pairing_id, public_key, registered_ms)
                         VALUES (?1, ?2, ?3, ?4)",
                        rusqlite::params![peer_hex, pairing, public_key.as_slice(), now_ms],
                    )?;
                    ConsentKeyRegistration::Registered
                }
            };
            transaction.commit()?;
            Ok(Some((outcome, pairing)))
        })
    }

    /// Status for the session's pairing, or `None` if the pairing moved or
    /// is no longer an eligible phone. Read both parts in the same snapshot.
    pub(crate) fn consent_key_status(
        &self,
        peer: PublicKey,
        expected_counter: u64,
    ) -> Result<Option<Option<[u8; 65]>>, StoreError> {
        let peer_hex = peer.to_hex();
        let pairing = pairing_id(self.incarnation(), expected_counter);
        let stored = self.store.with_conn(|conn| {
            let transaction = conn.unchecked_transaction()?;
            if !eligible_pairing(&transaction, &peer_hex, expected_counter)? {
                return Ok(None);
            }
            let key = read_key(&transaction, &peer_hex, &pairing)?;
            transaction.commit()?;
            Ok(Some(key))
        })?;
        stored.map(decode_key).transpose()
    }

    /// The key registered for exactly this pairing of the peer, if any.
    pub(crate) fn consent_key(
        &self,
        peer: PublicKey,
        pairing: &str,
    ) -> Result<Option<[u8; 65]>, StoreError> {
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
