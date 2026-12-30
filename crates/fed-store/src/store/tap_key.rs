//! A device's second key (the `tap_...` columns of `consent_keys`).
//!
//! It signs everyday lasting permissions without asking the person, and counts
//! only for the guards that choose to accept it. The first key signs once that
//! the second one belongs to the device, and the second one signs that, too.
//!
//! It is in the row of its first key, so it ends with that row, and a trigger
//! clears it when another first key takes the row over. Its removal is recorded
//! together with the first key's, in a table of its own: whoever looks for an
//! approval key never finds this one, neither among the current keys nor among
//! those that ended.

use super::consent_key::{
    eligible_pairing_counter, fleet_records_conn, read_registration, LOCAL_DESKTOP_OWNER,
    LOCAL_DESKTOP_SLOT,
};
use super::*;
use crate::roster::DeviceClass;
use crate::tap_key::SignedTapKey;

/// The second key that a device holds now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapKey {
    pub public_key: Vec<u8>,
    pub registered_ms: u64,
}

/// Why a second key wasn't stored. None of them changes a stored key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TapKeyRefusal {
    /// The device holds no first key here now.
    NoApprovalKey,
    /// The statement names another first key than the registered one.
    OtherApprovalKey,
    Signature,
    /// The second key didn't sign the statement, so nothing shows that the
    /// device has it.
    TapKeySignature,
    /// The key is or was a first key here, of any device.
    FirstKey,
    /// The first key came with certificates, so this one must, too.
    CertificatesMissing,
    /// The first key came without certificates.
    CertificatesUnexpected,
    /// No usable copy of Google's list to compare the certificates with.
    NoKeyList,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TapKeyRegistration {
    Stored {
        state: ConsentKeyRegistration,
        registered_ms: u64,
    },
    Refused(TapKeyRefusal),
    /// The session's pairing isn't the current one any more, or the local
    /// caller's route closed.
    Stale,
}

pub(super) fn is_or_was_tap(conn: &rusqlite::Connection, key: &[u8]) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM consent_keys WHERE tap_public_key = ?1)
             OR EXISTS(SELECT 1 FROM tap_key_removals WHERE fingerprint = ?2)",
        rusqlite::params![key, crate::approval_public_key::key_fingerprint(key)],
        |row| row.get(0),
    )
}

fn is_or_was_first(conn: &rusqlite::Connection, key: &[u8]) -> rusqlite::Result<bool> {
    let fingerprint = crate::approval_public_key::key_fingerprint(key);
    if super::table_exists(conn, "own_app_keys")?
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM own_app_keys WHERE fingerprint = ?1)",
            [&fingerprint],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Ok(true);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM consent_keys WHERE public_key = ?1)
             OR EXISTS(SELECT 1 FROM approval_key_removals WHERE fingerprint = ?2)",
        rusqlite::params![key, fingerprint],
        |row| row.get(0),
    )
}

/// The same rules as for a first key: the last removal counts, and the bytes are
/// kept if the key ever counted, because what it signed is checked against them.
pub(super) fn record_removal(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8],
    now_ms: i64,
    eligible: bool,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO tap_key_removals (fingerprint, removed_ms, public_key) VALUES (?1, ?2, ?3)
         ON CONFLICT(fingerprint) DO UPDATE SET removed_ms = MAX(removed_ms, excluded.removed_ms),
             public_key = COALESCE(public_key, excluded.public_key)",
        rusqlite::params![
            crate::approval_public_key::key_fingerprint(key),
            now_ms,
            eligible.then_some(key)
        ],
    )?;
    Ok(())
}

fn read_tap(
    conn: &rusqlite::Connection,
    owner: &str,
    pairing: &str,
) -> rusqlite::Result<Option<TapKey>> {
    conn.query_row(
        "SELECT tap_public_key, tap_registered_ms FROM consent_keys
         WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2 AND tap_public_key IS NOT NULL",
        [owner, pairing],
        |row| {
            Ok(TapKey {
                public_key: row.get(0)?,
                registered_ms: nonnegative_i64(row.get(1)?, "tap_registered_ms")?,
            })
        },
    )
    .optional()
}

/// Everything about a registration that the store decides, apart from Google's
/// list.
fn refusal(
    conn: &rusqlite::Connection,
    owner: &str,
    pairing: &str,
    request: &SignedTapKey,
    has_certificates: bool,
) -> rusqlite::Result<Option<TapKeyRefusal>> {
    let Some(first) = super::consent_key::read_key(conn, owner, pairing)? else {
        return Ok(Some(TapKeyRefusal::NoApprovalKey));
    };
    let first = crate::approval_public_key::ApprovalKey::parse(&first)
        .ok_or(rusqlite::Error::InvalidQuery)?;
    if !request.names(&first) {
        return Ok(Some(TapKeyRefusal::OtherApprovalKey));
    }
    let needs_certificates: bool = conn.query_row(
        "SELECT android_serials IS NOT NULL FROM consent_keys
         WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
        [owner, pairing],
        |row| row.get(0),
    )?;
    Ok(match (needs_certificates, has_certificates) {
        (true, false) => Some(TapKeyRefusal::CertificatesMissing),
        (false, true) => Some(TapKeyRefusal::CertificatesUnexpected),
        _ if !request.signed_by(&first) => Some(TapKeyRefusal::Signature),
        _ if !request.signed_by_itself() => Some(TapKeyRefusal::TapKeySignature),
        _ => is_or_was_first(conn, request.public_key())?.then_some(TapKeyRefusal::FirstKey),
    })
}

/// End the second key alone and leave its first key as it is. `false` if there
/// was none.
fn end_tap(
    tx: &rusqlite::Transaction<'_>,
    owner: &str,
    pairing: &str,
    now_ms: i64,
) -> rusqlite::Result<bool> {
    let Some(row) = read_registration(tx, owner, pairing)? else {
        return Ok(false);
    };
    let Some(tap) = &row.keys.tap else {
        return Ok(false);
    };
    record_removal(tx, tap, now_ms, fleet_records_conn(tx, owner, &row)?)?;
    tx.execute(
        "UPDATE consent_keys SET tap_public_key = NULL, tap_registered_ms = NULL,
             tap_android_serials = NULL, tap_android_security_level = NULL
         WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
        [owner, pairing],
    )?;
    Ok(true)
}

fn write_tap(
    tx: &rusqlite::Transaction<'_>,
    owner: &str,
    pairing: &str,
    request: &SignedTapKey,
    certificates: Option<&KeyCertificates>,
    now_ms: u64,
) -> rusqlite::Result<TapKeyRegistration> {
    if let Some(refusal) = refusal(tx, owner, pairing, request, certificates.is_some())? {
        return Ok(TapKeyRegistration::Refused(refusal));
    }
    if let Some(kept) = certificates {
        let list = super::android_proof::key_list_conn(tx)?;
        let Some(list) = list.filter(|list| list.usable(now_ms)) else {
            return Ok(TapKeyRegistration::Refused(TapKeyRefusal::NoKeyList));
        };
        if list.names_any(&kept.serials) {
            return Ok(TapKeyRegistration::Refused(TapKeyRefusal::Revoked));
        }
    }
    if let Some(current) = read_tap(tx, owner, pairing)? {
        if current.public_key == request.public_key() {
            return Ok(TapKeyRegistration::Stored {
                state: ConsentKeyRegistration::AlreadyRegistered,
                registered_ms: current.registered_ms,
            });
        }
    }
    let now = sql_integer(now_ms)?;
    let state = if end_tap(tx, owner, pairing, now)? {
        ConsentKeyRegistration::Replaced
    } else {
        ConsentKeyRegistration::Registered
    };
    tx.execute(
        "UPDATE consent_keys SET tap_public_key = ?3, tap_registered_ms = ?4,
             tap_android_serials = ?5, tap_android_security_level = ?6
         WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
        rusqlite::params![
            owner,
            pairing,
            request.public_key(),
            now,
            certificates
                .map(KeyCertificates::serials_json)
                .transpose()?,
            certificates.map(KeyCertificates::level_name).transpose()?,
        ],
    )?;
    Ok(TapKeyRegistration::Stored {
        state,
        registered_ms: now_ms,
    })
}

/// The phones whose second key has a certificate on `list`.
pub(super) fn listed_android_taps_conn(
    conn: &rusqlite::Connection,
    list: &crate::android_proof::KeyList,
) -> rusqlite::Result<Vec<(PublicKey, String)>> {
    let rows = conn
        .prepare_cached(
            "SELECT peer_pubkey_hex, pairing_id, tap_android_serials FROM consent_keys
             WHERE tap_android_serials IS NOT NULL ORDER BY peer_pubkey_hex",
        )?
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut listed = Vec::new();
    for (peer_hex, pairing, serials) in rows {
        let serials: Vec<String> =
            serde_json::from_str(&serials).map_err(|_| rusqlite::Error::InvalidQuery)?;
        if list.names_any(&serials) {
            let peer = PublicKey::from_hex(&peer_hex).map_err(|_| rusqlite::Error::InvalidQuery)?;
            listed.push((peer, pairing));
        }
    }
    Ok(listed)
}

/// End a key from [`listed_android_taps_conn`], unless the transaction ended it
/// together with its first key already.
pub(super) fn drop_listed_tap(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    pairing: &str,
    now_ms: i64,
) -> rusqlite::Result<bool> {
    end_tap(tx, &peer.to_hex(), pairing, now_ms)
}

fn admits(class: DeviceClass) -> bool {
    matches!(class, DeviceClass::Phone | DeviceClass::App)
}

impl FedStore {
    /// What stands against this registration, before the certificates are
    /// checked: `None` or an answer other than `Stored`. Only
    /// [`Self::tap_key_register`] decides; it looks again.
    pub fn tap_key_objection(
        &self,
        peer: PublicKey,
        expected_counter: u64,
        request: &SignedTapKey,
    ) -> Result<Option<TapKeyRegistration>, StoreError> {
        let peer_hex = peer.to_hex();
        let pairing = pairing_id(self.incarnation(), expected_counter);
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            if eligible_pairing_counter(&snapshot, &peer_hex, admits)? != Some(expected_counter) {
                return Ok(Some(TapKeyRegistration::Stale));
            }
            let refusal = refusal(&snapshot, &peer_hex, &pairing, request, true)?;
            Ok(refusal.map(TapKeyRegistration::Refused))
        })
    }

    /// Store the second key of the pairing that admitted the session.
    /// `certificates` are those of an Android phone's key, checked but for
    /// Google's list. The first key, the pairing and the list are read here, so
    /// that nothing can change between the checks and the write.
    pub fn tap_key_register(
        &self,
        peer: PublicKey,
        expected_counter: u64,
        request: &SignedTapKey,
        certificates: Option<&KeyCertificates>,
        now_ms: impl FnOnce() -> u64,
    ) -> Result<TapKeyRegistration, StoreError> {
        let peer_hex = peer.to_hex();
        let pairing = pairing_id(self.incarnation(), expected_counter);
        self.write_tap_key(|tx| {
            if eligible_pairing_counter(tx, &peer_hex, admits)? != Some(expected_counter) {
                return Ok(TapKeyRegistration::Stale);
            }
            write_tap(tx, &peer_hex, &pairing, request, certificates, now_ms())
        })
    }

    /// Store the second key of the desktop app on this computer.
    pub fn local_tap_key_register(
        &self,
        request: &SignedTapKey,
        now_ms: impl FnOnce() -> u64,
        live: impl Fn() -> bool,
    ) -> Result<TapKeyRegistration, StoreError> {
        self.write_tap_key(|tx| {
            if !live() {
                return Ok(TapKeyRegistration::Stale);
            }
            write_tap(
                tx,
                LOCAL_DESKTOP_OWNER,
                LOCAL_DESKTOP_SLOT,
                request,
                None,
                now_ms(),
            )
        })
    }

    fn write_tap_key(
        &self,
        write: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<TapKeyRegistration>,
    ) -> Result<TapKeyRegistration, StoreError> {
        let written = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let written = write(&tx)?;
            tx.commit()?;
            Ok(written)
        })?;
        if matches!(
            written,
            TapKeyRegistration::Stored {
                state: ConsentKeyRegistration::Registered | ConsentKeyRegistration::Replaced,
                ..
            }
        ) {
            // The watches of the key book wake on this.
            self.management_signals.pairing_changed();
        }
        Ok(written)
    }

    /// The second key of the session's pairing, or `None` if the pairing moved
    /// or isn't one of a phone or app any more.
    pub fn tap_key_status(
        &self,
        peer: PublicKey,
        expected_counter: u64,
    ) -> Result<Option<Option<TapKey>>, StoreError> {
        let peer_hex = peer.to_hex();
        let pairing = pairing_id(self.incarnation(), expected_counter);
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            if eligible_pairing_counter(&snapshot, &peer_hex, admits)? != Some(expected_counter) {
                return Ok(None);
            }
            read_tap(&snapshot, &peer_hex, &pairing).map(Some)
        })
    }

    pub fn local_tap_key(&self) -> Result<Option<TapKey>, StoreError> {
        self.store
            .with_conn(|conn| read_tap(conn, LOCAL_DESKTOP_OWNER, LOCAL_DESKTOP_SLOT))
    }
}
