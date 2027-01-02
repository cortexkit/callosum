//! Hardware approval keys (`consent_keys`).
//!
//! A phone that may approve this computer's settings changes registers the
//! P-256 public key its hardware key store signs those approvals with. The key
//! belongs to one pairing of the phone: the row is keyed by the peer's static
//! key and the pairing id (`<store incarnation>:<ceremony counter>`), and the
//! unpair, re-pair and roster-retirement transactions delete it together with
//! the pairing. So do the transactions that store the device's removal from the
//! account and that reset its trust after it was enrolled again. The table is
//! never part of a trust export, and a trust import clears it, so a restored
//! store starts with no keys. An Android phone has a key only while its proof of
//! the genuine app is accepted: every transaction that takes the proof away takes
//! the key, too. So whoever reads a phone's key need not look at the proof. The
//! local desktop's approval key lives here too, but is not associated with a
//! pairing.
//! The device's second key (`tap_key`), which signs without asking the person,
//! is in columns of the same row, so nothing can end the first key and leave the
//! second one. Every read of an approval key names `public_key` and can't meet
//! the second key by accident.
//! Explicit removals survive a restore separately from the active keys.

use super::*;
use crate::android_attest::SecurityLevel;
use crate::android_proof::ProofState;
use crate::approval_public_key::{fingerprint, ApprovalKey, KeyKind};
use crate::roster::DeviceClass;
use fed_core::approval_key::{Outcome, Refusal, State};

// Every paired-device owner is a 32-byte static key encoded as hex. A non-hex
// owner cannot match any roster or device address, including our own static key.
pub(super) const LOCAL_DESKTOP_OWNER: &str = "local-desktop";
pub(super) const LOCAL_DESKTOP_SLOT: &str = "self";
const SELF_REGISTERED: &str = "self";
const VOUCHED: &str = "vouched";

#[derive(Debug, PartialEq, Eq)]
pub struct LocalApprovalKey {
    pub key: ApprovalKey,
    pub registered_ms: u64,
}

#[derive(Debug, serde::Serialize)]
pub struct ApprovalKeyFleet {
    pub fleet_records: bool,
    pub fleet_since_ms: Option<u64>,
}

pub struct ApprovalKeyIdentity {
    pub key: ApprovalKey,
    pub source: String,
    pub fleet: ApprovalKeyFleet,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ApproverSnapshot {
    /// Every eligible paired device, with or without a key.
    pub devices: Vec<ApproverDevice>,
    /// The one own-computer slot shared by Desktop and the vault.
    pub own_key: Option<ApprovalKey>,
    /// Every device of any class whose pairing lasts, with its pairing id. It
    /// also names the devices that don't count now, for example because the
    /// account stopped listing them. A device that is missing here isn't paired.
    pub paired: std::collections::BTreeMap<PublicKey, String>,
    /// Devices that a running pairing attempt names. The person may have said yes
    /// to one of them already, although its pairing isn't stored yet.
    pub being_paired: std::collections::BTreeSet<PublicKey>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ApproverDevice {
    pub peer: PublicKey,
    pub class: DeviceClass,
    pub pairing_id: String,
    pub name: Option<String>,
    pub key: Option<ApprovalKey>,
}

pub struct PresenceCandidate {
    pub peer: PublicKey,
    pub pairing_id: String,
    pub key_fingerprint: [u8; 32],
    pub phone: bool,
    pub opted_in: bool,
    pub review_cap: Option<u64>,
}

/// What one presence answer, status query or watch is checked against, read in
/// one snapshot so its parts cannot describe two different pairings or keys.
pub struct PresenceDevice {
    pub key: Option<ApprovalKey>,
    /// Set when the store's records let this device join a shared request.
    pub candidate: Option<PresenceCandidate>,
}

pub(super) fn local_approval_key_identity(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Option<ApprovalKeyIdentity>> {
    read_key_identity(conn, LOCAL_DESKTOP_OWNER, LOCAL_DESKTOP_SLOT)
}

fn read_local_key(conn: &rusqlite::Connection) -> rusqlite::Result<Option<LocalApprovalKey>> {
    conn.query_row(
        "SELECT public_key, registered_ms FROM consent_keys
         WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
        rusqlite::params![LOCAL_DESKTOP_OWNER, LOCAL_DESKTOP_SLOT],
        |row| {
            let bytes: Vec<u8> = row.get(0)?;
            let key = ApprovalKey::parse(&bytes).ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Blob,
                    "stored local approval key has an invalid form".into(),
                )
            })?;
            Ok(LocalApprovalKey {
                key,
                registered_ms: nonnegative_i64(row.get(1)?, "registered_ms")?,
            })
        },
    )
    .optional()
}

/// What a registration changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentKeyRegistration {
    /// The pairing had no key; it has this one now.
    Registered,
    /// The pairing already had exactly this key; nothing changed.
    AlreadyRegistered,
    /// The pairing's key bytes or source changed.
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

/// What is kept of the certificates of an Android phone's approval key after
/// their check. The serial numbers are what Google's later lists are compared
/// with; nothing brings them back once the certificates are gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyCertificates {
    pub(crate) serials: Vec<String>,
    pub(crate) security_level: SecurityLevel,
}

impl KeyCertificates {
    pub(super) fn serials_json(&self) -> rusqlite::Result<String> {
        serde_json::to_string(&self.serials).map_err(|_| rusqlite::Error::InvalidQuery)
    }

    pub(super) fn level_name(&self) -> rusqlite::Result<&'static str> {
        match self.security_level {
            SecurityLevel::TrustedEnvironment => Ok("trusted_environment"),
            SecurityLevel::StrongBox => Ok("strong_box"),
            // The check refuses such a key.
            SecurityLevel::Software => Err(rusqlite::Error::InvalidQuery),
        }
    }
}

/// How the registration of a phone's own key ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhoneKeyRegistration {
    /// What it changed, and the pairing that the key belongs to.
    Stored(ConsentKeyRegistration, String),
    /// The session's pairing isn't the current one, or not a phone's.
    NotPaired,
    /// A key without certificates, from a phone with an Android proof.
    CertificatesMissing,
    /// A key with certificates, from a phone without an accepted Android proof.
    ProofNotAccepted,
    /// No usable copy of Google's list to compare the certificates with.
    NoKeyList,
    Revoked,
    /// The key is or was a device's second key, which asks nobody.
    SecondKey,
}

/// How the registration of this computer's own approval key ended.
#[derive(Debug, PartialEq, Eq)]
pub enum LocalKeyRegistration {
    Stored(LocalApprovalKey),
    /// The caller's route closed, or another key was there than it expected.
    Stale,
    /// The key is or was a device's second key, which asks nobody.
    SecondKey,
}

/// Why an Android phone lost its approval key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyLoss {
    /// Its proof of the genuine app isn't accepted any more, or was replaced.
    Proof,
    /// One of the key's own certificates is on Google's list.
    Revoked,
}

impl KeyLoss {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Proof => "proof_not_accepted",
            Self::Revoked => "revoked",
        }
    }
}

/// An approval key that a transaction took from an Android phone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LostApprovalKey {
    pub(crate) peer: PublicKey,
    pub(crate) pairing_id: String,
    pub(crate) reason: KeyLoss,
}

/// The pairing id of a roster row, in the form federated scopes and signed
/// approvals name it.
pub fn pairing_id(incarnation: &str, ceremony_counter: u64) -> String {
    format!("{incarnation}:{ceremony_counter}")
}

pub(super) fn eligible_pairing_counter(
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

/// A phone's registered key for a person's approval. The separate tap key
/// can sign without asking anyone, and a vouched key belongs to an app.
pub(super) fn strong_phone_key_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    pairing: &str,
) -> rusqlite::Result<Option<[u8; 65]>> {
    let bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT public_key FROM consent_keys
             WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2 AND source = ?3",
            rusqlite::params![peer_hex, pairing, SELF_REGISTERED],
            |row| row.get(0),
        )
        .optional()?;
    bytes
        .map(|bytes| {
            crate::approval_public_key::uncompressed_p256_key(&bytes)
                .ok_or(rusqlite::Error::InvalidQuery)
        })
        .transpose()
}

/// The public keys in one row. A removal is recorded for the row, so whoever
/// ends the first key can't leave out the second one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct HeldKeys {
    pub(super) first: Vec<u8>,
    pub(super) tap: Option<Vec<u8>>,
}

impl HeldKeys {
    /// The columns to select for [`Self::read`]. A command can run on a store
    /// from before the second key existed.
    fn columns(conn: &rusqlite::Connection) -> rusqlite::Result<&'static str> {
        let has_tap: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('consent_keys') WHERE name = 'tap_public_key')",
            [],
            |row| row.get(0),
        )?;
        Ok(if has_tap {
            "public_key, tap_public_key"
        } else {
            "public_key, NULL"
        })
    }

    /// Read them from the first two columns of a row.
    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            first: row.get(0)?,
            tap: row.get(1)?,
        })
    }
}

pub(super) struct RegisteredKey {
    pub(super) keys: HeldKeys,
    source: String,
    vouched_by: Option<String>,
    fleet_since_ms: Option<u64>,
}

pub(super) fn read_registration(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    pairing: &str,
) -> rusqlite::Result<Option<RegisteredKey>> {
    let columns = HeldKeys::columns(conn)?;
    conn.query_row(
        &format!(
            "SELECT {columns}, source, vouched_by, fleet_since_ms FROM consent_keys
             WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2"
        ),
        rusqlite::params![peer_hex, pairing],
        |row| {
            Ok(RegisteredKey {
                keys: HeldKeys::read(row)?,
                source: row.get(2)?,
                vouched_by: row.get(3)?,
                fleet_since_ms: row
                    .get::<_, Option<i64>>(4)?
                    .map(|ms| nonnegative_i64(ms, "fleet_since_ms"))
                    .transpose()?,
            })
        },
    )
    .optional()
}

pub(super) fn voucher_can_confirm(
    conn: &rusqlite::Connection,
    hex: &str,
) -> rusqlite::Result<bool> {
    let Ok(voucher) = PublicKey::from_hex(hex) else {
        return Ok(false);
    };
    let Some(generation) = super::remote_pair::verified_generation(conn, voucher, "computer")?
    else {
        return Ok(false);
    };
    Ok(super::remote_pair::permission_conn(conn, hex, generation)?.app)
}

/// Whether the computer `confirmer`, which may add apps here, may also say which
/// approval key this app has. It may if the app has no key here: an answer must
/// also come over the app's own connection, so a key alone gives that computer
/// nothing, and an app that a third computer added could otherwise never confirm
/// anything here. A key that is there may be replaced only by the computer that
/// added the app or that vouched for this key. Otherwise a computer could put its
/// own key in the place of the one that another computer's app uses.
fn may_vouch_for(
    conn: &rusqlite::Connection,
    confirmer: &str,
    device: &str,
    counter: u64,
    pairing: &str,
) -> rusqlite::Result<bool> {
    let Some(present) = read_registration(conn, device, pairing)? else {
        return Ok(true);
    };
    Ok(present.vouched_by.as_deref() == Some(confirmer)
        || super::remote_pair::added_by_conn(conn, device, counter)?.as_deref() == Some(confirmer))
}

pub(super) fn fleet_records_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    key: &RegisteredKey,
) -> rusqlite::Result<bool> {
    match (key.source.as_str(), key.vouched_by.as_deref()) {
        (SELF_REGISTERED, None) => Ok(peer_hex == LOCAL_DESKTOP_OWNER
            || eligible_pairing_counter(conn, peer_hex, |class| class == DeviceClass::Phone)?
                .is_some()),
        (VOUCHED, Some(voucher)) => Ok(
            voucher_can_confirm(conn, voucher)? && !super::gone_device::is_gone(conn, peer_hex)?
        ),
        _ => Ok(false),
    }
}

pub(super) fn read_key_identity(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    pairing: &str,
) -> rusqlite::Result<Option<ApprovalKeyIdentity>> {
    let Some(row) = read_registration(conn, peer_hex, pairing)? else {
        return Ok(None);
    };
    let Some(key) = ApprovalKey::parse(&row.keys.first) else {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            "stored approval key has an invalid form".into(),
        ));
    };
    let fleet_records = fleet_records_conn(conn, peer_hex, &row)?;
    let fleet_since_ms = row.fleet_since_ms.filter(|_| fleet_records);
    Ok(Some(ApprovalKeyIdentity {
        key,
        source: row.source,
        fleet: ApprovalKeyFleet {
            fleet_records,
            fleet_since_ms,
        },
    }))
}

/// Devices named by open pairing windows and adders of accepted approvals that can still pair.
fn being_paired_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<std::collections::BTreeSet<PublicKey>> {
    conn.prepare(
        "SELECT target_pubkey_hex FROM cpair_windows
         WHERE state IN ('open', 'held', 'owned', 'consumed')
         UNION SELECT peer_pubkey_hex FROM qr_pairing_windows
         WHERE state IN ('claimed', 'pending') AND peer_pubkey_hex IS NOT NULL
         UNION SELECT device_key FROM computer_approvals
         WHERE source = 'exchange_new' AND device_key = approver_key
         AND new_join_material IS NOT NULL AND new_join_ended = 0
         AND accepted_ms IS NOT NULL AND state = 'waiting' AND expires_ms > ?1",
    )?
    .query_map([sql_integer(fed_core::time::now_ms())?], |row| {
        row.get::<_, String>(0)
    })?
    .map(|hex| {
        PublicKey::from_hex(&hex?)
            .map_err(|error| domain_error(StoreDomain::Pairing, &error.to_string()))
    })
    .collect()
}

pub(super) fn presence_candidates_conn(
    conn: &rusqlite::Connection,
    incarnation: &str,
    peer_hex: Option<&str>,
) -> rusqlite::Result<Vec<PresenceCandidate>> {
    let mut query = conn.prepare_cached(
        "SELECT r.peer_pubkey_hex, r.ceremony_counter, k.public_key,
                r.device_class = 'phone', COALESCE(m.any_device, 0), m.review_cap
         FROM roster r JOIN consent_keys k
           ON k.peer_pubkey_hex = r.peer_pubkey_hex
          AND k.pairing_id = (?1 || ':' || r.ceremony_counter)
         LEFT JOIN presence_opt_ins m ON m.peer_pubkey_hex = k.peer_pubkey_hex
           AND m.pairing_id = k.pairing_id
         WHERE (?2 IS NULL OR r.peer_pubkey_hex = ?2)
           AND ((r.device_class = 'phone' AND r.build_class = 'production')
             OR (r.device_class = 'app' AND k.source = 'vouched'))",
    )?;
    let mut rows = query.query(rusqlite::params![incarnation, peer_hex])?;
    let mut candidates = Vec::new();
    while let Some(row) = rows.next()? {
        let hex: String = row.get(0)?;
        let counter = nonnegative_i64(row.get(1)?, "ceremony_counter")?;
        if eligible_pairing_counter(conn, &hex, |class| {
            matches!(class, DeviceClass::Phone | DeviceClass::App)
        })? != Some(counter)
        {
            continue;
        }
        let peer = PublicKey::from_hex(&hex).map_err(|_| rusqlite::Error::InvalidQuery)?;
        let key_bytes: Vec<u8> = row.get(2)?;
        let key = ApprovalKey::parse(&key_bytes).ok_or(rusqlite::Error::InvalidQuery)?;
        candidates.push(PresenceCandidate {
            peer,
            pairing_id: pairing_id(incarnation, counter),
            key_fingerprint: fingerprint(key.as_bytes()),
            phone: row.get(3)?,
            opted_in: row.get(4)?,
            review_cap: row
                .get::<_, Option<i64>>(5)?
                .map(|cap| nonnegative_i64(cap, "review_cap"))
                .transpose()?,
        });
    }
    Ok(candidates)
}

/// Whether a paired device could approve what this computer asks, for a command
/// that runs beside the service. This is the query that picks the devices for a
/// real request. Whether one of them is connected right now isn't stored.
pub fn presence_cli_device_can_approve(path: &Path) -> Result<bool, StoreError> {
    let mut conn = open_daemon_migrated_store_read_only(path)?;
    let read = |conn: &mut rusqlite::Connection| {
        let snapshot = conn.transaction()?;
        let incarnation: String = snapshot.query_row(
            "SELECT incarnation FROM fed_identity WHERE id = 0",
            [],
            |row| row.get(0),
        )?;
        presence_candidates_conn(&snapshot, &incarnation, None)
    };
    let candidates = read(&mut conn)
        .map_err(|error| StoreError::Backend(format!("read devices that can approve: {error}")))?;
    Ok(any_can_approve(&candidates))
}

fn any_can_approve(candidates: &[PresenceCandidate]) -> bool {
    candidates.iter().any(|candidate| candidate.opted_in)
}

pub(super) fn decode_key(stored: Option<Vec<u8>>) -> Result<Option<ApprovalKey>, StoreError> {
    stored
        .map(|bytes| {
            ApprovalKey::parse(&bytes)
                .ok_or_else(|| StoreError::Backend("stored consent key has an invalid form".into()))
        })
        .transpose()
}

/// `None`, and nothing written, for a key that is or was a second key here:
/// what it signed or signs must never pass for the person's own yes.
fn write_key(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    pairing: &str,
    public_key: &[u8],
    vouched_by: Option<&str>,
    now_ms: i64,
) -> rusqlite::Result<Option<ConsentKeyRegistration>> {
    if super::tap_key::is_or_was_tap(tx, public_key)? {
        return Ok(None);
    }
    delete_peer_keys(tx, peer_hex, Some(pairing), now_ms)?;
    let source = if vouched_by.is_some() {
        VOUCHED
    } else {
        SELF_REGISTERED
    };
    let existing = read_registration(tx, peer_hex, pairing)?;
    if let Some(old) = &existing {
        if old.keys.first == public_key && old.source == source {
            if old.vouched_by.as_deref() != vouched_by {
                // A fresh vouch is already authorized. If the previous
                // voucher could still vouch, eligibility never stopped.
                if fleet_records_conn(tx, peer_hex, old)? {
                    tx.execute("UPDATE consent_keys SET vouched_by = ?3 WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
                        rusqlite::params![peer_hex, pairing, vouched_by])?;
                } else {
                    tx.execute("UPDATE consent_keys SET vouched_by = ?3, fleet_since_ms = ?4 WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
                        rusqlite::params![peer_hex, pairing, vouched_by, fleet_restart_ms(tx, public_key, now_ms)?])?;
                }
            }
            return Ok(Some(ConsentKeyRegistration::AlreadyRegistered));
        }
        if old.keys.first != public_key {
            // The write below clears the columns of the second key: a trigger
            // does it whenever `public_key` changes.
            let eligible = fleet_records_conn(tx, peer_hex, old)?;
            record_removal(tx, &old.keys, now_ms, eligible)?;
        }
    }
    // A device keeps its key, so the same one comes back after a new pairing.
    let fleet_since_ms = fleet_restart_ms(tx, public_key, now_ms)?;
    tx.execute(
        "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms, source, vouched_by, fleet_since_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(peer_pubkey_hex, pairing_id) DO UPDATE
         SET public_key = excluded.public_key, registered_ms = excluded.registered_ms,
             source = excluded.source, vouched_by = excluded.vouched_by,
             fleet_since_ms = excluded.fleet_since_ms",
        rusqlite::params![
            peer_hex,
            pairing,
            public_key,
            now_ms,
            source,
            vouched_by,
            fleet_since_ms
        ],
    )?;
    Ok(Some(if existing.is_some() {
        ConsentKeyRegistration::Replaced
    } else {
        ConsentKeyRegistration::Registered
    }))
}

/// Record that the keys of a row ended, or stopped counting. `eligible` says
/// whether the first key counted until now; the second one counts only while
/// the first one does.
fn record_removal(
    tx: &rusqlite::Transaction<'_>,
    keys: &HeldKeys,
    now_ms: i64,
    eligible: bool,
) -> rusqlite::Result<()> {
    if let Some(tap) = &keys.tap {
        super::tap_key::record_removal(tx, tap, now_ms, eligible)?;
    }
    let key = keys.first.as_slice();
    let fingerprint = crate::approval_public_key::key_fingerprint(key);
    if removal_key_column(tx)? {
        tx.execute(
            "INSERT INTO approval_key_removals (fingerprint, removed_ms, public_key) VALUES (?1, ?2, ?3)
             ON CONFLICT(fingerprint) DO UPDATE SET removed_ms = MAX(removed_ms, excluded.removed_ms),
                 public_key = COALESCE(public_key, excluded.public_key)",
            rusqlite::params![fingerprint, now_ms, eligible.then_some(key)],
        )?;
        return Ok(());
    }
    tx.execute(
        "INSERT INTO approval_key_removals (fingerprint, removed_ms) VALUES (?1, ?2)
         ON CONFLICT(fingerprint) DO UPDATE SET removed_ms = MAX(removed_ms, excluded.removed_ms)",
        rusqlite::params![fingerprint, now_ms],
    )?;
    Ok(())
}

pub(super) fn fleet_restart_ms(
    conn: &rusqlite::Connection,
    key: &[u8],
    now_ms: i64,
) -> rusqlite::Result<i64> {
    let removed: Option<i64> = conn
        .query_row(
            "SELECT removed_ms FROM approval_key_removals WHERE fingerprint = ?1",
            [crate::approval_public_key::key_fingerprint(key)],
            |row| row.get(0),
        )
        .optional()?;
    // Permission may be restored in the same millisecond, or after a clock
    // correction. The new start must be strictly after the last removal.
    removed.map_or(Ok(now_ms), |removed| {
        removed
            .checked_add(1)
            .map(|next| now_ms.max(next))
            .ok_or_else(|| rusqlite::Error::IntegralValueOutOfRange(0, removed))
    })
}

fn removal_key_column(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('approval_key_removals') WHERE name = 'public_key')",
        [], |row| row.get(0),
    )
}

/// Capture the old eligibility before a voucher's roster, tombstones, or
/// permissions change. Older offline stores have no voucher dependency.
pub(super) fn voucher_before(
    conn: &rusqlite::Connection,
    hex: &str,
) -> rusqlite::Result<Option<bool>> {
    if !table_exists(conn, "approval_key_removals")?
        || !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM consent_keys WHERE vouched_by = ?1)",
            [hex],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Ok(None);
    }
    voucher_can_confirm(conn, hex).map(Some)
}

/// Record any change in the voucher's eligibility using the same snapshot as
/// the mutation, before commit.
pub(super) fn voucher_after(
    tx: &rusqlite::Transaction<'_>,
    hex: &str,
    before: Option<bool>,
) -> rusqlite::Result<()> {
    super::own_app_key::end_after_standing_change(tx, hex)?;
    let Some(before) = before else { return Ok(()) };
    let after = voucher_can_confirm(tx, hex)?;
    if before == after {
        return Ok(());
    }
    let now = sql_integer(now_unix_ms())?;
    let columns = HeldKeys::columns(tx)?;
    let mut keys = tx.prepare(&format!(
        "SELECT {columns} FROM consent_keys WHERE vouched_by = ?1"
    ))?;
    let keys = keys
        .query_map([hex], HeldKeys::read)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for keys in keys {
        if after {
            let key = keys.first;
            let since = fleet_restart_ms(tx, &key, now)?;
            tx.execute("UPDATE consent_keys SET fleet_since_ms = ?3 WHERE vouched_by = ?1 AND public_key = ?2",
                rusqlite::params![hex, key, since])?;
        } else {
            record_removal(tx, &keys, now, true)?;
        }
    }
    Ok(())
}

pub(super) fn backfill_voucher_keys(store: &SqliteStore) -> Result<(), StoreError> {
    // SQLite cannot hash a static public key into the fingerprint stored in
    // an audit row. Finish that part of the migration once, before serving.
    store.with_conn(|conn| {
        if conn.query_row("SELECT EXISTS(SELECT 1 FROM fed_migration_markers WHERE name = ?1)", [APPROVAL_KEY_VOUCHER_BACKFILL], |row| row.get::<_, bool>(0))? {
            return Ok(());
        }
        let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        if tx.execute("INSERT OR IGNORE INTO fed_migration_markers (name, applied_ms) VALUES (?1, ?2)",
            rusqlite::params![APPROVAL_KEY_VOUCHER_BACKFILL, sql_integer(now_unix_ms())?])? == 0 {
            return Ok(());
        }
        let roster: std::collections::HashMap<_, _> = super::roster::roster_entries_conn(&tx)?
            .into_iter().map(|(key, _)| (key.fingerprint(), key.to_hex())).collect();
        {
            let mut query = tx.prepare(
                "WITH allowed AS (
                     SELECT peer_fingerprint, row_id,
                            CASE WHEN json_valid(detail) THEN json_extract(detail, '$.device_key') END AS device
                     FROM fed_audit WHERE tool = ?1 AND decision = 'allowed'
                 )
                 SELECT peer_pubkey_hex, (SELECT peer_fingerprint FROM allowed
                     WHERE device = peer_pubkey_hex ORDER BY row_id DESC LIMIT 1)
                 FROM consent_keys WHERE source = 'vouched' AND vouched_by IS NULL",
            )?;
            let rows = query.query_map([fed_core::approval_key::VOUCH], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })?.collect::<rusqlite::Result<Vec<_>>>()?;
            for (device, fingerprint) in rows {
                if let Some(voucher) = fingerprint.as_ref().and_then(|fingerprint| roster.get(fingerprint)) {
                    tx.execute("UPDATE consent_keys SET vouched_by = ?2 WHERE peer_pubkey_hex = ?1 AND source = 'vouched' AND vouched_by IS NULL",
                        rusqlite::params![device, voucher])?;
                }
            }
        }
        tx.commit()
    })
}

/// The keys that end when `next` is written into the device's roster row, or
/// `None` if none do. A verified row goes back to pending when the device was
/// enrolled again, and only a new pairing makes it count again. The removal
/// that came before the enrollment may arrive later, and ends nothing by then.
/// A suspended membership isn't such an end: it can come back by itself.
pub(super) fn keys_ending_with_trust_reset(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    next: Provenance,
) -> rusqlite::Result<Option<std::collections::BTreeSet<HeldKeys>>> {
    if next != Provenance::Local(LocalTrust::Pending) {
        return Ok(None);
    }
    // A device that the account stopped listing keeps its verified row and its
    // key, so its new enrollment ends them as well.
    let is_verified = super::roster::roster_entry_conn(conn, peer_hex)?.is_some_and(|current| {
        RosterEntry {
            gone_from_account: false,
            ..current
        }
        .effective_verified()
    });
    if !is_verified {
        return Ok(None);
    }
    eligible_keys_before_removal(conn, peer_hex).map(Some)
}

/// Delete what [`keys_ending_with_trust_reset`] found and record the removal, in
/// the transaction that wrote the roster row.
pub(super) fn end_keys(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    ending: Option<std::collections::BTreeSet<HeldKeys>>,
) -> rusqlite::Result<()> {
    let Some(eligible) = ending else {
        return Ok(());
    };
    delete_peer_keys_with_eligibility(tx, peer_hex, None, sql_integer(now_unix_ms())?, &eligible)
}

/// Delete the approval keys of devices whose pairing has ended: the account
/// removed them, or they were enrolled again and not paired since.
///
/// Earlier versions left the key in place in both cases. Each start looks
/// again, because an earlier version can also have run in between. A store
/// without such a key is only read.
///
/// Where the device was unpaired or paired again after that, an earlier version
/// recorded the key's removal without the key. Only its fingerprint is left
/// there, so what that key signed can't be verified any more.
pub(super) fn delete_keys_of_ended_pairings(store: &SqliteStore) -> Result<(), StoreError> {
    type Ended = Vec<(String, std::collections::BTreeSet<HeldKeys>)>;
    fn ended(conn: &rusqlite::Connection) -> rusqlite::Result<Ended> {
        let owners = conn
            .prepare(
                "SELECT DISTINCT peer_pubkey_hex FROM consent_keys
                 WHERE peer_pubkey_hex != ?1 ORDER BY peer_pubkey_hex",
            )?
            .query_map([LOCAL_DESKTOP_OWNER], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut ended = Vec::new();
        for owner in owners {
            match keys_of_ended_pairing(conn, &owner) {
                Ok(None) => {}
                Ok(Some(eligible)) => ended.push((owner, eligible)),
                // One damaged row must not keep the store from opening.
                Err(error) => tracing::warn!(target: "store",
                    peer_id = %trust_row_fingerprint(&owner), %error,
                    "could not tell whether the pairing of a device has ended; keeping its approval key"),
            }
        }
        Ok(ended)
    }
    store.with_conn(|conn| {
        if ended(conn)?.is_empty() {
            return Ok(());
        }
        let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        let now_ms = sql_integer(now_unix_ms())?;
        for (owner, eligible) in ended(&tx)? {
            delete_peer_keys_with_eligibility(&tx, &owner, None, now_ms, &eligible)?;
        }
        tx.commit()
    })
}

/// If the device's pairing has ended, those of its keys that counted until
/// then. Afterwards [`eligible_keys_before_removal`] finds only vouched keys,
/// which depend on the computer that vouched. A phone's own key counted as
/// well, because only a verified phone can register one.
fn keys_of_ended_pairing(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<Option<std::collections::BTreeSet<HeldKeys>>> {
    let entry = super::roster::roster_entry_conn(conn, peer_hex)?;
    let is_pending = entry
        .as_ref()
        .is_some_and(|entry| entry.provenance == Provenance::Local(LocalTrust::Pending));
    if !is_pending && !super::rendezvous::rdv_is_tombstoned_conn(conn, peer_hex)? {
        return Ok(None);
    }
    let mut keys = eligible_keys_before_removal(conn, peer_hex)?;
    if entry.is_some_and(|entry| {
        entry.device_class == Some(DeviceClass::Phone) && (is_pending || entry.effective_verified())
    }) {
        let columns = HeldKeys::columns(conn)?;
        let mut own = conn.prepare(&format!(
            "SELECT {columns} FROM consent_keys
             WHERE peer_pubkey_hex = ?1 AND source = ?2 AND vouched_by IS NULL"
        ))?;
        for key in own.query_map([peer_hex, SELF_REGISTERED], HeldKeys::read)? {
            keys.insert(key?);
        }
    }
    Ok(Some(keys))
}

/// Delete the pairing's key and record its removal in the same commit.
fn remove_key(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    pairing: &str,
    now_ms: i64,
) -> rusqlite::Result<bool> {
    let eligible = read_registration(tx, peer_hex, pairing)?
        .map(|row| fleet_records_conn(tx, peer_hex, &row))
        .transpose()?
        .unwrap_or(false);
    let columns = HeldKeys::columns(tx)?;
    let removed = tx
        .query_row(
            &format!(
                "DELETE FROM consent_keys WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2
                 RETURNING {columns}"
            ),
            rusqlite::params![peer_hex, pairing],
            HeldKeys::read,
        )
        .optional()?;
    if let Some(keys) = removed {
        record_removal(tx, &keys, now_ms, eligible)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Write what belongs to a key that was just stored. A key without certificates
/// clears what an earlier one left.
fn keep_certificates(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    pairing: &str,
    certificates: Option<&KeyCertificates>,
) -> rusqlite::Result<()> {
    let serials = certificates
        .map(KeyCertificates::serials_json)
        .transpose()?;
    let level = certificates.map(KeyCertificates::level_name).transpose()?;
    tx.execute(
        "UPDATE consent_keys SET android_serials = ?3, android_security_level = ?4
         WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
        rusqlite::params![peer_hex, pairing, serials, level],
    )?;
    Ok(())
}

/// The pairing whose approval key carries certificates, if the phone has one.
pub(super) fn android_key_pairing_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<Option<String>> {
    conn.prepare_cached(
        "SELECT pairing_id FROM consent_keys
         WHERE peer_pubkey_hex = ?1 AND android_serials IS NOT NULL",
    )?
    .query_row([peer_hex], |row| row.get(0))
    .optional()
}

/// Call after every change of a phone's Android proof, in the same transaction.
/// It removes a key with certificates if no accepted proof stands behind it any
/// more. It also removes a key without them if the phone has an Android proof
/// now: nothing showed that this key asks for the person.
pub(super) fn drop_unproven_key(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    now_ms: i64,
) -> rusqlite::Result<Option<LostApprovalKey>> {
    let pairing_id: Option<String> = tx
        .prepare_cached(
            "SELECT k.pairing_id FROM consent_keys k
             LEFT JOIN android_proofs p ON p.peer_pubkey_hex = k.peer_pubkey_hex
             WHERE k.peer_pubkey_hex = ?1
               AND CASE WHEN k.android_serials IS NULL THEN p.state IS NOT NULL
                        ELSE p.state IS NOT 'accepted' END",
        )?
        .query_row([peer.to_hex()], |row| row.get(0))
        .optional()?;
    let Some(pairing_id) = pairing_id else {
        return Ok(None);
    };
    remove_key(tx, &peer.to_hex(), &pairing_id, now_ms)?;
    Ok(Some(LostApprovalKey {
        peer,
        pairing_id,
        reason: KeyLoss::Proof,
    }))
}

/// Run a write that may delete a phone's Android proof without a call to this
/// file, and take the approval key from the phone if it did. A trigger deletes
/// the proof when the account removes the phone.
pub(super) fn deleting_android_proof<T>(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    now_ms: u64,
    write: impl FnOnce() -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    if android_key_pairing_conn(tx, peer_hex)?.is_none() {
        return write();
    }
    // Read before the write: a removed phone's key doesn't count any more, and
    // the record of the removal must say that it did.
    let eligible = eligible_keys_before_removal(tx, peer_hex)?;
    let result = write()?;
    if super::android_proof::stored_proof_conn(tx, peer_hex)?.is_none() {
        let now_ms = sql_integer(now_ms)?;
        delete_peer_keys_with_eligibility(tx, peer_hex, None, now_ms, &eligible)?;
    }
    Ok(result)
}

/// The phones whose approval key has a certificate on `list`.
pub(super) fn listed_android_keys_conn(
    conn: &rusqlite::Connection,
    list: &crate::android_proof::KeyList,
) -> rusqlite::Result<Vec<PublicKey>> {
    let rows = conn
        .prepare_cached(
            "SELECT peer_pubkey_hex, android_serials FROM consent_keys
             WHERE android_serials IS NOT NULL ORDER BY peer_pubkey_hex",
        )?
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut listed = Vec::new();
    for (peer_hex, serials) in rows {
        let serials: Vec<String> =
            serde_json::from_str(&serials).map_err(|_| rusqlite::Error::InvalidQuery)?;
        if list.names_any(&serials) {
            listed.push(PublicKey::from_hex(&peer_hex).map_err(|_| rusqlite::Error::InvalidQuery)?);
        }
    }
    Ok(listed)
}

/// Remove the key of a phone from [`listed_android_keys_conn`], unless the
/// transaction removed it already.
pub(super) fn drop_listed_key(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    now_ms: i64,
) -> rusqlite::Result<Option<LostApprovalKey>> {
    let peer_hex = peer.to_hex();
    let Some(pairing_id) = android_key_pairing_conn(tx, &peer_hex)? else {
        return Ok(None);
    };
    remove_key(tx, &peer_hex, &pairing_id, now_ms)?;
    Ok(Some(LostApprovalKey {
        peer,
        pairing_id,
        reason: KeyLoss::Revoked,
    }))
}

/// Keeps the records of approval keys right while a device stops counting, or
/// counts again, without a new pairing. The key stays with the pairing. What it
/// signed while the device didn't count never becomes valid, so the key counts
/// only from the moment when the device is back. The same goes for the keys of
/// apps that a computer vouched for, when it's that computer that was gone.
pub(super) struct StandingChange {
    voucher: Option<bool>,
    counted: std::collections::BTreeSet<HeldKeys>,
}

impl StandingChange {
    /// Call it before the device's roster row changes.
    pub(super) fn begin(conn: &rusqlite::Connection, peer_hex: &str) -> rusqlite::Result<Self> {
        Ok(Self {
            voucher: voucher_before(conn, peer_hex)?,
            counted: eligible_keys_before_removal(conn, peer_hex)?,
        })
    }

    /// Call it after the change, in the same transaction.
    pub(super) fn finish(
        self,
        tx: &rusqlite::Transaction<'_>,
        peer_hex: &str,
        gone: bool,
    ) -> rusqlite::Result<()> {
        voucher_after(tx, peer_hex, self.voucher)?;
        let now = sql_integer(now_unix_ms())?;
        if gone {
            for keys in &self.counted {
                record_removal(tx, keys, now, true)?;
            }
            return Ok(());
        }
        for HeldKeys { first: key, .. } in eligible_keys_before_removal(tx, peer_hex)? {
            tx.execute(
                "UPDATE consent_keys SET fleet_since_ms = ?3
                 WHERE peer_pubkey_hex = ?1 AND public_key = ?2",
                rusqlite::params![peer_hex, key, fleet_restart_ms(tx, &key, now)?],
            )?;
        }
        Ok(())
    }
}

/// Retire the peer's keys, or just those outside the pairing being kept.
/// A CLI can re-pair or retire peers in stores predating the removal table.
pub(super) fn delete_peer_keys(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    keep_pairing: Option<&str>,
    now_ms: i64,
) -> rusqlite::Result<()> {
    let eligible = eligible_keys_before_removal(tx, peer_hex)?;
    delete_peer_keys_with_eligibility(tx, peer_hex, keep_pairing, now_ms, &eligible)
}

pub(super) fn eligible_keys_before_removal(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<std::collections::BTreeSet<HeldKeys>> {
    let mut keys = std::collections::BTreeSet::new();
    if removal_key_column(conn)? {
        let mut query =
            conn.prepare("SELECT pairing_id FROM consent_keys WHERE peer_pubkey_hex = ?1")?;
        for pairing in query.query_map([peer_hex], |row| row.get::<_, String>(0))? {
            if let Some(row) = read_registration(conn, peer_hex, &pairing?)? {
                // The device leaves whether or not this can be told: a damaged
                // row, perhaps of the computer that vouched, must not hold up
                // the removal. The key is kept then, which is safe, because a
                // removed key verifies only what takes permissions away.
                if fleet_records_conn(conn, peer_hex, &row).unwrap_or(true) {
                    keys.insert(row.keys);
                }
            }
        }
    }
    Ok(keys)
}

pub(super) fn delete_peer_keys_with_eligibility(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    keep_pairing: Option<&str>,
    now_ms: i64,
    eligible: &std::collections::BTreeSet<HeldKeys>,
) -> rusqlite::Result<()> {
    if !table_exists(tx, "consent_keys")? {
        return Ok(());
    }
    let columns = HeldKeys::columns(tx)?;
    let keys: Vec<HeldKeys> = {
        let mut delete = tx.prepare(&format!(
            "DELETE FROM consent_keys WHERE peer_pubkey_hex = ?1
             AND (?2 IS NULL OR pairing_id != ?2) RETURNING {columns}"
        ))?;
        let rows = delete.query_map(rusqlite::params![peer_hex, keep_pairing], HeldKeys::read)?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    if !keys.is_empty() && table_exists(tx, "approval_key_removals")? {
        for key in keys {
            record_removal(tx, &key, now_ms, eligible.contains(&key))?;
        }
    }
    Ok(())
}

/// The device keys that signed fleet records are checked against. A key is in
/// one of the two at most: neither registration takes a key of the other kind.
#[derive(Debug, Default)]
pub struct FleetKeys {
    /// First keys. Each of their signatures asked the person.
    pub devices: std::collections::BTreeMap<String, cortexkit_fleet_records::DeviceKey>,
    /// The original device view, when the record book also uses own-app rows.
    pub devices_without_own_apps:
        Option<std::collections::BTreeMap<String, cortexkit_fleet_records::DeviceKey>>,
    /// Record-only device rows and the computer that supplied each key.
    pub own_app_boxes: std::collections::BTreeMap<String, String>,
    /// Second keys, which asked nobody.
    pub tap_devices: std::collections::BTreeMap<String, cortexkit_fleet_records::DeviceKey>,
}

/// One kind of keys while [`FedStore::fleet_keys`] collects them. It starts with
/// those that ended.
struct EndedKeys {
    keys: std::collections::BTreeMap<String, cortexkit_fleet_records::DeviceKey>,
    removed_at: std::collections::BTreeMap<String, u64>,
}

impl EndedKeys {
    fn read(conn: &rusqlite::Connection, table: &str) -> rusqlite::Result<Self> {
        use cortexkit_fleet_records::{fingerprint, DeviceKey};
        let mut ended = Self {
            keys: Default::default(),
            removed_at: Default::default(),
        };
        let mut removals = conn.prepare(&format!(
            "SELECT public_key, fingerprint, removed_ms FROM {table}"
        ))?;
        let mut rows = removals.query([])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(1)?;
            let removed_after = nonnegative_i64(row.get(2)?, "removed_ms")?;
            if let Some(public_key) = row.get::<_, Option<Vec<u8>>>(0)? {
                // A trust import must not bind bytes to a different fingerprint.
                if fingerprint(&public_key) == id && ApprovalKey::parse(&public_key).is_some() {
                    let key = DeviceKey {
                        public_key,
                        registered_at_ms: 0,
                        removed_after: Some(removed_after),
                    };
                    ended.keys.insert(id.clone(), key);
                }
            }
            ended.removed_at.insert(id, removed_after);
        }
        Ok(ended)
    }

    /// Add a key that counts now. A key in two rows counts from the later start.
    fn add_current(&mut self, public_key: Vec<u8>, registered_at_ms: u64) {
        let id = cortexkit_fleet_records::fingerprint(&public_key);
        if self
            .keys
            .get(&id)
            .is_none_or(|key| key.registered_at_ms <= registered_at_ms)
        {
            let key = cortexkit_fleet_records::DeviceKey {
                public_key,
                registered_at_ms,
                removed_after: self.removed_at.get(&id).copied(),
            };
            self.keys.insert(id, key);
        }
    }
}

impl FedStore {
    #[cfg(test)]
    pub(crate) fn fleet_device_keys(
        &self,
    ) -> Result<std::collections::BTreeMap<String, cortexkit_fleet_records::DeviceKey>, StoreError>
    {
        self.fleet_keys().map(|keys| keys.devices)
    }

    pub fn fleet_keys(&self) -> Result<FleetKeys, StoreError> {
        use cortexkit_fleet_records::fingerprint;
        self.store.with_read(|conn| {
            let mut devices = EndedKeys::read(conn, "approval_key_removals")?;
            let mut taps = EndedKeys::read(conn, "tap_key_removals")?;
            let mut paired = std::collections::BTreeMap::<String, u64>::new();
            let mut registrations = conn.prepare("SELECT peer_pubkey_hex, pairing_id, tap_public_key, tap_registered_ms FROM consent_keys ORDER BY peer_pubkey_hex, pairing_id")?;
            let mut rows = registrations.query([])?;
            while let Some(row) = rows.next()? {
                let peer: String = row.get(0)?;
                let pairing: String = row.get(1)?;
                let Some(first) = read_key_identity(conn, &peer, &pairing)? else {
                    continue;
                };
                let Some(first_since_ms) = first.fleet.fleet_since_ms else {
                    continue;
                };
                paired.entry(first.key.fingerprint())
                    .and_modify(|since| *since = (*since).min(first_since_ms))
                    .or_insert(first_since_ms);
                devices.add_current(first.key.as_bytes().to_vec(), first_since_ms);
                if let Some(tap) = row.get::<_, Option<Vec<u8>>>(2)? {
                    let registered_ms = nonnegative_i64(row.get(3)?, "tap_registered_ms")?;
                    // The first key can stop counting and count again without a
                    // new registration, and the second one with it. Its removal
                    // was recorded then, and what it signed before stays void.
                    let after_removal = taps
                        .removed_at
                        .get(&fingerprint(&tap))
                        .map_or(0, |removed| removed.saturating_add(1));
                    taps.add_current(tap, registered_ms.max(first_since_ms).max(after_removal));
                }
            }
            let mut own_app_boxes = std::collections::BTreeMap::new();
            let mut own_apps = super::own_app_key::read_keys(conn, self.incarnation(), true)?;
            let devices_without_own_apps = (!own_apps.is_empty()).then(|| devices.keys.clone());
            // Live rows take precedence. In each group retain the earliest live
            // start or the latest end, then the first computer in key order.
            own_apps.sort_by_key(|row| match row.ended_ms {
                None => (false, row.fleet_since_ms),
                Some(ended) => (true, u64::MAX - ended),
            });
            for row in own_apps {
                use cortexkit_fleet_records::DeviceKey;
                let id = row.key.fingerprint();
                if let Some(paired_since) = paired.get(&id) {
                    if row.ended_ms.is_none() {
                        if let Some(key) = devices.keys.get_mut(&id) {
                            key.registered_at_ms = key.registered_at_ms.min(*paired_since).min(row.fleet_since_ms);
                            if key.removed_after.is_some_and(|time| key.registered_at_ms <= time) {
                                // The key stayed live through the removal of one of its rows.
                                key.removed_after = None;
                            }
                        }
                    }
                } else if !own_app_boxes.contains_key(&id)
                    && (row.ended_ms.is_none() || !devices.keys.contains_key(&id))
                {
                    let removal = devices.removed_at.get(&id).copied();
                    let removed_after = match row.ended_ms {
                        None => removal.filter(|time| *time < row.fleet_since_ms),
                        Some(ended) => removal.max(Some(ended)),
                    };
                    devices.keys.insert(id.clone(), DeviceKey {
                        public_key: row.key.as_bytes().to_vec(),
                        registered_at_ms: row.ended_ms.map_or(row.fleet_since_ms, |_| 0),
                        removed_after,
                    });
                    own_app_boxes.insert(id, row.box_id);
                }
            }
            Ok(FleetKeys {
                devices: devices.keys,
                devices_without_own_apps,
                own_app_boxes,
                tap_devices: taps.keys,
            })
        })
    }

    /// The most recent explicit removal of this approval key, even if it
    /// has since registered again. Restoring a store is not a removal.
    pub fn approval_key_removed_after(&self, fingerprint: &str) -> Result<Option<u64>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT removed_ms FROM approval_key_removals WHERE fingerprint = ?1",
                [fingerprint],
                |row| nonnegative_i64(row.get(0)?, "removed_ms"),
            )
            .optional()
        })
    }

    pub fn local_approval_key(&self) -> Result<Option<LocalApprovalKey>, StoreError> {
        self.store.with_conn(read_local_key)
    }

    /// [`Self::local_approval_key_write`] for tests that store a proper key:
    /// `None` if nothing was stored.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn local_approval_key_register(
        &self,
        expected: Option<LocalApprovalKey>,
        key: ApprovalKey,
        now_ms: impl FnOnce() -> u64,
        live: impl Fn() -> bool,
    ) -> Result<Option<LocalApprovalKey>, StoreError> {
        let written = self.local_approval_key_write(expected, key, now_ms, live)?;
        Ok(match written {
            LocalKeyRegistration::Stored(row) => Some(row),
            LocalKeyRegistration::Stale | LocalKeyRegistration::SecondKey => None,
        })
    }

    pub fn local_approval_key_write(
        &self,
        expected: Option<LocalApprovalKey>,
        key: ApprovalKey,
        now_ms: impl FnOnce() -> u64,
        live: impl Fn() -> bool,
    ) -> Result<LocalKeyRegistration, StoreError> {
        let changes = crate::lock_poison::lock(&self.management_signals.local_approval_changes.0);
        let saved = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            // A confirmation is for the state the caller saw, not a key that
            // another request removed or installed while the prompt was open.
            if !live() || read_local_key(&tx)? != expected {
                return Ok((LocalKeyRegistration::Stale, false));
            }
            let now_ms = now_ms();
            let state = write_key(
                &tx,
                LOCAL_DESKTOP_OWNER,
                LOCAL_DESKTOP_SLOT,
                key.as_bytes(),
                None,
                sql_integer(now_ms)?,
            )?;
            let Some(state) = state else {
                return Ok((LocalKeyRegistration::SecondKey, false));
            };
            let changed = state != ConsentKeyRegistration::AlreadyRegistered;
            // Without a change, the row is the one that was compared above.
            let row = expected.filter(|_| !changed).unwrap_or(LocalApprovalKey {
                key,
                registered_ms: now_ms,
            });
            if !live() {
                return Ok((LocalKeyRegistration::Stale, false));
            }
            tx.commit()?;
            Ok((LocalKeyRegistration::Stored(row), changed))
        })?;
        let (written, changed) = saved;
        if changed {
            if let LocalKeyRegistration::Stored(row) = &written {
                let _ = changes.send(Some(row.key.clone()));
            }
            self.management_signals.pairing_changed();
        }
        Ok(written)
    }

    /// Remove the key, or only the one with the fingerprint `only`.
    pub fn local_approval_key_remove(
        &self,
        only: Option<&str>,
        live: impl Fn() -> bool,
    ) -> Result<Option<bool>, StoreError> {
        let changes = crate::lock_poison::lock(&self.management_signals.local_approval_changes.0);
        let removed = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if !live() {
                return Ok(None);
            }
            if let Some(only) = only {
                let current = read_local_key(&tx)?;
                if !current.is_some_and(|row| row.key.fingerprint() == only) {
                    return Ok(Some(false));
                }
            }
            let removed = remove_key(
                &tx,
                LOCAL_DESKTOP_OWNER,
                LOCAL_DESKTOP_SLOT,
                sql_integer(now_unix_ms())?,
            )?;
            if !live() {
                return Ok(None);
            }
            tx.commit()?;
            Ok(Some(removed))
        })?;
        if removed == Some(true) {
            let _ = changes.send(None);
            self.management_signals.pairing_changed();
        }
        Ok(removed)
    }

    /// Register the validated public key for the pairing that admitted the
    /// session. The write transaction rechecks the counter and phone eligibility
    /// so old session work cannot recreate a key after a new pairing cleared it.
    ///
    /// `certificates` are those of an Android phone's key, checked but for
    /// Google's list. The proof and the list are read here and not before,
    /// so that nothing can change between them and the write.
    pub fn phone_key_register(
        &self,
        peer: PublicKey,
        expected_counter: u64,
        public_key: &[u8; 65],
        certificates: Option<&KeyCertificates>,
        now_ms: impl FnOnce() -> u64,
    ) -> Result<PhoneKeyRegistration, StoreError> {
        let peer_hex = peer.to_hex();
        let incarnation = self.incarnation().to_string();
        let registered = self.store.with_conn(|conn| {
            let transaction =
                rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if eligible_pairing_counter(&transaction, &peer_hex, |class| {
                class == DeviceClass::Phone
            })? != Some(expected_counter)
            {
                return Ok(PhoneKeyRegistration::NotPaired);
            }
            let now = now_ms();
            let proof = super::android_proof::stored_proof_conn(&transaction, &peer_hex)?;
            match (certificates, proof) {
                (None, None) => {}
                (None, Some(_)) => return Ok(PhoneKeyRegistration::CertificatesMissing),
                (Some(kept), Some(proof))
                    if proof.state == ProofState::Accepted && proof.public_key.is_some() =>
                {
                    let list = super::android_proof::key_list_conn(&transaction)?;
                    let Some(list) = list.filter(|list| list.usable(now)) else {
                        return Ok(PhoneKeyRegistration::NoKeyList);
                    };
                    if list.names_any(&kept.serials) {
                        return Ok(PhoneKeyRegistration::Revoked);
                    }
                }
                (Some(_), _) => return Ok(PhoneKeyRegistration::ProofNotAccepted),
            }
            let pairing = pairing_id(&incarnation, expected_counter);
            let outcome = write_key(
                &transaction,
                &peer_hex,
                &pairing,
                public_key,
                None,
                sql_integer(now)?,
            )?;
            let Some(outcome) = outcome else {
                return Ok(PhoneKeyRegistration::SecondKey);
            };
            if outcome != ConsentKeyRegistration::AlreadyRegistered {
                keep_certificates(&transaction, &peer_hex, &pairing, certificates)?;
            }
            transaction.commit()?;
            Ok(PhoneKeyRegistration::Stored(outcome, pairing))
        })?;
        if matches!(
            registered,
            PhoneKeyRegistration::Stored(
                ConsentKeyRegistration::Registered | ConsentKeyRegistration::Replaced,
                _
            )
        ) {
            self.management_signals.pairing_changed();
        }
        Ok(registered)
    }

    /// Register a key as an iPhone does. `None` if nothing was stored.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn consent_key_register(
        &self,
        peer: PublicKey,
        expected_counter: u64,
        public_key: &[u8; 65],
        now_ms: impl FnOnce() -> u64,
    ) -> Result<Option<(ConsentKeyRegistration, String)>, StoreError> {
        let registered =
            self.phone_key_register(peer, expected_counter, public_key, None, now_ms)?;
        Ok(match registered {
            PhoneKeyRegistration::Stored(outcome, pairing) => Some((outcome, pairing)),
            _ => None,
        })
    }

    /// The pairing under which an Android phone has an approval key now.
    pub fn android_key_pairing(&self, peer: PublicKey) -> Result<Option<String>, StoreError> {
        self.store
            .with_conn(|conn| android_key_pairing_conn(conn, &peer.to_hex()))
    }

    /// A vouch may only write against the same snapshot that grants permission
    /// to the confirming computer and establishes the app's current pairing.
    /// The permission to add apps doesn't cover the key that another computer's app
    /// has already, see [`may_vouch_for`].
    /// No outcome means the confirming session itself is no longer admissible.
    pub fn approval_key_vouch(
        &self,
        confirmer: PublicKey,
        generation: u64,
        request_id: [u8; 16],
        device_key: [u8; 32],
        approval_key: Option<&ApprovalKey>,
        live: impl Fn() -> bool,
    ) -> Result<Option<Outcome>, StoreError> {
        let device_hex = hex::encode(device_key);
        let outcome = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if !live() {
                return Ok(None);
            }
            if super::remote_pair::verified_generation(&tx, confirmer, "computer")? != Some(generation) {
                return Ok(None);
            }
            let now = now_unix_ms();
            let outcome = if !super::remote_pair::permission_conn(&tx, &confirmer.to_hex(), generation)?.app {
                Outcome::Refused(Refusal::NotAllowed)
            } else {
                match (eligible_pairing_counter(&tx, &device_hex, |class| class == DeviceClass::App)?, approval_key) {
                    (None, _) => Outcome::Refused(Refusal::NotPaired),
                    (Some(counter), _) if !may_vouch_for(&tx, &confirmer.to_hex(), &device_hex, counter, &pairing_id(self.incarnation(), counter))? =>
                        Outcome::Refused(Refusal::NotAllowed),
                    (_, None) => Outcome::Refused(Refusal::BadKey),
                    (Some(counter), Some(key)) => {
                        let pairing_id = pairing_id(self.incarnation(), counter);
                        let bytes = key.as_bytes();
                        match write_key(&tx, &device_hex, &pairing_id, bytes, Some(&confirmer.to_hex()), sql_integer(now)?)? {
                            Some(state) => Outcome::Stored { state: state.into(), fingerprint: fingerprint(bytes), pairing_id },
                            None => Outcome::Refused(Refusal::BadKey),
                        }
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
                state: State::Registered | State::Replaced | State::AlreadyRegistered,
                ..
            })
        ) {
            self.management_signals.pairing_changed();
        }
        Ok(outcome)
    }

    /// Status for the session's pairing, or `None` if the pairing moved or
    /// is no longer an eligible phone or app. Read both parts in the same snapshot.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn consent_key_status(
        &self,
        peer: PublicKey,
        expected_counter: u64,
    ) -> Result<Option<Option<ApprovalKey>>, StoreError> {
        self.consent_key_status_with_fleet(peer, expected_counter)
            .map(|pairing| pairing.map(|key| key.map(|key| key.key)))
    }

    pub fn consent_key_status_with_fleet(
        &self,
        peer: PublicKey,
        expected_counter: u64,
    ) -> Result<Option<Option<ApprovalKeyIdentity>>, StoreError> {
        let peer_hex = peer.to_hex();
        let pairing = pairing_id(self.incarnation(), expected_counter);
        self.store.with_conn(|conn| {
            let transaction = conn.unchecked_transaction()?;
            if eligible_pairing_counter(&transaction, &peer_hex, |class| {
                matches!(class, DeviceClass::Phone | DeviceClass::App)
            })? != Some(expected_counter)
            {
                return Ok(None);
            }
            let key = read_key_identity(&transaction, &peer_hex, &pairing)?;
            transaction.commit()?;
            Ok(Some(key))
        })
    }

    /// Delete only the key for the pairing that admitted the session. A stale
    /// session must not be able to remove a key from a newer pairing.
    pub fn consent_key_remove(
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
            let deleted = remove_key(&tx, &peer_hex, &pairing, sql_integer(now_unix_ms())?)?;
            tx.commit()?;
            Ok(Some(deleted))
        })?;
        if removed == Some(true) {
            self.management_signals.pairing_changed();
        }
        Ok(removed)
    }

    /// The key registered for exactly this pairing of the peer, if any.
    pub fn consent_key(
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

    /// Read current approver bindings and the own-computer key together.
    /// Absence means not eligible now, not unpaired: a device missing from its
    /// account can become eligible again under the same pairing when restored.
    pub fn approver_snapshot(&self) -> Result<ApproverSnapshot, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut devices = Vec::new();
            let mut paired = std::collections::BTreeMap::new();
            for device in super::roster::paired_devices_snapshot_conn(&tx)? {
                // The same two states end a pairing in `keys_of_ended_pairing`.
                if device.entry.provenance != Provenance::Local(LocalTrust::Pending)
                    && !device.tombstoned
                {
                    let pairing = pairing_id(self.incarnation(), device.ceremony_counter);
                    paired.insert(device.key, pairing);
                }
                let Some(class @ (DeviceClass::Phone | DeviceClass::App)) =
                    device.entry.device_class
                else {
                    continue;
                };
                if !device.entry.effective_verified() || device.tombstoned {
                    continue;
                }
                let peer = device.key;
                let pairing_id = pairing_id(self.incarnation(), device.ceremony_counter);
                let key = read_key(&tx, &peer.to_hex(), &pairing_id)?
                    .map(|bytes| {
                        ApprovalKey::parse(&bytes).ok_or_else(|| {
                            rusqlite::Error::FromSqlConversionFailure(
                                0,
                                rusqlite::types::Type::Blob,
                                "stored approval key has an invalid form".into(),
                            )
                        })
                    })
                    .transpose()?
                    .filter(|key| class == DeviceClass::App || key.kind() == KeyKind::P256);
                devices.push(ApproverDevice {
                    peer,
                    class,
                    pairing_id,
                    name: super::paired_devices::paired_device_name_conn(&tx, peer)?,
                    key,
                });
            }
            let own_key = read_local_key(&tx)?.map(|row| row.key);
            let being_paired = being_paired_conn(&tx)?;
            tx.commit()?;
            Ok(ApproverSnapshot {
                devices,
                own_key,
                paired,
                being_paired,
            })
        })
    }

    /// Remember the last watch's choice only for the pairing that opened it.
    pub fn presence_set_opt_in(
        &self,
        peer: PublicKey,
        counter: u64,
        any_device: bool,
        review_cap: Option<u64>,
    ) -> Result<bool, StoreError> {
        let hex = peer.to_hex();
        let pairing = pairing_id(self.incarnation(), counter);
        let review_cap = review_cap.map(i64::try_from).transpose().map_err(|_| {
            StoreError::Backend("presence watch cap exceeds SQLite integer range".into())
        })?;
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if eligible_pairing_counter(&tx, &hex, |class| {
                matches!(class, DeviceClass::Phone | DeviceClass::App)
            })? != Some(counter)
            {
                return Ok(false);
            }
            if any_device || review_cap.is_some() {
                tx.execute(
                    "INSERT INTO presence_opt_ins (peer_pubkey_hex, pairing_id, any_device, review_cap)
                     VALUES (?1, ?2, ?3, ?4) ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                         pairing_id = excluded.pairing_id, any_device = excluded.any_device,
                         review_cap = excluded.review_cap
                     WHERE pairing_id <> excluded.pairing_id OR any_device <> excluded.any_device
                         OR review_cap IS NOT excluded.review_cap",
                    rusqlite::params![hex, pairing, any_device, review_cap],
                )?;
            } else {
                tx.execute(
                    "DELETE FROM presence_opt_ins WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
                    rusqlite::params![hex, pairing],
                )?;
            }
            tx.commit()?;
            Ok(true)
        })
    }

    /// [`presence_cli_device_can_approve`] for the service itself, which has
    /// the store open.
    pub fn presence_device_can_approve(&self) -> Result<bool, StoreError> {
        Ok(any_can_approve(&self.presence_candidates(None)?))
    }

    /// Read pairing, durable build proof, key and opt-in together. The phone's
    /// live session must still prove its build separately before using a watch.
    pub fn presence_candidates(
        &self,
        peer: Option<PublicKey>,
    ) -> Result<Vec<PresenceCandidate>, StoreError> {
        let hex = peer.map(|peer| peer.to_hex());
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            presence_candidates_conn(&snapshot, self.incarnation(), hex.as_deref())
        })
    }

    /// The key and shared-request record of the pairing that admitted a
    /// session, or `None` once that pairing is no longer current.
    pub fn presence_device(
        &self,
        peer: PublicKey,
        expected_counter: u64,
    ) -> Result<Option<PresenceDevice>, StoreError> {
        let hex = peer.to_hex();
        let pairing = pairing_id(self.incarnation(), expected_counter);
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            if eligible_pairing_counter(&snapshot, &hex, |class| {
                matches!(class, DeviceClass::Phone | DeviceClass::App)
            })? != Some(expected_counter)
            {
                return Ok(None);
            }
            let key = read_key(&snapshot, &hex, &pairing)?
                .map(|bytes| ApprovalKey::parse(&bytes).ok_or(rusqlite::Error::InvalidQuery))
                .transpose()?;
            let candidate =
                presence_candidates_conn(&snapshot, self.incarnation(), Some(&hex))?.pop();
            Ok(Some(PresenceDevice { key, candidate }))
        })
    }

    /// Peer pairings with a registered key, for deciding whether a phone or
    /// paired Desktop can be asked. The local desktop has no peer route.
    pub fn consent_key_owners(&self) -> Result<Vec<(PublicKey, String)>, StoreError> {
        let rows: Vec<(String, String)> = self.store.with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT peer_pubkey_hex, pairing_id FROM consent_keys
                 WHERE peer_pubkey_hex != ?1
                 ORDER BY peer_pubkey_hex, pairing_id",
            )?;
            let rows = statement
                .query_map([LOCAL_DESKTOP_OWNER], |row| Ok((row.get(0)?, row.get(1)?)))?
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
