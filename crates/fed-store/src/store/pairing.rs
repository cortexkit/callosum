//! Durable single-use QR ceremonies. Account membership filters a candidate;
//! only a local words comparison can grant trust.
use super::android_proof::{record_proof_conn, PhoneProof};
use super::*;
use crate::android_proof::{CheckedProof, ProofState};
use fed_core::pairing::typed_words_audit_hash;

pub const QR_WINDOW_MS: u64 = 300_000;
pub const QR_PENDING_MS: u64 = 120_000;
pub const QR_FAILED_TRIAL_CAP: i64 = 64;
pub(super) const OWN_LISTED_ENROLLMENT: &str = "own_listed_enrollment";

pub(super) fn selected_binding(conn: &rusqlite::Connection) -> rusqlite::Result<Option<String>> {
    let selected = conn
        .query_row(
            "SELECT path IS NOT NULL OR vault FROM qr_credential_selector WHERE id = 1",
            [],
            |r| r.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false);
    if selected {
        super::enrollment::account_binding(conn)
    } else {
        Ok(None)
    }
}

/// Whether this computer holds a signed account device list: a verified
/// registry snapshot bound to the account of the selected credential.
pub(super) fn bound(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    let stored: Option<String> = conn
        .query_row(
            "SELECT binding FROM qr_account_snapshot WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let selected = selected_binding(conn)?;
    Ok(stored.is_some() && stored == selected)
}

/// Whether a signed account device list bound to `binding` belongs to the
/// account of this computer's selected credential. A list with no binding
/// never does.
pub(super) fn binding_matches(
    conn: &rusqlite::Connection,
    binding: Option<&str>,
) -> rusqlite::Result<bool> {
    let Some(binding) = binding else {
        return Ok(false);
    };
    Ok(selected_binding(conn)?.as_deref() == Some(binding))
}

fn invalidate(tx: &rusqlite::Transaction<'_>, now: u64) -> rusqlite::Result<()> {
    if !bound(tx)? {
        expire(tx, now, true)?;
        tx.execute("DELETE FROM qr_account_snapshot", [])?;
        tx.execute("DELETE FROM qr_account_devices", [])?;
        tx.execute("DELETE FROM rdv_registry_approval_keys", [])?;
        tx.execute("DELETE FROM rdv_own_registry_name", [])?;
        clear_own_listed_enrollment(tx)?;
    }
    Ok(())
}

pub(super) fn snapshot(
    tx: &rusqlite::Transaction<'_>,
    rows: &[RdvAuthoritativeRegistryRow<'_>],
    names: &[(PublicKey, &str)],
    binding: Option<&str>,
    own_enrollment: Option<(PublicKey, &str)>,
) -> rusqlite::Result<()> {
    invalidate(tx, fed_core::time::now_ms())?;
    if !binding_matches(tx, binding)? {
        return Ok(());
    }
    let Some(binding) = binding else {
        return Ok(());
    };
    tx.execute("INSERT INTO qr_account_snapshot VALUES (1, ?1) ON CONFLICT(id) DO UPDATE SET binding = excluded.binding", [binding])?;
    tx.execute("DELETE FROM qr_account_devices", [])?;
    // The first name given for a key wins, as a linear search would pick.
    let mut names_by_key = std::collections::HashMap::with_capacity(names.len());
    for (key, name) in names {
        names_by_key.entry(*key).or_insert(*name);
    }
    for (peer, ..) in rows {
        let name = names_by_key.get(peer).copied();
        // A conforming service never lists a key twice, but if it did, a
        // plain insert would fail and roll back the whole snapshot, so a
        // repeated key updates its row as `registry_row` does.
        tx.execute(
            "INSERT INTO qr_account_devices VALUES (?1, ?2)
             ON CONFLICT(peer_pubkey_hex) DO UPDATE SET name = excluded.name",
            rusqlite::params![peer.to_hex(), name],
        )?;
    }
    // Keep the local registration with the list, but out of the peer metadata table.
    if let Some((key, id)) = own_enrollment
        .filter(|(key, id)| !id.is_empty() && rows.iter().any(|(listed, ..)| listed == key))
    {
        enrollment::write_fields(
            tx,
            &[(
                OWN_LISTED_ENROLLMENT,
                serde_json::json!({
                    "binding": binding, "own_pubkey_hex": key.to_hex(), "enrollment_id": id,
                }),
            )],
        )?;
    } else {
        clear_own_listed_enrollment(tx)?;
    }
    Ok(())
}

fn clear_own_listed_enrollment(tx: &rusqlite::Connection) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM fed_enrollment_state WHERE name = ?1",
        [OWN_LISTED_ENROLLMENT],
    )?;
    Ok(())
}

/// The local registration from a signed list already checked against the selected credential.
pub(super) fn own_enrollment_on_bound_list(
    conn: &rusqlite::Connection,
    own: PublicKey,
) -> rusqlite::Result<Option<String>> {
    if shared_permissions::is_outside(conn)? || live_device_on_bound_list(conn, own)?.is_none() {
        return Ok(None);
    }
    let Some(record) = enrollment::read_field(conn, OWN_LISTED_ENROLLMENT)? else {
        return Ok(None);
    };
    let Some(binding) = record["binding"].as_str() else {
        return Ok(None);
    };
    if record["own_pubkey_hex"] != own.to_hex() {
        return Ok(None);
    }
    let binding_matches = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM qr_account_snapshot WHERE id = 1 AND binding = ?1)",
        [binding],
        |row| row.get::<_, bool>(0),
    )?;
    Ok(record["enrollment_id"]
        .as_str()
        .filter(|id| binding_matches && !id.is_empty())
        .map(str::to_owned))
}

/// When this computer joined the account that is signed in now, by that account's own
/// list. Not known before the first list.
pub(super) fn joined_present_account_ms(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Option<u64>> {
    let Some(selected) = selected_binding(conn)? else {
        return Ok(None);
    };
    Ok(enrollment::read_field(conn, OWN_LISTED_ENROLLMENT)?
        .filter(|record| record["binding"] == selected)
        .and_then(|record| {
            record["enrollment_id"]
                .as_str()
                .and_then(fed_core::time::ulid_time_ms)
        }))
}

pub(super) fn registry_row(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    name: Option<&str>,
    binding: Option<&str>,
) -> rusqlite::Result<()> {
    invalidate(tx, fed_core::time::now_ms())?;
    if bound(tx)? && binding == selected_binding(tx)?.as_deref() {
        tx.execute("INSERT INTO qr_account_devices VALUES (?1, ?2) ON CONFLICT(peer_pubkey_hex) DO UPDATE SET name = excluded.name", rusqlite::params![peer.to_hex(), name])?;
    }
    Ok(())
}

pub(super) fn approval_binding_matches(
    conn: &rusqlite::Connection,
    binding: &str,
) -> rusqlite::Result<bool> {
    Ok(bound(conn)? && selected_binding(conn)?.as_deref() == Some(binding))
}

/// A removal card's companion key must belong to a verified snapshot matching the
/// selected credential's account and signing key. Other registry projections are
/// display hints only, never inputs to the 12-digit verification-code computation.
pub(super) fn approval_key(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    ed25519: Option<&str>,
    binding: Option<&str>,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM rdv_registry_approval_keys WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()],
    )?;
    if let (Some(ed25519), Some(binding)) = (ed25519, binding) {
        if ed25519
            .parse::<fed_core::rdv::device_approval::Ed25519PublicKey>()
            .is_ok()
            && approval_binding_matches(tx, binding)?
        {
            tx.execute(
                "INSERT INTO rdv_registry_approval_keys VALUES (?1, ?2, ?3)",
                rusqlite::params![peer.to_hex(), ed25519, binding],
            )?;
        }
    }
    Ok(())
}

#[derive(Clone)]
pub struct QrWindow {
    pub id: i64,
    pub psk: [u8; 32],
    pub class: String,
    pub group: Option<String>,
    pub expires_at_ms: u64,
    pub state: String,
    pub peer: Option<PublicKey>,
    pub source: Option<String>,
    pub name: Option<String>,
    pub claimed_at_ms: Option<u64>,
    pub words_hash: Option<Vec<u8>>,
    pub failed_trials: i64,
    /// Verified Production phone proof, staged until the operator grants trust.
    pub attest_public_key: Option<[u8; 65]>,
    /// Set on an attest-only window: the already-paired phone that alone may
    /// claim it, and whose roster row a confirmation may add a proof to.
    pub attest_target: Option<PublicKey>,
    /// A phone's checked Android proof, staged like the App Attest key. It is
    /// here only while the window is claimed or pending.
    pub android_proof: Option<CheckedProof>,
    /// For a pending window of a new pairing: the device is paired here now, and
    /// a grant replaces that pairing. Read with the window, not stored in it.
    pub already_paired: bool,
}

impl QrWindow {
    /// When the clock alone ends this window, in Unix ms: its lifetime while
    /// open, its pending deadline once claimed. `None` once it has ended.
    pub fn deadline_ms(&self) -> Option<u64> {
        match self.state.as_str() {
            "open" => Some(self.expires_at_ms),
            "claimed" | "pending" => self
                .claimed_at_ms
                .map(|claimed| claimed.saturating_add(QR_PENDING_MS)),
            _ => None,
        }
    }

    /// Whether the device may use the vault and answer this computer's questions
    /// after this pairing, without being asked for again. A simulator never may.
    /// An Android phone whose proof was refused may not either, and
    /// [`Self::release_build_suffix`] already tells the person why.
    pub fn may_approve(&self) -> bool {
        match self.class.as_str() {
            "app" => true,
            "phone" => self.android_proof.as_ref().is_none_or(|proof| {
                matches!(proof.state, ProofState::Accepted | ProofState::Waiting)
            }),
            _ => false,
        }
    }

    pub fn release_build_suffix(&self) -> &'static str {
        if let Some(proof) = self
            .android_proof
            .as_ref()
            .filter(|_| self.class == "phone")
        {
            crate::android_proof::wording::prompt_suffix(proof.state)
        } else if self.class == "phone" && self.attest_public_key.is_some() {
            " (release build verified)"
        } else {
            ""
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct QrApproval {
    revision: u64,
    roster_version: Option<u64>,
    window_id: i64,
    peer: Option<String>,
    name: Option<String>,
    class: String,
    group: Option<String>,
    proof: Option<[u8; 65]>,
    android_proof: Option<CheckedProof>,
    attest_target: Option<String>,
}

impl QrApproval {
    fn read(conn: &rusqlite::Connection, row: &QrWindow) -> rusqlite::Result<Self> {
        use rusqlite::OptionalExtension;
        let roster_version = match row.peer {
            Some(peer) => conn
                .query_row(
                    "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
                    [peer.to_hex()],
                    |row| sql_unsigned(row, 0),
                )
                .optional()?,
            None => None,
        };
        Ok(Self {
            revision: super::paired_devices::revision(conn)?,
            roster_version,
            window_id: row.id,
            peer: row.peer.map(|key| key.to_hex()),
            name: row.name.clone(),
            class: row.class.clone(),
            group: row.group.clone(),
            proof: row.attest_public_key,
            android_proof: row.android_proof.clone(),
            attest_target: row.attest_target.map(|key| key.to_hex()),
        })
    }
}

pub fn qr_pending_approval(
    path: &Path,
    id: i64,
) -> Result<Option<(QrWindow, QrApproval)>, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    let (window, approval) = db(settled_window(
        &conn,
        id,
        fed_core::time::now_ms(),
        |conn, row| {
            row.filter(|row| row.state == "pending")
                .map(|row| QrApproval::read(conn, row))
                .transpose()
        },
    ))?;
    Ok(window.zip(approval))
}

pub struct QrClaimOutcome {
    pub claimed: bool,
    pub foreign_attempt_recorded: bool,
    pub device_name: Option<String>,
}

/// Why no pairing can start on a computer that has no account.
pub const NOT_IN_ACCOUNT: &str =
    "this computer isn't in your CortexKit account yet; add it first with ck account login --pair";

/// Why no pairing can start before the account's signed device list is here.
pub const NO_DEVICE_LIST: &str = "Connected Devices hasn't read your account's device list yet; \
     check the internet connection and try again in a moment";

/// A refusal of QR pairing, as a sentence for the person. It converts to the
/// store's error with the pairing domain attached; [`qr_refusal_sentence`]
/// gets the sentence back.
#[derive(Debug)]
struct QrPairingError {
    message: String,
}

impl QrPairingError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for QrPairingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// The sentence of a refused QR pairing without the store's own words around
/// it, or `None` if the store itself failed.
pub fn qr_refusal_sentence(error: &StoreError) -> Option<&str> {
    let StoreError::Backend(text) = error else {
        return None;
    };
    // `sql_error` wraps the sentence in this variant, whose text this is.
    let (_, wrapped) = text.split_once("Invalid parameter name: ")?;
    wrapped
        .strip_prefix(StoreDomain::Pairing.label())?
        .strip_prefix(": ")
}

/// Wrap a rusqlite failure from a QR statement as the pairing domain.
fn db<T>(value: rusqlite::Result<T>) -> Result<T, StoreError> {
    value.map_err(|error| StoreError::Backend(format!("{}: {error}", StoreDomain::Pairing.label())))
}

/// Carry a [`QrPairingError`] through a `rusqlite::Result` block.
fn sql_error(error: QrPairingError) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(format!("{}: {error}", StoreDomain::Pairing.label()))
}

fn window(conn: &rusqlite::Connection, id: Option<i64>) -> rusqlite::Result<Option<QrWindow>> {
    let mut row = query_window(conn, id, None)?;
    if let Some(row) = row.as_mut().filter(|row| row.state == "pending") {
        row.already_paired = match (row.peer, row.attest_target) {
            (Some(peer), None) => matches!(
                saved_pairing(conn, peer)?,
                SavedPairing::Replaceable { trusted: true }
            ),
            _ => false,
        };
    }
    Ok(row)
}

/// What this computer has saved about a device that is to be paired by code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SavedPairing {
    /// No pairing. A device that was only entered by hand counts here, and its
    /// name and address stay.
    None,
    /// A pairing of a phone, a simulator or a desktop app, or what a rejoin of
    /// the account left of one. The new pairing takes its place, because the
    /// person at this computer typed the words for this very key.
    Replaceable { trusted: bool },
    /// Any other pairing: a computer's, one that an organization granted, or an
    /// old one whose kind isn't known. A code says nothing about those, so the
    /// person has to end it first.
    Other,
}

pub(super) fn saved_pairing(
    conn: &rusqlite::Connection,
    peer: PublicKey,
) -> rusqlite::Result<SavedPairing> {
    let hex = peer.to_hex();
    let Some(entry) = super::roster::roster_entry_conn(conn, &hex)? else {
        return Ok(SavedPairing::None);
    };
    let by_code = matches!(
        entry.device_class,
        Some(DeviceClass::Phone | DeviceClass::Sim | DeviceClass::App)
    );
    if by_code
        && matches!(
            entry.provenance,
            Provenance::Local(LocalTrust::Verified | LocalTrust::Pending)
        )
    {
        return Ok(SavedPairing::Replaceable {
            trusted: entry.effective_verified(),
        });
    }
    let saved = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM paired_devices WHERE public_key_hex = ?1)",
        [&hex],
        |row| row.get::<_, bool>(0),
    )?;
    Ok(if saved {
        SavedPairing::Other
    } else {
        SavedPairing::None
    })
}

/// Whether a new pairing takes over the device's roster row, so that the row's old enrollment
/// must not refuse it. A row that waits for a pairing counts whatever its kind: the account makes
/// one without a kind for a device that it took in again and that was never paired here.
pub(super) fn takes_over_row(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    saved: SavedPairing,
) -> rusqlite::Result<bool> {
    Ok(matches!(saved, SavedPairing::Replaceable { .. })
        || super::roster::roster_entry_conn(conn, peer_hex)?
            .is_some_and(|entry| entry.provenance == Provenance::Local(LocalTrust::Pending)))
}

/// The columns `window_row` maps, in its order.
macro_rules! window_columns {
    () => {
        "id, psk, device_class, NULLIF(expose_group, ''), expires_at_ms, state,
         peer_pubkey_hex, source, device_name, claimed_at_ms, words_hash, failed_trials, attest_public_key,
         attest_target_pubkey, android_proof"
    };
}

fn window_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<QrWindow> {
    let hex: Option<String> = row.get(6)?;
    let peer = hex
        .map(|hex| PublicKey::from_hex(&hex).map_err(|_| rusqlite::Error::InvalidQuery))
        .transpose()?;
    let psk: Vec<u8> = row.get(1)?;
    Ok(QrWindow {
        id: row.get(0)?,
        psk: psk.try_into().map_err(|_| rusqlite::Error::InvalidQuery)?,
        class: row.get(2)?,
        group: row.get(3)?,
        expires_at_ms: sql_unsigned(row, 4)?,
        state: row.get(5)?,
        peer,
        source: row.get(7)?,
        name: row.get(8)?,
        claimed_at_ms: sql_optional_unsigned(row, 9)?,
        words_hash: row.get(10)?,
        failed_trials: row.get(11)?,
        attest_public_key: row
            .get::<_, Option<Vec<u8>>>(12)?
            .map(|key| key.try_into().map_err(|_| rusqlite::Error::InvalidQuery))
            .transpose()?,
        attest_target: row
            .get::<_, Option<String>>(13)?
            .map(|hex| PublicKey::from_hex(&hex).map_err(|_| rusqlite::Error::InvalidQuery))
            .transpose()?,
        android_proof: row
            .get::<_, Option<String>>(14)?
            .map(|staged| serde_json::from_str(&staged).map_err(|_| rusqlite::Error::InvalidQuery))
            .transpose()?,
        already_paired: false,
    })
}

fn query_window(
    conn: &rusqlite::Connection,
    id: Option<i64>,
    usable_after: Option<u64>,
) -> rusqlite::Result<Option<QrWindow>> {
    conn.query_row(
        concat!(
            "SELECT ",
            window_columns!(),
            " FROM qr_pairing_windows WHERE id = COALESCE(?1, (SELECT MAX(id) FROM qr_pairing_windows))
             AND (?2 IS NULL OR (state = 'open' AND expires_at_ms > ?2))
         ORDER BY id DESC LIMIT 1"
        ),
        rusqlite::params![id, usable_after.map(sql_integer).transpose()?],
        window_row,
    )
    .optional()
}

// The outer option is account membership; the inner option is the registry name.
// A device without a name is still eligible to pair.
pub(super) fn live_device(
    conn: &rusqlite::Connection,
    peer: PublicKey,
) -> rusqlite::Result<Option<Option<String>>> {
    if !bound(conn)? {
        return Ok(None);
    }
    live_device_on_bound_list(conn, peer)
}

/// Look up a live member after the caller has checked `bound` in this snapshot.
pub(super) fn live_device_on_bound_list(
    conn: &rusqlite::Connection,
    peer: PublicKey,
) -> rusqlite::Result<Option<Option<String>>> {
    let hex = peer.to_hex();
    if rdv_is_tombstoned_conn(conn, &hex)? {
        return Ok(None);
    }
    conn.query_row(
        &format!(
            "SELECT d.name FROM qr_account_devices d LEFT JOIN roster r USING (peer_pubkey_hex)
             WHERE d.peer_pubkey_hex = ?1 AND COALESCE(r.provenance NOT IN
                 {UNAVAILABLE_PROVENANCES_SQL}, 1)"
        ),
        [hex],
        |row| row.get(0),
    )
    .optional()
    .map_err(|error| {
        sql_error(QrPairingError::new(format!(
            "read QR account device: {error}"
        )))
    })
}

fn audit(
    tx: &rusqlite::Transaction<'_>,
    row: &QrWindow,
    outcome: &str,
    digest: &[u8],
    now: u64,
) -> rusqlite::Result<()> {
    let event = AuditEvent {
        ts_unix_ms: now, peer_fingerprint: row.peer.map(|key| key.fingerprint()).unwrap_or_default(),
        incarnation: String::new(), seq: 0, module: "callosum".into(), tool: "pair_qr".into(),
        decision: outcome.into(), outcome: Some(outcome.into()), duration_ms: None,
        detail: Some(serde_json::json!({"source": row.source, "typed_words_audit_hash": hex::encode(digest)}).to_string()),
    };
    // Ceremony rows are rare, so they do not wake audit retention; its
    // periodic timer prunes after them. Some run in a CLI process, where the
    // daemon's wake is unreachable anyway.
    append_audit_rows_tx(tx, std::slice::from_ref(&event))?;
    Ok(())
}

/// Active windows that `expire` retires: every one when `?2` (a replacement or
/// a lost account binding) is true, otherwise those past their lifetime or
/// their pending deadline at `?1`. `?3` is that deadline's length,
/// `QR_PENDING_MS`, bound as a parameter so the SQL cannot drift from the
/// listener's own timer. `retirement_due` runs the same text, so it agrees
/// with `expire` about which windows are due.
macro_rules! due_windows {
    () => {
        "state IN ('open','claimed','pending') AND
        (?2 OR (state = 'open' AND expires_at_ms <= ?1) OR (state IN ('claimed','pending') AND claimed_at_ms + ?3 <= ?1))"
    };
}

fn expire(tx: &rusqlite::Transaction<'_>, now: u64, replace: bool) -> rusqlite::Result<()> {
    // One statement retires and returns every due window. `audit` reads only
    // the peer and source, which the update leaves as they were.
    let mut expired = tx
        .prepare_cached(concat!(
            "UPDATE qr_pairing_windows SET state = 'expired', psk = zeroblob(32) WHERE ",
            due_windows!(),
            " RETURNING ",
            window_columns!()
        ))?
        .query_map(
            rusqlite::params![sql_integer(now)?, replace, sql_integer(QR_PENDING_MS)?],
            window_row,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // RETURNING order is unspecified; chain the audit rows by window id.
    expired.sort_by_key(|row| row.id);
    for row in &expired {
        audit(tx, row, "expired", &typed_words_audit_hash(""), now)?;
    }
    Ok(())
}

/// Whether `invalidate` followed by `expire` would change anything at `now`:
/// the account binding no longer matches and account snapshot or device rows
/// remain to clear, or some active window is due (every active window, when
/// the binding no longer matches). Only reads.
fn retirement_due(conn: &rusqlite::Connection, now: u64) -> rusqlite::Result<bool> {
    let unbound = !bound(conn)?;
    if unbound
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM qr_account_snapshot)
                 OR EXISTS(SELECT 1 FROM qr_account_devices)",
            [],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Ok(true);
    }
    conn.prepare_cached(concat!(
        "SELECT EXISTS(SELECT 1 FROM qr_pairing_windows WHERE ",
        due_windows!(),
        ")"
    ))?
    .query_row(
        rusqlite::params![sql_integer(now)?, unbound, sql_integer(QR_PENDING_MS)?],
        |row| row.get(0),
    )
}

/// Read a window as `invalidate`, `expire` and `window` would leave it,
/// without taking the write lock unless that retirement has work to do.
/// Readers call this whenever a window may have changed, and every two
/// seconds while a window is watched; nearly every read finds nothing due,
/// and a write transaction per read would make each one queue behind the
/// store's writers. `then` runs in the same
/// transaction, so its reads see the same snapshot as the window.
fn settled_window<T>(
    conn: &rusqlite::Connection,
    id: i64,
    now: u64,
    then: impl Fn(&rusqlite::Connection, Option<&QrWindow>) -> rusqlite::Result<T>,
) -> rusqlite::Result<(Option<QrWindow>, T)> {
    settled_window_noting(conn, id, now, then).map(|(row, extra, _)| (row, extra))
}

/// [`settled_window`], also saying whether it retired anything, so an
/// in-process caller can wake the window's other readers.
fn settled_window_noting<T>(
    conn: &rusqlite::Connection,
    id: i64,
    now: u64,
    then: impl Fn(&rusqlite::Connection, Option<&QrWindow>) -> rusqlite::Result<T>,
) -> rusqlite::Result<(Option<QrWindow>, T, bool)> {
    {
        let read = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Deferred)?;
        if !retirement_due(&read, now)? {
            let row = window(&read, Some(id))?;
            let extra = then(&read, row.as_ref())?;
            read.commit()?;
            return Ok((row, extra, false));
        }
    }
    let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    invalidate(&tx, now)?;
    expire(&tx, now, false)?;
    let row = window(&tx, Some(id))?;
    let extra = then(&tx, row.as_ref())?;
    tx.commit()?;
    #[cfg(any(test, feature = "fault-hooks"))]
    SETTLING_WRITES.with(|writes| writes.set(writes.get() + 1));
    Ok((row, extra, true))
}

#[cfg(any(test, feature = "fault-hooks"))]
thread_local! {
    static SETTLING_WRITES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Write transactions this thread's window polls have taken to retire windows.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn settling_writes_for_test() -> usize {
    SETTLING_WRITES.with(std::cell::Cell::get)
}

#[cfg(any(test, feature = "fault-hooks"))]
pub fn qr_cli_open(
    path: &Path,
    psk: &[u8; 32],
    class: &str,
    group: &str,
    credential_path: &Path,
    now: u64,
) -> Result<i64, StoreError> {
    open_window_row(path, psk, Some(credential_path), now, |_| {
        Ok((class.to_string(), group.to_string(), None))
    })
}

/// Open an attest-only window for the already-paired phone whose key has
/// `fingerprint`: the key of a profile peer in `profile_peers`, or of a
/// roster row. Only that phone may claim the window, and confirming it adds
/// a release-build proof to its roster row and changes nothing else. The
/// device must be eligible now; the open window, if any, stays open when it
/// isn't.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn qr_cli_open_attest(
    path: &Path,
    psk: &[u8; 32],
    fingerprint: &str,
    profile_peers: &[PublicKey],
    credential_path: &Path,
    now: u64,
) -> Result<i64, StoreError> {
    open_window_row(path, psk, Some(credential_path), now, |tx| {
        let Some(target) = key_with_fingerprint(tx, fingerprint, profile_peers)? else {
            return Err(sql_error(QrPairingError::new(format!(
                "no paired device has fingerprint {fingerprint}"
            ))));
        };
        if let Some(reason) = attest_target_refusal(tx, target)? {
            return Err(sql_error(QrPairingError::new(reason)));
        }
        // The group is never used: an attest-only confirmation writes only
        // the proof, so the phone keeps the group it was paired with.
        Ok(("phone".to_string(), String::new(), Some(target)))
    })
}

pub fn qr_cli_open_managed(
    path: &Path,
    psk: &[u8; 32],
    class: &str,
    group: Option<&str>,
    attest: Option<&str>,
    now: u64,
) -> Result<i64, StoreError> {
    open_window_row(path, psk, None, now, |tx| {
        if let Some(fingerprint) = attest {
            let peers = super::paired_devices::read(tx)?
                .devices
                .into_iter()
                .map(|device| device.public_key)
                .collect::<Vec<_>>();
            let target = key_with_fingerprint(tx, fingerprint, &peers)?.ok_or_else(|| {
                sql_error(QrPairingError::new(format!(
                    "no paired device has fingerprint {fingerprint}"
                )))
            })?;
            if let Some(reason) = attest_target_refusal(tx, target)? {
                return Err(sql_error(QrPairingError::new(reason)));
            }
            Ok(("phone".into(), String::new(), Some(target)))
        } else {
            // The window column is not nullable. An empty string represents
            // no group and cannot name a stored permission group.
            Ok((class.to_owned(), group.unwrap_or_default().to_owned(), None))
        }
    })
}

fn key_with_fingerprint(
    conn: &rusqlite::Connection,
    fingerprint: &str,
    profile_peers: &[PublicKey],
) -> rusqlite::Result<Option<PublicKey>> {
    if let Some(key) = profile_peers
        .iter()
        .find(|key| key.fingerprint() == fingerprint)
    {
        return Ok(Some(*key));
    }
    let rostered = conn
        .prepare("SELECT peer_pubkey_hex FROM roster")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rostered
        .iter()
        .filter_map(|hex| PublicKey::from_hex(hex).ok())
        .find(|key| key.fingerprint() == fingerprint))
}

/// Why `peer` can't receive an attest-only proof, or `None` when it can: it
/// needs a roster row that is effectively verified, of class phone, and not
/// tombstoned. Checked when the window opens and again inside the commit.
fn attest_target_refusal(
    conn: &rusqlite::Connection,
    peer: PublicKey,
) -> rusqlite::Result<Option<&'static str>> {
    let hex = peer.to_hex();
    if rdv_is_tombstoned_conn(conn, &hex)? {
        return Ok(Some("that device is tombstoned"));
    }
    let Some(entry) = super::roster::roster_entry_conn(conn, &hex)? else {
        return Ok(Some("that device isn't verified on this computer"));
    };
    if !entry.effective_verified() {
        return Ok(Some("that device isn't verified on this computer"));
    }
    if entry.device_class != Some(DeviceClass::Phone) {
        return Ok(Some(
            "that device isn't a phone; only a phone can prove a release build",
        ));
    }
    Ok(None)
}

fn account_refusal(conn: &rusqlite::Connection) -> rusqlite::Result<Option<&'static str>> {
    Ok(if bound(conn)? {
        None
    } else if selected_binding(conn)?.is_some() {
        Some(NO_DEVICE_LIST)
    } else {
        Some(NOT_IN_ACCOUNT)
    })
}

/// Why no code can be made because of the account, for a caller that finds
/// another reason first: the one about the account is what the person can change.
pub fn qr_account_refusal(path: &Path) -> Result<Option<&'static str>, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    db(account_refusal(&conn))
}

/// Insert a new open window, replacing any active one. `kind` runs in the
/// same transaction, after the account binding is checked and before the
/// replacement, and returns the window's class, group and attest target; an
/// error from it leaves the store as it was.
fn open_window_row(
    path: &Path,
    psk: &[u8; 32],
    credential_path: Option<&Path>,
    now: u64,
    kind: impl FnOnce(
        &rusqlite::Transaction<'_>,
    ) -> rusqlite::Result<(String, String, Option<PublicKey>)>,
) -> Result<i64, StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    db((|| {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(credential_path) = credential_path {
            select_credential(&tx, Some(credential_path), now)?;
        }
        if let Some(refusal) = account_refusal(&tx)? {
            tx.commit()?;
            return Err(sql_error(QrPairingError::new(refusal)));
        }
        let (class, group, target) = kind(&tx)?;
        expire(&tx, now, true)?;
        tx.execute("INSERT INTO qr_pairing_windows (psk, device_class, expose_group, opened_at_ms, expires_at_ms, state, attest_target_pubkey) VALUES (?1, ?2, ?3, ?4, ?5, 'open', ?6)", rusqlite::params![psk.as_slice(), class, group, sql_integer(now)?, sql_integer(now.saturating_add(QR_WINDOW_MS))?, target.map(|key| key.to_hex())])?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    })())
}

/// One window as its owner sees it, retiring due windows first. Watch loops
/// use `QrWindowWatch`, which keeps one connection instead of opening one per
/// read.
pub fn qr_cli_window(path: &Path, id: i64, now: u64) -> Result<Option<QrWindow>, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    db(settled_window(&conn, id, now, |_, _| Ok(()))).map(|(row, ())| row)
}

/// A watched window and the sources of foreign devices that tried it.
pub struct QrWindowPoll {
    pub window: Option<QrWindow>,
    pub foreign_sources: Vec<String>,
}

/// Polls one window for as long as an operator watches it. The connection is
/// opened once, and each poll is one read transaction; it takes the write
/// lock only when a window is due to be retired or a lost account binding
/// leaves account rows to clear.
pub struct QrWindowWatch {
    conn: rusqlite::Connection,
    id: i64,
}

impl QrWindowWatch {
    pub fn open(path: &Path, id: i64) -> Result<Self, StoreError> {
        Ok(Self {
            conn: open_daemon_migrated_store(path)?,
            id,
        })
    }

    pub fn poll(&mut self, now: u64) -> Result<QrWindowPoll, StoreError> {
        let id = self.id;
        let (window, foreign_sources) = db(settled_window(&self.conn, id, now, |conn, _| {
            foreign_sources(conn, id)
        }))?;
        Ok(QrWindowPoll {
            window,
            foreign_sources,
        })
    }
}

fn foreign_sources(conn: &rusqlite::Connection, id: i64) -> rusqlite::Result<Vec<String>> {
    conn.prepare_cached(
        "SELECT source FROM qr_foreign_attempts WHERE window_id = ?1 ORDER BY source",
    )?
    .query_map([id], |row| row.get(0))?
    .collect()
}

pub fn qr_cli_foreign_sources(path: &Path, id: i64) -> Result<Vec<String>, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    db(foreign_sources(&conn, id))
}

fn decline(
    tx: &rusqlite::Transaction<'_>,
    row: &QrWindow,
    outcome: &str,
    digest: &[u8],
    now: u64,
) -> rusqlite::Result<()> {
    if !matches!(row.state.as_str(), "open" | "claimed" | "pending") {
        return Ok(());
    }
    tx.execute(
        "UPDATE qr_pairing_windows SET state = 'declined', psk = zeroblob(32) WHERE id = ?1",
        [row.id],
    )?;
    audit(tx, row, outcome, digest, now)
}

#[cfg(any(test, feature = "fault-hooks"))]
#[cfg(any(test, feature = "fault-hooks"))]
pub fn qr_cli_decline(path: &Path, id: i64, now: u64) -> Result<(), StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    db((|| {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        invalidate(&tx, now)?;
        expire(&tx, now, false)?;
        if let Some(row) = window(&tx, Some(id))? {
            decline(&tx, &row, "declined", &typed_words_audit_hash(""), now)?;
        }
        tx.commit()
    })())
}

/// Confirm a staged QR transcript without the daemon in store tests.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn qr_cli_confirm(
    path: &Path,
    id: i64,
    typed: &str,
    now: u64,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    Ok(
        match qr_cli_confirm_managed(path, id, typed, now, None, None)? {
            QrConfirmation::Granted {
                journal_error: None,
                ..
            } => RdvPairingConfirmationOutcome::Granted,
            QrConfirmation::Granted {
                journal_error: Some(reason),
                ..
            } => RdvPairingConfirmationOutcome::GrantedJournalRepairFailed { reason },
            QrConfirmation::AskAgain | QrConfirmation::Refused(_) => {
                RdvPairingConfirmationOutcome::Stale
            }
        },
    )
}

/// How a confirmation of a pending window ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrConfirmation {
    /// What the person was asked about isn't what is stored any more. Nothing
    /// was written, and a window that is still pending can be confirmed again.
    AskAgain,
    Granted {
        /// The device was paired already. Its session still has the old pairing.
        replaced: bool,
        /// The trust is granted, but its journal couldn't be repaired.
        journal_error: Option<String>,
    },
    /// The window is declined and no trust was granted.
    Refused(QrRefusal),
}

/// Why a confirmation granted nothing. Only the first says anything about the
/// words: for all others they were right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrRefusal {
    WrongWords,
    /// The account's list doesn't have the device any more, or the device was
    /// removed from the account, or its trust was ended here.
    NotAvailable,
    /// The device's trust here or its enrollment in the account changed after it
    /// had scanned the code.
    DeviceChanged,
    /// See [`SavedPairing::Other`].
    PairedOtherwise,
    /// An attest-only window: the device isn't a verified phone here any more.
    NotVerifiedPhone,
    /// An attest-only window: no valid proof of a release build arrived.
    NoProof,
}

impl QrRefusal {
    /// The `reason` in the reply of `callosum.pairing_qr_confirm`. Wrong words
    /// have none.
    pub fn reason(self) -> Option<&'static str> {
        Some(match self {
            Self::WrongWords => return None,
            Self::NotAvailable => "device_not_available",
            Self::DeviceChanged => "device_changed",
            Self::PairedOtherwise => "paired_otherwise",
            Self::NotVerifiedPhone => "not_a_verified_phone",
            Self::NoProof => "no_proof",
        })
    }
}

pub fn qr_cli_confirm_managed(
    path: &Path,
    id: i64,
    typed: &str,
    now: u64,
    own: Option<PublicKey>,
    approval: Option<&QrApproval>,
) -> Result<QrConfirmation, StoreError> {
    // The attest target is fixed when the window is inserted, so reading it
    // outside the confirmation transaction can't race a change to it.
    let attest_only = qr_cli_window(path, id, now)?.is_some_and(|row| row.attest_target.is_some());
    if attest_only {
        return Ok(match qr_confirm_attest(path, id, typed, now, approval)? {
            QrAttestOutcome::Recorded => QrConfirmation::Granted {
                replaced: false,
                journal_error: None,
            },
            QrAttestOutcome::ApprovalChanged | QrAttestOutcome::NotPending => {
                QrConfirmation::AskAgain
            }
            QrAttestOutcome::WordsMismatch => QrConfirmation::Refused(QrRefusal::WrongWords),
            QrAttestOutcome::NoProof => QrConfirmation::Refused(QrRefusal::NoProof),
            QrAttestOutcome::Ineligible => QrConfirmation::Refused(QrRefusal::NotVerifiedPhone),
        });
    }
    let store_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut journal = lock_roster_retirement_journal(store_dir)?;
    let mut conn = open_daemon_migrated_store(path)?;
    let confirmed = db((|| {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now.max(fed_core::time::now_ms());
        invalidate(&tx, now)?;
        expire(&tx, now, false)?;
        let row = window(&tx, Some(id))?.ok_or(rusqlite::Error::InvalidQuery)?;
        if row.state != "pending" {
            tx.commit()?;
            return Ok(Err(QrConfirmation::AskAgain));
        }
        if approval
            .map(|approval| QrApproval::read(&tx, &row).map(|current| &current != approval))
            .transpose()?
            == Some(true)
        {
            return Ok(Err(QrConfirmation::AskAgain));
        }
        let digest = typed_words_audit_hash(typed);
        let granted = if words_match(&row, typed, &digest) {
            grant_window(&tx, &row, own, now)?
        } else {
            Err(QrRefusal::WrongWords)
        };
        match granted {
            Ok((peer, _)) => {
                note_known_retirement_tx(&tx, &mut journal, store_dir, &peer.to_hex())?;
                audit(&tx, &row, "granted", &digest, now)?;
            }
            Err(QrRefusal::WrongWords) => decline(&tx, &row, "words_mismatch", &digest, now)?,
            Err(_) => decline(&tx, &row, "declined", &digest, now)?,
        }
        tx.commit()?;
        Ok(granted.map_err(QrConfirmation::Refused))
    })())?;
    let (peer, replaced) = match confirmed {
        Ok(granted) => granted,
        Err(outcome) => return Ok(outcome),
    };
    let journal_error = pairing_roster_repair(&mut journal, store_dir, &peer.to_hex(), now)
        .err()
        .map(|error| error.to_string());
    Ok(QrConfirmation::Granted {
        replaced,
        journal_error,
    })
}

/// Grant the pairing of a pending window whose words were typed correctly.
/// Returns the device, and whether it was paired already. A refusal has written
/// nothing yet; the caller declines the window.
fn grant_window(
    tx: &rusqlite::Transaction<'_>,
    row: &QrWindow,
    own: Option<PublicKey>,
    now: u64,
) -> rusqlite::Result<Result<(PublicKey, bool), QrRefusal>> {
    let peer = row.peer.ok_or(rusqlite::Error::InvalidQuery)?;
    let hex = peer.to_hex();
    if live_device(tx, peer)?.is_none() {
        return Ok(Err(QrRefusal::NotAvailable));
    }
    let saved = saved_pairing(tx, peer)?;
    if own.is_some() && saved == SavedPairing::Other {
        return Ok(Err(QrRefusal::PairedOtherwise));
    }
    let (version, enrollment): (u64, Option<String>) = tx.query_row(
        "SELECT expected_roster_version, expected_enrollment_id FROM qr_pairing_windows WHERE id = ?1",
        [row.id],
        |row| Ok((sql_unsigned(row, 0)?, row.get(1)?)),
    )?;
    if takes_over_row(tx, &hex, saved)?
        && !adopt_enrollment(tx, &hex, version, enrollment.as_deref())?
    {
        return Ok(Err(QrRefusal::DeviceChanged));
    }
    if !roster_cli_compare_and_grant_tx(tx, &hex, enrollment.as_deref(), version, None, true)
        .map_err(|error| sql_error(QrPairingError::new(error.to_string())))?
    {
        return Ok(Err(QrRefusal::DeviceChanged));
    }
    tx.execute(
        "UPDATE roster SET device_class = ?2 WHERE peer_pubkey_hex = ?1",
        rusqlite::params![hex, row.class],
    )?;
    let key = row
        .attest_public_key
        .filter(|_| row.class == "phone")
        .map(|public_key| fed_core::app_attest::AttestedKey {
            public_key,
            counter: 0,
            environment: fed_core::app_attest::Environment::Production,
        });
    let android = row.android_proof.as_ref().filter(|_| row.class == "phone");
    record_proof_conn(tx, peer, PhoneProof::from_kinds(key.as_ref(), android), now)?;
    if let Some(own) = own {
        if matches!(saved, SavedPairing::Replaceable { .. }) {
            super::paired_devices::forget_replaced_device(tx, peer)?;
        }
        super::paired_devices::record_paired_device(
            tx,
            own,
            PairedDevice {
                public_key: peer,
                name: row
                    .name
                    .clone()
                    .unwrap_or_else(|| peer.fingerprint()[..8].to_owned()),
                address: None,
                bind_session: String::new(),
                permission_group: row.group.clone(),
            },
        )?;
    }
    // The ceremony proves how the phone was paired, not that its app is genuine.
    if row.class == "phone" {
        tx.execute(
            "INSERT INTO direct_phone_pairings (peer_pubkey_hex, ceremony_counter)
             SELECT peer_pubkey_hex, ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
            [&hex],
        )?;
    }
    tx.execute(
        "UPDATE qr_pairing_windows SET state = 'granted' WHERE id = ?1",
        [row.id],
    )?;
    Ok(Ok((
        peer,
        saved == SavedPairing::Replaceable { trusted: true },
    )))
}

/// Give the roster row that a new pairing replaces the enrollment that the
/// device had in the account when it scanned the code, or when the window of
/// another kind of pairing opened. A row can still name another one: one of a
/// former account of the two devices, or none if the account's list came only
/// after that pairing. The grant refuses such a row. Returns `false`, with
/// nothing written, if the row or the enrollment changed since then.
///
/// Call it only for a row that the caller's kind of pairing may replace, in the
/// transaction of the grant.
pub(super) fn adopt_enrollment(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    version: u64,
    enrollment: Option<&str>,
) -> rusqlite::Result<bool> {
    let current: Option<String> = tx
        .query_row(
            "SELECT reenrollment_enrollment_id FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
            [peer_hex],
            |row| row.get(0),
        )
        .optional()?;
    if current.as_deref() != enrollment {
        return Ok(false);
    }
    Ok(tx.execute(
        "UPDATE roster SET reenrollment_enrollment_id = ?2
         WHERE peer_pubkey_hex = ?1 AND roster_version = ?3",
        rusqlite::params![peer_hex, enrollment, sql_integer(version)?],
    )? == 1)
}

fn words_match(row: &QrWindow, typed: &str, digest: &[u8; 32]) -> bool {
    typed.split_whitespace().count() == 4 && row.words_hash.as_deref() == Some(digest.as_slice())
}

/// How the confirmation of an attest-only window ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrAttestOutcome {
    ApprovalChanged,
    /// The proof is on the phone's roster row and the window is granted.
    Recorded,
    /// The window was no longer pending, or isn't an attest-only window.
    NotPending,
    /// The typed words didn't match; the window is declined.
    WordsMismatch,
    /// No verified Production key reached the window; it is declined.
    NoProof,
    /// The phone is no longer a verified, untombstoned phone on the roster;
    /// the window is declined.
    Ineligible,
}

impl QrAttestOutcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::ApprovalChanged => "approval no longer matches",
            Self::Recorded => "release build recorded",
            Self::NotPending => "not pending",
            Self::WordsMismatch => "declined: the words didn't match",
            Self::NoProof => "declined: no verified release build arrived",
            Self::Ineligible => "declined: the device is no longer a verified phone",
        }
    }
}

/// Return whether `typed` matches a pending window's words, declining the
/// window when it doesn't, or `None` when the window isn't pending. Lets a
/// caller compare the words before it asks the operator anything else.
pub fn qr_cli_check_words(
    path: &Path,
    id: i64,
    typed: &str,
    now: u64,
) -> Result<Option<bool>, StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    db((|| {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now.max(fed_core::time::now_ms());
        invalidate(&tx, now)?;
        expire(&tx, now, false)?;
        let Some(row) = window(&tx, Some(id))?.filter(|row| row.state == "pending") else {
            tx.commit()?;
            return Ok(None);
        };
        let digest = typed_words_audit_hash(typed);
        let matches = words_match(&row, typed, &digest);
        if !matches {
            decline(&tx, &row, "words_mismatch", &digest, now)?;
        }
        tx.commit()?;
        Ok(Some(matches))
    })())
}

/// Confirm an attest-only window: after the words match, record the staged
/// release-build proof on the target phone's roster row and mark the window
/// granted, in one transaction. Nothing else changes: not the profile, the
/// pairing id or ceremony counter, the peer's keys, the retirements journal,
/// nor the row's class or group. Without a staged proof, or when the phone is
/// no longer eligible, nothing is recorded and the window is declined.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn qr_cli_confirm_attest(
    path: &Path,
    id: i64,
    typed: &str,
    now: u64,
) -> Result<QrAttestOutcome, StoreError> {
    qr_confirm_attest(path, id, typed, now, None)
}

fn qr_confirm_attest(
    path: &Path,
    id: i64,
    typed: &str,
    now: u64,
    approval: Option<&QrApproval>,
) -> Result<QrAttestOutcome, StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    db((|| {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now.max(fed_core::time::now_ms());
        invalidate(&tx, now)?;
        expire(&tx, now, false)?;
        let row = window(&tx, Some(id))?.ok_or(rusqlite::Error::InvalidQuery)?;
        let ("pending", Some(target)) = (row.state.as_str(), row.attest_target) else {
            tx.commit()?;
            return Ok(if approval.is_some() {
                QrAttestOutcome::ApprovalChanged
            } else {
                QrAttestOutcome::NotPending
            });
        };
        if approval
            .map(|approval| QrApproval::read(&tx, &row).map(|current| &current != approval))
            .transpose()?
            == Some(true)
        {
            return Ok(QrAttestOutcome::ApprovalChanged);
        }
        let digest = typed_words_audit_hash(typed);
        if !words_match(&row, typed, &digest) {
            decline(&tx, &row, "words_mismatch", &digest, now)?;
            tx.commit()?;
            return Ok(QrAttestOutcome::WordsMismatch);
        }
        let outcome = if row.peer != Some(target) {
            // The claim admits only the target; this is a guard, not a path.
            QrAttestOutcome::Ineligible
        } else if let ("phone", Some(proof)) = (row.class.as_str(), &row.android_proof) {
            if attest_target_refusal(&tx, target)?.is_some() {
                QrAttestOutcome::Ineligible
            } else {
                record_android_reproof(&tx, target, proof, now)?
            }
        } else if let ("phone", Some(public_key)) = (row.class.as_str(), row.attest_public_key) {
            let key = fed_core::app_attest::AttestedKey {
                public_key,
                counter: 0,
                environment: fed_core::app_attest::Environment::Production,
            };
            if attest_target_refusal(&tx, target)?.is_some()
                || record_proof_conn(&tx, target, PhoneProof::AppAttest(&key), now)?.is_none()
            {
                QrAttestOutcome::Ineligible
            } else {
                QrAttestOutcome::Recorded
            }
        } else {
            QrAttestOutcome::NoProof
        };
        if outcome == QrAttestOutcome::Recorded {
            tx.execute(
                "UPDATE qr_pairing_windows SET state = 'granted' WHERE id = ?1",
                [id],
            )?;
            audit(&tx, &row, "attested", &digest, now)?;
        } else {
            decline(&tx, &row, "declined", &digest, now)?;
        }
        tx.commit()?;
        Ok(outcome)
    })())
}

/// Record a paired phone's new Android proof. A refused one ends the window
/// without a grant and never costs the phone a proof that it has: its old key
/// still works then. If the phone has none, the reason is kept for it to read.
fn record_android_reproof(
    tx: &rusqlite::Transaction<'_>,
    target: PublicKey,
    proof: &CheckedProof,
    now: u64,
) -> rusqlite::Result<QrAttestOutcome> {
    let new = proof.judge(super::android_proof::key_list_conn(tx)?.as_ref(), now);
    let refused = matches!(new, ProofState::Refused(_) | ProofState::WaitedTooLong);
    let has_key: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM roster
         WHERE peer_pubkey_hex = ?1 AND attest_public_key IS NOT NULL)",
        [target.to_hex()],
        |row| row.get(0),
    )?;
    if !(refused && has_key)
        && record_proof_conn(tx, target, PhoneProof::Android(proof), now)?.is_none()
    {
        return Ok(QrAttestOutcome::Ineligible);
    }
    Ok(if refused {
        QrAttestOutcome::NoProof
    } else {
        QrAttestOutcome::Recorded
    })
}

impl FedStore {
    /// Retire every QR window past its lifetime or pending deadline at `now`
    /// (expired, secret cleared, audited), as its session or a watcher would.
    /// A window nobody claimed or watches has neither, so retention runs this
    /// before its cleanup. Only the clock retires a window here; an account
    /// binding change is left to the window's owner. Takes the write lock
    /// only when a window is due. Returns whether it retired anything.
    pub fn qr_settle_due_windows(&self, now: u64) -> Result<bool, StoreError> {
        let due = self.store.with_conn(|conn| {
            conn.prepare_cached(concat!(
                "SELECT EXISTS(SELECT 1 FROM qr_pairing_windows WHERE ",
                due_windows!(),
                ")"
            ))?
            .query_row(
                rusqlite::params![sql_integer(now)?, false, sql_integer(QR_PENDING_MS)?],
                |row| row.get::<_, bool>(0),
            )
        })?;
        if !due {
            return Ok(false);
        }
        with_write_transaction(self, |tx| expire(tx, now, false))?;
        self.management_signals.qr_changed();
        Ok(true)
    }

    /// Recover windows before accepting connections. Unclaimed QR windows can
    /// still be used, but the previous process cannot deliver a pending result.
    pub fn recover_pairing_windows(&self, now: u64) -> Result<(), StoreError> {
        self.cpair_recover_after_restart(now)?;
        self.remote_pair_recover()?;
        with_write_transaction(self, |tx| {
            let mut rows = tx
                .prepare_cached(concat!(
                    "UPDATE qr_pairing_windows SET state = 'expired', psk = zeroblob(32)
                     WHERE state IN ('claimed', 'pending') RETURNING ",
                    window_columns!()
                ))?
                .query_map([], window_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.sort_by_key(|row| row.id);
            for row in rows {
                audit(tx, &row, "expired", &typed_words_audit_hash(""), now)?;
            }
            Ok(())
        })
    }

    /// Stage only a verified release-phone key for the current pending window.
    /// The CLI reads the same row, so its prompt and atomic grant see this proof.
    pub fn qr_record_attestation(
        &self,
        id: i64,
        key: Option<&fed_core::app_attest::AttestedKey>,
        now: u64,
    ) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let key =
                key.filter(|key| key.environment == fed_core::app_attest::Environment::Production);
            conn.execute(
                "UPDATE qr_pairing_windows SET attest_public_key = ?2
                 WHERE id = ?1 AND state = 'pending' AND device_class = 'phone'
                 AND claimed_at_ms + ?3 > ?4
                 AND attest_public_key IS NULL AND android_proof IS NULL",
                rusqlite::params![
                    id,
                    key.map(|key| key.public_key.as_slice()),
                    sql_integer(QR_PENDING_MS)?,
                    sql_integer(now)?
                ],
            )
            .map(|changed| changed == 1)
        })
    }

    pub fn qr_expire_session(&self, id: i64, now: u64) -> Result<Option<QrWindow>, StoreError> {
        let mut retired = false;
        let row = with_write_transaction(self, |tx| {
            if let Some(row) = window(tx, Some(id))? {
                if matches!(row.state.as_str(), "claimed" | "pending") {
                    tx.execute(
                        "UPDATE qr_pairing_windows SET state = 'expired', psk = zeroblob(32) WHERE id = ?1",
                        [id],
                    )?;
                    audit(tx, &row, "expired", &typed_words_audit_hash(""), now)?;
                    retired = true;
                }
            }
            window(tx, Some(id))
        })?;
        if retired {
            self.management_signals.qr_changed();
        }
        Ok(row)
    }
    /// Always issue the same window lookup, including when no window is open.
    /// Admission only reads: expired or rebound windows are retired by their
    /// claim, CLI owner, or quarantined session, never by a failed probe.
    pub fn qr_trial_window(&self, now: u64) -> Result<Option<QrWindow>, StoreError> {
        self.store.with_conn(|conn| {
            let row = query_window(conn, None, Some(now))?;
            Ok(if bound(conn)? { row } else { None })
        })
    }

    /// Whether a window is open that `device` may claim, as far as that can be
    /// told before its handshake: the account lists the device, and an
    /// attest-only window names it. Whether the device is paired already doesn't
    /// matter, because a new pairing replaces the old one.
    pub fn qr_window_admits(&self, device: PublicKey, now: u64) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let Some(row) = query_window(conn, None, Some(now))? else {
                return Ok(false);
            };
            Ok(row.attest_target.is_none_or(|target| target == device)
                && live_device(conn, device)?.is_some())
        })
    }

    pub fn qr_failed_trial(&self, id: i64, failed_trials: i64) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            // Absolute budgets are idempotent when detached writes arrive out
            // of order or after a claim already flushed a newer reservation.
            conn.execute("UPDATE qr_pairing_windows SET failed_trials = MAX(failed_trials, ?2) WHERE id = ?1 AND state = 'open'", rusqlite::params![id, failed_trials])?;
            Ok(())
        })
    }

    /// Membership is checked inside the claim transaction, before the conditional
    /// update. A photographed code cannot consume the legitimate phone's window.
    pub fn qr_claim(
        &self,
        id: i64,
        peer: PublicKey,
        source: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        Ok(self
            .qr_claim_with_failed_trials(id, peer, source, now, 0)?
            .claimed)
    }

    /// Carry the listener's reserved trial budget into the claim transaction so
    /// delayed refusal-counter writes cannot make an exhausted window usable.
    pub fn qr_claim_with_failed_trials(
        &self,
        id: i64,
        peer: PublicKey,
        source: &str,
        now: u64,
        failed_trials: i64,
    ) -> Result<QrClaimOutcome, StoreError> {
        // A claim, a foreign attempt or a retirement here all change what a
        // window's readers show.
        let outcome = with_write_transaction(self, |tx| {
            let now = now.max(fed_core::time::now_ms());
            invalidate(tx, now)?;
            expire(tx, now, false)?;
            let Some(mut row) = window(tx, Some(id))? else {
                return Ok(QrClaimOutcome {
                    claimed: false,
                    foreign_attempt_recorded: false,
                    device_name: None,
                });
            };
            if row.state != "open" {
                return Ok(QrClaimOutcome {
                    claimed: false,
                    foreign_attempt_recorded: false,
                    device_name: None,
                });
            }
            tx.execute("UPDATE qr_pairing_windows SET failed_trials = MAX(failed_trials, ?2) WHERE id = ?1", rusqlite::params![id, failed_trials])?;
            // On an attest-only window, an account device other than the
            // target is refused exactly as a device off the account is.
            let member = live_device(tx, peer)?
                .filter(|_| row.attest_target.is_none_or(|target| target == peer));
            let Some(name) = member else {
                row.peer = Some(peer);
                row.source = Some(source.into());
                let source_ip = source
                    .parse::<std::net::SocketAddr>()
                    .map(|address| address.ip().to_string())
                    .unwrap_or_else(|_| source.to_string());
                let inserted = tx.execute(
                    "INSERT OR IGNORE INTO qr_foreign_attempts VALUES (?1, ?2)",
                    rusqlite::params![id, source_ip],
                )?;
                tx.execute(
                    "UPDATE qr_pairing_windows SET failed_trials = failed_trials + 1 WHERE id = ?1",
                    [id],
                )?;
                audit(tx, &row, "foreign_device", &typed_words_audit_hash(""), now)?;
                return Ok(QrClaimOutcome {
                    claimed: false,
                    foreign_attempt_recorded: inserted == 1,
                    device_name: None,
                });
            };
            let version: u64 = tx
                .query_row(
                    "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
                    [peer.to_hex()],
                    |r| sql_unsigned(r, 0),
                )
                .optional()?
                .unwrap_or(0);
            let enrollment: Option<String> = tx.query_row("SELECT reenrollment_enrollment_id FROM rdv_supersession WHERE peer_pubkey_hex = ?1", [peer.to_hex()], |r| r.get(0)).optional()?;
            let claimed = tx.execute(
                "UPDATE qr_pairing_windows SET state = 'claimed', psk = zeroblob(32),
                peer_pubkey_hex = ?2, source = ?3, device_name = ?4, claimed_at_ms = ?5,
                expected_roster_version = ?6, expected_enrollment_id = ?7
                WHERE id = ?1 AND state = 'open' AND expires_at_ms > ?5 AND failed_trials < ?8",
                rusqlite::params![
                    id,
                    peer.to_hex(),
                    source,
                    name,
                    sql_integer(now)?,
                    sql_integer(version)?,
                    enrollment,
                    QR_FAILED_TRIAL_CAP
                ],
            )? == 1;
            Ok(QrClaimOutcome {
                claimed,
                foreign_attempt_recorded: false,
                device_name: claimed.then_some(name).flatten(),
            })
        })?;
        self.management_signals.qr_changed();
        Ok(outcome)
    }

    pub fn qr_pending(&self, id: i64, hash: &[u8; 32]) -> Result<bool, StoreError> {
        let pending = self.store.with_conn(|conn| Ok(conn.execute("UPDATE qr_pairing_windows SET state = 'pending', words_hash = ?2 WHERE id = ?1 AND state = 'claimed'", rusqlite::params![id, hash.as_slice()])? == 1))?;
        if pending {
            self.management_signals.qr_changed();
        }
        Ok(pending)
    }

    /// `callosum.pairing_cancel` for a QR window: an active window (open,
    /// claimed or pending) expires, its PSK is cleared, and its quarantined
    /// session and watchers are woken to report it; the session sends
    /// `fed_pairing_expired`.
    /// `None` when no QR window has that id; otherwise whether one ended.
    pub fn qr_cancel(&self, id: i64, now: u64) -> Result<Option<bool>, StoreError> {
        let ended = with_write_transaction(self, |tx| {
            let Some(row) = window(tx, Some(id))?.filter(|row| row.id == id) else {
                return Ok(None);
            };
            if !matches!(row.state.as_str(), "open" | "claimed" | "pending") {
                return Ok(Some(false));
            }
            tx.execute(
                "UPDATE qr_pairing_windows SET state = 'expired', psk = zeroblob(32) WHERE id = ?1",
                [id],
            )?;
            audit(tx, &row, "cancelled", &typed_words_audit_hash(""), now)?;
            Ok(Some(true))
        })?;
        if ended == Some(true) {
            self.management_signals.qr_changed();
        }
        Ok(ended)
    }

    /// `callosum.pairing_qr_cancel` for a QR window: an active window (`open`,
    /// `claimed` or `pending`) becomes `declined`, with its PSK cleared and one
    /// `declined` audit row, so watchers end with `declined` and a phone in
    /// quarantine is told `declined`. A window past its deadline is retired as
    /// expired first. Returns `None` when no QR window has that id; otherwise
    /// whether this call ended it (`false` when it had already ended, in which
    /// case nothing is written).
    pub fn qr_decline_active(&self, id: i64, now: u64) -> Result<Option<bool>, StoreError> {
        let changed = with_write_transaction(self, |tx| {
            let now = now.max(fed_core::time::now_ms());
            invalidate(tx, now)?;
            expire(tx, now, false)?;
            let Some(row) = window(tx, Some(id))? else {
                return Ok(None);
            };
            if !matches!(row.state.as_str(), "open" | "claimed" | "pending") {
                return Ok(Some(false));
            }
            decline(tx, &row, "declined", &typed_words_audit_hash(""), now)?;
            Ok(Some(true))
        })?;
        if changed == Some(true) {
            self.management_signals.qr_changed();
        }
        Ok(changed)
    }

    /// The window's grant committed, but the device was unpaired, removed from
    /// the account or retired before its admission took effect, so the phone was told
    /// the pairing was declined. Record the same end on the window: a
    /// granted window becomes `declined`, with an audit row whose outcome is
    /// `grant_withdrawn`. The row has no field for the reason; the audit row
    /// and the log carry it. Returns whether the window changed.
    pub fn qr_mark_grant_withdrawn(&self, id: i64, now: u64) -> Result<bool, StoreError> {
        let changed = with_write_transaction(self, |tx| {
            let Some(row) = window(tx, Some(id))?.filter(|row| row.state == "granted") else {
                return Ok(false);
            };
            tx.execute(
                "UPDATE qr_pairing_windows SET state = 'declined' WHERE id = ?1 AND state = 'granted'",
                [id],
            )?;
            audit(
                tx,
                &row,
                crate::store::GRANT_WITHDRAWN,
                &typed_words_audit_hash(""),
                now,
            )?;
            Ok(true)
        })?;
        if changed {
            self.management_signals.qr_changed();
        }
        Ok(changed)
    }

    /// The quarantined session's view of its window. It runs on the daemon's
    /// shared connection, so it takes the write lock only when a window is
    /// due to be retired or a lost account binding leaves account rows to
    /// clear.
    pub fn qr_session_window(&self, id: i64, now: u64) -> Result<Option<QrWindow>, StoreError> {
        let (row, (), retired) = self
            .store
            .with_conn(|conn| settled_window_noting(conn, id, now, |_, _| Ok(())))?;
        if retired {
            self.management_signals.qr_changed();
        }
        Ok(row)
    }

    pub fn qr_select_credential(&self, path: Option<&Path>, now: u64) -> Result<(), StoreError> {
        with_registry_write_transaction(self, None, |tx| select_credential(tx, path, now))?;
        // A changed account binding retires every window.
        self.management_signals.qr_changed();
        Ok(())
    }

    pub fn qr_select_vault_credential(&self, available: bool, now: u64) -> Result<(), StoreError> {
        with_registry_write_transaction(self, None, |tx| {
            tx.execute(
                "INSERT INTO qr_credential_selector (id, path, vault) VALUES (1, NULL, ?1)
                 ON CONFLICT(id) DO UPDATE SET path = NULL, vault = excluded.vault",
                [available],
            )?;
            invalidate(tx, now)
        })?;
        self.management_signals.qr_changed();
        Ok(())
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn observe_sql_for_test<F>(&self, observer: F) -> Result<(), StoreError>
    where
        F: for<'r> FnMut(rusqlite::hooks::AuthContext<'r>) -> rusqlite::hooks::Authorization
            + Send
            + 'static,
    {
        self.store
            .with_conn_mut(|conn| conn.authorizer(Some(observer)))
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn observe_sql_steps_for_test<F>(&self, observer: F) -> Result<(), StoreError>
    where
        F: FnMut() -> bool + Send + 'static,
    {
        self.store
            .with_conn_mut(|conn| conn.progress_handler(1, Some(observer)))
    }
}

fn select_credential(
    tx: &rusqlite::Transaction<'_>,
    path: Option<&Path>,
    now: u64,
) -> rusqlite::Result<()> {
    tx.execute("INSERT INTO qr_credential_selector (id, path, vault) VALUES (1, ?1, 0) ON CONFLICT(id) DO UPDATE SET path = excluded.path, vault = 0", [path.map(|p| p.to_string_lossy().into_owned())])?;
    invalidate(tx, now)
}
