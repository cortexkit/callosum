//! Whether this computer stands outside the permissions that count on all of a person's
//! computers.
//!
//! It does from the moment its account's service says that it was removed. The record of that
//! removal ends with any sign-in, because it says why the computer is signed out. This one is a
//! record of its own, because a sign-in to a different account must not bring the permissions
//! back: somebody else may have taken over the computer, and they belong to its former owner. So
//! it ends in two ways only: with a sign-in to the account that removed the computer, or when the
//! vault names another group than the one that the computer was in at the removal.
//!
//! A computer that signs in again still has the records from before its removal, and the person
//! may have taken permissions away on another computer since. So a second record,
//! [`CatchingUp`], stands from the sign-in until the other computers' records were read.
use super::enrollment::{read_field, write_fields};
use super::*;

/// Kept in the enrollment state table while this computer stands outside.
pub(crate) const OUTSIDE_SHARED_PERMISSIONS: &str = "outside_shared_permissions";

pub(super) const SHARED_MEMBERSHIP: &str = "shared_membership";

/// Kept in the enrollment state table from the sign-in that ended the time outside until this
/// computer has read what the others have.
pub const CATCHING_UP_AFTER_RETURN: &str = "catching_up_after_return";

/// Return nonces that may still have an approval card open, even after the return row ends.
pub(super) const RETURNED_COMPUTER_CARDS: &str = "returned_computer_cards";

/// Kept in the enrollment state table while the stored device list of the account came after the
/// last sign-in and every row of it could be read.
pub(crate) const DEVICE_LIST_IS_WHOLE: &str = "device_list_is_whole";

/// The group that this computer was in when it was removed.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum GroupAtRemoval {
    /// The vault hadn't answered yet. The next group that it names is taken for this one.
    Unknown,
    None,
    Named(String),
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Outside {
    account_id: String,
    group: GroupAtRemoval,
    /// The account of an earlier return, if this computer was removed before it had caught up
    /// with the computers of that account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    still_behind: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    known_computers: KnownComputers,
}

/// The computers that were in the account together with this one, by their public key in hex,
/// each with its enrollment there. A device that is taken out of an account and joins it again
/// gets a new enrollment.
type KnownComputers = BTreeMap<String, String>;

/// This computer is back in an account, and hasn't read yet what the others there have.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CatchingUp {
    /// A sign-in to a different account doesn't change this: nothing was read from the
    /// computers of this one by it.
    account_id: String,
    /// New for each return, so that an answer to an earlier one can't be taken for one to this.
    pub nonce: String,
    pub since_ms: u64,
    #[serde(default)]
    pub use_anyway: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<ReturnAsked>,
    /// Whether the last device list from the account came after the last sign-in, and every
    /// row of it could be read.
    list_is_known: bool,
    /// Whether any device list came after the last sign-in.
    #[serde(default)]
    list_came: bool,
    /// Those from before the removal. Empty in a record of an earlier version.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    known_computers: KnownComputers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnAsked {
    Declined,
}

pub enum ReturnDecision<'a> {
    Use { device: Option<&'a str> },
    UseFromCommand,
    Decline,
}

/// What the card for a returned computer names.
pub struct ReturnedCardDetails {
    /// This computer's name in the account. `None` if the account's service hasn't sent it.
    pub own_name: Option<String>,
    /// Day and month of the return, by this computer's clock and time zone.
    pub returned_on: (u8, u8),
    /// The signed names of the computers that it waits for.
    pub others: Vec<String>,
}

/// Whose hub the bus client is connected to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectedHub {
    Own,
    Another,
    Unknown,
}

/// What decides whether a guard may be told that it has all records.
#[derive(Clone, Debug, PartialEq)]
pub struct SharedStanding {
    pub outside: bool,
    pub catching_up: Option<CatchingUp>,
    pub hub: ConnectedHub,
    /// The other computers in the account of the return. `None` if that isn't known, and while
    /// this computer isn't catching up.
    pub other_computers: Option<Vec<PublicKey>>,
    /// The computers that can know what happened while this one was away: they were in the
    /// account before its removal, and have been in it ever since. Empty while this computer
    /// isn't catching up.
    pub witnesses: BTreeSet<PublicKey>,
}

/// Whose hub this computer reads the shared permissions from, by the person's choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HubOwner {
    ThisComputer,
    Another(PublicKey),
}

/// The account's computers by its device list.
#[derive(Debug, PartialEq)]
pub struct AccountComputers {
    /// Those besides this one, whether they are paired here or not.
    pub others: Vec<PublicKey>,
    /// Whether no computer can be missing: the list came after the last sign-in, every row of it
    /// could be read, and it has this computer.
    pub is_whole: bool,
}

/// The vault's last answer about the group in this run: `Some(None)` for "in no group", and
/// `None` until it has answered.
#[derive(Default)]
pub(super) struct VaultGroup(Mutex<Option<Option<String>>>);

impl VaultGroup {
    fn at_removal(&self) -> GroupAtRemoval {
        match crate::lock_poison::lock(&self.0).clone() {
            None => GroupAtRemoval::Unknown,
            Some(None) => GroupAtRemoval::None,
            Some(Some(group)) => GroupAtRemoval::Named(group),
        }
    }
}

fn conversion_error(error: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
}

fn write(conn: &rusqlite::Connection, outside: &Outside) -> rusqlite::Result<()> {
    let value = serde_json::to_value(outside).map_err(conversion_error)?;
    write_fields(conn, &[(OUTSIDE_SHARED_PERMISSIONS, value)])
}

fn delete(conn: &rusqlite::Connection, name: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM fed_enrollment_state WHERE name = ?1", [name])?;
    Ok(())
}

pub(super) fn is_outside(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    Ok(read_field(conn, OUTSIDE_SHARED_PERMISSIONS)?.is_some())
}

pub(super) fn new_membership() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

pub(super) fn read_membership(conn: &rusqlite::Connection) -> rusqlite::Result<Option<String>> {
    read_field(conn, SHARED_MEMBERSHIP)?
        .map(|value| {
            let membership: String = serde_json::from_value(value).map_err(conversion_error)?;
            if membership.len() != 32
                || !membership
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(conversion_error(serde::de::Error::custom(
                    "invalid shared membership",
                )));
            }
            Ok(membership)
        })
        .transpose()
}

pub(super) fn write_membership(
    conn: &rusqlite::Connection,
    membership: &str,
) -> rusqlite::Result<()> {
    if read_membership(conn)?.as_deref() != Some(membership) {
        super::permission_recovery::invalidate_debt_books(conn, None)?;
    }
    write_fields(conn, &[(SHARED_MEMBERSHIP, membership.into())])
}

pub(super) fn with_membership_snapshot<T>(
    store: &FedStore,
    include_membership: bool,
    read: impl Fn(&rusqlite::Connection, bool, Option<String>) -> rusqlite::Result<T>,
) -> Result<T, StoreError> {
    let snapshot = store.store.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let outside = is_outside(&tx)?;
        let snapshot = if outside || !include_membership {
            Some(read(&tx, outside, None)?)
        } else {
            read_membership(&tx)?
                .map(|membership| read(&tx, outside, Some(membership)))
                .transpose()?
        };
        tx.commit()?;
        Ok(snapshot)
    })?;
    if let Some(snapshot) = snapshot {
        return Ok(snapshot);
    }

    // Take the write lock only to initialize a missing row. A removal or another
    // reader may have acted since the first snapshot; check both fields again.
    with_write_transaction(store, |tx| {
        let outside = is_outside(tx)?;
        let membership = if outside {
            None
        } else if let Some(membership) = read_membership(tx)? {
            Some(membership)
        } else {
            let membership = new_membership();
            write_membership(tx, &membership)?;
            Some(membership)
        };
        read(tx, outside, membership)
    })
}

fn catching_up(conn: &rusqlite::Connection) -> rusqlite::Result<Option<CatchingUp>> {
    read_field(conn, CATCHING_UP_AFTER_RETURN)?
        .map(|value| {
            let state: CatchingUp = serde_json::from_value(value).map_err(conversion_error)?;
            if state.nonce.len() != 32
                || !state
                    .nonce
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(conversion_error(serde::de::Error::custom(
                    "invalid return nonce",
                )));
            }
            Ok(state)
        })
        .transpose()
}

fn write_catching_up(conn: &rusqlite::Connection, state: &CatchingUp) -> rusqlite::Result<()> {
    let value = serde_json::to_value(state).map_err(conversion_error)?;
    write_fields(conn, &[(CATCHING_UP_AFTER_RETURN, value)])
}

fn returned_computer_cards(conn: &rusqlite::Connection) -> rusqlite::Result<BTreeSet<String>> {
    read_field(conn, RETURNED_COMPUTER_CARDS)?
        .map(|value| serde_json::from_value(value).map_err(conversion_error))
        .transpose()
        .map(Option::unwrap_or_default)
}

/// The connection's own word on its hub, `connected`, is compared with the certificate pin that
/// came with the choice of the hub. The choice alone says too little: it can name another
/// computer already while the connection still goes to this one. The pin of this computer's hub
/// isn't known while the choice names another computer, so a connection that fits no known pin
/// is `Unknown`, and never "another".
fn connected_hub(
    conn: &rusqlite::Connection,
    connected: Option<&str>,
) -> rusqlite::Result<ConnectedHub> {
    let (Some(connected), Some(own)) = (connected, own_key(conn)?) else {
        return Ok(ConnectedHub::Unknown);
    };
    let own = own.fingerprint();
    let role = super::hub_local::read_effective(conn, || Ok(own.clone()))?;
    let is_chosen = role.pin().is_some_and(|pin| pin.spki_sha256 == connected);
    Ok(match role.fingerprint() {
        Some(chosen) if is_chosen && own == chosen => ConnectedHub::Own,
        Some(_) if is_chosen => ConnectedHub::Another,
        _ => ConnectedHub::Unknown,
    })
}

fn own_key(conn: &rusqlite::Connection) -> rusqlite::Result<Option<PublicKey>> {
    let own: Option<String> = conn.query_row(
        "SELECT public_key_hex FROM fed_identity WHERE id = 0",
        [],
        |row| row.get(0),
    )?;
    Ok(own.and_then(|own| PublicKey::from_hex(&own).ok()))
}

/// The other computers in the account of the return, by its device list. No list, one from before
/// the sign-in, and one of a different account all mean "not known".
fn other_computers(
    conn: &rusqlite::Connection,
    state: &CatchingUp,
) -> rusqlite::Result<Option<Vec<PublicKey>>> {
    let in_its_account =
        read_field(conn, "account_id")?.is_some_and(|account| account == state.account_id.as_str());
    let Some(own) = own_key(conn)?.filter(|_| state.list_is_known && in_its_account) else {
        return Ok(None);
    };
    if !super::pairing::bound(conn)? {
        return Ok(None);
    }
    listed_computers(conn, own)
}

/// The computers in the last device list that this computer got, for the record of its removal.
///
/// They come from the table of enrollments and not from the device list itself, because that one
/// is cleared as soon as the sign-in is gone. The service doesn't say when it removed this
/// computer, and the computer may have been off then. So a joining time could only be compared
/// with the moment at which it noticed the removal, and a computer that joined in between would
/// pass for one that had been there.
fn known_computers(conn: &rusqlite::Connection) -> rusqlite::Result<KnownComputers> {
    let mut known = KnownComputers::new();
    let mut query = conn.prepare_cached(
        "SELECT peer_pubkey_hex, enrollment_id, capabilities FROM rdv_registry_platform
         WHERE enrollment_id IS NOT NULL
           AND peer_pubkey_hex IS NOT (SELECT public_key_hex FROM fed_identity WHERE id = 0)",
    )?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        if super::rendezvous::registry_row_serves(row, 2)? {
            known.insert(row.get(0)?, row.get(1)?);
        }
    }
    Ok(known)
}

/// See [`SharedStanding::witnesses`]. Nobody is one before a device list has come after the
/// return: the stored one can still name a computer that was taken out meanwhile.
fn witnesses(
    conn: &rusqlite::Connection,
    state: &CatchingUp,
) -> rusqlite::Result<BTreeSet<PublicKey>> {
    let mut witnesses = BTreeSet::new();
    if !state.list_came {
        return Ok(witnesses);
    }
    let mut query = conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM rdv_registry_platform
             WHERE peer_pubkey_hex = ?1 AND enrollment_id = ?2
               AND peer_pubkey_hex IS NOT (SELECT public_key_hex FROM fed_identity WHERE id = 0))",
    )?;
    for (key, enrollment) in &state.known_computers {
        if query.query_row([key, enrollment], |row| row.get(0))? {
            witnesses.extend(PublicKey::from_hex(key).ok());
        }
    }
    Ok(witnesses)
}

/// The computers besides `own` in the stored device list. `None` if a key in it can't be read.
fn listed_computers(
    conn: &rusqlite::Connection,
    own: PublicKey,
) -> rusqlite::Result<Option<Vec<PublicKey>>> {
    let mut others = Vec::new();
    let mut query = conn.prepare_cached(
        "SELECT d.peer_pubkey_hex, p.capabilities FROM qr_account_devices d
         LEFT JOIN rdv_registry_platform p USING (peer_pubkey_hex)
         WHERE d.peer_pubkey_hex != ?1",
    )?;
    let mut rows = query.query([own.to_hex()])?;
    while let Some(row) = rows.next()? {
        // A computer counts as another one even if it isn't paired here: the person may have
        // taken permissions away on it.
        let key: String = row.get(0)?;
        if super::rendezvous::registry_row_serves(row, 1)?
            && !super::rendezvous::rdv_is_tombstoned_conn(conn, &key)?
        {
            let Ok(key) = PublicKey::from_hex(&key) else {
                return Ok(None);
            };
            others.push(key);
        }
    }
    Ok(Some(others))
}

fn account_computers(conn: &rusqlite::Connection) -> rusqlite::Result<Option<AccountComputers>> {
    if is_outside(conn)? || !super::pairing::bound(conn)? {
        return Ok(None);
    }
    let Some(own) = own_key(conn)? else {
        return Ok(None);
    };
    let Some(others) = listed_computers(conn, own)? else {
        return Ok(None);
    };
    let has_own: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM qr_account_devices WHERE peer_pubkey_hex = ?1)",
        [own.to_hex()],
        |row| row.get(0),
    )?;
    let is_whole = has_own && read_field(conn, DEVICE_LIST_IS_WHOLE)?.is_some();
    Ok(Some(AccountComputers { others, is_whole }))
}

/// Note that a device list of the account in force was stored in this transaction. `complete` is
/// whether every row of it could be read: one that couldn't may be another computer.
pub(super) fn note_device_list(tx: &rusqlite::Connection, complete: bool) -> rusqlite::Result<()> {
    if !complete {
        delete(tx, DEVICE_LIST_IS_WHOLE)?;
    } else if read_field(tx, DEVICE_LIST_IS_WHOLE)?.is_none() {
        write_fields(tx, &[(DEVICE_LIST_IS_WHOLE, true.into())])?;
    }
    let Some(mut state) = catching_up(tx)? else {
        return Ok(());
    };
    if (state.list_is_known != complete || !state.list_came) && super::pairing::bound(tx)? {
        state.list_is_known = complete;
        state.list_came = true;
        write_catching_up(tx, &state)?;
    }
    Ok(())
}

/// Returns whether the removal changed anything. A computer that stands outside already keeps
/// its first record: its permissions are those of the first account's owner, so a removal from
/// an account that it joined since then must not let that later account end it.
pub(super) fn begin(
    tx: &rusqlite::Connection,
    account_id: &str,
    vault_group: &VaultGroup,
) -> rusqlite::Result<bool> {
    if is_outside(tx)? {
        return Ok(false);
    }
    // A computer that hadn't caught up yet still needs a witness from before its first removal.
    let (still_behind, known_computers) = match catching_up(tx)? {
        Some(state) => (Some(state.account_id), state.known_computers),
        None => (None, known_computers(tx)?),
    };
    let outside = Outside {
        account_id: account_id.to_owned(),
        group: vault_group.at_removal(),
        still_behind,
        known_computers,
    };
    write(tx, &outside)?;
    write_membership(tx, &new_membership())?;
    delete(tx, CATCHING_UP_AFTER_RETURN)?;
    Ok(true)
}

/// Returns whether the sign-in to `account_id` ended it. If so, this computer catches up with the
/// others from now on.
pub(super) fn end_by_sign_in(
    tx: &rusqlite::Connection,
    account_id: Option<&serde_json::Value>,
) -> rusqlite::Result<bool> {
    // The device list that is stored now came before this sign-in.
    delete(tx, DEVICE_LIST_IS_WHOLE)?;
    let Some(outside) = read_field(tx, OUTSIDE_SHARED_PERMISSIONS)? else {
        if let Some(mut state) =
            catching_up(tx)?.filter(|state| state.list_is_known || state.list_came)
        {
            state.list_is_known = false;
            state.list_came = false;
            write_catching_up(tx, &state)?;
        }
        return Ok(false);
    };
    let outside: Outside = serde_json::from_value(outside).map_err(conversion_error)?;
    let same_account = account_id.is_some_and(|id| *id == outside.account_id.as_str());
    if same_account {
        delete(tx, OUTSIDE_SHARED_PERMISSIONS)?;
        let state = CatchingUp {
            account_id: outside.still_behind.unwrap_or(outside.account_id),
            nonce: hex::encode(rand::random::<[u8; 16]>()),
            since_ms: now_unix_ms(),
            use_anyway: false,
            asked: None,
            list_is_known: false,
            list_came: false,
            known_computers: outside.known_computers,
        };
        write_catching_up(tx, &state)?;
    }
    Ok(same_account)
}

impl FedStore {
    /// The computer whose hub has the shared permissions of the person's other computers. `None`
    /// if nothing can come from there: no main computer is chosen or it isn't paired here, no
    /// other computer is paired here, or shared permissions don't count here at the moment.
    pub fn hub_for_shared_permissions(&self) -> Result<Option<HubOwner>, StoreError> {
        self.store.with_read(|conn| {
            let own = own_key(conn)?.map(|key| key.fingerprint());
            let role = super::hub_local::read_effective(conn, || {
                own.clone().ok_or(rusqlite::Error::QueryReturnedNoRows)
            })?;
            let Some(chosen) = role.fingerprint() else {
                return Ok(None);
            };
            if is_outside(conn)? {
                return Ok(None);
            }
            let mut others = super::roster::roster_entries_conn(conn)?
                .into_iter()
                .filter(|(_, entry)| {
                    entry.effective_verified() && entry.device_class == Some(DeviceClass::Computer)
                })
                .map(|(key, _)| key)
                .peekable();
            if others.peek().is_none() {
                return Ok(None);
            }
            if own.as_deref() == Some(chosen) {
                return Ok(Some(HubOwner::ThisComputer));
            }
            Ok(others
                .find(|key| key.fingerprint() == chosen)
                .map(HubOwner::Another))
        })
    }

    pub fn outside_shared_permissions(&self) -> Result<bool, StoreError> {
        self.store.with_conn(is_outside)
    }

    /// The local membership since the last removal, or `None` while outside.
    pub fn shared_membership(&self) -> Result<Option<String>, StoreError> {
        with_membership_snapshot(self, true, |_, _, membership| Ok(membership))
    }

    /// Set a deterministic value for wire samples.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn set_shared_membership_for_test(&self, membership: &str) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| write_membership(tx, membership))
    }

    /// `connected` is the hub that the bus client's connection names, by the SHA-256 of its
    /// certificate key.
    pub fn shared_standing(&self, connected: Option<&str>) -> Result<SharedStanding, StoreError> {
        self.store.with_read(|conn| {
            let catching_up = catching_up(conn)?;
            let (other_computers, witnesses) = match &catching_up {
                Some(state) => (other_computers(conn, state)?, witnesses(conn, state)?),
                None => (None, BTreeSet::new()),
            };
            Ok(SharedStanding {
                outside: is_outside(conn)?,
                catching_up,
                hub: connected_hub(conn, connected)?,
                other_computers,
                witnesses,
            })
        })
    }

    /// `None` while this computer is signed out or outside its account, and before the account's
    /// device list has arrived.
    pub fn account_computers(&self) -> Result<Option<AccountComputers>, StoreError> {
        self.store.with_read(account_computers)
    }

    /// End the catching up that has this nonce. A later one, after another removal, stays.
    pub fn finish_catching_up(&self, nonce: &str) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            if catching_up(tx)?.is_some_and(|state| state.nonce == nonce) {
                delete(tx, CATCHING_UP_AFTER_RETURN)?;
            }
            Ok(())
        })
    }

    /// Record the person's decision only for the return they were asked about. The activity
    /// row and the yes commit together, so recovering an answer cannot journal it twice.
    pub fn decide_return(
        &self,
        nonce: &str,
        decision: ReturnDecision<'_>,
    ) -> Result<bool, StoreError> {
        let changed = with_maybe_write_transaction(self, |tx| {
            let Some(mut state) = catching_up(tx)? else {
                return Ok((false, false));
            };
            if is_outside(tx)? || state.nonce != nonce || state.use_anyway {
                return Ok((false, false));
            }
            match decision {
                ReturnDecision::Decline if state.asked.is_none() => {
                    state.asked = Some(ReturnAsked::Declined);
                }
                ReturnDecision::Decline => return Ok((false, false)),
                ReturnDecision::Use { .. } if state.asked.is_some() => return Ok((false, false)),
                ReturnDecision::Use { .. } | ReturnDecision::UseFromCommand => {
                    let device = match decision {
                        ReturnDecision::Use { device } => device,
                        _ => None,
                    };
                    state.use_anyway = true;
                    audit::append_audit_rows_tx(
                        tx,
                        &[AuditEvent {
                            ts_unix_ms: now_unix_ms(),
                            peer_fingerprint: device.unwrap_or_default().into(),
                            incarnation: String::new(),
                            seq: 0,
                            module: "callosum".into(),
                            tool: "callosum.shared_permissions_use".into(),
                            decision: "allowed".into(),
                            outcome: Some("shared_permissions_used_without_others".into()),
                            duration_ms: None,
                            detail: Some("A person let the permissions for all computers count here without waiting for the others.".into()),
                        }],
                    )?;
                }
            }
            write_catching_up(tx, &state)?;
            Ok((true, true))
        })?;
        if changed {
            if !matches!(decision, ReturnDecision::Decline) {
                self.notify_audit_append(1);
            }
            self.management_signals.shared_permissions_changed();
        }
        Ok(changed)
    }

    pub fn returned_computer_cards(&self) -> Result<BTreeSet<String>, StoreError> {
        self.store.with_read(returned_computer_cards)
    }

    pub fn returned_computer_card_details(
        &self,
        since_ms: u64,
        computers: &[PublicKey],
    ) -> Result<ReturnedCardDetails, StoreError> {
        let own_name = match self.store.with_read(own_key)? {
            Some(own) => self.rdv_own_account_display_name(own)?,
            None => None,
        };
        self.store.with_read(|conn| {
            let returned_on = conn.query_row(
                "SELECT CAST(strftime('%d', ?1, 'unixepoch', 'localtime') AS INTEGER),
                        CAST(strftime('%m', ?1, 'unixepoch', 'localtime') AS INTEGER)",
                [sql_integer(since_ms / 1000)?],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            // A partial list cannot prove that the computer is alone, but it can still name
            // computers in the account of the return.
            let account = read_field(conn, "account_id")?;
            let in_account = catching_up(conn)?
                .filter(|state| state.list_came)
                .is_some_and(|state| {
                    account.is_some_and(|account| account == state.account_id.as_str())
                });
            let fallback = if computers.is_empty() && in_account {
                account_computers(conn)?
                    .map(|list| list.others)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let mut query = conn
                .prepare_cached("SELECT name FROM qr_account_devices WHERE peer_pubkey_hex = ?1")?;
            let mut others = Vec::new();
            for computer in computers.iter().chain(&fallback) {
                if let Some(name) = query
                    .query_row([computer.to_hex()], |row| row.get::<_, Option<String>>(0))
                    .optional()?
                    .flatten()
                {
                    others.push(name);
                }
            }
            Ok(ReturnedCardDetails {
                own_name,
                returned_on,
                others,
            })
        })
    }

    /// Remember the key before filing: even a lost reply can have left a card open.
    pub fn remember_returned_computer_card(&self, nonce: &str) -> Result<bool, StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let current = catching_up(tx)?.is_some_and(|state| {
                state.nonce == nonce && !state.use_anyway && state.asked.is_none()
            });
            if !current || is_outside(tx)? {
                return Ok((false, false));
            }
            let mut cards = returned_computer_cards(tx)?;
            let added = cards.insert(nonce.into());
            if added {
                let value = serde_json::to_value(cards).map_err(conversion_error)?;
                write_fields(tx, &[(RETURNED_COMPUTER_CARDS, value)])?;
            }
            Ok((true, added))
        })
    }

    pub fn forget_returned_computer_card(&self, nonce: &str) -> Result<(), StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let mut cards = returned_computer_cards(tx)?;
            let removed = cards.remove(nonce);
            if removed && cards.is_empty() {
                delete(tx, RETURNED_COMPUTER_CARDS)?;
            } else if removed {
                let value = serde_json::to_value(cards).map_err(conversion_error)?;
                write_fields(tx, &[(RETURNED_COMPUTER_CARDS, value)])?;
            }
            Ok(((), removed))
        })
    }

    /// Take in the vault's answer about the group that this computer is in. "In no group" names
    /// none, so it neither ends the state nor settles an unknown group.
    pub fn vault_answered_group(&self, group: Option<&str>) -> Result<(), StoreError> {
        // A removal that commits after this line stores this answer itself.
        *crate::lock_poison::lock(&self.vault_group.0) = Some(group.map(str::to_owned));
        let Some(group) = group else { return Ok(()) };
        if !self.outside_shared_permissions()? {
            return Ok(());
        }
        let ended = with_write_transaction(self, |tx| {
            let Some(outside) = read_field(tx, OUTSIDE_SHARED_PERMISSIONS)? else {
                return Ok(false);
            };
            let mut outside: Outside = serde_json::from_value(outside).map_err(conversion_error)?;
            match &outside.group {
                GroupAtRemoval::Named(then) if then == group => Ok(false),
                GroupAtRemoval::Unknown => {
                    outside.group = GroupAtRemoval::Named(group.to_owned());
                    write(tx, &outside)?;
                    Ok(false)
                }
                GroupAtRemoval::None | GroupAtRemoval::Named(_) => {
                    delete(tx, OUTSIDE_SHARED_PERMISSIONS)?;
                    Ok(true)
                }
            }
        })?;
        if ended {
            self.management_signals.shared_permissions_changed();
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "shared_permissions_tests.rs"]
mod tests;
