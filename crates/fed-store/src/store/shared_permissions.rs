//! Whether this computer stands outside the permissions that count on all of a person's
//! computers.
//!
//! It does after a removal or a sign-in to an account for which this computer's work has not
//! been confirmed. Only signing back in to the confirmed account or confirming a move ends it.
//!
//! A computer that signs in again still has the records from before its removal, and the person
//! may have taken permissions away on another computer since. So a second record,
//! [`CatchingUp`], stands from the sign-in until the other computers' records were read.
use super::enrollment::{read_field, write_fields};
use super::*;

/// Kept in the enrollment state table while this computer stands outside.
pub(crate) const OUTSIDE_SHARED_PERMISSIONS: &str = "outside_shared_permissions";
pub(super) const CONFIRMED_ACCOUNT: &str = "confirmed_account";
pub(super) const ALLOWED_ACCOUNT: &str = "allowed_account";
pub(super) const NOTIFIED_ACCOUNTS: &str = "work_not_confirmed_notices";
const ALLOW_MS: u64 = 24 * 60 * 60 * 1000;
pub(super) const SHARED_GROUPS: &str = "shared_groups";
/// Since this version, a store knows from its first day which groups it was in.
const KNOWS_ITS_GROUPS_SINCE: [u32; 3] = [0, 1, 23];
/// More than any computer sees. It only keeps the record small.
const MOST_GROUPS: usize = 64;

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
#[derive(PartialEq, Eq, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum GroupAtRemoval {
    /// The vault hadn't answered yet. The next group that it names is taken for this one.
    Unknown,
    None,
    Named(String),
}

#[derive(PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

#[derive(serde::Serialize, serde::Deserialize)]
struct AllowedAccount {
    account: String,
    until_ms: u64,
}

/// What a person is asked after a move to another account, as it was when the question was put.
/// The answer can take minutes, so a yes counts only if all of this is still the same then.
#[derive(PartialEq, Eq)]
pub struct AccountMove {
    target: String,
    signed_in: bool,
    confirmed: String,
    outside: Option<Outside>,
    sign_in_stamp: Option<serde_json::Value>,
}

#[derive(Default)]
pub struct FormerDevices {
    pub standing: Vec<(PublicKey, RosterEntry)>,
    pub names: Vec<String>,
}

pub enum AccountMoveResult {
    Stale,
    AllowedBeforeJoin,
    Moved(FormerDevices),
}

#[derive(Default)]
pub(super) struct SignInChange {
    pub standing: bool,
    pub notice: bool,
    pub former: Option<FormerDevices>,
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

/// A returned computer that waits to hear from the others, for the person who looks at it.
#[derive(Clone, Debug, PartialEq)]
pub struct ReturnWait {
    pub since_ms: u64,
    /// Whether one answer ends the waiting. Otherwise every computer has to answer.
    pub one_is_enough: bool,
    /// With the name in the account. Empty while the account's list isn't known.
    pub computers: Vec<(PublicKey, Option<String>)>,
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
pub(super) struct VaultGroup(Mutex<Option<VaultAnswer>>);

struct VaultAnswer {
    group: Option<String>,
    confirmed_account: Option<String>,
}

impl VaultGroup {
    fn at_removal(&self) -> GroupAtRemoval {
        match crate::lock_poison::lock(&self.0).as_ref() {
            None => GroupAtRemoval::Unknown,
            Some(answer) => match &answer.group {
                None => GroupAtRemoval::None,
                Some(group) => GroupAtRemoval::Named(group.clone()),
            },
        }
    }

    fn account(&self) -> Option<Option<String>> {
        crate::lock_poison::lock(&self.0)
            .as_ref()
            .map(|answer| answer.confirmed_account.clone())
    }
}

/// The groups of the vault whose shared permissions have counted here at some time.
///
/// A part keeps the permissions of a group also after the computer has gone to another one, and
/// they count again when it comes back. Meanwhile, somebody can have taken one away. In a group
/// that the computer has never been in, it can't have missed that: it's like a new computer there.
#[derive(serde::Serialize, serde::Deserialize)]
struct SharedGroups {
    /// Whether no group can be missing.
    whole: bool,
    ids: BTreeSet<String>,
}

impl SharedGroups {
    fn read(conn: &rusqlite::Connection) -> rusqlite::Result<Self> {
        if let Some(value) = read_field(conn, SHARED_GROUPS)? {
            return serde_json::from_value(value).map_err(conversion_error);
        }
        // Nobody has noted the groups of a store that is older than this record. The same is true
        // of one that took in a backup: the parts of this computer may have got theirs back, too.
        let made_by: Option<String> = conn
            .query_row(
                "SELECT program_version FROM permission_recovery_schema
                 WHERE existing_store = 0
                   AND NOT EXISTS (SELECT 1 FROM fed_migration_markers WHERE name = ?1)",
                [super::TRUST_IMPORT_MARKER],
                |row| row.get(0),
            )
            .optional()?;
        let whole = made_by.is_some_and(|version| {
            let parts: Option<Vec<u32>> =
                version.split('.').map(|part| part.parse().ok()).collect();
            parts.is_some_and(|parts| parts.as_slice() >= KNOWS_ITS_GROUPS_SINCE.as_slice())
        });
        Ok(Self {
            whole,
            ids: BTreeSet::new(),
        })
    }
}

/// Learn from the vault which account the work here belongs to, if this store doesn't know it yet.
/// Returns whether the standing changed, and whether anything was written.
fn learn_account(
    tx: &rusqlite::Connection,
    group: Option<&str>,
    account: Option<&str>,
    vault_group: &VaultGroup,
) -> rusqlite::Result<(bool, bool)> {
    if confirmed_account(tx)?.is_some() {
        return Ok((false, false));
    }
    if let Some(row) = outside(tx)? {
        confirm_account(tx, &row.account_id)?;
        return Ok((false, true));
    }
    let Some(current) = current_account(tx)? else {
        return Ok((false, false));
    };
    let confirmed = group.and(account).unwrap_or(&current);
    confirm_account(tx, confirmed)?;
    if confirmed != current {
        begin(tx, confirmed, vault_group)?;
        queue_unconfirmed_notice(tx, &current)?;
    }
    Ok((true, true))
}

/// Note the vault's group as one whose permissions count here, and end the catching up if this
/// computer has never been in that group. Returns whether anything was written, and whether the
/// catching up ended. Not for a computer that stands outside: nothing counts there.
fn enter_group(tx: &rusqlite::Connection, group: &str) -> rusqlite::Result<(bool, bool)> {
    let mut groups = SharedGroups::read(tx)?;
    if groups.ids.contains(group) {
        return Ok((false, false));
    }
    let ends = groups.whole && read_field(tx, CATCHING_UP_AFTER_RETURN)?.is_some();
    if ends {
        delete(tx, CATCHING_UP_AFTER_RETURN)?;
    }
    if groups.ids.len() < MOST_GROUPS {
        groups.ids.insert(group.to_owned());
    } else {
        groups.whole = false;
    }
    let value = serde_json::to_value(groups).map_err(conversion_error)?;
    write_fields(tx, &[(SHARED_GROUPS, value)])?;
    Ok((true, ends))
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

fn outside(conn: &rusqlite::Connection) -> rusqlite::Result<Option<Outside>> {
    read_field(conn, OUTSIDE_SHARED_PERMISSIONS)?
        .map(|value| serde_json::from_value(value).map_err(|_| invalid_account_state()))
        .transpose()
}

fn invalid_account_state() -> rusqlite::Error {
    conversion_error(serde::de::Error::custom(
        "invalid shared permissions account state",
    ))
}

fn account_id(value: &serde_json::Value) -> Option<&str> {
    value.as_str().filter(|id| !id.is_empty())
}

pub(super) fn current_account(conn: &rusqlite::Connection) -> rusqlite::Result<Option<String>> {
    Ok(read_field(conn, "account_id")?
        .as_ref()
        .and_then(account_id)
        .map(str::to_owned))
}

/// The account that this computer left or was removed from, until it joins one again.
pub(super) fn left_account(conn: &rusqlite::Connection) -> rusqlite::Result<Option<String>> {
    Ok(read_field(conn, super::enrollment::REMOVED_FROM_ACCOUNT)?
        .and_then(|record| account_id(&record["account_id"]).map(str::to_owned)))
}

pub(super) fn confirmed_account(conn: &rusqlite::Connection) -> rusqlite::Result<Option<String>> {
    read_field(conn, CONFIRMED_ACCOUNT)?
        .map(|value| {
            account_id(&value["account"])
                .map(str::to_owned)
                .ok_or_else(invalid_account_state)
        })
        .transpose()
}

fn confirm_account(conn: &rusqlite::Connection, account: &str) -> rusqlite::Result<()> {
    write_fields(
        conn,
        &[(CONFIRMED_ACCOUNT, serde_json::json!({"account": account}))],
    )
}

fn allowed_account(conn: &rusqlite::Connection) -> rusqlite::Result<Option<AllowedAccount>> {
    read_field(conn, ALLOWED_ACCOUNT)?
        .map(|value| serde_json::from_value(value).map_err(|_| invalid_account_state()))
        .transpose()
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

pub(super) fn own_key(conn: &rusqlite::Connection) -> rusqlite::Result<Option<PublicKey>> {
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
         WHERE enrollment_id IS NOT NULL",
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
             WHERE peer_pubkey_hex = ?1 AND enrollment_id = ?2)",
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
    if let Some(outside) = outside(tx)? {
        if confirmed_account(tx)?.is_none() {
            confirm_account(tx, &outside.account_id)?;
        }
        return Ok(false);
    }
    let confirmed = confirmed_account(tx)?.unwrap_or_else(|| account_id.to_owned());
    confirm_account(tx, &confirmed)?;
    // A computer that hadn't caught up yet still needs a witness from before its first removal.
    let (still_behind, known_computers) = match catching_up(tx)? {
        Some(state) => (Some(state.account_id), state.known_computers),
        None => (None, known_computers(tx)?),
    };
    let outside = Outside {
        account_id: confirmed,
        group: vault_group.at_removal(),
        still_behind,
        known_computers,
    };
    write(tx, &outside)?;
    write_membership(tx, &new_membership())?;
    delete(tx, CATCHING_UP_AFTER_RETURN)?;
    Ok(true)
}

/// Apply the sign-in to the shared permissions in the same commit as the account fields.
pub(super) fn end_by_sign_in(
    tx: &rusqlite::Transaction<'_>,
    account: Option<&serde_json::Value>,
    vault_group: &VaultGroup,
    now: u64,
) -> rusqlite::Result<SignInChange> {
    // The device list that is stored now came before this sign-in.
    delete(tx, DEVICE_LIST_IS_WHOLE)?;
    if let Some(mut state) = catching_up(tx)?.filter(|state| state.list_is_known || state.list_came)
    {
        state.list_is_known = false;
        state.list_came = false;
        write_catching_up(tx, &state)?;
    }
    let Some(account) = account.and_then(account_id) else {
        return Ok(SignInChange::default());
    };
    let outside = outside(tx)?;
    if let Some(row) = &outside {
        if row.account_id == account {
            confirm_account(tx, account)?;
            delete(tx, OUTSIDE_SHARED_PERMISSIONS)?;
            start_catching_up(
                tx,
                row.still_behind.as_deref().unwrap_or(account),
                row.known_computers.clone(),
                now,
            )?;
            return Ok(SignInChange {
                standing: true,
                ..SignInChange::default()
            });
        }
    }
    let confirmed = confirmed_account(tx)?.or_else(|| outside.map(|row| row.account_id));
    let (confirmed, learned) = match confirmed {
        Some(confirmed) => (confirmed, false),
        None => match vault_group.account() {
            Some(hint) => {
                let confirmed = hint.unwrap_or_else(|| account.to_owned());
                confirm_account(tx, &confirmed)?;
                (confirmed, true)
            }
            // Until the vault answers, even a new sign-in cannot establish which account's
            // work is on a computer whose enrollment database was lost.
            None => return Ok(SignInChange::default()),
        },
    };
    if confirmed == account {
        return Ok(SignInChange {
            standing: learned,
            ..SignInChange::default()
        });
    }
    if allowed_account(tx)?.is_some_and(|yes| yes.account == account && now < yes.until_ms) {
        let former = complete_move(tx, account, vault_group, now)?;
        let title = "Everything on this computer goes on in the new account.";
        let mut notice = move_notice(title);
        if !former.names.is_empty() {
            let body = format!("Pair these devices again: {}.", former.names.join(", "));
            notice["body"] = body.chars().take(2000).collect::<String>().into();
        }
        super::waiting_notices::keep_notice_tx(tx, &notice)?;
        return Ok(SignInChange {
            standing: true,
            notice: true,
            former: Some(former),
        });
    }
    let began = begin(tx, &confirmed, vault_group)?;
    let noticed = queue_unconfirmed_notice(tx, account)?;
    Ok(SignInChange {
        standing: began,
        notice: noticed,
        former: None,
    })
}

fn move_notice(title: &str) -> serde_json::Value {
    let id = uuid::Uuid::new_v4().to_string();
    serde_json::json!({"title":title,"severity":"attention","key":id,"client_id":id})
}

fn queue_unconfirmed_notice(tx: &rusqlite::Connection, account: &str) -> rusqlite::Result<bool> {
    let mut notified: BTreeSet<String> = read_field(tx, NOTIFIED_ACCOUNTS)?
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| invalid_account_state())?
        .unwrap_or_default();
    if !notified.insert(account.to_owned()) {
        return Ok(false);
    }
    let mut notice = move_notice(fed_core::causes::WORK_NOT_CONFIRMED_TEXT);
    notice["body"] = fed_core::causes::WORK_NOT_CONFIRMED_COMMAND.into();
    super::waiting_notices::keep_notice_tx(tx, &notice)?;
    write_fields(tx, &[(NOTIFIED_ACCOUNTS, serde_json::json!(notified))])?;
    Ok(true)
}

fn start_catching_up(
    tx: &rusqlite::Connection,
    account: &str,
    known_computers: KnownComputers,
    now: u64,
) -> rusqlite::Result<()> {
    let list_is_known =
        read_field(tx, DEVICE_LIST_IS_WHOLE)?.is_some() && super::pairing::bound(tx)?;
    write_catching_up(
        tx,
        &CatchingUp {
            account_id: account.to_owned(),
            nonce: hex::encode(rand::random::<[u8; 16]>()),
            since_ms: now,
            use_anyway: false,
            asked: None,
            list_is_known,
            list_came: list_is_known,
            known_computers,
        },
    )
}

fn complete_move(
    tx: &rusqlite::Transaction<'_>,
    account: &str,
    vault_group: &VaultGroup,
    now: u64,
) -> rusqlite::Result<FormerDevices> {
    let binding = super::enrollment::account_binding(tx)?;
    let former = super::gone_device::remove_former_devices_tx(tx, binding.as_deref())?;
    super::hub_move::note_account_hub_move(tx, &former.standing)?;
    confirm_account(tx, account)?;
    delete(tx, OUTSIDE_SHARED_PERMISSIONS)?;
    delete(tx, ALLOWED_ACCOUNT)?;
    write_membership(tx, &new_membership())?;
    start_catching_up(tx, account, KnownComputers::new(), now)?;
    // If the computer joined the others of this account before the person's yes, the vault is
    // already in their group.
    if let GroupAtRemoval::Named(group) = vault_group.at_removal() {
        enter_group(tx, &group)?;
    }
    Ok(former)
}

fn account_move(
    conn: &rusqlite::Connection,
    requested: Option<&str>,
    vault_group: &VaultGroup,
) -> rusqlite::Result<Option<AccountMove>> {
    let current = current_account(conn)?;
    let outside = outside(conn)?;
    let signed_in = current.is_some();
    let target = match (current, requested) {
        (Some(current), requested)
            if outside.is_some() && requested.is_none_or(|id| id == current) =>
        {
            current
        }
        (None, Some(requested)) => requested.to_owned(),
        _ => return Ok(None),
    };
    let confirmed = confirmed_account(conn)?
        .or_else(|| outside.as_ref().map(|row| row.account_id.clone()))
        .or_else(|| vault_group.account().flatten());
    let sign_in_stamp = read_field(conn, super::enrollment::SIGN_IN_STAMP)?;
    Ok(confirmed
        .filter(|confirmed| *confirmed != target)
        .map(|confirmed| AccountMove {
            target,
            signed_in,
            confirmed,
            outside,
            sign_in_stamp,
        }))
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

    /// `None` unless this computer is back in its account and waits for the others.
    pub fn return_wait(&self) -> Result<Option<ReturnWait>, StoreError> {
        self.store.with_read(|conn| {
            let Some(state) = catching_up(conn)?.filter(|state| !state.use_anyway) else {
                return Ok(None);
            };
            let others = other_computers(conn, &state)?;
            if is_outside(conn)? || others.as_ref().is_some_and(Vec::is_empty) {
                return Ok(None);
            }
            let witnesses = witnesses(conn, &state)?;
            let one_is_enough = !witnesses.is_empty();
            let keys = if one_is_enough {
                witnesses.into_iter().collect()
            } else {
                others.unwrap_or_default()
            };
            let mut name = conn
                .prepare_cached("SELECT name FROM qr_account_devices WHERE peer_pubkey_hex = ?1")?;
            let computers = keys
                .into_iter()
                .map(|key| {
                    let name: Option<Option<String>> = name
                        .query_row([key.to_hex()], |row| row.get(0))
                        .optional()?;
                    Ok((key, name.flatten()))
                })
                .collect::<rusqlite::Result<_>>()?;
            Ok(Some(ReturnWait {
                since_ms: state.since_ms,
                one_is_enough,
                computers,
            }))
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

    /// Keep the vault's answer for sign-in if that has not happened yet. A different group
    /// cannot authorize work in another account; only a person can do that.
    pub fn vault_answered_group(
        &self,
        group: Option<&str>,
        account: Option<&str>,
    ) -> Result<(), StoreError> {
        *crate::lock_poison::lock(&self.vault_group.0) = Some(VaultAnswer {
            group: group.map(str::to_owned),
            confirmed_account: group.and(account).map(str::to_owned),
        });
        let (changed, noticed) = with_maybe_write_transaction(self, |tx| {
            let (learned, mut written) = learn_account(tx, group, account, &self.vault_group)?;
            let mut changed = learned;
            if let Some(group) = group {
                if !is_outside(tx)? {
                    let (noted, ended) = enter_group(tx, group)?;
                    written |= noted;
                    changed |= ended;
                }
            }
            Ok(((changed, learned), written))
        })?;
        if changed {
            self.management_signals.shared_permissions_changed();
        }
        if noticed {
            self.management_signals.notice_waits();
        }
        Ok(())
    }

    pub fn account_move(&self, requested: Option<&str>) -> Result<Option<AccountMove>, StoreError> {
        self.store
            .with_read(|conn| account_move(conn, requested, &self.vault_group))
    }

    pub fn work_not_confirmed(&self) -> Result<bool, StoreError> {
        self.account_move(None).map(|asked| asked.is_some())
    }

    pub fn accept_account_move(
        &self,
        asked: &AccountMove,
    ) -> Result<AccountMoveResult, StoreError> {
        let (result, changed) = with_maybe_write_transaction(self, |tx| {
            let requested = (!asked.signed_in).then_some(asked.target.as_str());
            if account_move(tx, requested, &self.vault_group)?.as_ref() != Some(asked) {
                return Ok(((AccountMoveResult::Stale, false), false));
            }
            let now = now_unix_ms();
            if asked.signed_in {
                let former = complete_move(tx, &asked.target, &self.vault_group, now)?;
                return Ok(((AccountMoveResult::Moved(former), true), true));
            }
            // If only the vault knows the former account, keep that fact with the yes so that
            // sign-in can use it even if this computer restarts before it joins.
            let learned = confirmed_account(tx)?.is_none();
            if learned {
                confirm_account(tx, &asked.confirmed)?;
            }
            let yes = AllowedAccount {
                account: asked.target.clone(),
                until_ms: now.saturating_add(ALLOW_MS),
            };
            write_fields(tx, &[(ALLOWED_ACCOUNT, serde_json::json!(yes))])?;
            Ok(((AccountMoveResult::AllowedBeforeJoin, learned), true))
        })?;
        if changed {
            self.management_signals.shared_permissions_changed();
        }
        if matches!(result, AccountMoveResult::Moved(_)) {
            self.hub_move_wake.notify_one();
        }
        Ok(result)
    }
}

#[cfg(test)]
#[path = "shared_permissions_tests.rs"]
mod tests;
