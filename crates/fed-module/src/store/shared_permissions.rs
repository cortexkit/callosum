//! Whether this computer stands outside the permissions that count on all of a person's
//! computers.
//!
//! It does from the moment its account's service says that it was removed. The record of that
//! removal ends with any sign-in, because it says why the computer is signed out. This one is a
//! record of its own, because a sign-in to a different account must not bring the permissions
//! back: somebody else may have taken over the computer, and they belong to its former owner. So
//! it ends in two ways only: with a sign-in to the account that removed the computer, or when the
//! vault names another group than the one that the computer was in at the removal.
use super::enrollment::{read_field, write_fields};
use super::*;

/// Kept in the enrollment state table while this computer stands outside.
pub(crate) const OUTSIDE_SHARED_PERMISSIONS: &str = "outside_shared_permissions";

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

fn delete(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM fed_enrollment_state WHERE name = ?1",
        [OUTSIDE_SHARED_PERMISSIONS],
    )?;
    Ok(())
}

pub(super) fn is_outside(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    Ok(read_field(conn, OUTSIDE_SHARED_PERMISSIONS)?.is_some())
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
    let outside = Outside {
        account_id: account_id.to_owned(),
        group: vault_group.at_removal(),
    };
    write(tx, &outside)?;
    Ok(true)
}

/// Returns whether the sign-in to `account_id` ended it.
pub(super) fn end_by_sign_in(
    tx: &rusqlite::Connection,
    account_id: Option<&serde_json::Value>,
) -> rusqlite::Result<bool> {
    let Some(outside) = read_field(tx, OUTSIDE_SHARED_PERMISSIONS)? else {
        return Ok(false);
    };
    let same_account = account_id.is_some_and(|id| id.is_string() && *id == outside["account_id"]);
    if same_account {
        delete(tx)?;
    }
    Ok(same_account)
}

impl FedStore {
    pub(crate) fn outside_shared_permissions(&self) -> Result<bool, StoreError> {
        self.store.with_conn(is_outside)
    }

    /// Take in the vault's answer about the group that this computer is in. "In no group" names
    /// none, so it neither ends the state nor settles an unknown group.
    pub(crate) fn vault_answered_group(&self, group: Option<&str>) -> Result<(), StoreError> {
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
                    delete(tx)?;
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
