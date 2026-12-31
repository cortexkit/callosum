//! Which account the stored facts about another device belong to.
//!
//! An account service counts every device's changes and removals itself, from 1 in every
//! account. A device keeps its key when the person changes the account, so numbers of two
//! accounts can meet under one key. Compared with each other they would be wrong: a removal in
//! the account that both computers left would ban a member of the new one, old addresses would
//! outrank new ones, and the first removal in the new account would look like a contradiction of
//! the first one in the old account.
//!
//! So each device has an owner here: the binding (account and signing key) of the account whose
//! service counted what is stored about it. The first verified message of the account this
//! computer is signed in to now that names a device of another owner moves the device: what the
//! former account counted is dropped, in the transaction that stores the message and before
//! anything is compared. A device that no message names keeps everything.
//!
//! The way back works the same. If the person returns to the first account, its removal of a
//! device that was moved meanwhile is no longer stored here. That is enough: the account's list
//! doesn't name the device, a ban that ended by a move left it without its pairing, and a pairing
//! made since then is one that the person confirmed after the removal. If the device joins that
//! account again, its row says that it was removed before, and it has to be paired again.
use super::*;

/// The owner of facts from an account whose signing key is no longer known. A binding is a
/// digest, so this never equals one: such an account was deleted, or was reset and counts anew.
fn without_key(account: &str) -> String {
    format!("account:{account}")
}

/// The account this computer is signed in to or, after a sign-out, was signed in to last.
fn last_account(conn: &rusqlite::Connection) -> rusqlite::Result<Option<String>> {
    if let Some(binding) = super::enrollment::account_binding(conn)? {
        return Ok(Some(binding));
    }
    for name in [REMOVED_FROM_ACCOUNT, DELETED_ACCOUNT] {
        let Some(record) = super::enrollment::read_field(conn, name)? else {
            continue;
        };
        let Some(account) = record["account_id"].as_str() else {
            continue;
        };
        let pin = serde_json::from_value::<fed_core::rdv::AccountSigningKeyPin>(
            record["account_signing_key"].clone(),
        );
        return Ok(Some(match pin {
            Ok(pin) => cortexkit_fed_client::control::account_binding_for_pin(account, &pin),
            Err(_) => without_key(account),
        }));
    }
    Ok(None)
}

pub(super) fn owner(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT binding FROM rdv_peer_accounts WHERE peer_pubkey_hex = ?1",
        [peer_hex],
        |row| row.get(0),
    )
    .optional()
}

impl FedStore {
    /// Account ownership outlives sign-out. Do not select unrelated, locally paired devices.
    pub fn account_roster_keys(&self, binding: &str) -> Result<Vec<PublicKey>, StoreError> {
        self.store.with_conn(|conn| {
            let mut query = conn.prepare_cached(
                "SELECT peer_pubkey_hex FROM rdv_peer_accounts WHERE binding = ?1
                 AND (peer_pubkey_hex IN (SELECT peer_pubkey_hex FROM roster)
                      OR peer_pubkey_hex IN (SELECT public_key_hex FROM paired_devices))
                 ORDER BY peer_pubkey_hex",
            )?;
            let rows = query.query_map([binding], |row| {
                PublicKey::from_hex(&row.get::<_, String>(0)?)
                    .map_err(|error| domain_error(StoreDomain::Rendezvous, &error.to_string()))
            })?;
            rows.collect()
        })
    }
}

fn set_owner(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    binding: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO rdv_peer_accounts (peer_pubkey_hex, binding) VALUES (?1, ?2)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET binding = excluded.binding",
        [peer_hex, binding],
    )?;
    Ok(())
}

/// Give what is stored without an owner to the account this computer is signed in to, or was
/// last. A store from before owners were recorded gets them this way, and so does an import of
/// an older trust export. If no account is known, the next one that names the device gets it.
pub(super) fn fill_missing_owners(store: &SqliteStore) -> Result<(), StoreError> {
    store.with_conn(|conn| {
        let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        if let Some(binding) = last_account(&tx)? {
            tx.execute(
                "INSERT OR IGNORE INTO rdv_peer_accounts (peer_pubkey_hex, binding)
                 SELECT peer_pubkey_hex, ?1 FROM rdv_supersession
                 UNION SELECT x25519_pubkey_hex, ?1 FROM rdv_tombstones
                 UNION SELECT peer_pubkey_hex, ?1 FROM rdv_candidates",
                [&binding],
            )?;
        }
        tx.commit()
    })
}

/// Refuse a change of the device list that comes over the connection of an account this
/// computer has left. Nothing is stored, and the connection it came over is out of date.
pub(super) fn refuse_former_list(
    conn: &rusqlite::Connection,
    binding: Option<&str>,
) -> rusqlite::Result<()> {
    let selected = pairing::selected_binding(conn)?;
    if binding.is_some() && selected.is_some() && binding != selected.as_deref() {
        return Err(domain_error(
            StoreDomain::Rendezvous,
            "the device list is of an account that this computer has left",
        ));
    }
    Ok(())
}

/// Whether a message says something about a device that already belongs to another account, and
/// comes from an account this computer isn't signed in to.
pub(super) fn is_former(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    binding: Option<&str>,
) -> rusqlite::Result<bool> {
    let Some(binding) = binding else {
        return Ok(false);
    };
    Ok(!pairing::binding_matches(conn, Some(binding))?
        && owner(conn, peer_hex)?.is_some_and(|owner| owner != binding))
}

/// Whether a verified message with this binding moves the device to its account.
pub(super) fn moves(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    binding: Option<&str>,
) -> rusqlite::Result<bool> {
    let Some(binding) = binding else {
        return Ok(false);
    };
    Ok(owner(conn, peer_hex)?.is_some_and(|owner| owner != binding)
        && pairing::binding_matches(conn, Some(binding))?)
}

/// Whether a removal holds in every account, or its history can't be read. A move never lifts
/// such a ban.
fn stays_banned(conn: &rusqlite::Connection, peer_hex: &str) -> rusqlite::Result<bool> {
    Ok(matches!(
        tombstone_summary_conn(conn, peer_hex, false)?,
        ValidatedTombstoneHistory::Legacy { .. } | ValidatedTombstoneHistory::ValidationFailed(_)
    ))
}

/// A device is banned if its removal can't be compared, too.
fn is_banned(conn: &rusqlite::Connection, peer_hex: &str) -> bool {
    rdv_is_tombstoned_conn(conn, peer_hex).unwrap_or(true)
}

/// Whether moving the device ends its ban.
pub(super) fn ends_ban(conn: &rusqlite::Connection, peer_hex: &str) -> rusqlite::Result<bool> {
    Ok(is_banned(conn, peer_hex) && !stays_banned(conn, peer_hex)?)
}

/// What the row of a device that is being moved says about its enrollment.
pub(super) struct Lineage<'a> {
    pub(super) enrollment_id: &'a str,
    /// The account that names the device now removed it before, too.
    pub(super) rejoined: bool,
}

/// Move the device if this message does that, or note its first owner. Call it before anything
/// of the message is compared with what is stored.
///
/// A device whose ban ends by the move, or that the former account had stopped listing, isn't
/// trusted again by it: in the same transaction its
/// roster entry goes back to waiting for a pairing, exactly as after a rejoin of the same
/// account. That entry is returned, so the caller can publish it after the commit. `lineage` is
/// `None` for a removal, which leaves the device banned.
pub(super) fn claim_tx(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    binding: Option<&str>,
    lineage: Option<Lineage<'_>>,
) -> rusqlite::Result<Option<RosterEntry>> {
    if !moves(tx, peer_hex, binding)? {
        if owner(tx, peer_hex)?.is_none() {
            // Without a binding the message is this store's own, for example a removal that is
            // imported from an old credential file.
            let first = match binding {
                Some(binding) => Some(binding.to_owned()),
                None => last_account(tx)?,
            };
            if let Some(first) = first {
                set_owner(tx, peer_hex, &first)?;
            }
        }
        return Ok(None);
    }
    // The pairing goes while the removal still counts, so nothing in this transaction ever sees
    // a trusted device without its ban.
    let reset = match lineage {
        Some(lineage)
            if lineage.rejoined
                || ends_ban(tx, peer_hex)?
                || super::gone_device::is_gone(tx, peer_hex)? =>
        {
            Some(super::roster::reset_for_enrollment_tx(
                tx,
                peer_hex,
                lineage.enrollment_id,
            )?)
        }
        _ => None,
    };
    forget_tx(tx, peer_hex)?;
    set_owner(tx, peer_hex, binding.unwrap_or_default())?;
    Ok(reset)
}

/// This computer's own row is counted like every other one, but it has no pairing with itself,
/// and nothing here lifts a removal of its own key.
pub(super) fn claim_own_tx(
    tx: &rusqlite::Transaction<'_>,
    own_hex: &str,
    binding: Option<&str>,
) -> rusqlite::Result<()> {
    if moves(tx, own_hex, binding)? {
        tx.execute(
            "DELETE FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
            [own_hex],
        )?;
        set_owner(tx, own_hex, binding.unwrap_or_default())?;
        return Ok(());
    }
    claim_tx(tx, own_hex, binding, None).map(drop)
}

/// Drop what the former account's service counted about the device, and what its list said.
fn forget_tx(tx: &rusqlite::Transaction<'_>, peer_hex: &str) -> rusqlite::Result<()> {
    let before = super::consent_key::voucher_before(tx, peer_hex)?;
    for table in [
        "rdv_candidates",
        "rdv_supersession",
        "rdv_registry_platform",
        "rdv_registry_approval_keys",
    ] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE peer_pubkey_hex = ?1"),
            [peer_hex],
        )?;
    }
    let peer = PublicKey::from_hex(peer_hex)
        .map_err(|error| domain_error(StoreDomain::Rendezvous, &error.to_string()))?;
    super::ledger::forget_enrollment_numbers_conn(tx, &peer.fingerprint())?;
    forget_removals_tx(tx, peer_hex)?;
    super::consent_key::voucher_after(tx, peer_hex, before)
}

/// Kept in the enrollment state table: for each device whose numbered removals were dropped with
/// their account, the newest of them.
///
/// The vault keeps a removal by its group and doesn't know that this computer changed its
/// account. Only being told that the removal is over ends it there, so the removal has to be
/// nameable after its numbers have lost their meaning here. It bans nobody.
pub(super) const ENDED_REMOVALS: &str = "ended_removals";

/// Remember the removal that stands for all of the device's numbered ones, before they are
/// deleted. If it is a permanent one, the device never comes back, so there is nothing to end.
fn keep_ended_removal_tx(tx: &rusqlite::Transaction<'_>, peer_hex: &str) -> rusqlite::Result<()> {
    let Some(removal) = super::rendezvous::controlling_tombstone_conn(tx, peer_hex)?
        .filter(|removal| removal.supersession_generation.is_some())
    else {
        return Ok(());
    };
    let Some(newest) = newer_removal(Some(removal), ended_removal(tx, peer_hex)?)? else {
        return Ok(());
    };
    let mut kept = super::enrollment::read_field(tx, ENDED_REMOVALS)?
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));
    kept[peer_hex] = serde_json::json!(newest);
    super::enrollment::write_fields(tx, &[(ENDED_REMOVALS, kept)])
}

/// The newest removal of the device that a change of the account ended, if there was one.
pub(super) fn ended_removal(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<Option<LocalTombstoneRecord>> {
    super::enrollment::read_field(conn, ENDED_REMOVALS)?
        .and_then(|mut kept| kept.get_mut(peer_hex).map(serde_json::Value::take))
        .map(serde_json::from_value)
        .transpose()
        .map_err(|error| {
            domain_error(
                StoreDomain::Tombstone,
                &format!("ended removal deserialization: {error}"),
            )
        })
}

/// The one that was issued last. Every account's service sets the time, so it compares across
/// accounts, unlike the numbers.
pub(super) fn newer_removal(
    a: Option<LocalTombstoneRecord>,
    b: Option<LocalTombstoneRecord>,
) -> rusqlite::Result<Option<LocalTombstoneRecord>> {
    let issued = |removal: &LocalTombstoneRecord| {
        removal.issued_at_ms.parse_u64().map_err(|error| {
            domain_error(
                StoreDomain::Tombstone,
                &format!("tombstone issue time is invalid: {error}"),
            )
        })
    };
    Ok(match (a, b) {
        (Some(a), Some(b)) => Some(if issued(&b)? > issued(&a)? { b } else { a }),
        (a, b) => a.or(b),
    })
}

/// A removal without a supersession generation is for a key that must never come back, in any
/// account. It stays, and so does a history that can't be read, because it could hold one.
fn forget_removals_tx(tx: &rusqlite::Transaction<'_>, peer_hex: &str) -> rusqlite::Result<()> {
    if matches!(
        tombstone_summary_conn(tx, peer_hex, false)?,
        ValidatedTombstoneHistory::Empty | ValidatedTombstoneHistory::ValidationFailed(_)
    ) {
        return Ok(());
    }
    keep_ended_removal_tx(tx, peer_hex)?;
    tx.execute(
        "DELETE FROM rdv_tombstones
          WHERE x25519_pubkey_hex = ?1 AND supersession_generation IS NOT NULL",
        [peer_hex],
    )?;
    let left = validate_tombstone_history_conn(tx, peer_hex)?;
    if matches!(left, ValidatedTombstoneHistory::Empty) {
        // No history, no summary and no revision together mean that the key was never removed.
        for table in ["rdv_tombstone_summary", "rdv_tombstone_revision"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE peer_pubkey_hex = ?1"),
                [peer_hex],
            )?;
        }
        return Ok(());
    }
    let revision = tx.query_row(
        "SELECT history_revision FROM rdv_tombstone_revision WHERE peer_pubkey_hex = ?1",
        [peer_hex],
        |row| row.get(0),
    )?;
    write_tombstone_summary_conn(tx, peer_hex, revision, &left)
}

impl FedStore {
    /// Whether a removal comes from an account this computer has left and is about a device that
    /// belongs to another one since. It changes nothing then.
    pub fn rdv_removal_is_former(
        &self,
        peer: PublicKey,
        binding: Option<&str>,
    ) -> Result<bool, StoreError> {
        self.store
            .with_conn(|conn| is_former(conn, &peer.to_hex(), binding))
    }
}
