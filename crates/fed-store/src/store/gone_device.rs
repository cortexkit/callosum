//! Paired devices that the account doesn't list any more.
//!
//! The account's service sends a removal only to the devices that are in the account at that
//! time, and keeps an undelivered one for 90 days. A computer that was away for longer, that had
//! been removed itself, or that was in another account meanwhile never gets it. Its next device
//! list shows the removal all the same, because the device is missing there.
//!
//! So a device isn't trusted while the account that named it last has a list without it. The
//! answer is stored on the device's roster row, in the transaction that stores the list. It holds
//! after a restart and after a change of the account, when the list itself is gone. The pairing
//! stays: if the account lists the device again under the same enrollment, the device is trusted
//! again. If the list says that it joined anew, it has to be paired again, as after any removal.
//!
//! Ordinary list updates only judge devices that the list's account named last. Confirming a
//! move to another account also takes access away from devices last named by other accounts.
use super::*;

/// Judge every paired device that this list's account named last. Call it in the transaction that
/// stores the list, after its rows have been written. `named` holds every device of the list,
/// also those whose rows this version couldn't read.
///
/// Returns the rows that changed, so that the caller can publish them after the commit.
pub(super) fn judge_list_tx(
    tx: &rusqlite::Transaction<'_>,
    binding: Option<&str>,
    named: &std::collections::HashSet<PublicKey>,
) -> rusqlite::Result<Vec<(PublicKey, RosterEntry)>> {
    if !pairing::binding_matches(tx, binding)? {
        return Ok(Vec::new());
    }
    let judged = tx
        .prepare(
            "SELECT r.peer_pubkey_hex FROM roster r
             JOIN rdv_peer_accounts a USING (peer_pubkey_hex)
             WHERE a.binding = ?1 ORDER BY r.peer_pubkey_hex",
        )?
        .query_map([binding], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut changed = Vec::new();
    for peer_hex in judged {
        let peer = PublicKey::from_hex(&peer_hex)
            .map_err(|error| domain_error(StoreDomain::Roster, &error.to_string()))?;
        if let Some(entry) = set_from_snapshot_tx(tx, peer, &peer_hex, !named.contains(&peer))? {
            changed.push((peer, entry));
        }
    }
    Ok(changed)
}

/// Treat a former account's devices as absent from the list. An unowned pairing is not evidence
/// that another account named the device.
pub(super) fn remove_former_devices_tx(
    tx: &rusqlite::Transaction<'_>,
    binding: Option<&str>,
) -> rusqlite::Result<super::shared_permissions::FormerDevices> {
    let rows = tx
        .prepare(
            "SELECT r.peer_pubkey_hex, d.name FROM roster r
             JOIN rdv_peer_accounts a USING (peer_pubkey_hex)
             LEFT JOIN paired_devices d ON d.public_key_hex = r.peer_pubkey_hex
             WHERE a.binding IS NOT ?1 AND r.gone_from_account = 0",
        )?
        .query_map([binding], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut former = super::shared_permissions::FormerDevices::default();
    for (peer_hex, name) in rows {
        let peer = PublicKey::from_hex(&peer_hex)
            .map_err(|error| domain_error(StoreDomain::Roster, &error.to_string()))?;
        if let Some(entry) = set_from_snapshot_tx(tx, peer, &peer_hex, true)? {
            former.standing.push((peer, entry));
            let name = name.map(|name| fed_core::pairing::display_safe(&name));
            former.names.push(
                name.filter(|name| !name.trim().is_empty())
                    .unwrap_or_else(|| "Unnamed device".into()),
            );
        }
    }
    former.names.sort();
    Ok(former)
}

fn set_from_snapshot_tx(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    peer_hex: &str,
    gone: bool,
) -> rusqlite::Result<Option<RosterEntry>> {
    let changed = set_gone_tx(tx, peer_hex, gone)?;
    if gone && changed.is_some() {
        queue_removal_event_tx(tx, peer, peer_hex)?;
    }
    Ok(changed)
}

/// Tell this computer's modules about a removed computer whose removal never came. If the removal
/// is stored here, its own event has told them. If it comes later, they hear of it twice, with two
/// ids. A single change of the list needs none of this, because its removal follows at once.
fn queue_removal_event_tx(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    peer_hex: &str,
) -> rusqlite::Result<()> {
    if rdv_is_tombstoned_conn(tx, peer_hex)? {
        return Ok(());
    }
    tx.execute(
        "INSERT OR IGNORE INTO device_removed_outbox (fingerprint, removal_id, box_id, enqueued_at_ms)
         SELECT ?2, 'absent:' || COALESCE(
                    (SELECT s.reenrollment_enrollment_id FROM rdv_supersession s
                     WHERE s.peer_pubkey_hex = r.peer_pubkey_hex),
                    r.roster_version),
                r.peer_machine_id, ?3
         FROM roster r WHERE r.peer_pubkey_hex = ?1 AND r.device_class = 'computer'",
        rusqlite::params![peer_hex, peer.fingerprint(), sql_integer(now_unix_ms())?],
    )?;
    Ok(())
}

/// Judge one device after a single change of the list. `listed` says whether the change added or
/// updated it, or took it out. Without a stored list of this account nothing is judged.
pub(super) fn judge_change_tx(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    binding: Option<&str>,
    listed: bool,
) -> rusqlite::Result<Option<RosterEntry>> {
    if !pairing::bound(tx)?
        || !pairing::binding_matches(tx, binding)?
        || peer_account::owner(tx, peer_hex)?.as_deref() != binding
    {
        return Ok(None);
    }
    set_gone_tx(tx, peer_hex, !listed)
}

/// Whether the device is paired here, but not listed any more.
pub(super) fn is_gone(conn: &rusqlite::Connection, peer_hex: &str) -> rusqlite::Result<bool> {
    Ok(conn
        .prepare_cached("SELECT gone_from_account FROM roster WHERE peer_pubkey_hex = ?1")?
        .query_row([peer_hex], |row| row.get(0))
        .optional()?
        .unwrap_or(false))
}

/// Store the answer if it is new, together with everything that follows from it.
fn set_gone_tx(
    tx: &rusqlite::Transaction<'_>,
    peer_hex: &str,
    gone: bool,
) -> rusqlite::Result<Option<RosterEntry>> {
    if is_gone(tx, peer_hex)? == gone {
        return Ok(None);
    }
    let Some(mut entry) = super::roster::roster_entry_conn(tx, peer_hex)? else {
        return Ok(None);
    };
    let keys = super::consent_key::StandingChange::begin(tx, peer_hex)?;
    let previous = sql_integer(entry.roster_version)?;
    entry.roster_version = entry
        .roster_version
        .checked_add(1)
        .ok_or_else(|| domain_error(StoreDomain::Roster, "roster_version overflow"))?;
    entry.gone_from_account = gone;
    let version = sql_integer(entry.roster_version)?;
    tx.execute(
        "UPDATE roster SET gone_from_account = ?2, roster_version = ?3 WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer_hex, gone, version],
    )?;
    // What the other computer confirmed belongs to the pairing, which stays.
    tx.execute(
        "UPDATE cpair_peer_evidence SET roster_version = ?3
         WHERE peer_pubkey_hex = ?1 AND roster_version = ?2",
        rusqlite::params![peer_hex, previous, version],
    )?;
    keys.finish(tx, peer_hex, gone)?;
    Ok(Some(entry))
}

/// The devices for `ck callosum devices` that the account doesn't list any more, with the names
/// they were paired under.
pub fn roster_cli_gone_devices(
    path: &Path,
) -> Result<Vec<(PublicKey, Option<String>)>, StoreError> {
    let conn = open_daemon_migrated_store_read_only(path)?;
    if !table_has_column(&conn, "roster", "gone_from_account")? {
        return Ok(Vec::new());
    }
    let read = || -> rusqlite::Result<Vec<_>> {
        conn.prepare(
            "SELECT r.peer_pubkey_hex, d.name FROM roster r
             LEFT JOIN paired_devices d ON d.public_key_hex = r.peer_pubkey_hex
             WHERE r.gone_from_account = 1 ORDER BY r.peer_pubkey_hex",
        )?
        .query_map([], |row| {
            let peer = PublicKey::from_hex(&row.get::<_, String>(0)?)
                .map_err(|error| domain_error(StoreDomain::Roster, &error.to_string()))?;
            Ok((peer, row.get(1)?))
        })?
        .collect()
    };
    read().map_err(|error| StoreError::Backend(format!("read removed devices: {error}")))
}
