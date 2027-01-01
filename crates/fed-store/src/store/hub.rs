use super::*;
use crate::hub::{AfterPairingChoice, UnconfirmedSelfChoice, AFTER_PAIRING_LIFETIME};
use fed_core::frame::{HubAnnouncement, HubChoice, HubPin};

pub struct HubInventory {
    pub role: EffectiveHubRole,
    pub conflicts: BTreeMap<String, String>,
}

pub(super) fn read(conn: &rusqlite::Connection) -> rusqlite::Result<Option<HubAnnouncement>> {
    conn.query_row(
        "SELECT kind, fingerprint, generation, set_by, spki_sha256, leaf_port FROM hub WHERE singleton = 1",
        [],
        |row| {
            let spki: Option<String> = row.get(4)?;
            Ok(HubAnnouncement {
                choice: HubChoice {
                    kind: row.get(0)?, fingerprint: row.get(1)?,
                    generation: sql_unsigned(row, 2)?, set_by: row.get(3)?,
                },
                pin: match spki {
                    Some(spki_sha256) => Some(HubPin { spki_sha256, leaf_port: row.get(5)? }),
                    None => None,
                },
            })
        },
    ).optional()
}

/// Read the effective choice without needing either a live hub or a running service.
pub fn hub_cli_chosen_fingerprint(path: &Path) -> Result<Option<String>, StoreError> {
    let conn = pairing_cli::open_daemon_migrated_store_read_only(path)?;
    let snapshot = conn.unchecked_transaction().map_err(hub_cli_read_error)?;
    chosen_fingerprint(&snapshot)
}

/// Whether a store that isn't in use any more made its own computer the hub.
pub fn kept_store_was_own_hub(path: &Path) -> Result<bool, StoreError> {
    Ok(kept_store_own_hub(path)?.is_some())
}

/// The previous identity, if it served as the hub in the kept store.
pub fn kept_store_own_hub(path: &Path) -> Result<Option<PublicKey>, StoreError> {
    let conn = pairing_cli::open_daemon_migrated_store_read_only(path)?;
    let snapshot = conn.unchecked_transaction().map_err(hub_cli_read_error)?;
    let Some(chosen) = chosen_fingerprint(&snapshot)? else {
        return Ok(None);
    };
    let key = snapshot
        .query_row(
            "SELECT public_key_hex FROM fed_identity WHERE id = 0",
            [],
            |row| {
                row.get::<_, Option<String>>(0)?
                    .map(decode_public_key)
                    .transpose()
            },
        )
        .optional()
        .map_err(hub_cli_read_error)?;
    Ok(key.flatten().filter(|key| key.fingerprint() == chosen))
}

fn decode_public_key(hex: String) -> rusqlite::Result<PublicKey> {
    PublicKey::from_hex(&hex).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
    })
}

fn own_fingerprint(conn: &rusqlite::Connection) -> rusqlite::Result<String> {
    conn.query_row(
        "SELECT public_key_hex FROM fed_identity WHERE id = 0",
        [],
        |row| Ok(decode_public_key(row.get(0)?)?.fingerprint()),
    )
}

fn chosen_fingerprint(snapshot: &rusqlite::Connection) -> Result<Option<String>, StoreError> {
    if !table_has_column(snapshot, "hub", "fingerprint")? {
        return Ok(None);
    }
    if !table_exists(snapshot, "hub_local_state").map_err(hub_cli_read_error)? {
        return read(snapshot)
            .map(|hub| hub.and_then(|hub| hub.choice.fingerprint))
            .map_err(hub_cli_read_error);
    }
    hub_local::read_effective(snapshot, || own_fingerprint(snapshot))
        .map(|role| role.fingerprint().map(str::to_owned))
        .map_err(hub_cli_read_error)
}

/// Whether removing this computer can leave another one without its hub. Each computer
/// starts as its own hub, so one that says it uses another hub doesn't count. A computer
/// that hasn't said which one it uses does.
pub fn hub_cli_has_paired_computer(path: &Path) -> Result<bool, StoreError> {
    let conn = pairing_cli::open_daemon_migrated_store_read_only(path)?;
    let snapshot = conn.unchecked_transaction().map_err(hub_cli_read_error)?;
    let own = own_fingerprint(&snapshot).map_err(hub_cli_read_error)?;
    snapshot
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM roster r WHERE r.device_class = 'computer'
                 AND NOT EXISTS (SELECT 1 FROM hub_peer_choices c
                                 WHERE c.peer_key_hex = r.peer_pubkey_hex
                                   AND c.fingerprint IS NOT ?1))",
            [own],
            |row| row.get(0),
        )
        .map_err(hub_cli_read_error)
}

fn hub_cli_read_error(error: rusqlite::Error) -> StoreError {
    StoreError::Backend(format!("read chosen hub: {error}"))
}

/// Another choice than the stored one starts as not made with `after_pairing`.
/// A new pin for the same choice doesn't change how it was made.
fn write(conn: &rusqlite::Connection, hub: &HubAnnouncement) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO hub (singleton, kind, fingerprint, generation, set_by, spki_sha256, leaf_port)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(singleton) DO UPDATE SET
         kind = excluded.kind, fingerprint = excluded.fingerprint, generation = excluded.generation,
         set_by = excluded.set_by, spki_sha256 = excluded.spki_sha256, leaf_port = excluded.leaf_port,
         after_pairing = after_pairing AND fingerprint IS excluded.fingerprint
             AND generation = excluded.generation AND set_by = excluded.set_by",
        rusqlite::params![hub.choice.kind, hub.choice.fingerprint, sql_integer(hub.choice.generation)?,
            hub.choice.set_by, hub.pin.as_ref().map(|pin| &pin.spki_sha256),
            hub.pin.as_ref().map(|pin| pin.leaf_port)],
    )?;
    Ok(())
}

fn unconfirmed_self_choice(
    conn: &rusqlite::Connection,
    own: &str,
) -> rusqlite::Result<UnconfirmedSelfChoice> {
    // Count all computer rows, not just peers that can currently receive a hub update.
    let (already_self, first_choice): (bool, bool) = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM hub_detachment)
                    OR EXISTS(SELECT 1 FROM hub WHERE kind = 'computer' AND fingerprint = ?1),
                NOT EXISTS(SELECT 1 FROM hub)
                AND NOT EXISTS(SELECT 1 FROM roster WHERE device_class = ?2)
                AND NOT EXISTS(SELECT 1 FROM hub_leave_intent)
                AND NOT EXISTS(SELECT 1 FROM hub_move_pending)
                AND NOT EXISTS(SELECT 1 FROM hub_move_binding)",
        [own, DeviceClass::Computer.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(if already_self {
        UnconfirmedSelfChoice::AlreadySelected
    } else if first_choice {
        UnconfirmedSelfChoice::FirstChoice
    } else {
        UnconfirmedSelfChoice::ConfirmationRequired
    })
}

/// Whether `peer` is a paired computer that this one may name as the hub.
pub(super) fn may_be_hub(
    conn: &rusqlite::Connection,
    peer: PublicKey,
) -> Result<bool, rusqlite::Error> {
    let hex = peer.to_hex();
    Ok(
        super::roster::roster_entry_conn(conn, &hex)?.is_some_and(|entry| {
            entry.effective_verified() && entry.device_class == Some(DeviceClass::Computer)
        }) && !super::rendezvous::rdv_is_tombstoned_conn(conn, &hex)?,
    )
}

/// Write the next choice made on this computer, counting from the higher of
/// `old` and the private generation floor. If the count is used up, restart it.
pub(super) fn choose(
    conn: &rusqlite::Connection,
    old: Option<HubAnnouncement>,
    fingerprint: Option<&str>,
    set_by: &str,
) -> rusqlite::Result<()> {
    choose_if(conn, old, fingerprint, set_by, || Ok(true)).map(drop)
}

/// Allow a timed hold to be checked after the choice's last read, without any
/// intervening SQL before the first write.
pub(super) fn choose_if(
    conn: &rusqlite::Connection,
    old: Option<HubAnnouncement>,
    fingerprint: Option<&str>,
    set_by: &str,
    can_write: impl FnOnce() -> rusqlite::Result<bool>,
) -> rusqlite::Result<bool> {
    choose_with_pin_if(conn, old, fingerprint, set_by, None, can_write)
}

pub(super) fn choose_with_pin_if(
    conn: &rusqlite::Connection,
    old: Option<HubAnnouncement>,
    fingerprint: Option<&str>,
    set_by: &str,
    matched_pin: Option<HubPin>,
    can_write: impl FnOnce() -> rusqlite::Result<bool>,
) -> rusqlite::Result<bool> {
    let stored_generation = old.as_ref().map_or(0, |hub| hub.choice.generation);
    let (floor, suppressed): (Option<u64>, bool) = conn.query_row(
        "SELECT generation_floor, outbound_suppressed FROM hub_local_state WHERE singleton = 1",
        [],
        |row| Ok((sql_optional_unsigned(row, 0)?, row.get(1)?)),
    )?;
    let next = stored_generation.max(floor.unwrap_or(0)).checked_add(1);
    let next = next.filter(|v| i64::try_from(*v).is_ok());
    let generation = next.unwrap_or(RESTARTED_GENERATION);
    if !can_write()? {
        return Ok(false);
    }
    if next.is_none() && floor.is_some() {
        conn.execute(
            "UPDATE hub_local_state SET generation_floor = ?1 WHERE singleton = 1",
            [sql_integer(RESTARTED_GENERATION)?],
        )?;
    }
    if suppressed
        && (fingerprint.is_none()
            || old
                .as_ref()
                .and_then(|hub| hub.choice.fingerprint.as_deref())
                != fingerprint)
    {
        conn.execute("DELETE FROM hub_joined", [])?;
    }
    let pin = matched_pin.or_else(|| {
        old.filter(|hub| hub.choice.fingerprint.as_deref() == fingerprint)
            .and_then(|hub| hub.pin)
    });
    let kind = if fingerprint.is_some() {
        "computer"
    } else {
        "none"
    };
    write(
        conn,
        &HubAnnouncement {
            choice: HubChoice {
                kind: kind.into(),
                fingerprint: fingerprint.map(str::to_owned),
                generation,
                set_by: set_by.into(),
            },
            pin,
        },
    )?;
    Ok(true)
}

pub(super) fn end_outbound_suppression(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE hub_local_state SET outbound_suppressed = 0
         WHERE singleton = 1 AND outbound_suppressed = 1",
        [],
    )?;
    Ok(())
}

/// Adopt the already-verified remote choice without generating a choice of our own.
/// Deleting the detachment also deletes its pin and invalidates selections made
/// under the detached role. The new choice is announced only to the hub itself and
/// to peers that subsequently announce they use the same hub.
pub(super) fn adopt_rejoined(
    tx: &rusqlite::Transaction<'_>,
    old: Option<&HubAnnouncement>,
    remote: &HubAnnouncement,
    can_write: impl FnOnce() -> rusqlite::Result<bool>,
) -> rusqlite::Result<bool> {
    let floor = tx.query_row(
        "SELECT generation_floor FROM hub_local_state WHERE singleton = 1",
        [],
        |row| sql_optional_unsigned(row, 0),
    )?;
    if !can_write()? {
        return Ok(false);
    }
    write(tx, remote)?;
    tx.execute("UPDATE hub SET after_pairing = 0 WHERE singleton = 1", [])?;
    raise_generation_floor(
        tx,
        floor,
        old.map(|hub| hub.choice.generation),
        remote.choice.generation,
    )?;
    tx.execute("DELETE FROM hub_detachment WHERE finalized = 1", [])?;
    Ok(true)
}

/// Whether a person on this computer confirmed the pairing with `peer_key` by
/// code so lately that the hub between the two needs no second question.
///
/// It must be the pairing that exists now. A computer can be unpaired and come
/// back within minutes because another one introduced it, and that pairing isn't
/// the one that the person confirmed. The evidence of a pairing by code names its
/// window, goes away with the pairing, and is out of date once the pairing's row
/// has changed.
fn just_paired_by_person(
    conn: &rusqlite::Connection,
    peer_key: &str,
    now: u64,
) -> rusqlite::Result<bool> {
    let since = now.saturating_sub(AFTER_PAIRING_LIFETIME.as_millis() as u64);
    conn.query_row(
        // A time after `now` means that the clock was set back since, so
        // nobody knows how long ago the pairing was.
        "SELECT EXISTS(SELECT 1 FROM cpair_windows w
             JOIN cpair_peer_evidence e ON e.window_id = w.id
                 AND e.peer_pubkey_hex = w.target_pubkey_hex
             JOIN roster r ON r.peer_pubkey_hex = e.peer_pubkey_hex
                 AND r.roster_version = e.roster_version
             WHERE w.target_pubkey_hex = ?1
             AND w.state = 'granted' AND w.end_detail != ?4
             AND w.ended_at_ms > ?2 AND w.ended_at_ms <= ?3)",
        rusqlite::params![
            peer_key,
            sql_integer(since)?,
            sql_integer(now)?,
            super::cpair::GRANT_WITHDRAWN
        ],
        |row| row.get(0),
    )
}

/// Whether the old fingerprint still names a verified paired computer here.
fn is_paired_hub(conn: &rusqlite::Connection, fingerprint: &str) -> rusqlite::Result<bool> {
    let mut statement =
        conn.prepare_cached("SELECT peer_pubkey_hex FROM roster WHERE device_class = 'computer'")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let hex: String = row.get(0)?;
        if let Ok(key) = PublicKey::from_hex(&hex) {
            if key.fingerprint() == fingerprint && may_be_hub(conn, key)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// A pairing can authorize a first join, a step back, or a move to the same TLS hub again.
/// A recovery uses only the target's own, non-detached announcement from its live pairing.
pub(super) fn after_pairing_choice(
    conn: &rusqlite::Connection,
    old: Option<&HubAnnouncement>,
    own: &str,
    peer: Option<PublicKey>,
    now: u64,
    restored_hub: Option<&HubAnnouncement>,
) -> rusqlite::Result<AfterPairingChoice> {
    let target = peer.map_or_else(|| own.to_owned(), |peer| peer.fingerprint());
    let Some(choice) = old.map(|hub| &hub.choice) else {
        return Ok(AfterPairingChoice::ConfirmationRequired);
    };
    if choice.fingerprint.as_ref() == Some(&target) {
        return Ok(AfterPairingChoice::AlreadySelected);
    }
    let covered = match peer {
        Some(peer) if restored_hub.is_some() => {
            let announcement = restored_hub.expect("recovery uses the target's announcement");
            let old_pin = old.and_then(|hub| hub.pin.as_ref());
            announcement.choice.kind == "computer"
                && announcement.choice.fingerprint.as_deref() == Some(&target)
                && old_pin
                    .zip(announcement.pin.as_ref())
                    .is_some_and(|(old, new)| old.spki_sha256 == new.spki_sha256)
                && may_be_hub(conn, peer)?
                && just_paired_by_person(conn, &peer.to_hex(), now)?
                && match choice.fingerprint.as_deref() {
                    Some(previous) if previous != own => !is_paired_hub(conn, previous)?,
                    _ => false,
                }
        }
        Some(peer) => {
            let (nobody_joined, names_itself): (bool, bool) = conn.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM hub_joined),
                        EXISTS(SELECT 1 FROM hub_peer_choices
                            WHERE peer_key_hex = ?1 AND fingerprint = ?2)",
                [&peer.to_hex(), &target],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            choice.fingerprint.as_deref() == Some(own)
                && (choice.generation, choice.set_by.as_str()) == (1, own)
                && nobody_joined
                && names_itself
                && may_be_hub(conn, peer)?
                && just_paired_by_person(conn, &peer.to_hex(), now)?
        }
        None => {
            let names_us: Vec<String> = conn
                .prepare_cached("SELECT peer_key_hex FROM hub_peer_choices WHERE fingerprint = ?1")?
                .query_map([own], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let chosen = names_us.into_iter().find(|key| {
                PublicKey::from_hex(key)
                    .is_ok_and(|key| choice.fingerprint == Some(key.fingerprint()))
            });
            let joined_this_way: bool = conn.query_row(
                "SELECT after_pairing FROM hub WHERE singleton = 1",
                [],
                |row| row.get(0),
            )?;
            joined_this_way
                && (choice.generation, choice.set_by.as_str()) == (2, own)
                && match chosen {
                    Some(key) => just_paired_by_person(conn, &key, now)?,
                    None => false,
                }
        }
    };
    Ok(if covered {
        AfterPairingChoice::Chosen
    } else {
        AfterPairingChoice::ConfirmationRequired
    })
}

pub(super) fn mark_after_pairing(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute("UPDATE hub SET after_pairing = 1 WHERE singleton = 1", [])?;
    Ok(())
}

/// Where the count of the choices goes on once it's used up. The highest number wins,
/// so one computer that sends the largest number which the wire allows fixes the main
/// computer for everybody. The person then unpairs it, and chooses once on each computer
/// that took that number. The restarted count is above every number that real choices
/// reach, so computers with an ordinary number and new ones follow it by themselves.
const RESTARTED_GENERATION: u64 = 1_000_000_000;

/// How far above its own number a computer with a restarted count still takes one.
/// Without this limit it would take the used-up number back from a computer on which
/// nobody has chosen again yet. A computer with an ordinary number has no limit: one
/// that is counted from its own number, or from 0, would shut out every computer that
/// is added after the others are further ahead.
const MAX_STEP_AFTER_RESTART: u64 = 1_000_000;

fn generation_is_too_far(known: u64, incoming: u64) -> bool {
    known >= RESTARTED_GENERATION && incoming.saturating_sub(known) > MAX_STEP_AFTER_RESTART
}

fn raise_generation_floor(
    conn: &rusqlite::Connection,
    floor: Option<u64>,
    stored_generation: Option<u64>,
    incoming: u64,
) -> rusqlite::Result<()> {
    let known = floor.unwrap_or(0).max(stored_generation.unwrap_or(0));
    if floor.is_none_or(|floor| incoming > floor) && !generation_is_too_far(known, incoming) {
        conn.execute(
            "UPDATE hub_local_state SET generation_floor = ?1 WHERE singleton = 1",
            [sql_integer(incoming)?],
        )?;
    }
    Ok(())
}

/// What one peer's hub announcement did to the stored hub row.
#[derive(Debug, Default)]
pub(super) struct HubMerge {
    /// The stored row changed, so the hub watch has something new to read.
    pub(super) stored: bool,
    /// The `hub` this computer announces in its own hellos changed, so its
    /// computer sessions must rotate to carry it.
    pub(super) announced: bool,
    pub(super) remote_hub_change: Option<HubChoice>,
}

fn record_peer_choice(
    conn: &rusqlite::Connection,
    key: &str,
    fingerprint: Option<&str>,
) -> rusqlite::Result<()> {
    if let Some(fingerprint) = fingerprint {
        conn.execute(
            "INSERT INTO hub_peer_choices (peer_key_hex, fingerprint) VALUES (?1, ?2)
             ON CONFLICT(peer_key_hex) DO UPDATE SET fingerprint = excluded.fingerprint",
            [key, fingerprint],
        )?;
    } else {
        conn.execute(
            "DELETE FROM hub_peer_choices WHERE peer_key_hex = ?1",
            [key],
        )?;
    }
    Ok(())
}

/// Called only inside the session-facts transaction, for a verified computer
/// under its current pairing.
pub(super) fn record_announcement(
    conn: &rusqlite::Connection,
    sender: PublicKey,
    announced: &fed_core::frame::HelloAnnouncement,
    outbound_suppressed: bool,
) -> rusqlite::Result<HubMerge> {
    let detached = conn
        .query_row(
            "SELECT generation_floor, (SELECT generation FROM hub) FROM hub_local_state
             WHERE singleton = 1 AND EXISTS (SELECT 1 FROM hub_detachment)",
            [],
            |row| {
                Ok((
                    sql_optional_unsigned(row, 0)?,
                    sql_optional_unsigned(row, 1)?,
                ))
            },
        )
        .optional()?;
    let incoming = announced
        .hub
        .as_ref()
        .filter(|hub| !announced.hub_detached && hub.choice.kind != "hosted");
    if let Some((floor, stored_generation)) = detached {
        // A detached computer remembers what peers named without following
        // them or changing anyone's membership in the retained choice.
        record_peer_choice(
            conn,
            &sender.to_hex(),
            incoming.and_then(|hub| hub.choice.fingerprint.as_deref()),
        )?;
        if let Some(generation) = incoming.map(|hub| hub.choice.generation) {
            raise_generation_floor(conn, floor, stored_generation, generation)?;
        }
        return Ok(HubMerge::default());
    }
    if announced.hub_detached {
        let key = sender.to_hex();
        conn.execute("DELETE FROM hub_joined WHERE peer_key_hex = ?1", [&key])?;
        record_peer_choice(conn, &key, None)?;
        return Ok(HubMerge::default());
    }
    merge(conn, sender, incoming, outbound_suppressed)
}

fn merge(
    conn: &rusqlite::Connection,
    sender: PublicKey,
    incoming: Option<&HubAnnouncement>,
    outbound_suppressed: bool,
) -> rusqlite::Result<HubMerge> {
    let key = sender.to_hex();
    let already_joined: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM hub_joined WHERE peer_key_hex = ?1)",
        [&key],
        |row| row.get(0),
    )?;
    let old = read(conn)?;
    let known = old.as_ref().map_or(0, |hub| hub.choice.generation);
    let is_too_far =
        incoming.is_some_and(|hub| generation_is_too_far(known, hub.choice.generation));
    if !already_joined {
        let Some(fingerprint) = incoming.and_then(|hub| hub.choice.fingerprint.as_deref()) else {
            record_peer_choice(conn, &key, None)?;
            return Ok(HubMerge::default());
        };
        let current = old
            .as_ref()
            .and_then(|hub| hub.choice.fingerprint.as_deref());
        // A missing choice can bootstrap an ordinary store but cannot revive
        // membership from before a rejoin, for example after a trust import.
        if current != Some(fingerprint) && (outbound_suppressed || old.is_some()) {
            record_peer_choice(conn, &key, Some(fingerprint))?;
            return Ok(HubMerge::default());
        }
        // Alignment is agreement on the computer, not on the generation.
        // The generation limit below still applies to merging its choice.
        if outbound_suppressed || !is_too_far {
            conn.execute("INSERT INTO hub_joined (peer_key_hex) VALUES (?1)", [&key])?;
        }
        record_peer_choice(conn, &key, None)?;
    }
    let Some(incoming) = incoming else {
        return Ok(HubMerge::default());
    };
    if is_too_far {
        tracing::warn!(target: "store", peer_id = %sender.fingerprint(),
            generation = incoming.choice.generation, known,
            "a computer still has a choice of the main computer from before the count was restarted here; ignoring it. Choose the main computer on that computer, too");
        return Ok(HubMerge::default());
    }
    let mut next = match &old {
        Some(old) if !incoming.choice.supersedes(&old.choice) => old.clone(),
        // A newer choice of the same hub computer keeps its pin: the pin
        // belongs to that computer's server, which this choice does not move.
        // Dropping it here would hide the hub from every leaf until the hub's
        // own session sent the pin again.
        Some(old)
            if old.choice.fingerprint.is_some()
                && old.choice.fingerprint == incoming.choice.fingerprint =>
        {
            HubAnnouncement {
                choice: incoming.choice.clone(),
                pin: old.pin.clone(),
            }
        }
        _ => HubAnnouncement {
            choice: incoming.choice.clone(),
            pin: None,
        },
    };
    // A peer that just joined can supply the pin, but only for its own hub.
    if next.choice.fingerprint.as_deref() == Some(sender.fingerprint().as_str())
        && incoming.choice.fingerprint == next.choice.fingerprint
    {
        // Only the hub itself can withdraw its TLS identity. A forwarded
        // choice without a pin says nothing about the hub's current server.
        next.pin = incoming.pin.clone();
    }
    let changed = old.as_ref() != Some(&next);
    if changed {
        write(conn, &next)?;
        let fingerprint_changed =
            old.as_ref().map(|hub| &hub.choice.fingerprint) != Some(&next.choice.fingerprint);
        if outbound_suppressed {
            if next.choice.fingerprint.is_none() {
                conn.execute("DELETE FROM hub_joined", [])?;
            } else if fingerprint_changed {
                // Only the sender has announced the new hub under its pairing.
                conn.execute("DELETE FROM hub_joined WHERE peer_key_hex != ?1", [&key])?;
            }
        }
        if fingerprint_changed {
            hub_move::end_refinement_for_merge(conn, next.choice.fingerprint.as_deref())?;
        }
    }
    // This computer announces the stored choice, plus the pin only when it is
    // the hub itself (`local_announcement`). A pin learned here always
    // belongs to the sender, which is never this computer, so the announced
    // form changes exactly when the choice does: a pin-only change wakes the
    // hub watch but leaves every hello this computer sends as it was.
    Ok(HubMerge {
        stored: changed,
        announced: old.as_ref().map(|old| &old.choice) != Some(&next.choice),
        remote_hub_change: old
            .is_some_and(|old| old.choice.fingerprint != next.choice.fingerprint)
            .then_some(next.choice),
    })
}

impl FedStore {
    pub fn hub_read(&self) -> Result<Option<HubAnnouncement>, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        self.fault_hooks.check(crate::store::FaultPoint::HubRead);
        self.store.with_conn(read)
    }

    /// The computers that have named the same hub as this one since they were
    /// paired. Until the next choice that is the hub they use.
    pub fn hub_joined(&self) -> Result<Vec<PublicKey>, StoreError> {
        let keys: Vec<String> = self.store.with_read(|conn| {
            conn.prepare_cached("SELECT peer_key_hex FROM hub_joined")?
                .query_map([], |row| row.get(0))?
                .collect()
        })?;
        Ok(keys
            .iter()
            .filter_map(|key| PublicKey::from_hex(key).ok())
            .collect())
    }

    pub fn hub_inventory(&self, own: &str) -> Result<HubInventory, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        self.fault_hooks.check(crate::store::FaultPoint::HubRead);
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            let role = hub_local::read_effective(&snapshot, || Ok(own.to_owned()))?;
            let conflicts = if let Some(fingerprint) = role.fingerprint() {
                let mut statement = snapshot.prepare_cached(
                    "SELECT choices.peer_key_hex, choices.fingerprint FROM hub_peer_choices choices
                     JOIN roster ON roster.peer_pubkey_hex = choices.peer_key_hex
                     WHERE choices.fingerprint != ?1 AND roster.device_class = 'computer'
                       AND roster.gone_from_account = 0
                       AND roster.provenance NOT IN (
                         'local_pending', 'local_revoked', 'org_suspended', 'org_dissolved', 'org_tombstoned')",
                )?;
                let rows = statement
                    .query_map([fingerprint], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                rows
            } else {
                BTreeMap::new()
            };
            snapshot.commit()?;
            Ok(HubInventory { role, conflicts })
        })
    }

    pub fn hub_registry_name(&self, fingerprint: &str) -> Result<Option<String>, StoreError> {
        self.store.with_conn(|conn| {
            let mut statement = conn.prepare_cached(
                "SELECT peer_pubkey_hex, registry_name FROM rdv_registry_platform
                 WHERE registry_name IS NOT NULL ORDER BY peer_pubkey_hex",
            )?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                let key: String = row.get(0)?;
                if PublicKey::from_hex(&key).is_ok_and(|key| key.fingerprint() == fingerprint) {
                    return row.get(1);
                }
            }
            Ok(None)
        })
    }

    /// Why the stored hub choice cannot be used from this computer. A current
    /// account removal takes precedence over a past local unpairing.
    pub fn hub_unpaired_reason(&self, fingerprint: &str) -> Result<&'static str, StoreError> {
        let matches =
            |hex: &str| PublicKey::from_hex(hex).is_ok_and(|key| key.fingerprint() == fingerprint);
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            for key_hex in rendezvous::account_tombstone_keys_conn(&snapshot)? {
                if matches(&key_hex) && rendezvous::rdv_is_tombstoned_conn(&snapshot, &key_hex)? {
                    return Ok("removed");
                }
            }
            let mut statement =
                snapshot.prepare_cached("SELECT peer_pubkey_hex FROM unpaired_computers")?;
            let mut keys = statement.query([])?;
            while let Some(row) = keys.next()? {
                let key_hex: String = row.get(0)?;
                if matches(&key_hex) {
                    return Ok("unpaired");
                }
            }
            Ok("never_paired")
        })
    }

    pub fn hub_can_set_self_unconfirmed(&self, own: &str) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            Ok(unconfirmed_self_choice(conn, own)? != UnconfirmedSelfChoice::ConfirmationRequired)
        })
    }

    pub fn hub_set_self_unconfirmed(&self, own: &str) -> Result<UnconfirmedSelfChoice, StoreError> {
        self.bootstrap_self(own, None)
            .map(|result| result.expect("legacy setup does not check the account"))
    }

    pub fn hub_set_self_unconfirmed_in_account(
        &self,
        own: PublicKey,
    ) -> Result<Option<UnconfirmedSelfChoice>, StoreError> {
        self.bootstrap_self(&own.fingerprint(), Some(own))
    }

    /// Replace an inherited choice of this computer's old identity at startup.
    pub fn hub_restore_own_identity(
        &self,
        own: PublicKey,
        previous: PublicKey,
    ) -> Result<bool, StoreError> {
        let changed = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let own_fp = own.fingerprint();
            let EffectiveHubChoice::Shared(old) =
                hub_local::read_effective(&tx, || Ok(own_fp.clone()))?.choice
            else {
                return Ok(false);
            };
            if old
                .as_ref()
                .and_then(|hub| hub.choice.fingerprint.as_deref())
                != Some(previous.fingerprint().as_str())
                || own == previous
                || (roster::roster_entry_conn(&tx, &previous.to_hex())?
                    .is_some_and(|entry| entry.effective_verified())
                    && !rendezvous::rdv_is_tombstoned_conn(&tx, &previous.to_hex())?)
                || rendezvous::rdv_is_tombstoned_conn(&tx, &own.to_hex())?
            {
                return Ok(false);
            }
            choose(&tx, old, Some(&own_fp), &own_fp)?;
            self.commit_hub_hello(tx)?;
            Ok(true)
        })?;
        if changed {
            self.management_signals.hub_changed();
        }
        Ok(changed)
    }

    fn bootstrap_self(
        &self,
        own: &str,
        check_account: Option<PublicKey>,
    ) -> Result<Option<UnconfirmedSelfChoice>, StoreError> {
        let outcome = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if let Some(key) = check_account {
                if rendezvous::rdv_is_tombstoned_conn(&tx, &key.to_hex())? {
                    return Ok(None);
                }
            }
            let outcome = unconfirmed_self_choice(&tx, own)?;
            if outcome != UnconfirmedSelfChoice::FirstChoice {
                return Ok(Some(outcome));
            }
            choose(&tx, None, Some(own), own)?;
            self.commit_hub_hello(tx)?;
            Ok(Some(outcome))
        })?;
        if outcome == Some(UnconfirmedSelfChoice::FirstChoice) {
            self.management_signals.hub_changed();
        }
        Ok(outcome)
    }

    pub fn hub_set(
        &self,
        fingerprint: Option<&str>,
        set_by: &str,
        peer: Option<PublicKey>,
    ) -> Result<bool, StoreError> {
        self.write_hub_set(fingerprint, set_by, peer, false)
    }

    pub fn write_hub_set(
        &self,
        fingerprint: Option<&str>,
        set_by: &str,
        peer: Option<PublicKey>,
        confirmed: bool,
    ) -> Result<bool, StoreError> {
        let changed = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if let Some(peer) = peer {
                if !may_be_hub(&tx, peer)? {
                    return Ok(false);
                }
            }
            let old = read(&tx)?;
            choose(&tx, old, fingerprint, set_by)?;
            if confirmed {
                end_outbound_suppression(&tx)?;
            }
            self.commit_hub_hello(tx)?;
            Ok(true)
        })?;
        if changed {
            self.management_signals.hub_changed();
        }
        Ok(changed)
    }

    /// Choose between this computer and one just paired with, on the strength
    /// of the person's yes to the pairing. The two moves that don't need a
    /// hub-move admission are:
    ///
    /// - `peer`: this computer still names itself, by its very first choice,
    ///   no other computer has joined it, and the other one has announced that
    ///   it names itself, too. So the change concerns nobody but the two that
    ///   were paired. A computer that uses a third one runs no hub that this
    ///   one could use.
    /// - `None`, back to this computer: it has just joined the other one in
    ///   this very way, but the other one names this one at the same time.
    ///   Without a step back both would wait for each other. A choice that a
    ///   person confirmed is never taken back like that.
    pub fn hub_set_after_pairing(
        &self,
        own: &str,
        peer: Option<PublicKey>,
        now: u64,
    ) -> Result<AfterPairingChoice, StoreError> {
        let outcome = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let old = read(&tx)?;
            let check = after_pairing_choice(&tx, old.as_ref(), own, peer, now, None)?;
            if check != AfterPairingChoice::Chosen {
                return Ok(check);
            }
            let target = peer.map_or_else(|| own.to_owned(), |peer| peer.fingerprint());
            choose(&tx, old, Some(&target), own)?;
            mark_after_pairing(&tx)?;
            self.commit_hub_hello(tx)?;
            Ok(AfterPairingChoice::Chosen)
        })?;
        if outcome == AfterPairingChoice::Chosen {
            self.management_signals.hub_changed();
        }
        Ok(outcome)
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn hub_update_local_pin(&self, own: &str, pin: Option<HubPin>) -> Result<bool, StoreError> {
        let role = self.hub_effective_role(own)?;
        self.hub_publish_local_pin(own, &role, pin, || Some(()))
    }

    /// Publish for the role which requested the pin, keeping the caller's
    /// registration guard alive through the commit.
    pub fn hub_publish_local_pin<G>(
        &self,
        own: &str,
        expected: &EffectiveHubRole,
        pin: Option<HubPin>,
        guard_registration: impl FnOnce() -> Option<G>,
    ) -> Result<bool, StoreError> {
        let (changed, refined) = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let role = hub_local::read_effective(&tx, || Ok(own.to_owned()))?;
            if !role.same_choice(expected) || role.fingerprint() != Some(own) {
                return Ok((false, false));
            }
            let Some(_registration) = guard_registration() else {
                return Ok((false, false));
            };
            let refined = match (&role.choice, &pin) {
                (EffectiveHubChoice::Shared(_), Some(pin)) => {
                    hub_move::refine_local_pin(&tx, own, &pin.spki_sha256)?
                }
                _ => false,
            };
            if role.pin() == pin.as_ref() {
                if refined {
                    tx.commit()?;
                }
                return Ok((false, refined));
            }
            match role.choice {
                EffectiveHubChoice::Detached(_) => {
                    if let Some(pin) = pin {
                        tx.execute(
                            "INSERT INTO hub_local_pin (singleton, spki_sha256, leaf_port)
                             VALUES (1, ?1, ?2) ON CONFLICT(singleton) DO UPDATE SET
                             spki_sha256 = excluded.spki_sha256, leaf_port = excluded.leaf_port",
                            rusqlite::params![pin.spki_sha256, pin.leaf_port],
                        )?;
                    } else {
                        tx.execute("DELETE FROM hub_local_pin", [])?;
                    }
                    // This pin is projected only to the local bus, never in hello.
                    tx.commit()?;
                }
                EffectiveHubChoice::Shared(Some(mut hub)) => {
                    hub.pin = pin;
                    write(&tx, &hub)?;
                    self.commit_hub_hello(tx)?;
                }
                EffectiveHubChoice::Shared(None) => return Ok((false, false)),
            }
            Ok((true, refined))
        })?;
        if changed || refined {
            self.management_signals.hub_changed();
        }
        Ok(changed)
    }
}
