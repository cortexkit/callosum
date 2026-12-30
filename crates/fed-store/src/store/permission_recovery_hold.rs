use super::super::{
    shared_permissions::{is_outside, new_membership, read_membership, write_membership},
    *,
};

/// The immutable scope of a validated hold or start.
pub struct RecoveryIncidentScope<'a> {
    pub incident_id: &'a str,
    pub fleet_id: &'a str,
    pub hub_id: &'a str,
    pub origin: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecoveryHoldWrite {
    Added { current: bool },
    AlreadyActive,
    Complete,
    Overridden,
    Conflict,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FleetBookPermissions {
    /// Absent only while outside the account.
    pub membership: Option<String>,
    pub hold: Option<String>,
}

/// A checked delivery of an authoritative book to one live guard registration.
/// The carrier must hold its fleet and registration fences until the write returns.
pub struct RecoveryGuardAck<'a> {
    pub fleet: &'a str,
    pub membership: &'a str,
    pub token: &'a str,
    pub module: &'a str,
    pub incarnation: &'a str,
    pub spawn: u64,
    pub carrier_run: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecoveryGuardAckWrite {
    StaleBook,
    AlreadyRecorded,
    Recorded,
}

struct Hold {
    token: String,
    membership: Option<String>,
}

impl FedStore {
    /// Persist the hold before the caller decides how to reply. Pass the last
    /// resolved fleet, not the incident's fleet, and prevent it from changing
    /// until this write returns. Pass `None` if the vault has not named a fleet.
    pub fn permission_recovery_record_hold(
        &self,
        scope: RecoveryIncidentScope<'_>,
        current_fleet: Option<&str>,
    ) -> Result<RecoveryHoldWrite, StoreError> {
        let result = with_maybe_write_transaction(self, |tx| {
            let result = record_hold(tx, &scope, current_fleet)?;
            let changed = matches!(result, RecoveryHoldWrite::Added { .. });
            Ok((result, changed))
        })?;
        if matches!(result, RecoveryHoldWrite::Added { current: true }) {
            self.management_signals.shared_permissions_changed();
        }
        Ok(result)
    }

    /// Read the scoped hold and membership together. If the fleet's active set
    /// changed while this fleet was not current, renew membership before
    /// returning an authoritative book. Pass `None` for an unresolved fleet.
    pub fn fleet_book_permissions(
        &self,
        fleet: Option<&str>,
    ) -> Result<FleetBookPermissions, StoreError> {
        let snapshot = self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let hold = load_hold(&tx, fleet)?;
            let snapshot = if is_outside(&tx)? {
                Some(outside_book())
            } else {
                read_membership(&tx)?.and_then(|membership| {
                    let covered = hold
                        .as_ref()
                        .is_none_or(|hold| hold.membership.as_ref() == Some(&membership));
                    covered.then(|| FleetBookPermissions {
                        membership: Some(membership),
                        hold: hold.map(|hold| hold.token),
                    })
                })
            };
            tx.commit()?;
            Ok(snapshot)
        })?;
        if let Some(snapshot) = snapshot {
            return Ok(snapshot);
        }

        with_maybe_write_transaction(self, |tx| {
            let mut hold = load_hold(tx, fleet)?;
            if is_outside(tx)? {
                return Ok((outside_book(), false));
            }
            let membership = read_membership(tx)?;
            let covered = hold
                .as_ref()
                .is_none_or(|hold| hold.membership == membership);
            let (membership, changed) = match membership {
                Some(membership) if covered => (membership, false),
                _ => {
                    let membership = renew_membership(tx)?;
                    if let Some(hold) = &mut hold {
                        // A deferred active-set change must retire the previous
                        // token when the fleet next gets an authoritative book.
                        if hold.membership.is_none() {
                            hold.token = new_membership();
                        }
                        tx.execute(
                            "UPDATE permission_recovery_holds SET membership = ?2, token = ?3 WHERE fleet_id = ?1",
                            rusqlite::params![fleet, membership, hold.token],
                        )?;
                    }
                    (membership, true)
                }
            };
            Ok((
                FleetBookPermissions {
                    membership: Some(membership),
                    hold: hold.map(|hold| hold.token),
                },
                changed,
            ))
        })
    }

    /// `None` blocks every guard (a hold or outside the account). Otherwise,
    /// only the listed guards owe a recovery catch-up. Settled debts still
    /// block ordinary cuts, which do not prove a fresh delivery for a question.
    pub fn ordinary_catch_up_debts(
        &self,
        fleet: &str,
    ) -> Result<Option<BTreeSet<String>>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let debts = if load_hold(&tx, Some(fleet))?.is_some() || is_outside(&tx)? {
                None
            } else {
                let mut stmt = tx.prepare_cached(
                    "SELECT module_id FROM permission_recovery_debts WHERE fleet_id = ?1",
                )?;
                let rows = stmt.query_map([fleet], |row| row.get(0))?;
                Some(rows.collect::<Result<_, _>>()?)
            };
            tx.commit()?;
            Ok(debts)
        })
    }

    /// Validate the book again in the acknowledgment's transaction. Account
    /// membership can change in the store even with the carrier fence held.
    pub fn permission_recovery_ack_guard(
        &self,
        ack: &RecoveryGuardAck<'_>,
        resync: bool,
    ) -> Result<RecoveryGuardAckWrite, StoreError> {
        with_maybe_write_transaction(self, |tx| {
            if !matches_held_book(tx, ack)? {
                return Ok((RecoveryGuardAckWrite::StaleBook, false));
            }
            if has_ack(tx, ack)? {
                return Ok((RecoveryGuardAckWrite::AlreadyRecorded, false));
            }
            tx.execute(
                "INSERT INTO permission_recovery_acks
                    (fleet_id, module_id, token, incarnation, spawn, carrier_run)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(fleet_id, module_id) DO UPDATE SET token = excluded.token,
                    incarnation = excluded.incarnation, spawn = excluded.spawn,
                    carrier_run = excluded.carrier_run",
                rusqlite::params![
                    ack.fleet,
                    ack.module,
                    ack.token,
                    ack.incarnation,
                    ack.spawn.to_string(),
                    ack.carrier_run,
                ],
            )?;
            if resync {
                fleet_carrier::resync_guard(tx, ack.fleet, ack.module)?;
            }
            Ok((RecoveryGuardAckWrite::Recorded, true))
        })
    }

    pub fn permission_recovery_has_guard_ack(
        &self,
        ack: &RecoveryGuardAck<'_>,
    ) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let found = matches_held_book(&tx, ack)? && has_ack(&tx, ack)?;
            tx.commit()?;
            Ok(found)
        })
    }
}

fn matches_held_book(
    conn: &rusqlite::Connection,
    ack: &RecoveryGuardAck<'_>,
) -> rusqlite::Result<bool> {
    Ok(!is_outside(conn)?
        && read_membership(conn)?.as_deref() == Some(ack.membership)
        && load_hold(conn, Some(ack.fleet))?.is_some_and(|hold| {
            hold.token == ack.token && hold.membership.as_deref() == Some(ack.membership)
        }))
}

fn has_ack(conn: &rusqlite::Connection, ack: &RecoveryGuardAck<'_>) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM permission_recovery_acks WHERE fleet_id = ?1
          AND module_id = ?2 AND token = ?3 AND incarnation = ?4 AND spawn = ?5 AND carrier_run = ?6)",
        rusqlite::params![
            ack.fleet, ack.module, ack.token, ack.incarnation,
            ack.spawn.to_string(), ack.carrier_run,
        ],
        |row| row.get(0),
    )
}

fn outside_book() -> FleetBookPermissions {
    FleetBookPermissions {
        membership: None,
        hold: None,
    }
}

pub(super) fn has_hold(conn: &rusqlite::Connection, fleet: &str) -> rusqlite::Result<bool> {
    Ok(load_hold(conn, Some(fleet))?.is_some())
}

fn load_hold(conn: &rusqlite::Connection, fleet: Option<&str>) -> rusqlite::Result<Option<Hold>> {
    let (active, token, membership): (bool, Option<String>, Option<String>) = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM permission_recovery_incidents WHERE fleet_id = ?1 AND phase = 'active'),
                h.token, h.membership
           FROM (SELECT ?1 AS fleet_id) f LEFT JOIN permission_recovery_holds h USING (fleet_id)",
        [fleet],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let valid =
        |id: &str| id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    match (active, token) {
        (false, None) => Ok(None),
        (true, Some(token)) if valid(&token) && membership.as_deref().is_none_or(valid) => {
            Ok(Some(Hold { token, membership }))
        }
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

fn renew_membership(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<String> {
    let membership = new_membership();
    write_membership(tx, &membership)?;
    Ok(membership)
}

/// The start writer can call this before adding its first start in the same
/// transaction. A retry or scope conflict must not rotate either value.
fn record_hold(
    tx: &rusqlite::Transaction<'_>,
    scope: &RecoveryIncidentScope<'_>,
    current_fleet: Option<&str>,
) -> rusqlite::Result<RecoveryHoldWrite> {
    let previous: Option<(String, String, String, String)> = tx
        .query_row(
            "SELECT fleet_id, hub_id, origin, phase FROM permission_recovery_incidents WHERE incident_id = ?1",
            [scope.incident_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    if let Some((fleet, hub, origin, phase)) = previous {
        return Ok(
            if fleet != scope.fleet_id || hub != scope.hub_id || origin != scope.origin {
                RecoveryHoldWrite::Conflict
            } else {
                match phase.as_str() {
                    "active" => RecoveryHoldWrite::AlreadyActive,
                    "complete" => RecoveryHoldWrite::Complete,
                    "overridden" => RecoveryHoldWrite::Overridden,
                    _ => return Err(rusqlite::Error::InvalidQuery),
                }
            },
        );
    }
    if load_hold(tx, Some(scope.fleet_id))?.is_none() {
        super::permission_recovery_debt::begin_hold(tx, scope.fleet_id)?;
    }
    tx.execute(
        "INSERT INTO permission_recovery_incidents (incident_id, fleet_id, hub_id, origin) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![scope.incident_id, scope.fleet_id, scope.hub_id, scope.origin],
    )?;
    let current = refresh_hold_after_set_change(tx, scope.fleet_id, current_fleet)?;
    Ok(RecoveryHoldWrite::Added { current })
}

/// Call only after a real active-set change, in the same transaction. The
/// release writer must prove release before changing the incident's phase.
fn refresh_hold_after_set_change(
    tx: &rusqlite::Transaction<'_>,
    fleet: &str,
    current_fleet: Option<&str>,
) -> rusqlite::Result<bool> {
    let active = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM permission_recovery_incidents WHERE fleet_id = ?1 AND phase = 'active')",
        [fleet],
        |row| row.get::<_, bool>(0),
    )?;
    let current = current_fleet == Some(fleet) && !is_outside(tx)?;
    let membership = current.then(|| renew_membership(tx)).transpose()?;
    if active {
        tx.execute(
            "INSERT INTO permission_recovery_holds (fleet_id, token, membership) VALUES (?1, ?2, ?3)
             ON CONFLICT(fleet_id) DO UPDATE SET membership = excluded.membership,
                 token = CASE WHEN excluded.membership IS NULL THEN permission_recovery_holds.token ELSE excluded.token END",
            rusqlite::params![fleet, new_membership(), membership],
        )?;
    } else {
        tx.execute(
            "DELETE FROM permission_recovery_holds WHERE fleet_id = ?1",
            [fleet],
        )?;
    }
    Ok(current)
}

#[cfg(test)]
#[path = "permission_recovery_hold_tests.rs"]
mod tests;
