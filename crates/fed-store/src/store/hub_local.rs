//! This computer's private hub role, separate from the shared hub choice.

use super::*;
use fed_core::frame::{HubAnnouncement, HubPin};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveHubRole {
    pub role_revision: u64,
    pub choice: EffectiveHubChoice,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectiveHubChoice {
    Shared(Option<HubAnnouncement>),
    Detached(DetachedHubRole),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedHubRole {
    pub fingerprint: String,
    /// The local generation before the join, or the shared choice's decimal generation
    /// when this computer had no hub of its own.
    pub generation: String,
    pub pin: Option<HubPin>,
    /// Absent if the leave was finalized or there was no previous hub to resume.
    pub pending_leave: Option<PendingHubLeave>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingHubLeave {
    pub request_key: String,
    pub reservation_id: String,
    pub own_hub_id: String,
}

/// Durable hub facts captured before starting Noise, not before reading hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HubHelloAttempt {
    pub role_revision: u64,
    pub pairing: Option<i64>,
}

/// An accepting transport does not know which peer it is starting Noise with.
pub struct HubHelloAttempts {
    role_revision: u64,
    pairings: BTreeMap<String, i64>,
}

impl HubHelloAttempts {
    pub fn for_peer(&self, peer: PublicKey) -> HubHelloAttempt {
        HubHelloAttempt {
            role_revision: self.role_revision,
            pairing: self.pairings.get(&peer.to_hex()).copied(),
        }
    }
}

/// Store inputs to one peer's outgoing hub and pairing permission announcements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubHelloSnapshot {
    pub role: EffectiveHubRole,
    pub pairing: Option<i64>,
    pub outbound_suppressed: bool,
    pub aligned: bool,
    pub pairing_permission: Option<RemotePairPermission>,
}

pub(super) fn hello_role_state(conn: &rusqlite::Connection) -> rusqlite::Result<(u64, bool)> {
    conn.query_row(
        "SELECT role_revision, outbound_suppressed FROM hub_local_state WHERE singleton = 1",
        [],
        |r| Ok((sql_unsigned(r, 0)?, r.get(1)?)),
    )
}

pub(super) fn pairing(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
        [peer_hex],
        |r| r.get(0),
    )
    .optional()
}

pub(super) fn peer_aligned(conn: &rusqlite::Connection, peer_hex: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM hub_joined WHERE peer_key_hex = ?1)",
        [peer_hex],
        |r| r.get(0),
    )
}

impl EffectiveHubRole {
    pub fn fingerprint(&self) -> Option<&str> {
        match &self.choice {
            EffectiveHubChoice::Shared(hub) => hub.as_ref()?.choice.fingerprint.as_deref(),
            EffectiveHubChoice::Detached(hub) => Some(&hub.fingerprint),
        }
    }

    pub fn pin(&self) -> Option<&HubPin> {
        match &self.choice {
            EffectiveHubChoice::Shared(hub) => hub.as_ref()?.pin.as_ref(),
            EffectiveHubChoice::Detached(hub) => hub.pin.as_ref(),
        }
    }

    /// Compare the identity of the choice, not its pin or leave acknowledgment.
    pub fn same_choice(&self, other: &Self) -> bool {
        self.role_revision == other.role_revision
            && match (&self.choice, &other.choice) {
                (EffectiveHubChoice::Shared(a), EffectiveHubChoice::Shared(b)) => {
                    a.as_ref().map(|hub| &hub.choice) == b.as_ref().map(|hub| &hub.choice)
                }
                (EffectiveHubChoice::Detached(a), EffectiveHubChoice::Detached(b)) => {
                    a.fingerprint == b.fingerprint && a.generation == b.generation
                }
                _ => false,
            }
    }
}

/// Read under one transaction so the revision, choice and pin can't come from
/// different roles. Only a detached role needs the caller's own fingerprint.
pub(super) fn read_effective(
    tx: &rusqlite::Connection,
    own: impl FnOnce() -> rusqlite::Result<String>,
) -> rusqlite::Result<EffectiveHubRole> {
    let (role_revision, detached) = tx.query_row(
        "SELECT s.role_revision, d.previous_generation, d.finalized, d.request_key,
                d.reservation_id, d.own_hub_id, p.spki_sha256, p.leaf_port
         FROM hub_local_state s
         LEFT JOIN hub_detachment d ON s.singleton = d.singleton
         LEFT JOIN hub_local_pin p ON d.singleton = p.singleton
         WHERE s.singleton = 1",
        [],
        |row| {
            let revision = sql_unsigned(row, 0)?;
            let Some(generation) = row.get::<_, Option<String>>(1)? else {
                return Ok((revision, None));
            };
            let pending = if row.get::<_, bool>(2)? {
                None
            } else {
                Some(PendingHubLeave {
                    request_key: row.get(3)?,
                    reservation_id: row.get(4)?,
                    own_hub_id: row.get(5)?,
                })
            };
            let pin = match row.get::<_, Option<String>>(6)? {
                Some(spki_sha256) => Some(HubPin {
                    spki_sha256,
                    leaf_port: row.get(7)?,
                }),
                None => None,
            };
            Ok((revision, Some((generation, pin, pending))))
        },
    )?;
    let choice = match detached {
        Some((generation, pin, pending_leave)) => EffectiveHubChoice::Detached(DetachedHubRole {
            fingerprint: own()?,
            generation,
            pin,
            pending_leave,
        }),
        None => EffectiveHubChoice::Shared(hub::read(tx)?),
    };
    Ok(EffectiveHubRole {
        role_revision,
        choice,
    })
}

pub(super) fn blocks_joined_restore(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT outbound_suppressed OR EXISTS (SELECT 1 FROM hub_detachment)
         FROM hub_local_state WHERE singleton = 1",
        [],
        |row| row.get(0),
    )
}

impl FedStore {
    pub fn hub_hello_attempt(&self, peer: PublicKey) -> Result<HubHelloAttempt, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            Ok(HubHelloAttempt {
                role_revision: hello_role_state(&snapshot)?.0,
                pairing: pairing(&snapshot, &peer.to_hex())?,
            })
        })
    }

    pub fn hub_hello_attempts(&self) -> Result<HubHelloAttempts, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            let role_revision = hello_role_state(&snapshot)?.0;
            let pairings = snapshot
                .prepare_cached(
                    "SELECT peer_pubkey_hex, ceremony_counter FROM roster WHERE device_class = 'computer'",
                )?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(HubHelloAttempts { role_revision, pairings })
        })
    }

    pub fn hub_hello_snapshot(
        &self,
        own: &str,
        peer: PublicKey,
    ) -> Result<HubHelloSnapshot, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        self.fault_hooks.check(crate::store::FaultPoint::HubRead);
        let snapshot = self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            let role = read_effective(&snapshot, || Ok(own.to_owned()))?;
            let peer_hex = peer.to_hex();
            let (outbound_suppressed, aligned) = snapshot.query_row(
                "SELECT outbound_suppressed,
                        EXISTS (SELECT 1 FROM hub_joined WHERE peer_key_hex = ?1)
                 FROM hub_local_state WHERE singleton = 1",
                [&peer_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            Ok(HubHelloSnapshot {
                role,
                pairing: pairing(&snapshot, &peer_hex)?,
                outbound_suppressed,
                aligned,
                pairing_permission: super::remote_pair::computer_permission_conn(&snapshot, peer)
                    .ok()
                    .flatten()
                    .map(|(_, permission)| permission),
            })
        })?;
        #[cfg(any(test, feature = "fault-hooks"))]
        self.fault_hooks
            .check(crate::store::FaultPoint::HubHelloAfterSnapshot);
        Ok(snapshot)
    }

    /// Sample before beginning the repeated store read. Failure must stop the hello.
    pub fn hub_hello_revision(&self) -> Option<u64> {
        self.hub_hello_revision.lock().ok().map(|r| *r)
    }

    /// Poll the stream before its first accepted hello byte. The poll must not
    /// access the store: a committing writer can be waiting for this lock.
    pub fn if_hub_hello_revision<T>(&self, expected: u64, poll: impl FnOnce() -> T) -> Option<T> {
        let revision = self.hub_hello_revision.lock().ok()?;
        (*revision == expected).then(poll)
    }

    /// Commit a write that changed what a hello could say. Lock order is the
    /// immediate SQLite transaction, then any session guard, then this lock.
    /// A failed commit can have landed, so invalidate the revision on error too.
    pub(super) fn commit_hub_hello(&self, tx: rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
        let mut revision = self.hub_hello_revision.lock().map_err(|_| {
            domain_error(StoreDomain::Rendezvous, "hub hello revision lock poisoned")
        })?;
        let next = revision
            .checked_add(1)
            .ok_or_else(|| domain_error(StoreDomain::Rendezvous, "hub hello revision exhausted"))?;
        let result = tx.commit();
        *revision = next;
        result
    }

    pub fn hub_effective_role(&self, own: &str) -> Result<EffectiveHubRole, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        self.fault_hooks.check(crate::store::FaultPoint::HubRead);
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            read_effective(&snapshot, || Ok(own.to_owned()))
        })
    }
}

#[cfg(test)]
#[path = "hub_local_tests.rs"]
mod tests;
