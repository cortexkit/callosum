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
    /// The local hub generation before the join, as exact text from ck-bus.
    pub generation: String,
    pub pin: Option<HubPin>,
    pub pending_leave: Option<PendingHubLeave>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingHubLeave {
    pub request_key: String,
    pub reservation_id: String,
    pub own_hub_id: String,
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
