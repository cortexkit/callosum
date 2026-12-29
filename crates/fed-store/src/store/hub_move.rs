//! The choice of the main computer that a person was asked about, and the pending
//! key of the hold on Fonso moves that protects it until it is saved.

use super::*;
use fed_core::frame::HubChoice;

/// The recorded choice and the wanted computer, as they were when the question was
/// put together. A write goes through only if both are still the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubMovePlan {
    own: PublicKey,
    peer: Option<PublicKey>,
    choice: Option<HubChoice>,
    target: Target,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    /// The number of this pairing with another computer.
    pairing: Option<i64>,
    /// The saved name.
    name: Option<String>,
    eligible: bool,
}

impl HubMovePlan {
    pub fn choice(&self) -> Option<&HubChoice> {
        self.choice.as_ref()
    }

    pub fn target_name(&self) -> Option<&str> {
        self.target.name.as_deref()
    }

    pub fn target_is_eligible(&self) -> bool {
        self.target.eligible
    }

    /// Why the plan doesn't hold any more, if it doesn't.
    fn overtaken(&self, conn: &rusqlite::Connection) -> rusqlite::Result<Option<HubMoveWrite>> {
        let choice = hub::read(conn)?.map(|hub| hub.choice);
        if choice != self.choice {
            return Ok(Some(HubMoveWrite::ChoiceChanged(
                choice.and_then(|choice| choice.fingerprint),
            )));
        }
        let target = target(conn, self.own, self.peer)?;
        Ok(
            if !target.eligible || target.pairing != self.target.pairing {
                Some(HubMoveWrite::TargetChanged)
            } else if target.name != self.target.name {
                Some(HubMoveWrite::NameChanged)
            } else {
                None
            },
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubMoveWrite {
    Done,
    /// Another choice was recorded meanwhile, even if it names the same computer
    /// again. Holds the computer that it names, if any.
    ChoiceChanged(Option<String>),
    TargetChanged,
    NameChanged,
    HoldEnded,
    /// Another key than the caller's is pending, or none.
    NotPending,
}

fn target(
    conn: &rusqlite::Connection,
    own: PublicKey,
    peer: Option<PublicKey>,
) -> rusqlite::Result<Target> {
    let Some(peer) = peer else {
        return Ok(Target {
            pairing: None,
            name: rendezvous::own_registry_name_conn(conn, own)?,
            eligible: !rendezvous::rdv_is_tombstoned_conn(conn, &own.to_hex())?,
        });
    };
    Ok(Target {
        pairing: conn
            .query_row(
                "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
                [peer.to_hex()],
                |row| row.get(0),
            )
            .optional()?,
        name: paired_devices::paired_device_name_conn(conn, peer)?,
        eligible: hub::may_be_hub(conn, peer)?,
    })
}

impl FedStore {
    /// `peer` is the wanted computer, or `None` for this one.
    pub fn hub_move_plan(
        &self,
        own: PublicKey,
        peer: Option<PublicKey>,
    ) -> Result<HubMovePlan, StoreError> {
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            Ok(HubMovePlan {
                own,
                peer,
                choice: hub::read(&snapshot)?.map(|hub| hub.choice),
                target: target(&snapshot, own, peer)?,
            })
        })
    }

    /// Save the request key before Agents and Projects is asked for the hold. Fails
    /// while another key is pending.
    pub fn hub_move_begin(
        &self,
        plan: &HubMovePlan,
        request_key: &str,
    ) -> Result<HubMoveWrite, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if let Some(overtaken) = plan.overtaken(&tx)? {
                return Ok(overtaken);
            }
            tx.execute(
                "INSERT INTO hub_move_pending (singleton, request_key) VALUES (1, ?1)",
                [request_key],
            )?;
            tx.commit()?;
            Ok(HubMoveWrite::Done)
        })
    }

    /// Write the choice and delete the pending key in one transaction. So a key that
    /// is still pending proves that its choice was never written.
    pub fn hub_move_commit(
        &self,
        plan: &HubMovePlan,
        request_key: &str,
        hold_until_ms: i64,
    ) -> Result<HubMoveWrite, StoreError> {
        let written = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            // Read the clock only here, because waiting for the transaction takes time.
            if sql_integer(fed_core::time::now_ms())? >= hold_until_ms {
                return Ok(HubMoveWrite::HoldEnded);
            }
            if let Some(overtaken) = plan.overtaken(&tx)? {
                return Ok(overtaken);
            }
            let pending = tx.execute(
                "DELETE FROM hub_move_pending WHERE request_key = ?1",
                [request_key],
            )?;
            if pending == 0 {
                return Ok(HubMoveWrite::NotPending);
            }
            let own = plan.own.fingerprint();
            let wanted = plan.peer.unwrap_or(plan.own).fingerprint();
            hub::choose(&tx, hub::read(&tx)?, Some(&wanted), &own)?;
            tx.commit()?;
            Ok(HubMoveWrite::Done)
        });
        // After an error the choice may be written all the same, so readers look again.
        if matches!(written, Ok(HubMoveWrite::Done) | Err(_)) {
            self.management_signals.hub_changed();
        }
        written
    }

    pub fn hub_move_pending(&self) -> Result<Option<String>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row("SELECT request_key FROM hub_move_pending", [], |row| {
                row.get(0)
            })
            .optional()
        })
    }

    /// Forget a key whose choice wasn't written, once no hold can remain under it.
    pub fn hub_move_forget(&self, request_key: &str) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM hub_move_pending WHERE request_key = ?1",
                [request_key],
            )
            .map(drop)
        })
    }
}

#[cfg(test)]
#[path = "hub_move_tests.rs"]
mod tests;
