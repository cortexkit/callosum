use super::*;
use crate::hub::UnconfirmedSelfChoice;
use fed_core::frame::{HubAnnouncement, HubChoice, HubPin};

fn read(conn: &rusqlite::Connection) -> rusqlite::Result<Option<HubAnnouncement>> {
    conn.query_row(
        "SELECT kind, fingerprint, generation, set_by, spki_sha256, leaf_port FROM hub WHERE singleton = 1",
        [],
        |row| {
            let spki: Option<String> = row.get(4)?;
            Ok(HubAnnouncement {
                choice: HubChoice {
                    kind: row.get(0)?, fingerprint: row.get(1)?,
                    generation: row.get(2)?, set_by: row.get(3)?,
                },
                pin: match spki {
                    Some(spki_sha256) => Some(HubPin { spki_sha256, leaf_port: row.get(5)? }),
                    None => None,
                },
            })
        },
    ).optional()
}

fn write(conn: &rusqlite::Connection, hub: &HubAnnouncement) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO hub (singleton, kind, fingerprint, generation, set_by, spki_sha256, leaf_port)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(singleton) DO UPDATE SET
         kind = excluded.kind, fingerprint = excluded.fingerprint, generation = excluded.generation,
         set_by = excluded.set_by, spki_sha256 = excluded.spki_sha256, leaf_port = excluded.leaf_port",
        rusqlite::params![hub.choice.kind, hub.choice.fingerprint, hub.choice.generation,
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
        "SELECT EXISTS(SELECT 1 FROM hub WHERE kind = 'computer' AND fingerprint = ?1),
                NOT EXISTS(SELECT 1 FROM hub)
                AND NOT EXISTS(SELECT 1 FROM roster WHERE device_class = ?2)",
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

/// Called only inside the session-facts transaction, after its pairing checks.
pub(super) fn merge(
    conn: &rusqlite::Connection,
    sender: &str,
    incoming: &HubAnnouncement,
) -> rusqlite::Result<bool> {
    if incoming.choice.kind == "hosted" {
        return Ok(false);
    }
    let old = read(conn)?;
    let mut next = match &old {
        Some(old) if !incoming.choice.supersedes(&old.choice) => old.clone(),
        _ => HubAnnouncement {
            choice: incoming.choice.clone(),
            pin: None,
        },
    };
    if next.choice.fingerprint.as_deref() == Some(sender)
        && incoming.choice.fingerprint == next.choice.fingerprint
    {
        // Only the hub itself can withdraw its TLS identity. A forwarded
        // choice without a pin says nothing about the hub's current server.
        next.pin = incoming.pin.clone();
    }
    let changed = old.as_ref() != Some(&next);
    if changed {
        write(conn, &next)?;
    }
    Ok(changed)
}

impl FedStore {
    pub fn hub_read(&self) -> Result<Option<HubAnnouncement>, StoreError> {
        #[cfg(test)]
        self.fault_hooks.check(crate::store::FaultPoint::HubRead);
        self.store.with_conn(read)
    }

    pub(crate) fn hub_can_set_self_unconfirmed(&self, own: &str) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            Ok(unconfirmed_self_choice(conn, own)? != UnconfirmedSelfChoice::ConfirmationRequired)
        })
    }

    pub(crate) fn hub_set_self_unconfirmed(
        &self,
        own: &str,
    ) -> Result<UnconfirmedSelfChoice, StoreError> {
        let outcome = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let outcome = unconfirmed_self_choice(&tx, own)?;
            if outcome != UnconfirmedSelfChoice::FirstChoice {
                return Ok(outcome);
            }
            write(
                &tx,
                &HubAnnouncement {
                    choice: HubChoice {
                        kind: "computer".into(),
                        fingerprint: Some(own.into()),
                        generation: 1,
                        set_by: own.into(),
                    },
                    pin: None,
                },
            )?;
            tx.commit()?;
            Ok(outcome)
        })?;
        if outcome == UnconfirmedSelfChoice::FirstChoice {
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
        let changed = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            if let Some(peer) = peer {
                let Some(entry) = super::roster::roster_entry_conn(&tx, &peer.to_hex())? else {
                    return Ok(false);
                };
                if !entry.effective_verified()
                    || entry.device_class != Some(DeviceClass::Computer)
                    || super::rendezvous::rdv_is_tombstoned_conn(&tx, &peer.to_hex())?
                {
                    return Ok(false);
                }
            }
            let old = read(&tx)?;
            let generation = old
                .as_ref()
                .map_or(0, |hub| hub.choice.generation)
                .checked_add(1)
                .filter(|v| i64::try_from(*v).is_ok())
                .ok_or_else(|| {
                    rusqlite::Error::InvalidParameterName("hub generation exhausted".into())
                })?;
            let pin = old
                .filter(|hub| hub.choice.fingerprint.as_deref() == fingerprint)
                .and_then(|hub| hub.pin);
            write(
                &tx,
                &HubAnnouncement {
                    choice: HubChoice {
                        kind: if fingerprint.is_some() {
                            "computer"
                        } else {
                            "none"
                        }
                        .into(),
                        fingerprint: fingerprint.map(str::to_owned),
                        generation,
                        set_by: set_by.into(),
                    },
                    pin,
                },
            )?;
            tx.commit()?;
            Ok(true)
        })?;
        if changed {
            self.management_signals.hub_changed();
        }
        Ok(changed)
    }

    pub fn hub_update_local_pin(&self, own: &str, pin: Option<HubPin>) -> Result<bool, StoreError> {
        let changed = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let Some(mut hub) = read(&tx)? else {
                return Ok(false);
            };
            if hub.choice.fingerprint.as_deref() != Some(own) || hub.pin == pin {
                return Ok(false);
            }
            hub.pin = pin;
            write(&tx, &hub)?;
            tx.commit()?;
            Ok(true)
        })?;
        if changed {
            self.management_signals.hub_changed();
        }
        Ok(changed)
    }
}
