use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalOtherDevice {
    pub x25519_pubkey_hex: String,
    pub ed25519_pubkey_hex: Option<String>,
    pub enrollment_id: Option<String>,
    pub platform: Option<String>,
    pub name: Option<String>,
    pub complete: bool,
    pub superseded: bool,
}

impl RemovalOtherDevice {
    pub fn target(&self) -> Option<RemovalOtherTarget> {
        if !self.complete {
            return None;
        }
        Some(RemovalOtherTarget {
            keys: RemovalOtherKeys {
                x25519_pubkey_hex: self.x25519_pubkey_hex.clone(),
                ed25519_pubkey_hex: self.ed25519_pubkey_hex.clone()?,
            },
            enrollment_id: self.enrollment_id.clone()?,
            kind: RemovalOtherKind::from_platform(self.platform.as_deref()?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalOtherDeviceList {
    pub binding: Option<String>,
    pub whole: bool,
    pub rows: Vec<RemovalOtherDevice>,
    selected: bool,
}

impl RemovalOtherDeviceList {
    /// `binding` must come from the live connection's stored-snapshot marker.
    pub fn usable_for(&self, binding: &str) -> bool {
        self.whole && self.selected && self.binding.as_deref() == Some(binding)
    }

    pub fn check(&self, target: &RemovalOtherTarget) -> Result<(), RemovalOtherWriteResult> {
        let Some(row) = self
            .rows
            .iter()
            .find(|row| row.x25519_pubkey_hex == target.keys.x25519_pubkey_hex)
        else {
            return Err(RemovalOtherWriteResult::TargetMissing);
        };
        if row.target().as_ref() != Some(target) {
            return Err(RemovalOtherWriteResult::TargetChanged);
        }
        Ok(())
    }
}

impl FedStore {
    pub fn removal_other_device_list(&self) -> Result<RemovalOtherDeviceList, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Deferred)?;
            let list = read(&tx)?;
            tx.commit()?;
            Ok(list)
        })
    }

    pub fn removal_other_device_list_for(
        &self,
        account: &str,
        live_binding: &str,
    ) -> Result<Option<RemovalOtherDeviceList>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Deferred)?;
            let list = usable_list(&tx, Some(live_binding), account)?;
            tx.commit()?;
            Ok(list)
        })
    }
}

pub(super) fn read(conn: &rusqlite::Connection) -> rusqlite::Result<RemovalOtherDeviceList> {
    let binding: Option<String> = conn
        .query_row(
            "SELECT binding FROM qr_account_snapshot WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let selected = binding.is_some() && binding == pairing::selected_binding(conn)?;
    let whole = read_field(conn, DEVICE_LIST_IS_WHOLE)?.is_some();
    let mut list = RemovalOtherDeviceList {
        binding,
        whole,
        rows: Vec::new(),
        selected,
    };
    if !selected {
        return Ok(list);
    }
    let mut query = conn.prepare_cached(
        "SELECT d.peer_pubkey_hex, k.ed25519_pubkey_hex, p.enrollment_id, p.platform,
                d.name, p.supersession_generation, s.superseded_through_generation
         FROM qr_account_devices d
         LEFT JOIN rdv_registry_approval_keys k ON k.peer_pubkey_hex = d.peer_pubkey_hex
             AND k.binding = ?1
         LEFT JOIN rdv_registry_platform p ON p.peer_pubkey_hex = d.peer_pubkey_hex
              AND p.peer_pubkey_hex IS NOT (SELECT public_key_hex FROM fed_identity WHERE id = 0)
         LEFT JOIN rdv_supersession s ON s.peer_pubkey_hex = d.peer_pubkey_hex
         ORDER BY d.peer_pubkey_hex",
    )?;
    let mut rows = query.query([&list.binding])?;
    while let Some(row) = rows.next()? {
        let key: String = row.get(0)?;
        let ed25519: Option<String> = row.get(1)?;
        let enrollment_id: Option<String> = row.get(2)?;
        let listed_generation = generation(row.get(5)?)?;
        let stored_generation = generation(row.get(6)?)?;
        // Compare numbers, and keep an absent generation distinct from zero.
        let superseded = rendezvous::rdv_is_tombstoned_conn(conn, &key)?
            || stored_generation
                .is_some_and(|stored| listed_generation.is_none_or(|listed| listed < stored));
        list.rows.push(RemovalOtherDevice {
            complete: !superseded
                && PublicKey::from_hex(&key).is_ok()
                && ed25519.as_deref().is_some_and(|key| !key.is_empty())
                && enrollment_id.as_deref().is_some_and(|id| !id.is_empty()),
            superseded,
            x25519_pubkey_hex: key,
            ed25519_pubkey_hex: ed25519,
            enrollment_id,
            platform: row.get(3)?,
            name: row.get(4)?,
        });
    }
    Ok(list)
}

fn generation(value: Option<String>) -> rusqlite::Result<Option<u64>> {
    value
        .map(|value| {
            value.parse().map_err(|error| {
                core::domain_error(
                    StoreDomain::Supersession,
                    &format!("supersession generation is invalid: {error}"),
                )
            })
        })
        .transpose()
}
