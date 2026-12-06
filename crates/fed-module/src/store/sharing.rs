use super::*;
use std::collections::HashMap;

pub(crate) type SharingApprovals = BTreeMap<(String, String), crate::sharing::Approval>;

pub(crate) enum SharingWrite {
    Saved,
    NoPeer,
    PairingChanged,
}

fn sharing_pairing_coordinates_conn(
    conn: &rusqlite::Connection,
    peer: PublicKey,
) -> rusqlite::Result<Option<(u64, i64)>> {
    conn.query_row(
        "SELECT roster_version, ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()],
        |row| Ok((nonnegative_i64(row.get(0)?, "roster_version")?, row.get(1)?)),
    )
    .optional()
}

impl FedStore {
    pub fn sharing_approvals(&self, peer: PublicKey) -> Result<SharingApprovals, StoreError> {
        self.store
            .with_conn(|conn| sharing_approvals_conn(conn, peer))
    }

    pub(crate) fn sharing_approvals_many(
        &self,
        peers: &[PublicKey],
    ) -> Result<HashMap<PublicKey, SharingApprovals>, StoreError> {
        if peers.is_empty() {
            return Ok(HashMap::new());
        }
        let keys: Vec<_> = peers.iter().map(|key| key.to_hex()).collect();
        let by_hex: HashMap<_, _> = keys
            .iter()
            .zip(peers)
            .map(|(hex, key)| (hex.as_str(), *key))
            .collect();
        self.store.with_conn(|conn| {
            let snapshot = conn.unchecked_transaction()?;
            let mut approvals: HashMap<PublicKey, SharingApprovals> = HashMap::new();
            // Bound SQL parameters independently of the size of the roster.
            for keys in keys.chunks(400) {
                let placeholders = std::iter::repeat_n("?", keys.len()).collect::<Vec<_>>().join(",");
                let mut stmt = snapshot.prepare(&format!(
                    "SELECT peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind
                     FROM peer_sharing WHERE peer_pubkey_hex IN ({placeholders})"
                ))?;
                let mut rows = stmt.query(rusqlite::params_from_iter(keys))?;
                while let Some(row) = rows.next()? {
                    let hex: String = row.get(0)?;
                    let module: String = row.get(1)?;
                    let share: String = row.get(2)?;
                    let json: String = row.get(3)?;
                    let digest: String = row.get(4)?;
                    let kind: String = row.get(5)?;
                    if let (Some(key), Some(approval)) = (by_hex.get(hex.as_str()),
                        decode_approval(&module, &share, &json, &digest, &kind)) {
                        approvals.entry(*key).or_default().insert((module, share), approval);
                    }
                }
            }
            snapshot.commit()?;
            Ok(approvals)
        })
    }

    pub(crate) fn sharing_pairing_coordinates(
        &self,
        peer: PublicKey,
    ) -> Result<Option<(u64, i64)>, StoreError> {
        self.store
            .with_conn(|conn| sharing_pairing_coordinates_conn(conn, peer))
    }

    #[cfg(test)]
    pub(crate) fn sharing_set(
        &self,
        peer: PublicKey,
        module: &str,
        share: &str,
        operations: Option<&BTreeSet<String>>,
    ) -> Result<bool, StoreError> {
        let Some(expected) = self.sharing_pairing_coordinates(peer)? else {
            return Ok(false);
        };
        Ok(matches!(
            self.sharing_set_if_current(peer, expected, module, share, operations)?,
            SharingWrite::Saved
        ))
    }

    pub(crate) fn sharing_set_if_current(
        &self,
        peer: PublicKey,
        expected: (u64, i64),
        module: &str,
        share: &str,
        operations: Option<&BTreeSet<String>>,
    ) -> Result<SharingWrite, StoreError> {
        let write = self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            // A CLI pairing can commit before the runtime publishes the new
            // roster. An older prompt must not write into the new pairing.
            match sharing_pairing_coordinates_conn(&tx, peer)? {
                None => return Ok(SharingWrite::NoPeer),
                Some(current) if current != expected => return Ok(SharingWrite::PairingChanged),
                Some(_) => {}
            }
            let kind = match operations {
                None => "off",
                Some(_) if crate::sharing::automatic_share(module, share).is_some_and(crate::sharing::AutomaticShare::follows_declaration) => "all_declared",
                Some(_) => "snapshot",
            };
            let empty = BTreeSet::new();
            let operations = operations.unwrap_or(&empty);
            let json = serde_json::to_string(operations).expect("operation set");
            tx.execute("INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(peer_pubkey_hex, module, share) DO UPDATE SET approved_operations = excluded.approved_operations, approved_digest = excluded.approved_digest, approval_kind = excluded.approval_kind",
                rusqlite::params![peer.to_hex(), module, share, json, crate::sharing::operation_digest(operations), kind])?;
            tx.commit()?;
            Ok(SharingWrite::Saved)
        })?;
        if matches!(write, SharingWrite::Saved) {
            // A switch is part of the pairing's state: wake the watches that
            // show it (`callosum.paired_devices_watch` reports each switch).
            self.management_signals.pairing_changed();
        }
        Ok(write)
    }
}

pub(super) fn sharing_approvals_conn(
    conn: &rusqlite::Connection,
    peer: PublicKey,
) -> rusqlite::Result<SharingApprovals> {
    let mut stmt = conn.prepare("SELECT module, share, approved_operations, approved_digest, approval_kind FROM peer_sharing WHERE peer_pubkey_hex = ?1")?;
    let rows = stmt.query_map([peer.to_hex()], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
        ))
    })?;
    let mut approvals = BTreeMap::new();
    for row in rows {
        let (module, share, json, digest, kind) = row?;
        if let Some(approval) = decode_approval(&module, &share, &json, &digest, &kind) {
            approvals.insert((module, share), approval);
        }
    }
    Ok(approvals)
}

fn decode_approval(
    module: &str,
    share: &str,
    json: &str,
    digest: &str,
    kind: &str,
) -> Option<crate::sharing::Approval> {
    match kind {
        "off" => Some(crate::sharing::Approval::Off),
        "all_declared"
            if crate::sharing::automatic_share(module, share)
                .is_some_and(crate::sharing::AutomaticShare::follows_declaration) =>
        {
            Some(crate::sharing::Approval::AllDeclared)
        }
        // A corrupt or inconsistent snapshot never grants authority.
        "snapshot" => serde_json::from_str::<BTreeSet<String>>(json)
            .ok()
            .filter(|ops| crate::sharing::operation_digest(ops) == digest)
            .map(|ops| crate::sharing::Approval::snapshot(module, share, ops)),
        _ => None,
    }
}

/// Pairing approves automatic shares even before their modules are installed.
/// Call after `roster_cli_compare_and_grant_tx` clears the previous switches.
pub(super) fn enable_paired_automatic_shares_tx(
    tx: &rusqlite::Transaction<'_>,
    peer: &str,
) -> rusqlite::Result<()> {
    for automatic in crate::sharing::AUTOMATIC_SHARES {
        let (operations, kind) = match automatic.approval() {
            crate::sharing::Approval::AllDeclared => (BTreeSet::new(), "all_declared"),
            crate::sharing::Approval::Snapshot(ops) => (ops, "snapshot"),
            crate::sharing::Approval::Off => unreachable!("automatic approval is enabled"),
        };
        let digest = if kind == "all_declared" {
            String::new()
        } else {
            crate::sharing::operation_digest(&operations)
        };
        tx.execute(
        "INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(peer_pubkey_hex, module, share) DO UPDATE SET approval_kind = excluded.approval_kind, approved_operations = excluded.approved_operations, approved_digest = excluded.approved_digest",
        rusqlite::params![peer, automatic.module, automatic.share, serde_json::to_string(&operations).expect("operation set"), digest, kind],
        )?;
    }
    Ok(())
}
