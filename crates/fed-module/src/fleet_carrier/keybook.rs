use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{DeviceKey, KeyBook};
use serde_json::{json, Value};

use super::{
    membership::{view_matches_hub, HubMembers, HubProjection},
    FleetCarrier,
};
use crate::{
    roster::DeviceClass,
    runtime::{PeerKeys, FLEET_RECORD_KIND},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct FleetKeyBook {
    pub devices: BTreeMap<String, DeviceKey>,
    pub computers: BTreeMap<String, BTreeSet<[u8; 32]>>,
    pub paired_computers: BTreeSet<String>,
    pub membership: Option<Arc<HubMembers>>,
}

impl KeyBook for FleetKeyBook {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.devices.get(fingerprint).cloned()
    }

    fn computer(&self, box_id: &str) -> Vec<[u8; 32]> {
        self.computers
            .get(box_id)
            .into_iter()
            .flatten()
            .copied()
            .collect()
    }
}

impl FleetKeyBook {
    pub(super) fn wire(&self) -> Value {
        let devices: Vec<_> = self.devices.iter().map(|(fingerprint, key)| {
            let mut row = json!({"fingerprint":fingerprint,"public_key_b64url":URL_SAFE_NO_PAD.encode(&key.public_key),"registered_at_ms":key.registered_at_ms});
            if let Some(removed_after) = key.removed_after { row["removed_after"] = json!(removed_after); }
            row
        }).collect();
        let computers: Vec<_> = self.computers.iter().map(|(id, keys)| json!({"box_id": id, "public_keys_b64url":keys.iter().map(|key| URL_SAFE_NO_PAD.encode(key)).collect::<Vec<_>>()})).collect();
        json!({"devices": devices, "computers": computers})
    }
}

// Announcements persist the latest version per kind. Keep rotations seen in
// this process, but never carry a key across a changed pairing or machine id.
type PairingBinding = (String, String, String);
type KeyMismatch = ([u8; 32], [u8; 32]);

#[derive(Default)]
pub(super) struct ComputerHistory {
    paired: BTreeMap<PairingBinding, BTreeSet<[u8; 32]>>,
    own: BTreeSet<[u8; 32]>,
    /// This computer's latest known key, kept while the vault is away.
    own_current: Option<[u8; 32]>,
    mismatches: BTreeMap<PairingBinding, KeyMismatch>,
}

fn verification_key(record: &fed_core::frame::KeyRecord) -> Option<[u8; 32]> {
    let key = record.get(FLEET_RECORD_KIND)?;
    hex::decode(&key.public).ok()?.try_into().ok()
}

impl FleetCarrier {
    pub(super) fn book(&self) -> Result<FleetKeyBook, String> {
        let mut history = self.keybook.lock().unwrap_or_else(|p| p.into_inner());
        let devices = self.store.fleet_device_keys().map_err(|e| e.to_string())?;
        let members = self.membership.view_for_hub(|installed_hub_id| {
            self.runtime
                .as_ref()
                .and_then(|runtime| runtime.hub_read().ok())
                .is_some_and(|body| view_matches_hub(installed_hub_id, &HubProjection::from(&body)))
        });
        let peers = self
            .runtime
            .as_ref()
            .map_or_else(Vec::new, |runtime| runtime.peer_keys_read());
        let own = self
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.announced_own_keys())
            .as_ref()
            .and_then(verification_key);
        let mut book = history.build(&self.machine, peers, own, members);
        book.devices = devices;
        Ok(book)
    }
}

impl ComputerHistory {
    pub(super) fn build(
        &mut self,
        machine: &str,
        peers: Vec<PeerKeys>,
        own: Option<[u8; 32]>,
        membership: Option<Arc<HubMembers>>,
    ) -> FleetKeyBook {
        let mut book = FleetKeyBook {
            membership,
            ..FleetKeyBook::default()
        };
        let mut still_paired = BTreeSet::new();
        let mut mismatches = BTreeMap::new();
        for peer in peers {
            let Some(box_id) = peer.machine_id else {
                continue;
            };
            if box_id == machine || peer.device_class != Some(DeviceClass::Computer) {
                continue;
            }
            book.paired_computers.insert(box_id.clone());
            let binding = (peer.public_key.to_hex(), peer.pairing_id, box_id.clone());
            let hello_key = peer.key_record.as_ref().and_then(verification_key);
            if let Some(key) = hello_key {
                self.paired.entry(binding.clone()).or_default().insert(key);
            }
            still_paired.insert(binding.clone());
            let member = book
                .membership
                .as_ref()
                .and_then(|view| view.members.get(&box_id));
            if member.is_some_and(|row| row.removed) {
                continue;
            }
            if let Some(keys) = self.paired.get(&binding) {
                book.computers
                    .entry(box_id.clone())
                    .or_default()
                    .extend(keys);
            }
            if let (Some(hello), Some(member)) = (hello_key, member) {
                if let Some(current) = member.key.current {
                    if hello == current.0 {
                        book.computers
                            .entry(box_id)
                            .or_default()
                            .extend(member.key.history.iter().map(|old| old.key.0));
                    } else {
                        let mismatch = (hello, current.0);
                        if self.mismatches.get(&binding) != Some(&mismatch) {
                            tracing::warn!(target: "runtime", machine_id = %box_id,
                                "hub member key does not match the paired computer's hello; ignoring hub key history");
                        }
                        mismatches.insert(binding, mismatch);
                    }
                }
            }
        }
        self.paired
            .retain(|binding, _| still_paired.contains(binding));
        self.mismatches = mismatches;
        if let Some(key) = own {
            self.own.insert(key);
            self.own_current = Some(key);
        }
        if let Some(current) = self.own_current {
            let mut keys = self.own.clone();
            // The hub's history covers rotations before this process started,
            // so this computer's older revokes still verify. As for paired
            // computers, it counts only if the row names the key we know.
            let member = book
                .membership
                .as_ref()
                .and_then(|view| view.members.get(machine))
                .filter(|row| !row.removed && row.key.current.is_some_and(|key| key.0 == current));
            if let Some(member) = member {
                keys.extend(member.key.history.iter().map(|old| old.key.0));
            }
            book.computers.insert(machine.to_owned(), keys);
        }
        book
    }
}
