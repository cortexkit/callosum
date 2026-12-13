use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{DeviceKey, KeyBook};
use serde_json::{json, Value};

use super::FleetCarrier;
use crate::{roster::DeviceClass, runtime::FLEET_RECORD_KIND};

#[derive(Clone, Debug, Default)]
pub(super) struct FleetKeyBook {
    pub devices: BTreeMap<String, DeviceKey>,
    pub computers: BTreeMap<String, BTreeSet<[u8; 32]>>,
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

#[derive(Default)]
pub(super) struct ComputerHistory {
    paired: BTreeMap<PairingBinding, BTreeSet<[u8; 32]>>,
    own: BTreeSet<[u8; 32]>,
}

fn verification_key(record: &fed_core::frame::KeyRecord) -> Option<[u8; 32]> {
    let key = record.get(FLEET_RECORD_KIND)?;
    hex::decode(&key.public).ok()?.try_into().ok()
}

impl FleetCarrier {
    pub(super) fn book(&self) -> Result<FleetKeyBook, String> {
        let mut history = self.keybook.lock().unwrap_or_else(|p| p.into_inner());
        let devices = self.store.fleet_device_keys().map_err(|e| e.to_string())?;
        let mut still_paired = BTreeSet::new();
        for peer in self
            .runtime
            .as_ref()
            .map_or_else(Vec::new, |runtime| runtime.peer_keys_read())
        {
            let Some(box_id) = peer.machine_id else {
                continue;
            };
            if peer.device_class != Some(DeviceClass::Computer) {
                continue;
            }
            let binding = (peer.public_key.to_hex(), peer.pairing_id, box_id);
            if let Some(key) = peer.key_record.as_ref().and_then(verification_key) {
                history
                    .paired
                    .entry(binding.clone())
                    .or_default()
                    .insert(key);
            }
            still_paired.insert(binding);
        }
        history
            .paired
            .retain(|binding, _| still_paired.contains(binding));
        let mut computers = unpaired_fleet_member_keys();
        for ((_, _, box_id), keys) in &history.paired {
            computers.entry(box_id.clone()).or_default().extend(keys);
        }
        if let Some(key) = self
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.announced_own_keys())
            .as_ref()
            .and_then(verification_key)
        {
            history.own.insert(key);
        }
        computers.remove(&self.machine);
        if !history.own.is_empty() {
            computers.insert(self.machine.clone(), history.own.clone());
        }
        Ok(FleetKeyBook { devices, computers })
    }
}

fn unpaired_fleet_member_keys() -> BTreeMap<String, BTreeSet<[u8; 32]>> {
    BTreeMap::new()
}
