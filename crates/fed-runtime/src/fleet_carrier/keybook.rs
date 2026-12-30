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
    store::FleetRecordKeys,
};

/// The keys this computer knows. It is not a [`KeyBook`] itself, because
/// records and results are checked against different computer keys: use
/// [`Self::records`] or [`Self::results`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct FleetKeyBook {
    pub devices: BTreeMap<String, DeviceKey>,
    pub devices_without_own_apps: Option<BTreeMap<String, DeviceKey>>,
    pub own_app_boxes: BTreeMap<String, String>,
    /// Keys that sign without asking the person. They count only for a grant,
    /// and only guards that ask for them learn them.
    pub tap_devices: BTreeMap<String, DeviceKey>,
    /// Keys of this computer and of the ones paired with it now.
    pub computers: FleetRecordKeys,
    /// Keys that paired computers announced and that are no longer current:
    /// the computer has left, was paired again, or changed its key.
    pub departed: FleetRecordKeys,
    /// Other computers that are paired here now and trusted: neither unpaired,
    /// nor removed from the account, nor missing from its list.
    pub paired_computers: BTreeSet<String>,
    pub membership: Option<Arc<HubMembers>>,
}

/// For grants, removals and settings. A computer's signature counts only on a
/// removal, which can only take permissions away, so the keys of computers
/// that have left are safe here, and their old removals still need them.
#[derive(Clone, Copy)]
pub(super) struct RecordKeys<'a> {
    book: &'a FleetKeyBook,
    departed: bool,
}

impl KeyBook for RecordKeys<'_> {
    fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.book.devices.get(fingerprint).cloned()
    }

    fn tap_device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.book.tap_devices.get(fingerprint).cloned()
    }

    fn computer(&self, box_id: &str) -> Vec<[u8; 32]> {
        let departed = self.departed.then_some(&self.book.departed);
        let keys: BTreeSet<_> = [Some(&self.book.computers), departed]
            .into_iter()
            .flatten()
            .filter_map(|keys| keys.get(box_id))
            .flatten()
            .copied()
            .collect();
        keys.into_iter().collect()
    }
}

/// For results. What a computer that has left reports about itself no longer
/// counts, so this has only the current keys.
#[derive(Clone, Copy)]
pub(super) struct ResultKeys<'a>(&'a FleetKeyBook);

impl KeyBook for ResultKeys<'_> {
    /// Only computers sign results.
    fn device(&self, _: &str) -> Option<DeviceKey> {
        None
    }

    fn computer(&self, box_id: &str) -> Vec<[u8; 32]> {
        self.0
            .computers
            .get(box_id)
            .into_iter()
            .flatten()
            .copied()
            .collect()
    }
}

impl FleetKeyBook {
    pub(super) fn records(&self) -> RecordKeys<'_> {
        RecordKeys {
            book: self,
            departed: true,
        }
    }

    /// [`Self::records`] without the keys of computers that have left.
    pub(super) fn current_records(&self) -> RecordKeys<'_> {
        RecordKeys {
            book: self,
            departed: false,
        }
    }

    pub(super) fn results(&self) -> ResultKeys<'_> {
        ResultKeys(self)
    }

    /// Add every key ever announced here, leaving out those that are current.
    /// `machine` is this computer, whose own keys never come from announcements.
    pub(super) fn add_departed(&mut self, machine: &str, mut seen: FleetRecordKeys) {
        seen.remove(machine);
        for (id, keys) in &mut seen {
            if let Some(current) = self.computers.get(id) {
                keys.retain(|key| !current.contains(key));
            }
        }
        seen.retain(|_, keys| !keys.is_empty());
        self.departed = seen;
    }

    /// Whether this is another computer that is paired here now, and that the hub
    /// doesn't say was removed. The rows of the others stay for their old
    /// removals, and a new permission mustn't name them.
    fn is_paired_now(&self, box_id: &str) -> bool {
        let is_removed = self
            .membership
            .as_ref()
            .and_then(|view| view.members.get(box_id))
            .is_some_and(|row| row.removed);
        self.paired_computers.contains(box_id) && !is_removed
    }

    /// The book guards read. They check records with it, never results. A reader
    /// that doesn't take second keys must not learn that there are any: it might
    /// refuse the whole book, or take them for keys that ask the person.
    pub(super) fn wire(&self, takes_taps: bool, takes_own_apps: bool) -> Value {
        let devices = if takes_own_apps {
            device_rows(&self.devices, Some(&self.own_app_boxes))
        } else {
            device_rows(
                self.devices_without_own_apps
                    .as_ref()
                    .unwrap_or(&self.devices),
                None,
            )
        };
        let ids: BTreeSet<_> = self.computers.keys().chain(self.departed.keys()).collect();
        let computers: Vec<_> = ids
            .into_iter()
            .map(|id| {
                let keys: Vec<_> = self
                    .records()
                    .computer(id)
                    .iter()
                    .map(|key| URL_SAFE_NO_PAD.encode(key))
                    .collect();
                let mut row = json!({"box_id": id, "public_keys_b64url": keys});
                if self.is_paired_now(id) {
                    row["paired"] = json!(true);
                }
                row
            })
            .collect();
        let mut book = json!({"devices": devices, "computers": computers});
        if takes_taps {
            book["tap_devices"] = json!(device_rows(&self.tap_devices, None));
        }
        book
    }
}

fn device_rows(
    keys: &BTreeMap<String, DeviceKey>,
    own_apps: Option<&BTreeMap<String, String>>,
) -> Vec<Value> {
    keys.iter().map(|(fingerprint, key)| {
        let mut row = json!({"fingerprint":fingerprint,"public_key_b64url":URL_SAFE_NO_PAD.encode(&key.public_key),"registered_at_ms":key.registered_at_ms});
        if let Some(removed_after) = key.removed_after { row["removed_after"] = json!(removed_after); }
        if let Some(box_id) = own_apps.and_then(|boxes| boxes.get(fingerprint)) {
            row["box_id"] = json!(box_id);
        }
        row
    }).collect()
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
        let devices = self.store.fleet_keys().map_err(|e| e.to_string())?;
        let mut unreadable = None;
        let members = self.membership.view_for_hub(|installed_hub_id| {
            let hub = self.runtime.as_ref().map(|runtime| runtime.hub_read());
            match hub.transpose() {
                Ok(hub) => hub.is_some_and(|body| {
                    view_matches_hub(installed_hub_id, &HubProjection::from(&body))
                }),
                Err(error) => {
                    unreadable = Some(error);
                    false
                }
            }
        });
        // The hub's list says which computers were removed. Without it, they would
        // count as paired as long as they have a pairing here.
        if let Some(error) = unreadable {
            return Err(error.to_string());
        }
        let peers = self
            .runtime
            .as_ref()
            .map_or_else(|| Ok(Vec::new()), |runtime| runtime.peer_keys_read())
            .map_err(|e| e.to_string())?;
        let own = self
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.announced_own_keys())
            .as_ref()
            .and_then(verification_key);
        // Read after the peers. The other way round, a computer that announced
        // a key and was unpaired between the two reads would be missing.
        let seen = self
            .store
            .fleet_record_keys_seen()
            .map_err(|e| e.to_string())?;
        let mut book = history.build(&self.machine, peers, own, members);
        book.devices = devices.devices;
        book.devices_without_own_apps = devices.devices_without_own_apps;
        book.own_app_boxes = devices.own_app_boxes;
        book.tap_devices = devices.tap_devices;
        book.add_departed(&self.machine, seen);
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
