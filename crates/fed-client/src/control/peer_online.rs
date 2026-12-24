//! Which devices of the account the service calls online, so that a link can
//! end its pause between two rounds when its computer comes back.
//!
//! This is only a hint to dial now. It says nothing about who may connect.

use std::collections::HashMap;

use fed_core::{
    identity::PublicKey,
    rdv::{message::MAX_REGISTRY_DEVICES, RegistryRow},
};
use tokio::sync::watch;

#[derive(Default)]
struct Devices {
    /// How often any device came online, over all account connections.
    arrivals: u64,
    /// What the present account connection said about each device.
    known: HashMap<PublicKey, Device>,
}

struct Device {
    online: bool,
    /// The value of `arrivals` when this device last came online; 0 if it
    /// didn't on this account connection.
    arrival: u64,
}

/// Shared by the control engine, which reads the signed rows, and the links.
#[derive(Default)]
pub(crate) struct PeerOnline(watch::Sender<Devices>);

/// What was known about a device when a link last looked.
#[derive(Clone, Copy)]
pub(crate) struct Seen {
    arrivals: u64,
    offline: bool,
}

impl PeerOnline {
    /// Apply the signed device list. `kept` are devices that the service still
    /// lists, but whose rows couldn't be read.
    pub(super) fn replace(&self, rows: &[RegistryRow], kept: impl Fn(&PublicKey) -> bool) {
        self.0.send_modify(|devices| {
            let mut before = std::mem::take(&mut devices.known);
            for row in rows {
                if let Ok(key) = PublicKey::from_hex(&row.x25519_pubkey_hex) {
                    let known = before.remove(&key);
                    devices.apply(key, known, row.online, false);
                }
            }
            before.retain(|key, _| kept(key));
            devices.known.extend(before);
        });
    }

    /// Apply the row of one signed change. `announced` says that the service
    /// calls the change "online". That counts even if the device is listed as
    /// online already: when the service restarts, all its connections break
    /// without an "offline", and this device may reconnect before that device.
    pub(super) fn update(&self, key: PublicKey, online: bool, announced: bool) {
        self.0.send_modify(|devices| {
            let known = devices.known.remove(&key);
            devices.apply(key, known, online, announced);
        });
    }

    pub(super) fn remove(&self, key: &PublicKey) {
        self.0.send_modify(|devices| {
            devices.known.remove(key);
        });
    }

    /// The account connection has ended.
    pub(super) fn clear(&self) {
        self.0.send_modify(|devices| devices.known = HashMap::new());
    }

    pub(super) fn look(&self, key: &PublicKey) -> Seen {
        let devices = self.0.borrow();
        Seen {
            arrivals: devices.arrivals,
            offline: devices.known.get(key).is_some_and(|device| !device.online),
        }
    }

    /// Wait until the device has come online after `seen`. This is also so if
    /// it was offline then, the account connection was replaced since, and the
    /// new one says that the device is online.
    pub(super) async fn came_online(&self, key: PublicKey, seen: Seen) {
        let _ = self
            .0
            .subscribe()
            .wait_for(|devices| {
                devices.known.get(&key).is_some_and(|device| {
                    device.arrival > seen.arrivals || (seen.offline && device.online)
                })
            })
            .await;
    }
}

impl Devices {
    fn apply(&mut self, key: PublicKey, known: Option<Device>, online: bool, announced: bool) {
        // An account has at most this many devices. Never keep more, whatever
        // the service sends.
        if self.known.len() >= MAX_REGISTRY_DEVICES {
            return;
        }
        let came_online =
            announced || (online && known.as_ref().is_some_and(|device| !device.online));
        let arrival = if came_online {
            self.arrivals += 1;
            self.arrivals
        } else {
            known.map_or(0, |device| device.arrival)
        };
        self.known.insert(key, Device { online, arrival });
    }
}
