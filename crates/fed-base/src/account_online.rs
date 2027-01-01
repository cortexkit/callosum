//! Which devices of the account the account service calls connected.

use fed_core::{identity::PublicKey, rdv::RegistryRow};
use std::collections::HashMap;
use tokio::sync::watch;

/// The largest integer that every JSON reader keeps exact.
const MAX_JSON_INTEGER: u64 = (1 << 53) - 1;

/// What the newest signed row said about one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub online: bool,
    /// Unix milliseconds. `None` if the service never saw the device, which it
    /// writes as 0, or if the number is too large to hand on.
    pub last_seen_ms: Option<u64>,
}

impl Report {
    fn of(row: &RegistryRow) -> Self {
        Self {
            online: row.online,
            last_seen_ms: row
                .last_seen_ms
                .parse_u64()
                .ok()
                .filter(|seen| (1..=MAX_JSON_INTEGER).contains(seen)),
        }
    }
}

/// The connection state of the account's devices, as the account service
/// reported it on this computer's present connection to it.
///
/// **This is only shown to a person.** It must never decide admission, trust,
/// dialing, or which devices are listed: it is what the service last said, it
/// can be out of date, and it is empty whenever this computer isn't connected
/// to the service. A device that is missing here is unknown, not disconnected.
///
/// It is kept in memory only. Each connection starts without device reports,
/// but the arrival time of the account's list survives a disconnect.
#[derive(Default)]
pub struct AccountOnline(watch::Sender<Reports>);

#[derive(Default)]
pub struct Reports {
    /// The account and signing key that the devices below belong to.
    binding: Option<String>,
    devices: HashMap<PublicKey, Report>,
    as_of_ms: Option<u64>,
    /// The connection to the account service is looked for or has just begun, and it hasn't
    /// sent the device list yet. What is stored can be out of date.
    awaits_list: bool,
}

impl Reports {
    /// Drops the reports of any other account.
    fn belong_to(&mut self, binding: Option<&str>) {
        if self.binding.as_deref() != binding {
            self.binding = binding.map(str::to_owned);
            self.devices.clear();
            self.as_of_ms = None;
        }
    }

    fn online(&self) -> HashMap<PublicKey, bool> {
        self.devices
            .iter()
            .map(|(device, report)| (*device, report.online))
            .collect()
    }
}

impl AccountOnline {
    /// Applies the signed device list, which replaces everything known before.
    pub fn replace(&self, binding: Option<&str>, rows: &[RegistryRow], received_at_ms: u64) {
        self.edit(|reports| {
            reports.belong_to(binding);
            reports.awaits_list = false;
            reports.as_of_ms = Some(received_at_ms);
            reports.devices = rows
                .iter()
                .filter_map(|row| {
                    let device = PublicKey::from_hex(&row.x25519_pubkey_hex).ok()?;
                    Some((device, Report::of(row)))
                })
                .collect();
        });
    }

    /// Applies the row of a single signed change other than a removal.
    pub fn update(&self, binding: Option<&str>, row: &RegistryRow, received_at_ms: u64) {
        let Ok(device) = PublicKey::from_hex(&row.x25519_pubkey_hex) else {
            return;
        };
        self.edit(|reports| {
            reports.belong_to(binding);
            reports.as_of_ms = Some(received_at_ms);
            reports.devices.insert(device, Report::of(row));
        });
    }

    pub fn remove(&self, binding: Option<&str>, device: PublicKey, received_at_ms: u64) {
        self.edit(|reports| {
            reports.belong_to(binding);
            reports.as_of_ms = Some(received_at_ms);
            reports.devices.remove(&device);
        });
    }

    /// Forgets everything, because the connection that reported it has ended.
    pub fn clear(&self) {
        self.edit(|reports| {
            reports.devices.clear();
            reports.awaits_list = true;
        });
    }

    /// Whether this run of the program still waits for the account's device list, after its
    /// start or since the connection was lost. False if it never looks for one.
    pub fn awaits_list(&self) -> bool {
        self.0.borrow().awaits_list
    }

    /// The reports for the account with this binding; empty if the known ones
    /// belong to another account.
    pub fn of_account(&self, binding: Option<&str>) -> HashMap<PublicKey, Report> {
        self.inventory_of_account(binding).1
    }

    /// Arrival time of the last applied list or change, and current device
    /// reports, both read together and only for the given account binding.
    pub fn inventory_of_account(
        &self,
        binding: Option<&str>,
    ) -> (Option<u64>, HashMap<PublicKey, Report>) {
        let reports = self.0.borrow();
        if binding.is_some() && reports.binding.as_deref() == binding {
            (reports.as_of_ms, reports.devices.clone())
        } else {
            (None, HashMap::new())
        }
    }

    /// Wakes when a device's `online` changes or becomes unknown, and never for
    /// a new `last_seen_ms` alone.
    pub fn subscribe(&self) -> watch::Receiver<Reports> {
        self.0.subscribe()
    }

    fn edit(&self, edit: impl FnOnce(&mut Reports)) {
        self.0.send_if_modified(|reports| {
            let before = reports.online();
            edit(reports);
            reports.online() != before
        });
    }
}
