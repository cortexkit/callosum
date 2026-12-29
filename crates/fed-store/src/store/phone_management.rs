//! Durable pairing and approval facts for the phone management operations.

use super::{consent_key, introduce, paired_devices, remote_pair, roster, *};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CurrentPhoneStatus {
    Current,
    PairingChanged,
    NotCurrent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalCapability {
    CanApprove,
    CannotApprove,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhoneApprovalKeyStatus {
    Registered,
    Missing,
    Unreadable,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CurrentDevicePairing {
    pub key: PublicKey,
    pub class: Option<DeviceClass>,
    pub ceremony_counter: u64,
    pub pairing_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PhoneManagementDevice {
    pub pairing: CurrentDevicePairing,
    pub name: Option<String>,
    pub approval: ApprovalCapability,
    /// Unknown when the store could not determine introduction eligibility.
    pub introduction_eligible: Option<bool>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PhoneManagementSnapshot {
    pub caller: CurrentPhoneStatus,
    /// Not read when the caller's pairing or authority check failed.
    pub caller_approval_key: Option<PhoneApprovalKeyStatus>,
    pub devices: Vec<PhoneManagementDevice>,
}

fn current_device_from_entry(
    conn: &rusqlite::Connection,
    incarnation: &str,
    key: PublicKey,
    entry: &RosterEntry,
) -> rusqlite::Result<Option<CurrentDevicePairing>> {
    let hex = key.to_hex();
    if !entry.effective_verified()
        || rdv_is_tombstoned_conn(conn, &hex)?
        || introduce::held_after_restore(conn, &hex)?
    {
        return Ok(None);
    }
    let (ceremony_counter, _) = roster::pairing_roster_identity(conn, key)?;
    Ok(Some(CurrentDevicePairing {
        key,
        class: entry.device_class,
        ceremony_counter,
        pairing_id: consent_key::pairing_id(incarnation, ceremony_counter),
    }))
}

/// Select by key first: two different devices may have equal pairing IDs.
pub(super) fn current_device_conn(
    conn: &rusqlite::Connection,
    incarnation: &str,
    key: PublicKey,
) -> rusqlite::Result<Option<CurrentDevicePairing>> {
    let Some(entry) = roster::roster_entry_conn(conn, &key.to_hex())? else {
        return Ok(None);
    };
    current_device_from_entry(conn, incarnation, key, &entry)
}

/// Recheck the stored authority, not the proof of a particular live session.
pub(super) fn current_phone_conn(
    conn: &rusqlite::Connection,
    incarnation: &str,
    key: PublicKey,
    expected_counter: u64,
) -> rusqlite::Result<CurrentPhoneStatus> {
    let device = current_device_conn(conn, incarnation, key)?;
    let counter = match &device {
        Some(device) => Some(device.ceremony_counter),
        None => roster::pairing_roster_identity(conn, key)
            .optional()?
            .map(|(counter, _)| counter),
    };
    if counter.is_some_and(|counter| counter != expected_counter) {
        return Ok(CurrentPhoneStatus::PairingChanged);
    }
    if !device.is_some_and(|device| device.class == Some(DeviceClass::Phone)) {
        return Ok(CurrentPhoneStatus::NotCurrent);
    }
    let build_class: Option<String> = conn.query_row(
        "SELECT build_class FROM roster WHERE peer_pubkey_hex = ?1",
        [key.to_hex()],
        |row| row.get(0),
    )?;
    Ok(if build_class.as_deref() == Some("production") {
        CurrentPhoneStatus::Current
    } else {
        CurrentPhoneStatus::NotCurrent
    })
}

/// Use the pairing read in this same transaction. An unreadable permission or
/// key must not allow a removal without approval to proceed.
pub(super) fn approval_capability_conn(
    conn: &rusqlite::Connection,
    incarnation: &str,
    device: &CurrentDevicePairing,
) -> ApprovalCapability {
    let hex = device.key.to_hex();
    let can_approve = match device.class {
        Some(DeviceClass::Phone | DeviceClass::App) => {
            // Opt-in and reachability determine who can receive a new question,
            // not whose removal needs approval.
            consent_key::presence_candidates_conn(conn, incarnation, Some(&hex))
                .map(|candidates| !candidates.is_empty())
        }
        Some(DeviceClass::Computer) => (|| {
            if remote_pair::verified_generation(conn, device.key, "computer")?
                != Some(device.ceremony_counter)
            {
                return Ok(false);
            }
            let permission = remote_pair::permission_conn(conn, &hex, device.ceremony_counter)?;
            Ok(permission.phone || permission.app || permission.computer)
        })(),
        Some(DeviceClass::Sim) => Ok(false),
        None => return ApprovalCapability::Unavailable,
    };
    match can_approve {
        Ok(true) => ApprovalCapability::CanApprove,
        Ok(false) => ApprovalCapability::CannotApprove,
        Err(_) => ApprovalCapability::Unavailable,
    }
}

/// Local facts for one page. The choice is the recorded one; the runtime
/// shows it only when the chosen computer is still usable.
pub struct PhonePageSnapshot {
    pub management: PhoneManagementSnapshot,
    pub own_name: Option<String>,
    pub own_tombstoned: bool,
    pub choice: Option<fed_core::frame::HubChoice>,
    pub made: Vec<introduce::Made>,
}

impl FedStore {
    pub fn phone_page_snapshot(
        &self,
        own: PublicKey,
        caller: PublicKey,
        expected_counter: u64,
        now: u64,
    ) -> Result<PhonePageSnapshot, StoreError> {
        // A re-pair can change membership, the hub and introduction history
        // together. Do not fetch any of them on a second connection.
        self.store.with_read(|conn| {
            Ok(PhonePageSnapshot {
                management: self.phone_management_conn(conn, caller, expected_counter)?,
                own_name: super::rendezvous::own_registry_name_conn(conn, own)?
                    .map(|name| fed_core::pairing::display_safe(&name)),
                own_tombstoned: rdv_is_tombstoned_conn(conn, &own.to_hex())?,
                choice: super::hub::read(conn)?.map(|hub| hub.choice),
                made: introduce::introductions_made_conn(conn, now)?,
            })
        })
    }

    pub fn current_phone(
        &self,
        caller: PublicKey,
        expected_counter: u64,
    ) -> Result<CurrentPhoneStatus, StoreError> {
        self.store.with_read(|conn| {
            current_phone_conn(conn, self.incarnation(), caller, expected_counter)
        })
    }

    /// Read membership and the facts that determine what the caller can do
    /// together. A concurrent re-pair cannot mix the old and new generations.
    pub fn phone_management_snapshot(
        &self,
        caller: PublicKey,
        expected_counter: u64,
    ) -> Result<PhoneManagementSnapshot, StoreError> {
        self.store
            .with_read(|conn| self.phone_management_conn(conn, caller, expected_counter))
    }

    fn phone_management_conn(
        &self,
        conn: &rusqlite::Connection,
        caller: PublicKey,
        expected_counter: u64,
    ) -> rusqlite::Result<PhoneManagementSnapshot> {
        let incarnation = self.incarnation();
        let status = current_phone_conn(conn, incarnation, caller, expected_counter)?;
        let caller_approval_key = (status == CurrentPhoneStatus::Current).then(|| {
            let pairing = consent_key::pairing_id(incarnation, expected_counter);
            match consent_key::strong_phone_key_conn(conn, &caller.to_hex(), &pairing) {
                Ok(Some(_)) => PhoneApprovalKeyStatus::Registered,
                Ok(None) => PhoneApprovalKeyStatus::Missing,
                Err(_) => PhoneApprovalKeyStatus::Unreadable,
            }
        });
        let mut devices = Vec::new();
        for (key, entry) in roster::roster_entries_conn(conn)? {
            let Some(pairing) = current_device_from_entry(conn, incarnation, key, &entry)? else {
                continue;
            };
            let approval = approval_capability_conn(conn, incarnation, &pairing);
            let introduction_eligible = match pairing.class {
                Some(DeviceClass::Computer) => introduce::working_computer(conn, key)
                    .map(|working| working.is_some_and(|working| working.machine_id.is_some()))
                    .ok(),
                Some(_) => Some(false),
                None => None,
            };
            devices.push(PhoneManagementDevice {
                pairing,
                name: paired_devices::paired_device_name_conn(conn, key)?,
                approval,
                introduction_eligible,
            });
        }
        Ok(PhoneManagementSnapshot {
            caller: status,
            caller_approval_key,
            devices,
        })
    }
}

#[cfg(test)]
#[path = "phone_management_tests.rs"]
mod tests;
