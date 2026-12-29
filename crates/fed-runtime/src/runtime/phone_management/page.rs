use super::{unavailable, CurrentPhoneStatus, DeviceClass, DispatchOutcome, PhoneManagement};
use crate::runtime::PeerHealthEntry;
use crate::store::{ApprovalCapability, PhoneApprovalKeyStatus};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Serialize)]
struct NamedDevice {
    fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

impl NamedDevice {
    fn new(fingerprint: String, raw_name: Option<&str>) -> Self {
        Self {
            name: raw_name
                .and_then(|name| crate::devices_read::paired_display_name(name, &fingerprint)),
            fingerprint,
        }
    }
}

#[derive(Serialize)]
struct Page {
    computer: NamedDevice,
    phone: String,
    main: Option<NamedDevice>,
    served_at_ms: u64,
    can: PageActions,
    devices: Vec<Device>,
    missing_links: Vec<Link>,
}

#[derive(Serialize)]
struct PageActions {
    rename: &'static str,
    leave: &'static str,
}

#[derive(Serialize)]
struct Device {
    #[serde(flatten)]
    identity: NamedDevice,
    class: &'static str,
    pairing_id: String,
    connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_seen_ms: Option<u64>,
    can: DeviceActions,
}

#[derive(Serialize)]
struct DeviceActions {
    unpair: &'static str,
}

#[derive(Serialize)]
struct Link {
    left: String,
    right: String,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    waiting_for: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    on: Option<String>,
    can: LinkActions,
}

#[derive(Serialize)]
struct LinkActions {
    introduce: &'static str,
}

fn unpair_capability(
    is_caller: bool,
    approval: ApprovalCapability,
    caller_key: Option<PhoneApprovalKeyStatus>,
) -> &'static str {
    if is_caller {
        return "self";
    }
    match (approval, caller_key) {
        (ApprovalCapability::CannotApprove, _) => "yes",
        (ApprovalCapability::CanApprove, Some(PhoneApprovalKeyStatus::Registered)) => "check",
        _ => "unavailable",
    }
}

impl PhoneManagement {
    pub(super) fn read(&self, valid_params: bool) -> DispatchOutcome {
        let shared = &self.shared;
        let own = shared.keypair.public();
        let now = fed_core::time::now_ms();
        let mut snapshot =
            match shared
                .store
                .phone_page_snapshot(own, self.caller, self.pairing_counter, now)
            {
                Ok(snapshot) => snapshot,
                Err(_) => return unavailable(),
            };
        if snapshot.management.caller != CurrentPhoneStatus::Current {
            return DispatchOutcome::NotExposed;
        }
        if !valid_params {
            return DispatchOutcome::BuiltinError {
                code: "fed_bad_request",
                message: "params must be {}".into(),
            };
        }
        snapshot
            .management
            .devices
            .retain(|row| row.pairing.key != own);
        let computer = NamedDevice::new(own.fingerprint(), snapshot.own_name.as_deref());
        let phone = self.caller.fingerprint();
        let own_is_usable = !snapshot.own_tombstoned && !shared.local_membership.gate().hard_fenced;
        let main_choice = snapshot
            .choice
            .as_ref()
            .and_then(|choice| choice.fingerprint.as_deref());
        let mut main = main_choice
            .filter(|choice| *choice == computer.fingerprint && own_is_usable)
            .map(|_| computer.clone());
        let mut devices = Vec::new();
        let mut live = BTreeMap::new();
        let mut introduction_eligible = BTreeMap::new();
        for row in &snapshot.management.devices {
            let pairing = &row.pairing;
            let identity = NamedDevice::new(pairing.key.fingerprint(), row.name.as_deref());
            if pairing.class == Some(DeviceClass::Computer) {
                if main_choice == Some(identity.fingerprint.as_str()) {
                    main = Some(identity.clone());
                }
                introduction_eligible.insert(
                    identity.fingerprint.clone(),
                    row.introduction_eligible == Some(true),
                );
            }
            let transport = shared
                .health
                .peer_entry(pairing.key)
                .filter(|entry| entry.pairing_counter == Some(pairing.ceremony_counter));
            let connected = transport
                .as_ref()
                .is_some_and(|entry| entry.tunnel == super::super::TunnelState::Established);
            live.insert(pairing.key, (pairing.ceremony_counter, connected));
            devices.push(Device {
                identity,
                class: pairing.class.map_or("unknown", DeviceClass::as_str),
                pairing_id: pairing.pairing_id.clone(),
                connected,
                last_seen_ms: transport.as_ref().and_then(PeerHealthEntry::last_seen_ms),
                can: DeviceActions {
                    unpair: unpair_capability(
                        pairing.key == self.caller,
                        row.approval,
                        snapshot.management.caller_approval_key,
                    ),
                },
            });
        }
        devices.sort_unstable_by(|a, b| a.identity.fingerprint.cmp(&b.identity.fingerprint));
        let rename = match shared
            .secrets
            .get()
            .map(|secrets| secrets.optional_authentication_credential())
        {
            Some(Ok(Some(_))) => "yes",
            Some(Ok(None)) => "not_signed_in",
            _ => "unavailable",
        };
        let may_introduce = shared
            .live_settings()
            .is_some_and(|settings| settings.access.access_changes_from.allows_widening(false));
        let missing_links = shared
            .remote_pairing
            .get()
            .map(|hub| {
                hub.missing_links_in_snapshot(
                    &snapshot.management.devices,
                    &snapshot.made,
                    |key, generation| live.get(&key) == Some(&(generation, true)),
                )
                .into_iter()
                .map(|row| {
                    let introduce = match row.state {
                        "waiting" => "waiting",
                        "not_paired" | "refused"
                            if may_introduce
                                && introduction_eligible.get(&row.left) == Some(&true)
                                && introduction_eligible.get(&row.right) == Some(&true) =>
                        {
                            "yes"
                        }
                        _ => "unavailable",
                    };
                    Link {
                        left: row.left,
                        right: row.right,
                        state: row.state,
                        reason: row.reason,
                        waiting_for: row.waiting_for,
                        on: row.on,
                        can: LinkActions { introduce },
                    }
                })
                .collect()
            })
            .unwrap_or_default();
        let page = Page {
            computer,
            phone,
            main,
            served_at_ms: fed_core::time::now_ms(),
            can: PageActions {
                rename,
                leave: "yes",
            },
            devices,
            missing_links,
        };
        DispatchOutcome::Response {
            body: serde_json::to_vec(&page).expect("serialize computer page"),
            binary: false,
        }
    }
}
