//! Local inventory of the current account's signed device list.

use std::sync::Arc;

use fed_core::pairing::display_safe;
use serde::Serialize;
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;
use subc_protocol::{MachineId, Principal};

use crate::{
    blocking::run_blocking,
    runtime::HealthState,
    sharing::error,
    store::{FedStore, RegistryAccountDevice, NOT_IN_ACCOUNT, NO_DEVICE_LIST},
    ACCOUNT_DEVICES_READ_OPERATION,
};

#[derive(Serialize)]
struct Reply {
    account_id: String,
    live: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_of_ms: Option<u64>,
    devices: Vec<Device>,
}

#[derive(Serialize)]
struct Device {
    account_device: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<String>,
    this_computer: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    online: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_seen_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_id: Option<String>,
}

pub async fn handle_value(
    store: Option<Arc<FedStore>>,
    health: &HealthState,
    caller: Option<&Principal>,
    value: &Value,
    system_name: fn() -> Option<String>,
) -> HandlerOutcome {
    if !matches!(caller, Some(Principal::Direct)) {
        return error(
            "fed_not_authorized",
            "callosum.account_devices_read requires a direct caller",
        );
    }
    if value["method"] != ACCOUNT_DEVICES_READ_OPERATION
        || !value["params"]
            .as_object()
            .is_some_and(|params| params.is_empty())
    {
        return error(
            "fed_bad_request",
            "callosum.account_devices_read requires empty object params",
        );
    }
    let Some(store) = store else {
        return unavailable();
    };
    let read = run_blocking("account devices read", move || {
        let list = store.registry_account_devices()?;
        let registry = store
            .management_signals
            .account_online
            .inventory_of_account(list.binding.as_deref());
        Ok::<_, cortexkit_store::StoreError>((list, registry))
    })
    .await;
    let (list, (as_of_ms, online)) = match read {
        Ok(Ok(snapshot)) => snapshot,
        Ok(Err(failure)) => {
            tracing::warn!(target: "callosum", error = %failure, "could not read the account device list");
            return unavailable();
        }
        Err(failure) => {
            tracing::warn!(target: "callosum", error = %failure, "the task that reads the account device list failed");
            return unavailable();
        }
    };
    if !list.signed_in {
        return not_ready("not_in_account", NOT_IN_ACCOUNT);
    }
    if !list.synced {
        return not_ready("no_device_list", NO_DEVICE_LIST);
    }
    let Some(account_id) = list.account_id else {
        return unavailable();
    };
    let mut devices: Vec<_> = list
        .devices
        .into_iter()
        .map(|device| {
            let report = online.get(&device.public_key);
            let name = shown_name(&device, system_name);
            Device {
                account_device: device.public_key.to_hex(),
                name,
                kind: if device.serves { "computer" } else { "other" },
                platform: Some(device.platform).filter(|platform| !platform.is_empty()),
                this_computer: device.this_computer,
                online: report.map(|report| report.online),
                last_seen_ms: report
                    .filter(|report| !report.online)
                    .and_then(|report| report.last_seen_ms),
                machine_id: device.machine_id.filter(|id| MachineId::parse(id).is_ok()),
            }
        })
        .collect();
    devices.sort_unstable_by(|a, b| a.account_device.cmp(&b.account_device));
    let reply = Reply {
        account_id,
        live: health.account_connected(),
        as_of_ms,
        devices,
    };
    HandlerOutcome::Response(serde_json::to_vec(&reply).expect("serialize account device list"))
}

/// The name that the account has for the device, fit to be shown. This computer falls
/// back to its system name.
pub(crate) fn shown_name(
    device: &RegistryAccountDevice,
    system_name: fn() -> Option<String>,
) -> Option<String> {
    device
        .name
        .as_deref()
        .map(display_safe)
        .filter(|name| !name.is_empty())
        .or_else(|| device.this_computer.then(system_name).flatten())
}

fn not_ready(reason: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: "fed_not_ready".into(),
        message: message.into(),
        detail: json!({"reason": reason}),
    }
}

fn unavailable() -> HandlerOutcome {
    error(
        "fed_target_unavailable",
        "could not read the account device list",
    )
}
