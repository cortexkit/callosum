//! Display names and classes of paired devices for local approval history.
//!
//! Callers hold a device fingerprint from an approval record and want to show
//! the device's name. Only cingulate may read them this way: a direct operator
//! uses `callosum.devices_read`, and other local modules have no need for names
//! keyed by arbitrary fingerprint.

use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use subc_client_rs::HandlerOutcome;
use subc_protocol::Principal;

use crate::{blocking::run_blocking, sharing::error, store::FedStore};

pub const OPERATION: &str = crate::DEVICE_NAMES_OPERATION;
const MAX_FINGERPRINTS: usize = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    fingerprints: Vec<String>,
}

#[derive(Serialize)]
struct DeviceName {
    name: String,
    class: &'static str,
}

#[derive(Serialize)]
struct Reply {
    names: BTreeMap<String, DeviceName>,
}

pub async fn handle_value(
    store: Arc<FedStore>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    // Authorize on the daemon-stamped route principal before reading params,
    // so no other caller can probe parameter rules or device names. Request
    // JSON is never authority for the caller identity.
    if !matches!(caller, Some(Principal::Reserved { module_id }) if module_id == "cingulate") {
        return error(
            "fed_not_authorized",
            "callosum.device_names requires reserved:cingulate",
        );
    }
    let Some(params) = parse_params(value) else {
        return bad_request();
    };
    // Duplicate fingerprints are allowed and still produce one entry each in
    // the names map.
    let wanted: HashSet<String> = params.fingerprints.into_iter().collect();
    let rows = run_blocking("device names read", move || store.paired_device_name_rows()).await;
    let rows = match rows {
        Ok(Ok(rows)) => rows,
        Ok(Err(error)) => {
            tracing::warn!(target: "callosum", %error,
                "could not read the paired devices from the store");
            return unavailable();
        }
        Err(error) => {
            tracing::warn!(target: "callosum", %error,
                "the task that reads the paired devices failed");
            return unavailable();
        }
    };

    let names = names_from_rows(rows, &wanted);
    HandlerOutcome::Response(
        serde_json::to_vec(&Reply { names }).expect("serialize device names reply"),
    )
}

fn names_from_rows(
    rows: Vec<crate::store::PairedDeviceNameRow>,
    wanted: &HashSet<String>,
) -> BTreeMap<String, DeviceName> {
    let mut names = BTreeMap::new();
    for row in rows {
        let fingerprint = row.key.fingerprint();
        if !wanted.contains(&fingerprint) {
            continue;
        }
        // `devices_read` names paired rows from `paired_names`, which mirrors
        // `paired_devices` names from `DeviceConfiguration`, and falls back to
        // the fingerprint when a row has no name. Serve that stored name with
        // the same display filtering, and omit it rather than sending a
        // fingerprint or `null` as a name.
        let Some(name) = row
            .name
            .and_then(|name| crate::devices_read::paired_display_name(&name, &fingerprint))
        else {
            continue;
        };
        names.insert(
            fingerprint,
            DeviceName {
                name,
                class: crate::runtime::device_class_identity(row.class, &row.key).0,
            },
        );
    }
    names
}

fn parse_params(value: &Value) -> Option<Params> {
    if value["method"] != OPERATION {
        return None;
    }
    // Only the one member `fingerprints`; reading `params` as a sequence or an
    // object with extra members is refused before serde's struct decoding.
    if !value["params"]
        .as_object()
        .is_some_and(|params| params.len() == 1)
    {
        return None;
    }
    let params: Params = serde_json::from_value(value["params"].clone()).ok()?;
    if !(1..=MAX_FINGERPRINTS).contains(&params.fingerprints.len())
        || !params.fingerprints.iter().all(|fingerprint| {
            fingerprint.len() == 32
                && fingerprint
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
    {
        return None;
    }
    Some(params)
}

fn bad_request() -> HandlerOutcome {
    error(
        "fed_bad_request",
        "device_names requires params with only fingerprints, an array of 1 to 100 lowercase 32-character hex fingerprints",
    )
}

fn unavailable() -> HandlerOutcome {
    error(
        "fed_target_unavailable",
        "could not read paired device names",
    )
}

#[cfg(test)]
#[path = "device_names_tests.rs"]
mod tests;
