use crate::{runtime::RendezvousRuntime, store::FedStore, PAIRED_DEVICES_READ_OPERATION};
use cortexkit_store::StoreError;
use fed_core::identity::{DeviceKeypair, PublicKey};
use serde::Serialize;
use serde_json::Value;
use std::sync::Arc;
use subc_client_rs::HandlerOutcome;
use subc_protocol::Principal;

#[derive(Debug, Serialize)]
pub(crate) struct PairedDevice {
    fingerprint: String,
    class: &'static str,
    pairing_id: String,
}

/// Only the daemon-attested interface and vault modules may read pairing identities.
pub async fn handle_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    keypair: Option<&DeviceKeypair>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    if value["method"] != PAIRED_DEVICES_READ_OPERATION
        || !value["params"]
            .as_object()
            .is_some_and(|params| params.is_empty())
    {
        return HandlerOutcome::Error {
            code: "fed_bad_request".into(),
            message: "callosum.paired_devices_read requires empty object params".into(),
        };
    }
    if !matches!(caller, Some(Principal::Reserved { module_id }) if module_id == "occipital" || module_id == "claustrum")
    {
        return HandlerOutcome::Error {
            code: "fed_not_authorized".into(),
            message:
                "callosum.paired_devices_read requires reserved:occipital or reserved:claustrum"
                    .into(),
        };
    }
    let Some(runtime) = runtime.cloned() else {
        return HandlerOutcome::Error {
            code: "fed_not_ready".into(),
            message: "peer runtimes are not ready yet".into(),
        };
    };
    let Some(keypair) = keypair else {
        return HandlerOutcome::Error {
            code: "fed_not_ready".into(),
            message: "device identity is not available".into(),
        };
    };
    let read =
        crate::blocking::run_blocking("paired devices read", move || runtime.paired_devices_read())
            .await;
    let read = match read {
        Ok(Ok(devices)) => Ok(devices),
        Ok(Err(error)) => {
            tracing::warn!(target: "callosum", "callosum.paired_devices_read: store read failed: {error}");
            Err(())
        }
        Err(error) => {
            tracing::warn!(target: "callosum", "callosum.paired_devices_read: read task failed: {error}");
            Err(())
        }
    };
    match read {
        Ok(devices) => HandlerOutcome::Response(
            serde_json::to_vec(&serde_json::json!({
                "devices": devices,
                "self": {"static_public_key_hex": keypair.public().to_hex()},
            }))
            .unwrap(),
        ),
        Err(()) => HandlerOutcome::Error {
            code: "fed_target_unavailable".into(),
            message: "could not read paired devices".into(),
        },
    }
}

pub(crate) fn read_devices(
    store: &FedStore,
    transiently_tombstoned: impl Fn(PublicKey) -> bool,
) -> Result<Vec<PairedDevice>, StoreError> {
    let mut devices = Vec::new();
    for state in store.paired_devices_snapshot()? {
        if !state.entry.effective_verified()
            || state.tombstoned
            || transiently_tombstoned(state.key)
        {
            continue;
        }
        let (class, fingerprint) =
            crate::runtime::device_class_identity(state.entry.device_class, &state.key);
        devices.push(PairedDevice {
            fingerprint,
            class,
            pairing_id: format!("{}:{}", store.incarnation(), state.ceremony_counter),
        });
    }
    devices.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    Ok(devices)
}

#[cfg(test)]
mod tests;
