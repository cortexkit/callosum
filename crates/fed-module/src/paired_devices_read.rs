use crate::{
    runtime::RendezvousRuntime, store::FedStore, PAIRED_DEVICES_READ_OPERATION,
    PAIRED_DEVICES_WATCH_OPERATION,
};
use cortexkit_store::StoreError;
use fed_core::identity::{DeviceKeypair, PublicKey};
use serde::Serialize;
use serde_json::Value;
use std::{future::Future, sync::Arc, time::Duration};
use subc_client_rs::{HandlerOutcome, RequestCtx};
use subc_protocol::Principal;

#[derive(Debug, Serialize)]
pub(crate) struct PairedDevice {
    fingerprint: String,
    class: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pairing_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shares: Option<Vec<PairedShare>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct PairedShare {
    pub(crate) share: String,
    pub(crate) enabled: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct PairedDevices {
    devices: Vec<PairedDevice>,
    tombstones: Vec<PairedTombstone>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct PairedTombstone {
    pub(crate) fingerprint: String,
    pub(crate) removal_id: String,
}

impl PairedTombstone {
    pub(crate) fn from_record(
        key: PublicKey,
        record: &fed_core::rdv::LocalTombstoneRecord,
    ) -> Self {
        Self {
            fingerprint: key.fingerprint(),
            removal_id: format!(
                "{}:{}:{}",
                record.issued_at_ms.as_str(),
                record
                    .supersession_generation
                    .as_ref()
                    .map_or("permanent", fed_core::rdv::DecimalString::as_str),
                record.generation.as_str()
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct DeviceRemovedEvent {
    pub(crate) fingerprint: String,
    pub(crate) removal_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) box_id: Option<String>,
}

impl DeviceRemovedEvent {
    pub(crate) fn new(tombstone: PairedTombstone, box_id: Option<String>) -> Self {
        Self {
            fingerprint: tombstone.fingerprint,
            removal_id: tombstone.removal_id,
            box_id,
        }
    }
}

/// The vault reads pairing identities; ck-bus reads only membership facts.
pub async fn handle_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    keypair: Option<&DeviceKeypair>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    let module_id = match check_request(caller, value, PAIRED_DEVICES_READ_OPERATION) {
        Ok(module_id) => module_id,
        Err(refusal) => return refusal,
    };
    match read_reply(runtime, keypair, module_id).await {
        Ok(reply) => HandlerOutcome::Response(serde_json::to_vec(&reply).unwrap()),
        Err(refusal) => refusal,
    }
}

fn check_request<'a>(
    caller: Option<&'a Principal>,
    value: &Value,
    operation: &str,
) -> Result<&'a str, HandlerOutcome> {
    if value["method"] != operation
        || !value["params"]
            .as_object()
            .is_some_and(|params| params.is_empty())
    {
        return Err(HandlerOutcome::Error {
            code: "fed_bad_request".into(),
            message: format!("{operation} requires empty object params"),
        });
    }
    match caller {
        Some(Principal::Reserved { module_id })
            if matches!(module_id.as_str(), "claustrum" | "ckbus") =>
        {
            Ok(module_id)
        }
        _ => Err(HandlerOutcome::Error {
            code: "fed_not_authorized".into(),
            message: format!("{operation} requires reserved:claustrum or reserved:ckbus"),
        }),
    }
}

async fn read_reply(
    runtime: Option<&Arc<RendezvousRuntime>>,
    keypair: Option<&DeviceKeypair>,
    module_id: &str,
) -> Result<Value, HandlerOutcome> {
    let Some(runtime) = runtime.cloned() else {
        return Err(HandlerOutcome::Error {
            code: "fed_not_ready".into(),
            message: "peer runtimes are not ready yet".into(),
        });
    };
    let Some(keypair) = keypair else {
        return Err(HandlerOutcome::Error {
            code: "fed_not_ready".into(),
            message: "device identity is not available".into(),
        });
    };
    let module_id = module_id.to_string();
    let read = crate::blocking::run_blocking("paired devices read", move || {
        runtime.paired_devices_read(&module_id)
    })
    .await;
    let read = match read {
        Ok(Ok(Some(devices))) => Ok(devices),
        Ok(Ok(None)) => {
            return Err(HandlerOutcome::Error {
                code: "fed_not_ready".into(),
                message: "this module's sharing declarations are not loaded yet".into(),
            })
        }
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
        Ok(snapshot) => Ok(serde_json::json!({
            "devices": snapshot.devices,
            "tombstones": snapshot.tombstones,
            "self": {"static_public_key_hex": keypair.public().to_hex()},
        })),
        Err(()) => Err(HandlerOutcome::Error {
            code: "fed_target_unavailable".into(),
            message: "could not read paired devices".into(),
        }),
    }
}

/// Watch the caller-scoped inventory with the cadence, coalescing and
/// cancellation behavior of `devices_watch`.
pub async fn handle_watch_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    keypair: Option<&DeviceKeypair>,
    caller: Option<&Principal>,
    value: &Value,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    serve_watch(
        runtime,
        keypair,
        caller,
        value,
        |notice| async move { ctx.emit(notice).await.is_ok() },
        crate::devices_watch::until_ended(runtime, ctx),
        crate::devices_watch::NOTICE_INTERVAL,
    )
    .await
}

pub(crate) async fn serve_watch<E, EF>(
    runtime: Option<&Arc<RendezvousRuntime>>,
    keypair: Option<&DeviceKeypair>,
    caller: Option<&Principal>,
    value: &Value,
    emit: E,
    ended: impl Future<Output = ()>,
    interval: Duration,
) -> HandlerOutcome
where
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    let module_id = match check_request(caller, value, PAIRED_DEVICES_WATCH_OPERATION) {
        Ok(module_id) => module_id,
        Err(refusal) => return refusal,
    };
    crate::devices_watch::run(
        || read_reply(runtime, keypair, module_id),
        emit,
        ended,
        interval,
    )
    .await
}

pub(crate) fn read_devices(
    store: &FedStore,
    sharing: &crate::runtime::SharingRegistry,
    module_id: &str,
    transiently_tombstoned: impl Fn(PublicKey) -> bool,
) -> Result<Option<PairedDevices>, StoreError> {
    let snapshot = store.paired_devices_account_snapshot()?;
    let mut devices = Vec::new();
    for state in snapshot.devices {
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
            pairing_id: (module_id != "ckbus")
                .then(|| format!("{}:{}", store.incarnation(), state.ceremony_counter)),
            shares: if module_id == "ckbus" {
                None
            } else {
                Some(
                    match sharing.module_switches(
                        store,
                        state.key,
                        state.entry.device_class,
                        module_id,
                    )? {
                        Some(shares) => shares,
                        None => return Ok(None),
                    },
                )
            },
        });
    }
    devices.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    let mut tombstones: Vec<_> = snapshot
        .tombstones
        .into_iter()
        .map(|(key, record)| PairedTombstone::from_record(key, &record))
        .collect();
    tombstones.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    Ok(Some(PairedDevices {
        devices,
        tombstones,
    }))
}

#[cfg(test)]
mod tests;
