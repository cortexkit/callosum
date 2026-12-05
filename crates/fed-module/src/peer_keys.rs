//! Caller-filtered local reads and watches over the peer-key snapshot.

use crate::{
    management_watch::blocking_management_read,
    runtime::{self, PeerKeys, RendezvousRuntime},
};
use serde_json::Value;
use std::{future::Future, sync::Arc, time::Duration};
use subc_client_rs::{HandlerOutcome, RequestCtx};
use subc_protocol::Principal;

pub const PEER_KEYS_LOOKUP: &str = "peer keys lookup";

pub async fn local_peer_keys_read(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<Principal>,
) -> HandlerOutcome {
    blocking_management_read(PEER_KEYS_LOOKUP, move || {
        handle_local_peer_keys_read(runtime.as_deref(), caller.as_ref())
    })
    .await
}

pub async fn handle_watch(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<Principal>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    local_peer_keys_watch(
        runtime,
        caller,
        |body| async move { ctx.emit(body).await.is_ok() },
        crate::devices_watch::until_ended(runtime, ctx),
        crate::management_watch::LOCAL_BACKSTOP,
    )
    .await
}

async fn local_peer_keys_watch<E, EF>(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<Principal>,
    mut emit: E,
    ended: impl Future<Output = ()>,
    backstop: Duration,
) -> HandlerOutcome
where
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    let Some(runtime) = runtime else {
        return handle_local_peer_keys_read(None, caller.as_ref());
    };
    let mut changes = runtime.management_signals().subscribe_pairing();
    let mut last = None;
    let mut last_read: Option<tokio::time::Instant> = None;
    tokio::pin!(ended);
    loop {
        if let Some(read_at) = last_read {
            // Fold a burst of signals (every registry or roster write raises
            // one) into one read per notice interval.
            tokio::select! {
                biased;
                () = &mut ended => return HandlerOutcome::Streamed,
                () = tokio::time::sleep_until(read_at + crate::devices_watch::NOTICE_INTERVAL) => {}
            }
        }
        // A commit during the read must remain unseen so it wakes another read.
        changes.borrow_and_update();
        let reply = tokio::select! {
            biased;
            () = &mut ended => return HandlerOutcome::Streamed,
            reply = local_peer_keys_read(Some(Arc::clone(runtime)), caller.clone()) => reply,
        };
        last_read = Some(tokio::time::Instant::now());
        let HandlerOutcome::Response(body) = reply else {
            return reply;
        };
        if last.as_ref() != Some(&body) {
            let delivered = tokio::select! {
                biased;
                () = &mut ended => return HandlerOutcome::Streamed,
                delivered = emit(body.clone()) => delivered,
            };
            if !delivered {
                return HandlerOutcome::Streamed;
            }
            last = Some(body);
        }
        // A store commit can wake us before the runtime admits the peer. The
        // runtime signals again once that peer can appear in the snapshot.
        tokio::select! {
            biased;
            () = &mut ended => return HandlerOutcome::Streamed,
            changed = changes.changed() => if changed.is_err() { return HandlerOutcome::Streamed; },
            // A separate CLI process cannot notify this pairing subscription.
            () = tokio::time::sleep(backstop) => {},
        }
    }
}

pub fn handle_local_peer_keys_read(
    runtime: Option<&RendezvousRuntime>,
    caller: Option<&Principal>,
) -> HandlerOutcome {
    let Some(runtime) = runtime else {
        return HandlerOutcome::Error {
            code: "fed_not_ready".to_string(),
            message: "peer runtimes are not ready yet".to_string(),
        };
    };
    HandlerOutcome::Response(
        serde_json::to_vec(&peer_keys_response(&runtime.peer_keys_read(), caller))
            .expect("peer keys response serialization cannot fail"),
    )
}

/// `{"peers":[{fingerprint, machine_id?, key_record?, registry_platform?, class?, pairing_id?}]}`, where `key_record`
/// is `{"keys": {kind: {"pub": hex, "version": "<decimal>"}}}`, each kind with
/// its own version. A field is omitted when this computer holds no value for
/// that peer; it is never sent empty.
pub fn peer_keys_response(peers: &[PeerKeys], caller: Option<&Principal>) -> Value {
    const RESTRICTED_KINDS: &[(&str, &[&str])] = &[
        (runtime::VAULT_TRANSFER_KIND, &["claustrum"]),
        (runtime::FLEET_EPOCH_WRAP_KIND, &["claustrum"]),
        // Engram seals agent-move keys to the same public key. The vault's
        // `credential.open` checks a caller-specific prefix in the encryption
        // context, so neither module can open the other's payloads.
        (runtime::BUS_SEAL_KIND, &["ckbus", "claustrum", "engram"]),
    ];
    let reserved_module = match caller {
        Some(Principal::Reserved { module_id }) => Some(module_id.as_str()),
        _ => None,
    };
    let vault =
        matches!(caller, Some(Principal::Reserved { module_id }) if module_id == "claustrum");
    let peers: Vec<Value> = peers
        .iter()
        .map(|peer| {
            let mut entry = serde_json::json!({ "fingerprint": peer.public_key.fingerprint() });
            if vault {
                let class = peer.device_class.map_or("unknown", |class| class.as_str());
                entry["class"] = Value::String(class.to_string());
                entry["pairing_id"] = Value::String(peer.pairing_id.clone());
            }
            if let Some(machine_id) = &peer.machine_id {
                entry["machine_id"] = Value::String(machine_id.clone());
            }
            if let Some(record) = &peer.key_record {
                let mut record = record.to_wire();
                {
                    let keys = record["keys"]
                        .as_object_mut()
                        .expect("key record keys are an object");
                    for (kind, allowed) in RESTRICTED_KINDS {
                        if !reserved_module.is_some_and(|module| allowed.contains(&module)) {
                            keys.remove(*kind);
                        }
                    }
                }
                if record["keys"]
                    .as_object()
                    .is_some_and(|keys| !keys.is_empty())
                {
                    entry["key_record"] = record;
                }
            }
            if let Some(platform) = peer
                .registry_platform
                .as_ref()
                .filter(|value| !value.is_empty())
            {
                entry["registry_platform"] = Value::String(platform.clone());
            }
            entry
        })
        .collect();
    serde_json::json!({ "peers": peers })
}

#[cfg(test)]
#[path = "peer_keys_watch_tests.rs"]
mod tests;
