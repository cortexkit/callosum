//! Names and durable machine bindings for local fleet cards.

use std::{collections::HashSet, sync::Arc};

use fed_core::identity::{DeviceKeypair, PublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subc_client_rs::HandlerOutcome;
use subc_protocol::Principal;

use crate::{
    blocking::run_blocking, devices_read::resolve_account_name, sharing::error, store::FedStore,
};

pub const OPERATION: &str = "callosum.computers_read";
const MAX_MACHINE_IDS: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    machine_ids: Option<Vec<String>>,
}

#[derive(Serialize)]
struct Computer {
    machine_id: String,
    fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_by_person: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    same_account: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_seen_ms: Option<u64>,
}

/// What this process knows about a paired computer's connection.
pub struct Connection {
    pub connected: bool,
    /// When this process last heard from the computer. None until it has: the
    /// time isn't stored, so a restart forgets it.
    pub last_seen_ms: Option<u64>,
}

#[derive(Serialize)]
struct Reply {
    #[serde(rename = "self")]
    own: Computer,
    computers: Vec<Computer>,
}

pub async fn handle_value(
    store: Arc<FedStore>,
    keypair: Option<&DeviceKeypair>,
    caller: Option<&Principal>,
    value: &Value,
    connection: impl Fn(PublicKey) -> Option<Connection> + Send + 'static,
) -> HandlerOutcome {
    let for_engram = match caller {
        Some(Principal::Direct) => false,
        Some(Principal::Reserved { module_id }) if module_id == "engram" => true,
        Some(Principal::Reserved { module_id })
            if module_id == "cingulate"
                || module_id == "cerebellum"
                || module_id == "claustrum" =>
        {
            false
        }
        _ => {
            // Preserve the published refusal for existing callers.
            return error(
                "fed_not_authorized",
                "callosum.computers_read requires reserved:cingulate, reserved:cerebellum, reserved:claustrum or a direct caller",
            );
        }
    };
    let params = &value["params"];
    if value["method"] != OPERATION || params.get("machine_ids").is_some_and(|ids| !ids.is_array())
    {
        return bad_request();
    }
    let Ok(params) = serde_json::from_value::<Params>(params.clone()) else {
        return bad_request();
    };
    if params
        .machine_ids
        .as_ref()
        .is_some_and(|ids| ids.len() > MAX_MACHINE_IDS)
    {
        return bad_request();
    }
    let Some(own_key) = keypair.map(DeviceKeypair::public) else {
        return not_ready();
    };
    let ids = params
        .machine_ids
        .map(|ids| ids.into_iter().collect::<HashSet<_>>());
    let reader = Arc::clone(&store);
    let result = run_blocking("computers read", move || {
        read_computers(&reader, own_key, ids.as_ref(), for_engram, connection)
    })
    .await;
    let (own_id, computers) = match result {
        Ok(Ok(Some(snapshot))) => snapshot,
        Ok(Ok(None)) => return not_ready(),
        _ => return error("fed_target_unavailable", "could not read paired computers"),
    };
    let reply = Reply {
        own: Computer {
            machine_id: own_id,
            fingerprint: own_key.fingerprint(),
            name: resolve_account_name(Some(store), own_key).await,
            verified_by_person: None,
            same_account: None,
            connected: None,
            last_seen_ms: None,
        },
        computers,
    };
    HandlerOutcome::Response(serde_json::to_vec(&reply).expect("serialize computers reply"))
}

fn read_computers(
    store: &FedStore,
    own_key: PublicKey,
    ids: Option<&HashSet<String>>,
    for_engram: bool,
    connection: impl Fn(PublicKey) -> Option<Connection>,
) -> Result<Option<(String, Vec<Computer>)>, cortexkit_store::StoreError> {
    let Some(own_id) = store.machine_id()? else {
        return Ok(None);
    };
    let own_id = own_id.to_string();
    let mut computers: Vec<_> = store
        .paired_computers(
            |id| id != own_id && ids.is_none_or(|ids| ids.contains(id)),
            for_engram,
        )?
        .into_iter()
        .filter(|peer| peer.key != own_key)
        .map(|peer| {
            let connection = for_engram.then(|| connection(peer.key)).flatten();
            let fingerprint = peer.key.fingerprint();
            let name = peer
                .name
                .map(|name| fed_core::pairing::display_safe(&name))
                .filter(|name| !name.trim().is_empty() && *name != fingerprint);
            Computer {
                machine_id: peer.machine_id,
                fingerprint,
                name,
                verified_by_person: for_engram.then_some(peer.verified_by_person),
                same_account: peer.same_account,
                connected: connection.as_ref().map(|live| live.connected),
                last_seen_ms: connection.and_then(|live| live.last_seen_ms),
            }
        })
        .collect();
    computers.sort_by(|a, b| (&a.machine_id, &a.fingerprint).cmp(&(&b.machine_id, &b.fingerprint)));
    Ok(Some((own_id, computers)))
}

fn bad_request() -> HandlerOutcome {
    error(
        "fed_bad_request",
        "computers_read accepts an optional array of up to 64 machine ids",
    )
}

fn not_ready() -> HandlerOutcome {
    error(
        "fed_not_ready",
        "the local computer identity is not available",
    )
}

#[cfg(test)]
#[path = "computers_read_tests.rs"]
mod tests;
