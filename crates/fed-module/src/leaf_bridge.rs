//! `callosum.leaf_bridge_open` (fed-wire §3.9): ck-bus asks for a loopback
//! port bound to a leaf bridge to the hub computer, and dials its NATS leaf
//! link there. Local only, `reserved:ckbus` only, never federated.
use crate::runtime::{LeafBridgeRefusal, RendezvousRuntime};
use fed_core::frame::valid_machine_id;
use serde_json::{json, Value};
use std::sync::Arc;
use subc_client_rs::HandlerOutcome;
use subc_protocol::Principal;

/// The reply once the bridge is ready: the loopback port that accepts one
/// connection.
pub fn reply_body(port: u16) -> Value {
    json!({ "port": port })
}

/// A typed refusal: the bridge was not opened, and no port listens.
pub fn refusal(code: &str, message: &str) -> HandlerOutcome {
    crate::sharing::error(code, message)
}

fn refused(refusal_kind: LeafBridgeRefusal) -> HandlerOutcome {
    let (code, message) = (refusal_kind.code(), refusal_kind.message());
    match refusal_kind {
        LeafBridgeRefusal::Away(why) => HandlerOutcome::ErrorWithDetail {
            code: code.into(),
            message: message.into(),
            detail: json!({ "reason": why.as_str() }),
        },
        _ => refusal(code, message),
    }
}

/// The caller check, before any parameter or state is read.
fn authorize(caller: Option<&Principal>) -> Result<(), HandlerOutcome> {
    if matches!(caller, Some(Principal::Reserved { module_id }) if module_id == "ckbus") {
        Ok(())
    } else {
        Err(refusal(
            "fed_not_authorized",
            "caller may not open a leaf bridge",
        ))
    }
}

/// `params` must be exactly `{"fingerprint": "<32 lowercase hex>"}`.
fn fingerprint(value: &Value) -> Result<&str, HandlerOutcome> {
    value["params"]
        .as_object()
        .filter(|params| params.len() == 1)
        .and_then(|params| params.get("fingerprint"))
        .and_then(Value::as_str)
        .filter(|fingerprint| valid_machine_id(fingerprint))
        .ok_or_else(|| {
            refusal(
                "fed_bad_request",
                "params must be exactly {\"fingerprint\": \"<32 lowercase hex>\"}",
            )
        })
}

pub async fn open(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    let fingerprint = match authorize(caller).and_then(|()| fingerprint(value)) {
        Ok(fingerprint) => fingerprint,
        Err(refusal) => return refusal,
    };
    let Some(runtime) = runtime else {
        return refusal("fed_not_ready", "peer runtimes are not ready");
    };
    match runtime.leaf_bridge_open(fingerprint).await {
        Ok(port) => HandlerOutcome::Response(
            serde_json::to_vec(&reply_body(port)).expect("leaf bridge reply"),
        ),
        Err(kind) => refused(kind),
    }
}

#[cfg(test)]
#[path = "leaf_bridge_tests.rs"]
mod tests;
