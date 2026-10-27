//! Computer pairing on callosum's local management surface, for the daemon's
//! direct caller only: `callosum.pairing_candidates_read` lists the account's
//! computers and where each stands on this computer's roster, and
//! `callosum.unpair` removes a peer from the profile and the roster. Both are
//! on the never-federate list, so a peer can't reach them even when a profile
//! names them.

use crate::{
    cli::unpair::{unpair, UnpairError},
    store::{rdv_cli_pairing_candidates, PairingCandidates},
    PAIRING_CANDIDATES_READ_OPERATION, UNPAIR_OPERATION,
};
use fed_core::{identity::PublicKey, pairing::display_safe};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc};
use subc_client_rs::HandlerOutcome;
use subc_protocol::Principal;
use tokio::sync::Mutex;

/// The daemon's live profile and store, and this computer's own key.
pub struct LocalPairing {
    profile: PathBuf,
    store: PathBuf,
    own: PublicKey,
    /// Held for every profile edit made inside this process. The profile is
    /// a file outside the store, so two edits that overlap would lose one.
    profile_writes: Arc<Mutex<()>>,
}

impl LocalPairing {
    pub fn new(profile: PathBuf, store: PathBuf, own: PublicKey) -> Arc<Self> {
        Arc::new(Self {
            profile,
            store,
            own,
            profile_writes: Arc::new(Mutex::new(())),
        })
    }

    /// The lock every other in-process profile writer must share with
    /// unpair.
    pub fn profile_writes(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.profile_writes)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnpairParams {
    fingerprint: String,
}

fn error(code: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

fn response(value: Value) -> HandlerOutcome {
    HandlerOutcome::Response(serde_json::to_vec(&value).expect("JSON response"))
}

/// A key fingerprint as fed-wire §4 writes it: 32 lowercase hex characters.
fn is_fingerprint(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Serve either operation. `pairing` is `None` until the daemon knows its
/// profile and store paths.
pub async fn handle_value(
    pairing: Option<&Arc<LocalPairing>>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    let method = value["method"].as_str().unwrap_or_default();
    // Only the daemon-stamped route identity is authority; request JSON
    // cannot turn a module into the operator's direct client.
    if !matches!(caller, Some(Principal::Direct)) {
        return error(
            "fed_not_authorized",
            &format!("{method} requires a direct caller"),
        );
    }
    match method {
        PAIRING_CANDIDATES_READ_OPERATION => candidates(pairing, value).await,
        UNPAIR_OPERATION => unpair_peer(pairing, value).await,
        _ => error(
            "fed_bad_request",
            &format!("unknown computer pairing method '{method}'"),
        ),
    }
}

async fn candidates(pairing: Option<&Arc<LocalPairing>>, value: &Value) -> HandlerOutcome {
    if !value["params"]
        .as_object()
        .is_some_and(|params| params.is_empty())
    {
        return error(
            "fed_bad_request",
            "callosum.pairing_candidates_read requires empty object params",
        );
    }
    let Some(pairing) = pairing.cloned() else {
        return error("fed_not_ready", "computer pairing is not ready yet");
    };
    match tokio::task::spawn_blocking(move || {
        rdv_cli_pairing_candidates(&pairing.store, pairing.own)
    })
    .await
    {
        Ok(Ok(candidates)) => response(candidates_reply(&candidates)),
        Ok(Err(failure)) => {
            tracing::warn!(target: "callosum", "callosum.pairing_candidates_read store read failed: {failure}");
            error(
                "fed_target_unavailable",
                "could not read pairing candidates",
            )
        }
        Err(failure) => {
            tracing::warn!(target: "callosum", "callosum.pairing_candidates_read task failed: {failure}");
            error(
                "fed_target_unavailable",
                "could not read pairing candidates",
            )
        }
    }
}

fn candidates_reply(candidates: &PairingCandidates) -> Value {
    json!({
        "registry": if candidates.registry_synced { "synced" } else { "waiting" },
        "devices": candidates.devices.iter().map(|device| json!({
            "fingerprint": device.public_key.fingerprint(),
            "name": display_safe(&device.name),
            "platform": device.platform,
            "state": device.state.as_str(),
        })).collect::<Vec<_>>(),
    })
}

async fn unpair_peer(pairing: Option<&Arc<LocalPairing>>, value: &Value) -> HandlerOutcome {
    let Ok(params) = serde_json::from_value::<UnpairParams>(value["params"].clone()) else {
        return error(
            "fed_bad_request",
            "callosum.unpair requires params {\"fingerprint\": <32 lowercase hex>}",
        );
    };
    if !is_fingerprint(&params.fingerprint) {
        return error(
            "fed_bad_request",
            "fingerprint must be 32 lowercase hex characters",
        );
    }
    let Some(pairing) = pairing.cloned() else {
        return error("fed_not_ready", "computer pairing is not ready yet");
    };
    let guard = pairing.profile_writes.clone().lock_owned().await;
    // The blocking work keeps the profile lock until it really ends, even if
    // this request is dropped while it runs.
    let outcome = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        unpair(&pairing.profile, &pairing.store, &params.fingerprint)
    })
    .await;
    match outcome {
        Ok(Ok(())) => response(json!({})),
        // A well-formed fingerprint that names nothing gets its own code, so
        // an app's forget screen can treat "already gone" as done instead of
        // as a malformed request. callosum.unpair is never federated, so this
        // `fed_` code only ever reaches a local caller.
        Ok(Err(UnpairError::UnknownPeer)) => error(
            "fed_not_paired",
            "no device with that fingerprint is in the profile or on the roster",
        ),
        Ok(Err(UnpairError::Storage(message))) => {
            tracing::warn!(target: "callosum", "callosum.unpair failed: {message}");
            error("fed_target_unavailable", &message)
        }
        Err(failure) => {
            tracing::warn!(target: "callosum", "callosum.unpair task failed: {failure}");
            error(
                "fed_target_unavailable",
                "unpair stopped before it finished; read the devices and unpair again",
            )
        }
    }
}

#[cfg(test)]
#[path = "computer_pairing_tests.rs"]
mod tests;
