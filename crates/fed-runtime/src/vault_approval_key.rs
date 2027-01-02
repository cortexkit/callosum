//! This computer's own approval key when the vault keeps it, on computers where
//! the desktop app has no key store of its own.
//!
//! The app's own registration (`local_approval_key`) asks the person, because
//! nothing shows that the system guards the key which the app names. The vault
//! keeps this key itself and asks before every signature, so nothing is asked here.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;
use subc_protocol::approver::{ApproverAlg, ApproverKey, ApproverKind};
use subc_protocol::Principal;
use tokio_util::sync::CancellationToken;

use crate::{
    approval_public_key::ApprovalKey,
    blocking::run_blocking,
    consent_key::LiveApproverOffers,
    local_approval_key::{second_key, status},
    sharing::error,
    store::{FedStore, LocalApprovalKey, LocalKeyRegistration},
};

pub const REGISTER: &str = "callosum.vault_approval_key_register";
pub const REMOVE: &str = "callosum.vault_approval_key_remove";

/// Unpadded base64url of an uncompressed P-256 point, the only form the vault makes.
const ENCODED_KEY_LEN: usize = 87;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    public_key_b64url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Removal {
    fingerprint: String,
}

pub async fn handle(
    store: Arc<FedStore>,
    caller: Option<&Principal>,
    value: &Value,
    approvers: Option<(&dyn LiveApproverOffers, CancellationToken)>,
) -> HandlerOutcome {
    if !matches!(caller, Some(Principal::Reserved { module_id }) if module_id == "claustrum") {
        return error(
            "fed_not_authorized",
            "only the vault may register or remove the approval key that it keeps",
        );
    }
    match value["method"].as_str() {
        Some(REGISTER) => match params::<Registration>(value) {
            Some(params) => register(store, &params.public_key_b64url, approvers).await,
            None => bad_request("expected exactly public_key_b64url"),
        },
        Some(REMOVE) => match params::<Removal>(value) {
            Some(params) => remove(store, params.fingerprint).await,
            None => bad_request("expected exactly fingerprint"),
        },
        _ => bad_request("unknown operation"),
    }
}

fn params<T: DeserializeOwned>(value: &Value) -> Option<T> {
    serde_json::from_value(value["params"].clone()).ok()
}

async fn register(
    store: Arc<FedStore>,
    encoded: &str,
    approvers: Option<(&dyn LiveApproverOffers, CancellationToken)>,
) -> HandlerOutcome {
    let key = (encoded.len() == ENCODED_KEY_LEN)
        .then(|| URL_SAFE_NO_PAD.decode(encoded).ok())
        .flatten()
        .and_then(|bytes| ApprovalKey::parse(&bytes));
    let Some(key) = key else {
        return bad_request("expected an uncompressed P-256 point in unpadded base64url");
    };
    if let Some((approvers, _)) = &approvers {
        if !approvers.before_registration().await {
            return unavailable();
        }
    }
    let wanted = key.clone();
    let current = run_blocking(
        "vault approval key register",
        move || -> Result<_, cortexkit_store::StoreError> {
            // Only into an empty place. A key in the computer's own chip must not
            // give way to this one, which is weaker, without the person's yes.
            let written =
                store.local_approval_key_write(None, wanted, fed_core::time::now_ms, || true)?;
            if written == LocalKeyRegistration::Stale {
                return Ok(store
                    .local_approval_key()?
                    .map_or(written, LocalKeyRegistration::Stored));
            }
            if matches!(written, LocalKeyRegistration::Stored(_)) {
                tracing::info!(target: "callosum",
                "registered this computer's approval key, which the vault keeps");
            }
            Ok(written)
        },
    )
    .await;
    match current {
        Ok(Ok(LocalKeyRegistration::Stored(row))) if row.key == key => {
            if let Some((approvers, request)) =
                approvers.filter(|(_, request)| !request.is_cancelled())
            {
                approvers
                    .offer_live(
                        ApproverKey::own(
                            ApproverKind::Vault,
                            ApproverAlg::P256,
                            URL_SAFE_NO_PAD.encode(key.as_bytes()),
                        ),
                        None,
                        &|| !request.is_cancelled(),
                    )
                    .await;
            }
            response(status(Some(&row)))
        }
        Ok(Ok(LocalKeyRegistration::Stored(other))) => exists(&other),
        Ok(Ok(LocalKeyRegistration::SecondKey)) => second_key(),
        // Another key was there and went away in between, or the store failed.
        _ => unavailable(),
    }
}

async fn remove(store: Arc<FedStore>, fingerprint: String) -> HandlerOutcome {
    if fingerprint.len() != 64
        || !fingerprint
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return bad_request("expected a fingerprint of 64 lowercase hex characters");
    }
    let removed = run_blocking("vault approval key remove", move || {
        store.local_approval_key_remove(Some(&fingerprint), || true)
    })
    .await;
    match removed {
        Ok(Ok(Some(removed))) => {
            if removed {
                tracing::info!(target: "callosum",
                    "removed this computer's approval key, which the vault kept");
            }
            response(json!({"removed": removed}))
        }
        _ => unavailable(),
    }
}

fn response(value: Value) -> HandlerOutcome {
    HandlerOutcome::Response(value.to_string().into_bytes())
}

fn exists(row: &LocalApprovalKey) -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: "fed_approval_key_exists".into(),
        message: "this computer already has another approval key".into(),
        detail: json!({"fingerprint": row.key.fingerprint()}),
    }
}

fn bad_request(message: &str) -> HandlerOutcome {
    error("fed_bad_request", message)
}

fn unavailable() -> HandlerOutcome {
    error(
        "fed_target_unavailable",
        "could not access the local approval key",
    )
}

#[cfg(test)]
#[path = "vault_approval_key_tests.rs"]
mod tests;
