//! The trusted desktop's own approval key, distinct from a paired peer key.

use std::{future::Future, sync::Arc};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::identity::PublicKey;
use serde::Deserialize;
use serde_json::{json, Value};
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};
use subc_protocol::approver::{ApproverKey, ApproverKind};
use tokio_util::sync::CancellationToken;

use crate::{
    approval_public_key::{ApprovalKey, RSA_SPKI_LEN},
    blocking::run_blocking,
    consent_key::{approver_alg, LiveApproverOffers},
    sharing::error,
    store::{FedStore, LocalApprovalKey, LocalKeyRegistration},
    trust_confirmation,
};

pub const REGISTER: &str = "callosum.local_approval_key_register";
pub const STATUS: &str = "callosum.local_approval_key_status";
pub const REMOVE: &str = "callosum.local_approval_key_remove";
pub const STANDING: &str = "callosum.local_approval_key_standing";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    public_key_b64url: String,
    confirm: Option<String>,
}

#[derive(Clone)]
struct DesktopRoute {
    id: (u16, u32),
    app: CancellationToken,
    request: CancellationToken,
}

impl DesktopRoute {
    fn is_live(&self) -> bool {
        !self.app.is_cancelled() && !self.request.is_cancelled()
    }

    async fn offer_live(&self, approvers: Option<&dyn LiveApproverOffers>, key: &ApprovalKey) {
        if let (Some(approvers), Some(alg)) = (approvers, approver_alg(key)) {
            let offer = ApproverKey::own(
                ApproverKind::Local,
                alg,
                URL_SAFE_NO_PAD.encode(key.as_bytes()),
            );
            let live = || self.is_live();
            tokio::select! { biased;
                () = self.app.cancelled() => {},
                () = self.request.cancelled() => {},
                () = approvers.offer_live(offer, &live) => {},
            }
        }
    }
}

/// `computer` is this computer's static public key, which a local statement signs.
pub async fn handle(
    store: Arc<FedStore>,
    computer: Option<PublicKey>,
    app_route: Option<CancellationToken>,
    value: &Value,
    handle: Option<&ModuleHandle>,
    ctx: &RequestCtx,
    approvers: Option<&dyn LiveApproverOffers>,
) -> HandlerOutcome {
    let route = ctx.route_handle();
    serve(
        store,
        computer,
        app_route,
        (route.channel, route.epoch),
        ctx.cancellation_token(),
        value,
        |summary| async move {
            let Some(handle) = handle else {
                return Err(OperatorConfirmError::OperationInvalid);
            };
            handle
                .ask_operator(summary.enrollment(), &route)
                .await
                .map(drop)
        },
        fed_core::time::now_ms,
        approvers,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve<F, Fut>(
    store: Arc<FedStore>,
    computer: Option<PublicKey>,
    app_route: Option<CancellationToken>,
    id: (u16, u32),
    request: CancellationToken,
    value: &Value,
    prompt: F,
    now_ms: impl FnOnce() -> u64 + Send + 'static,
    approvers: Option<&dyn LiveApproverOffers>,
) -> HandlerOutcome
where
    F: FnOnce(trust_confirmation::Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    let app = match trust_confirmation::trusted_desktop_route(app_route) {
        Ok(route) => route,
        Err(refusal) => return refusal,
    };
    let route = DesktopRoute { id, app, request };
    let params = &value["params"];
    let empty = params.as_object().is_some_and(|params| params.is_empty());
    match value["method"].as_str() {
        Some(REGISTER) => register(store, &route, params, prompt, now_ms, approvers).await,
        Some(method @ (STATUS | STANDING)) if empty => {
            match run_blocking("local approval key status", move || {
                store.local_approval_key()
            })
            .await
            {
                Ok(Ok(row)) if method == STANDING && route.is_live() => {
                    let reply = crate::consent_key::standing_reply(
                        row.as_ref().map(|row| &row.key),
                        approvers,
                        None,
                    )
                    .await;
                    if route.is_live() {
                        response(reply)
                    } else {
                        cancelled()
                    }
                }
                Ok(Ok(row)) if route.is_live() => {
                    let mut reply = status(row.as_ref());
                    if let Some(computer) = computer {
                        reply["computer"] = json!(computer.to_hex());
                    }
                    response(reply)
                }
                Ok(Ok(_)) => cancelled(),
                _ => unavailable(),
            }
        }
        Some(REMOVE) if empty => {
            match run_blocking("local approval key remove", move || {
                store.local_approval_key_remove(None, || route.is_live())
            })
            .await
            {
                Ok(Ok(Some(removed))) => response(json!({"removed": removed})),
                Ok(Ok(None)) => cancelled(),
                _ => unavailable(),
            }
        }
        _ => bad_request(),
    }
}

async fn register<F, Fut>(
    store: Arc<FedStore>,
    route: &DesktopRoute,
    params: &Value,
    prompt: F,
    now_ms: impl FnOnce() -> u64 + Send + 'static,
    approvers: Option<&dyn LiveApproverOffers>,
) -> HandlerOutcome
where
    F: FnOnce(trust_confirmation::Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    if params
        .get("confirm")
        .is_some_and(|ticket| !ticket.is_string())
    {
        return bad_request();
    }
    let Ok(params) = serde_json::from_value::<Registration>(params.clone()) else {
        return bad_request();
    };
    let encoded = &params.public_key_b64url;
    if encoded.len() > RSA_SPKI_LEN * 4 / 3 {
        return bad_key();
    }
    let Some(key) = URL_SAFE_NO_PAD
        .decode(encoded)
        .ok()
        .and_then(|bytes| ApprovalKey::parse(&bytes))
    else {
        return bad_key();
    };
    let reader = Arc::clone(&store);
    let Ok(Ok((current, paired_computers))) =
        run_blocking("local approval key lookup", move || {
            Ok::<_, cortexkit_store::StoreError>((
                reader.local_approval_key()?,
                reader.paired_devices_snapshot()?.iter().any(|device| {
                    device.entry.effective_verified()
                        && !device.tombstoned
                        && device.entry.device_class == Some(crate::roster::DeviceClass::Computer)
                }),
            ))
        })
        .await
    else {
        return unavailable();
    };
    if !route.is_live() {
        return cancelled();
    }
    let typed = match params
        .confirm
        .as_deref()
        .map(trust_confirmation::claim)
        .transpose()
    {
        Ok(typed) => typed,
        Err(refusal) => return refusal,
    };
    if typed.is_none() && current.as_ref().is_some_and(|current| current.key == key) {
        route.offer_live(approvers, &key).await;
        return response(status(current.as_ref()));
    }
    let binding = json!([
        REGISTER,
        route.id,
        key.fingerprint(),
        status(current.as_ref())
    ])
    .to_string();
    let summary = approval_key_question(current.is_some(), paired_computers);
    let answer = if typed.is_some() {
        Ok(())
    } else {
        tokio::select! { biased;
            () = route.app.cancelled() => return cancelled(),
            () = route.request.cancelled() => return cancelled(),
            result = prompt(summary.clone().with_approver_key(&key)) => result,
        }
    };
    if let Err(refusal) = trust_confirmation::authorize(answer, &summary, binding, typed.as_ref()) {
        return refusal;
    }
    let live = route.clone();
    if let Some(approvers) = approvers {
        if !approvers.before_registration().await {
            return unavailable();
        }
    }
    let wanted = key.clone();
    match run_blocking("local approval key register", move || {
        store.local_approval_key_write(current, wanted, now_ms, || live.is_live())
    })
    .await
    {
        Ok(Ok(LocalKeyRegistration::Stored(row))) => {
            route.offer_live(approvers, &key).await;
            response(status(Some(&row)))
        }
        Ok(Ok(LocalKeyRegistration::SecondKey)) => second_key(),
        Ok(Ok(LocalKeyRegistration::Stale)) if !route.is_live() => cancelled(),
        Ok(Ok(LocalKeyRegistration::Stale)) => trust_confirmation::stale(),
        _ => unavailable(),
    }
}

pub(crate) fn approval_key_question(
    replace: bool,
    paired_computers: bool,
) -> trust_confirmation::Question {
    if paired_computers {
        return trust_confirmation::Question::new(
            "set_local_approval_key_on_computers",
            "Let Alfonso use a new approval key? What you allow with it can count on your other computers, too. You can switch that off on each of them, on the Computers page.",
            [],
        );
    }
    let (change, english) = if replace {
        (
            "replace",
            "Replace the approval key Alfonso uses to approve requests from this computer?",
        )
    } else {
        (
            "register",
            "Let Alfonso use a new approval key to approve requests from this computer?",
        )
    };
    trust_confirmation::Question::new(
        "set_local_approval_key",
        english,
        [("change", cortexkit_causes::Value::choice(change))],
    )
}

pub(crate) fn status(row: Option<&LocalApprovalKey>) -> Value {
    match row {
        Some(row) => json!({
            "registered": true,
            "fingerprint": row.key.fingerprint(),
            "registered_at_ms": row.registered_ms,
        }),
        None => json!({"registered": false}),
    }
}

fn response(value: Value) -> HandlerOutcome {
    HandlerOutcome::Response(
        serde_json::to_vec(&value).expect("serialize local approval key reply"),
    )
}

fn unavailable() -> HandlerOutcome {
    error(
        "fed_target_unavailable",
        "could not access the local approval key",
    )
}

fn bad_request() -> HandlerOutcome {
    error("fed_bad_request", "invalid local approval key parameters")
}

fn bad_key() -> HandlerOutcome {
    error(
        "fed_bad_request",
        "expected an uncompressed P-256 or canonical RSA-2048 approval key in unpadded base64url",
    )
}

/// A second key signs without asking, so it can't become an approval key.
pub(crate) fn second_key() -> HandlerOutcome {
    error(
        "fed_bad_request",
        "this key is or was the second key of a device, which can't approve anything here",
    )
}

fn cancelled() -> HandlerOutcome {
    error(
        "fed_operator_confirmation_refused",
        "the trusted desktop route or request closed",
    )
}

#[cfg(test)]
#[path = "local_approval_key_tests.rs"]
pub(crate) mod tests;
