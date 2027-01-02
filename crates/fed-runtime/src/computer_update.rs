//! Relay a paired device's update request to the CortexKit service on this computer.

use std::{future::Future, sync::Arc, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;
use subc_protocol::manifest::{ManagementOperation, ManagementOperationKind};
use subc_protocol::Principal;

use crate::{
    blocking::run_blocking,
    restore_status::{error, is_self, ServiceError},
    roster::DeviceClass,
    store::FedStore,
};

pub const ACCEPT: &str = "callosum.computer_update_accept";
pub const START: &str = "callosum.computer_update_start";
pub const WITHDRAW: &str = "callosum.computer_update_withdraw";
pub const CAPABILITY: &str = "computer-update/v1";

const CALL_TIMEOUT: Duration = Duration::from_secs(10);
const START_TIMEOUT: Duration = Duration::from_secs(60);
// The encoded statement has room for 32 rows, including opaque pairing IDs.
const STATEMENT_LIMIT: usize = 32 * 1024;
const SIGNATURE_LIMIT: usize = 512;

const OPERATIONS: [(&str, &str, &str); 3] = [
    (
        ACCEPT,
        "Approve an update",
        "Approve installing the updates that are waiting on the computer. The approval has to be signed on that device with \"Verify it's you\".",
    ),
    (
        START,
        "Start an approved update",
        "Start the updates that this device approved. CortexKit on the computer restarts while they're installed.",
    ),
    (
        WITHDRAW,
        "Take back an approval",
        "Take back an approval for updates that haven't started.",
    ),
];

pub fn operations() -> impl Iterator<Item = ManagementOperation> {
    OPERATIONS
        .into_iter()
        .map(|(name, _, description)| ManagementOperation {
            name: name.into(),
            description: Some(description.into()),
            kind: ManagementOperationKind::Mutate,
        })
}

pub fn phone_operations() -> impl Iterator<Item = Value> {
    OPERATIONS.into_iter().map(|(name, title, description)| {
        json!({"surface": "management", "name": name, "audience": ["phone", "app"],
            "title": title, "description": description})
    })
}

pub fn is_operation(module: &str, method: &str) -> bool {
    module == "callosum" && matches!(method, ACCEPT | START | WITHDRAW)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approval<'a> {
    pub statement: &'a str,
    pub signature: &'a str,
}

#[derive(Serialize)]
pub struct AcceptRequest<'a> {
    pub device: &'a str,
    pub pairing_id: &'a str,
    pub plan_digest: &'a str,
    pub approval: Approval<'a>,
}

#[derive(Serialize)]
pub struct StartRequest<'a> {
    pub device: &'a str,
    pub pairing_id: &'a str,
    pub plan_digest: &'a str,
}

#[derive(Serialize)]
pub struct WithdrawRequest<'a> {
    pub device: &'a str,
    pub plan_digest: &'a str,
    /// The signed time of the approval. With it, the service also refuses this approval if it
    /// arrives after its withdrawal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_at_ms: Option<&'a str>,
}

#[async_trait::async_trait]
pub trait UpdateService: Send + Sync {
    async fn accept(&self, request: AcceptRequest<'_>) -> Result<Value, ServiceError>;
    async fn start(&self, request: StartRequest<'_>) -> Result<Value, ServiceError>;
    async fn withdraw(&self, request: WithdrawRequest<'_>) -> Result<Value, ServiceError>;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptParams<'a> {
    plan_digest: &'a str,
    #[serde(borrow)]
    approval: Approval<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanParams<'a> {
    plan_digest: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawParams<'a> {
    plan_digest: &'a str,
    #[serde(borrow)]
    issued_at_ms: Option<&'a str>,
}

/// A time as the signed statement has it: milliseconds in decimal, without a leading zero.
fn is_time(text: &str) -> bool {
    text.parse::<u64>()
        .is_ok_and(|time| time.to_string() == text)
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_base64url(text: &str, limit: usize) -> bool {
    !text.is_empty() && text.len() <= limit && URL_SAFE_NO_PAD.decode(text).is_ok()
}

/// `peer_harness` names the paired device (`fed-phone:…` or `fed-app:…`) as the CortexKit service
/// stamped it on the route, and is `None` for a route that no such device has opened.
pub async fn handle(
    service: Option<&dyn UpdateService>,
    store: Option<&Arc<FedStore>>,
    caller: Option<&Principal>,
    peer_harness: Option<&str>,
    method: &str,
    params: &Value,
) -> HandlerOutcome {
    let peer = peer_harness.and_then(|harness| {
        let (prefix, device) = harness.split_once(':')?;
        let class = match prefix {
            "fed-phone" => DeviceClass::Phone,
            "fed-app" => DeviceClass::App,
            _ => return None,
        };
        is_hex(device, 32).then_some((class, device))
    });
    let outcome = serve(
        service,
        caller,
        peer,
        method,
        params,
        |class, device| async move {
            let store = Arc::clone(store?);
            run_blocking("read update pairing", move || {
                // Use the same current binding as approver registration. A key need not be
                // registered yet: the service decides whether the device can approve.
                store
                    .approver_snapshot()
                    .ok()?
                    .devices
                    .into_iter()
                    .find(|row| row.class == class && row.peer.fingerprint() == device)
                    .map(|row| row.pairing_id)
            })
            .await
            .ok()
            .flatten()
        },
    )
    .await;
    let code = match &outcome {
        HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => code,
        _ => "ok",
    };
    tracing::info!(target: "callosum", device = peer.map_or("", |(_, device)| device), operation = method, code,
        "answered a paired device that wants to update this computer");
    outcome
}

async fn serve<F: Future<Output = Option<String>>>(
    service: Option<&dyn UpdateService>,
    caller: Option<&Principal>,
    peer: Option<(DeviceClass, &str)>,
    method: &str,
    params: &Value,
    lookup_pairing: impl FnOnce(DeviceClass, String) -> F,
) -> HandlerOutcome {
    let Some((class, device)) = peer.filter(|_| is_self(caller)) else {
        return error(
            "not_authorized",
            "This update requires an eligible paired phone or app.",
        );
    };
    let bad_params = || {
        error(
            "bad_request",
            "The params of this update do not have the required form.",
        )
    };
    let mut issued_at_ms = None;
    let (plan_digest, approval) = match method {
        ACCEPT if params.is_object() && params["approval"].is_object() => {
            let Ok(params) = AcceptParams::deserialize(params) else {
                return bad_params();
            };
            if !is_base64url(params.approval.statement, STATEMENT_LIMIT)
                || !is_base64url(params.approval.signature, SIGNATURE_LIMIT)
            {
                return bad_params();
            }
            (params.plan_digest, Some(params.approval))
        }
        START if params.is_object() => {
            let Ok(params) = PlanParams::deserialize(params) else {
                return bad_params();
            };
            (params.plan_digest, None)
        }
        WITHDRAW if params.is_object() && !params["issued_at_ms"].is_null() => {
            let Ok(params) = WithdrawParams::deserialize(params) else {
                return bad_params();
            };
            issued_at_ms = params.issued_at_ms;
            if !issued_at_ms.is_some_and(is_time) {
                return bad_params();
            }
            (params.plan_digest, None)
        }
        WITHDRAW if params.is_object() => {
            // Also refuses a `null` time, which would silently withdraw less than asked for.
            let Ok(params) = PlanParams::deserialize(params) else {
                return bad_params();
            };
            (params.plan_digest, None)
        }
        _ => return bad_params(),
    };
    if !is_hex(plan_digest, 64) {
        return bad_params();
    }
    let Some(pairing_id) = lookup_pairing(class, device.to_owned()).await else {
        return refusal(method, ServiceError::NotReady);
    };
    let Some(service) = service else {
        return refusal(method, ServiceError::NotReady);
    };
    let (call, time_limit) = match approval {
        Some(approval) => (
            service.accept(AcceptRequest {
                device,
                pairing_id: &pairing_id,
                plan_digest,
                approval,
            }),
            CALL_TIMEOUT,
        ),
        None if method == START => (
            service.start(StartRequest {
                device,
                pairing_id: &pairing_id,
                plan_digest,
            }),
            START_TIMEOUT,
        ),
        None => (
            service.withdraw(WithdrawRequest {
                device,
                plan_digest,
                issued_at_ms,
            }),
            CALL_TIMEOUT,
        ),
    };
    match tokio::time::timeout(time_limit, call).await {
        Ok(Ok(mut reply)) => {
            if let Some(reply) = reply.as_object_mut() {
                reply.remove("op");
            }
            HandlerOutcome::Response(serde_json::to_vec(&reply).expect("JSON values serialize"))
        }
        Ok(Err(err)) => refusal(method, err),
        Err(_) => refusal(method, ServiceError::NotReady),
    }
}

fn refusal(method: &str, mut err: ServiceError) -> HandlerOutcome {
    if let ServiceError::Refused { code, message, .. } = &mut err {
        if method == ACCEPT && code == "approver_waiting" {
            *message =
                "This device needs permission on that computer first. It asks there now.".into();
        }
    }
    match err {
        ServiceError::NotReady => error(
            "not_ready",
            "The current pairing or the CortexKit service on that computer isn't available right now.",
        ),
        ServiceError::Refused { code, .. } if code == "unknown_control_op" => error(
            "service_too_old",
            "CortexKit on that computer is too old to start updates from here. Update it there once.",
        ),
        ServiceError::Refused { code, message, detail: Some(detail) } => {
            HandlerOutcome::ErrorWithDetail { code, message, detail }
        }
        ServiceError::Refused { code, message, detail: None } => HandlerOutcome::Error { code, message },
    }
}

#[cfg(test)]
#[path = "computer_update_tests.rs"]
mod tests;
