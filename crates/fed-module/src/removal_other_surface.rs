use std::sync::Arc;

use fed_runtime::removal_other::{
    self, RemovalOther, StartInput, StartReason, StateError, StateReply,
};
use fed_store::store::removal_other::RemovalOtherKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subc_client_rs::HandlerOutcome;
use subc_protocol::manifest::{ManagementOperation, ManagementOperationKind};
use subc_protocol::Principal;
use tokio_util::sync::CancellationToken;

pub(super) const DESKTOP_APP: &str = "alfonso-desktop";
pub(super) const CAPABILITY: &str = "device-removal-other/v1";

pub(super) const fn enabled_in_build() -> bool {
    // While this is off, the manifest names no capability, and only removals that were already
    // under way are finished.
    const ENABLED: bool = true;
    ENABLED
}

pub(super) fn operations() -> impl Iterator<Item = ManagementOperation> {
    [
        (
            removal_other::START,
            "Starts a desktop removal of another device.",
            ManagementOperationKind::Mutate,
        ),
        (
            removal_other::STATE,
            "Reads the desktop app's removal operation.",
            ManagementOperationKind::Query,
        ),
        (
            removal_other::CONFIRM,
            "Confirms the desktop app's current removal review.",
            ManagementOperationKind::Mutate,
        ),
        (
            removal_other::CANCEL,
            "Cancels the desktop app's unconfirmed removal.",
            ManagementOperationKind::Mutate,
        ),
    ]
    .into_iter()
    .map(|(name, description, kind)| ManagementOperation {
        name: name.into(),
        description: Some(format!("{description} Stamped Alfonso Desktop only.")),
        kind,
    })
}

pub(super) fn install(
    handler: &super::FedModuleHandlerState,
    shared: &Arc<fed_runtime::runtime::Shared>,
    secrets: Arc<fed_runtime::secret_source::SecretSource>,
    renewal: Arc<fed_runtime::rdv_renew::Renewal>,
    vault: Arc<dyn fed_runtime::secret_source::vault::Vault>,
    enabled: bool,
) {
    let Some(config) = shared.profile.rendezvous.as_ref() else {
        return;
    };
    let Ok(client) = cortexkit_fed_client::approvals::removal_other::RemovalClient::new(config)
    else {
        // A removal client that could not be built must not stop other management calls.
        return;
    };
    let coordinator = RemovalOther::new(
        enabled,
        shared.clone(),
        secrets,
        client,
        renewal,
        vault,
        Arc::new(fed_core::time::SystemSleepClock),
    );
    if handler.removal_other.set(coordinator.clone()).is_ok() {
        let shutdown = shared.shutdown.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = shutdown.cancelled() => {},
                () = coordinator.run_browser_maintenance() => {},
            }
        });
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartParams {
    id: String,
    target_fingerprint: String,
    kind: RemovalOtherKind,
    method: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdParams {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmParams {
    id: String,
    review: String,
}

enum Request {
    Start(StartInput),
    State(String),
    Confirm(ConfirmParams),
    Cancel(String),
}

impl Request {
    fn parse(method: &str, body: &Value) -> Option<Self> {
        let params = body.get("params")?;
        let request = match method {
            removal_other::START => {
                let params = StartParams::deserialize(params).ok()?;
                if !valid_id(&params.target_fingerprint) {
                    return None;
                }
                Self::Start(StartInput {
                    id: params.id,
                    target_fingerprint: params.target_fingerprint,
                    kind: params.kind,
                    method: params.method,
                })
            }
            removal_other::STATE | removal_other::CANCEL => {
                let params = IdParams::deserialize(params).ok()?;
                if method == removal_other::STATE {
                    Self::State(params.id)
                } else {
                    Self::Cancel(params.id)
                }
            }
            removal_other::CONFIRM => Self::Confirm(ConfirmParams::deserialize(params).ok()?),
            _ => return None,
        };
        let id = match &request {
            Self::Start(input) => &input.id,
            Self::State(id) | Self::Cancel(id) => id,
            Self::Confirm(params) => &params.id,
        };
        valid_id(id).then_some(request)
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(super) async fn handle_value(
    coordinator: Option<&Arc<RemovalOther>>,
    caller: Option<&Principal>,
    app_route: Option<&CancellationToken>,
    method: &str,
    body: &Value,
) -> HandlerOutcome {
    if !matches!(caller, Some(Principal::Direct))
        || !app_route.is_some_and(|route| !route.is_cancelled())
    {
        return HandlerOutcome::Error {
            code: "fed_not_authorized".into(),
            message: "Device removal requires a live Alfonso Desktop route.".into(),
        };
    }
    let Some(request) = Request::parse(method, body) else {
        return HandlerOutcome::Error {
            code: "fed_bad_request".into(),
            message: "Invalid device removal parameters.".into(),
        };
    };
    let Some(coordinator) = coordinator else {
        return match request {
            Request::Start(_) => start_reply(Err(StartReason::Unavailable.into())),
            _ => state_reply(Err(StateError::Unavailable)),
        };
    };
    match request {
        Request::Start(input) => start_reply(coordinator.start(DESKTOP_APP, input).await),
        Request::State(id) => state_reply(coordinator.state(DESKTOP_APP, &id).await),
        Request::Confirm(params) => state_reply(
            coordinator
                .confirm(DESKTOP_APP, &params.id, &params.review)
                .await,
        ),
        Request::Cancel(id) => state_reply(coordinator.cancel(DESKTOP_APP, &id).await),
    }
}

pub(super) fn start_reply(result: Result<StateReply, removal_other::StartError>) -> HandlerOutcome {
    match result {
        Ok(state) => reply(state),
        Err(detail) => failed(serde_json::to_value(detail).expect("closed start error")),
    }
}

pub(super) fn state_reply(result: Result<StateReply, StateError>) -> HandlerOutcome {
    match result {
        Ok(state) => reply(state),
        Err(reason) => failed(serde_json::json!({"reason": reason})),
    }
}

fn reply(value: impl Serialize) -> HandlerOutcome {
    HandlerOutcome::Response(serde_json::to_vec(&value).expect("closed device removal reply"))
}

fn failed(detail: Value) -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: "fed_operation_failed".into(),
        message: "Device removal could not proceed.".into(),
        detail,
    }
}
