//! Direct-only review and consent for cloud device approvals. Secrets stay in callosum.

use fed_core::{identity::DeviceKeypair, pairing::display_safe, rdv::approval_wire::*};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{future::Future, path::PathBuf, sync::Arc};
use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
use subc_protocol::Principal;

pub const READ: &str = "callosum.device_approvals_read";
pub const ANSWER: &str = "callosum.device_approval_answer";

fn error(code: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}
fn response(value: Value) -> HandlerOutcome {
    HandlerOutcome::Response(serde_json::to_vec(&value).expect("approval reply"))
}
pub fn authorize(caller: Option<&Principal>) -> Result<(), HandlerOutcome> {
    if matches!(caller, Some(Principal::Direct)) {
        Ok(())
    } else {
        Err(error(
            "fed_not_authorized",
            "device approvals require a direct caller",
        ))
    }
}

#[derive(Clone)]
pub(crate) enum Pending {
    Join(EnrollmentView),
    Removal(RemovalView),
}
impl Pending {
    fn kind(&self) -> &str {
        match self {
            Self::Join(_) => "join",
            Self::Removal(_) => "removal",
        }
    }
    fn id(&self) -> &str {
        match self {
            Self::Join(v) => &v.enrollment_id,
            Self::Removal(v) => &v.removal_id,
        }
    }
    fn card(&self) -> Result<Value, HandlerOutcome> {
        let (name, platform, fingerprint, code, created, due, hold) = match self {
            Self::Join(v) => (
                &v.device_name,
                &v.platform,
                &v.fingerprint,
                v.validate(),
                &v.created_at_ms,
                &v.activate_after_ms,
                &v.automatic_hold,
            ),
            Self::Removal(v) => (
                &v.device_name,
                &v.platform,
                &v.target_approval_fingerprint,
                v.validate(),
                &v.created_at_ms,
                &v.execute_after_ms,
                &v.automatic_hold,
            ),
        };
        let code = code.map_err(|_| {
            error(
                "fed_target_unavailable",
                "invalid cloud approval keys or fingerprint",
            )
        })?;
        let code = code.replace('-', "");
        let mut card = json!({"kind":self.kind(), "id":self.id(), "device_name":display_safe(name), "platform":display_safe(platform), "fingerprint":fingerprint, "code":code, "created_at_ms":created, "automatic_hold":hold});
        let due_field = if matches!(self, Self::Join(_)) {
            "activate_after_ms"
        } else {
            "execute_after_ms"
        };
        card[due_field] = json!(due);
        if let Self::Join(v) = self {
            card["predecessor"] = json!(v.predecessor);
        }
        Ok(card)
    }
}

pub(crate) trait Backend {
    async fn renew(&self) -> Result<(), HandlerOutcome>;
    async fn pending(&self) -> Result<Vec<Pending>, HandlerOutcome>;
    fn validate_answer(&self, _pending: &Pending, _approve: bool) -> Result<(), HandlerOutcome> {
        Ok(())
    }
    async fn submit(&self, pending: Pending, approve: bool) -> Result<Pending, HandlerOutcome>;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerParams {
    kind: String,
    id: String,
    decision: Decision,
    code: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Approve,
    Cancel,
}
fn params<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, HandlerOutcome> {
    serde_json::from_value(value["params"].clone())
        .map_err(|_| error("fed_bad_request", "invalid device approval params"))
}

pub async fn read(
    cloud: Option<&Cloud>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    read_with(cloud, caller, value).await
}
async fn read_with<B: Backend>(
    backend: Option<&B>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    if let Err(e) = authorize(caller) {
        return e;
    }
    if let Err(e) = params::<Empty>(value) {
        return e;
    }
    let Some(backend) = backend else {
        return error(
            "fed_not_ready",
            "device approval credential is not configured",
        );
    };
    if let Err(e) = backend.renew().await {
        return e;
    }
    match backend.pending().await.and_then(|rows| {
        rows.iter()
            .map(Pending::card)
            .collect::<Result<Vec<_>, _>>()
    }) {
        Ok(cards) => response(json!({"approvals":cards})),
        Err(e) => e,
    }
}

pub async fn answer<F, Fut>(
    cloud: Option<&Cloud>,
    caller: Option<&Principal>,
    value: &Value,
    operator: F,
    cancelled: impl Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    answer_with(cloud, caller, value, operator, cancelled).await
}
async fn answer_with<B: Backend, F, Fut>(
    backend: Option<&B>,
    caller: Option<&Principal>,
    value: &Value,
    operator: F,
    cancelled: impl Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    if let Err(e) = authorize(caller) {
        return e;
    }
    let mut p: AnswerParams = match params(value) {
        Ok(p) => p,
        Err(e) => return e,
    };
    p.code = p.code.trim().replace('-', "");
    if !matches!(p.kind.as_str(), "join" | "removal")
        || p.id
            .parse::<fed_core::rdv::device_approval::Ulid>()
            .is_err()
        || p.code.len() != 12
        || !p.code.bytes().all(|b| b.is_ascii_digit())
    {
        return error(
            "fed_bad_request",
            "invalid approval kind, id or 12-digit code",
        );
    }
    let Some(backend) = backend else {
        return error(
            "fed_not_ready",
            "device approval credential is not configured",
        );
    };
    let rows = match backend.pending().await {
        Ok(rows) => rows,
        Err(e) => return e,
    };
    let Some(row) = rows
        .into_iter()
        .find(|r| r.kind() == p.kind && r.id() == p.id)
    else {
        return error(
            "fed_bad_request",
            "pending approval not found; refresh device approvals",
        );
    };
    let card = match row.card() {
        Ok(card) => card,
        Err(e) => return e,
    };
    if card["code"].as_str() != Some(&p.code) {
        return error("fed_bad_request", "device approval code does not match");
    }
    let approve = matches!(p.decision, Decision::Approve);
    if let Err(e) = backend.validate_answer(&row, approve) {
        return e;
    }
    tokio::pin!(cancelled);
    if approve {
        let name = card["device_name"].as_str().unwrap_or("");
        let platform = card["platform"].as_str().unwrap_or("");
        let summary = if matches!(row, Pending::Join(_)) {
            format!("Let \"{name}\" ({platform}) join your account?")
        } else {
            format!("Remove \"{name}\" ({platform}) from your account?")
        };
        let confirmed = tokio::select! { biased; _ = &mut cancelled => return error("fed_operator_confirmation_refused", "approval request cancelled"), result = operator(summary) => result };
        // On a platform the daemon says has no operator prompt (Linux today),
        // the direct caller's typed code counts as the operator act, as for
        // computer pairing. Every other refusal fails closed.
        let confirmed = match confirmed {
            Err(error)
                if crate::cpair_runtime::presence_unavailable_is_platform_absence(&error) =>
            {
                Ok(())
            }
            other => other,
        };
        if let Err(e) = confirmed {
            return match e {
                OperatorConfirmError::Backoff { retry_after_ms } => {
                    HandlerOutcome::ErrorWithDetail {
                        code: "fed_operator_confirmation_backoff".into(),
                        message: "operator confirmation is backed off; nothing sent".into(),
                        detail: json!({"retry_after_ms":retry_after_ms}),
                    }
                }
                _ => error(
                    "fed_operator_confirmation_refused",
                    "operator confirmation declined or unavailable; nothing sent",
                ),
            };
        }
    }
    tokio::select! { biased; _ = &mut cancelled => return error("fed_operator_confirmation_refused", "approval request cancelled"), _ = std::future::ready(()) => {} }
    match backend.submit(row, approve).await.and_then(|r| r.card()) {
        Ok(card) => response(json!({"approval":card})),
        Err(e) => e,
    }
}

#[derive(Clone)]
pub struct Cloud {
    credential: PathBuf,
    control: String,
    device: Arc<DeviceKeypair>,
}
impl Cloud {
    pub fn new(credential: PathBuf, control: String, device: Arc<DeviceKeypair>) -> Self {
        Self {
            credential,
            control,
            device,
        }
    }
}

#[path = "device_approvals_client.rs"]
mod client;
#[cfg(test)]
#[path = "device_approvals_tests.rs"]
mod tests;
