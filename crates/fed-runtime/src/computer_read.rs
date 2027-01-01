//! A paired app reads how this computer and its parts are doing, as the CortexKit service says it.

use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use std::future::Future;
use subc_client_rs::{HandlerOutcome, RequestCtx};
use subc_protocol::manifest::{ManagementOperation, ManagementOperationKind};
use subc_protocol::Principal;

use crate::restore_status::{error, may_ask, relay, status_bytes, ServiceError, StatusStream};

pub const READ: &str = "callosum.computer_read";
pub const WATCH: &str = "callosum.computer_watch";
pub const NOTES: &str = "callosum.computer_notes";

/// In this module's catalog entry. An app that sees the word but not an operation knows that
/// the person switched the operation off, and not that this version is too old.
pub const CAPABILITY: &str = "computer-read/v1";

const OPERATIONS: [(&str, &str, &str); 3] = [
    (
        READ,
        "See how the computer is doing",
        "See the computer's CortexKit parts, their versions and problems, memory and processor use, and which updates are waiting.",
    ),
    (
        WATCH,
        "Follow how the computer is doing",
        "See the same as it changes, for as long as the page is open.",
    ),
    (
        NOTES,
        "Read what's new in an update",
        "Read what a waiting update of one part changes.",
    ),
];

pub fn operations() -> impl Iterator<Item = ManagementOperation> {
    OPERATIONS
        .into_iter()
        .map(|(name, _, description)| ManagementOperation {
            name: name.into(),
            description: Some(description.into()),
            kind: ManagementOperationKind::Query,
        })
}

/// The rows for the module's `phone_operations`.
pub fn phone_operations() -> impl Iterator<Item = Value> {
    OPERATIONS.into_iter().map(|(name, title, description)| {
        json!({"surface": "management", "name": name, "audience": ["phone", "app"],
            "title": title, "description": description})
    })
}

pub(crate) fn is_operation(module: &str, method: &str) -> bool {
    module == "callosum" && matches!(method, READ | WATCH | NOTES)
}

pub enum ReadError {
    /// The service is from before this read.
    TooOld,
    Service(ServiceError),
}

#[async_trait::async_trait]
pub trait ComputerService: Send + Sync {
    async fn computer_read(&self) -> Result<Value, ReadError>;
    async fn computer_watch(&self) -> Result<StatusStream, ReadError>;
    /// The release notes of the waiting update for one CortexKit part, named by its module id.
    async fn computer_notes(&self, part: &str) -> Result<Value, ReadError>;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotesParams<'a> {
    part: &'a str,
}

/// `peer_bind`: what [`crate::restore_status::is_restore_peer_bind`] said about the caller's
/// route.
pub async fn handle(
    service: Option<&dyn ComputerService>,
    caller: Option<&Principal>,
    peer_bind: bool,
    method: &str,
    params: &Value,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    serve(
        service,
        caller,
        peer_bind,
        method,
        params,
        |body| async move { ctx.emit(body).await.is_ok() },
        ctx.cancelled(),
    )
    .await
}

async fn serve<F: Future<Output = bool>>(
    service: Option<&dyn ComputerService>,
    caller: Option<&Principal>,
    peer_bind: bool,
    method: &str,
    params: &Value,
    emit: impl FnMut(Vec<u8>) -> F,
    cancelled: impl Future<Output = ()>,
) -> HandlerOutcome {
    if !may_ask(caller, peer_bind) {
        return error(
            "not_authorized",
            "this read requires a direct caller or eligible paired app",
        );
    }
    let part = if method == NOTES && params.is_object() {
        match NotesParams::deserialize(params) {
            Ok(params) => Some(params.part),
            Err(_) => return error("bad_request", "the params of this read are {part}"),
        }
    } else if params.as_object().is_some_and(|params| params.is_empty()) {
        None
    } else {
        return error("bad_request", "this read takes empty object params");
    };
    let Some(service) = service else {
        return refusal(ReadError::Service(ServiceError::NotReady));
    };
    let answer = match (part, method) {
        (Some(part), _) => Some((service.computer_notes(part).await, "notes")),
        (None, READ) => Some((service.computer_read().await, "computer")),
        _ => None,
    };
    if let Some((answer, member)) = answer {
        return match answer {
            Ok(answer) => HandlerOutcome::Response(status_bytes(&reply(member, answer))),
            Err(err) => refusal(err),
        };
    }
    let open = async {
        let computers = service.computer_watch().await?;
        Ok(Box::pin(computers.map(|computer| reply("computer", computer))) as StatusStream)
    };
    relay(open, refusal, emit, cancelled).await
}

/// The service's words stay as they are. What Connected Devices itself has to say about the
/// computer goes beside them.
fn reply(member: &str, mut answer: Value) -> Value {
    if let Some(answer) = answer.as_object_mut() {
        answer.remove("op");
    }
    json!({member: answer})
}

fn refusal(err: ReadError) -> HandlerOutcome {
    match err {
        ReadError::TooOld => error(
            "service_too_old",
            "CortexKit on that computer is too old to say how it's doing. Update it there once.",
        ),
        ReadError::Service(ServiceError::NotReady) => error(
            "not_ready",
            "The CortexKit service on that computer doesn't answer right now.",
        ),
        ReadError::Service(ServiceError::Refused {
            code,
            message,
            detail: Some(detail),
        }) => HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        },
        ReadError::Service(ServiceError::Refused {
            code,
            message,
            detail: None,
        }) => HandlerOutcome::Error { code, message },
    }
}

#[cfg(test)]
#[path = "computer_read_tests.rs"]
mod tests;
