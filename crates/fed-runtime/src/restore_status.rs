//! Paired apps read the service's restore state and mark its to-do rows.

use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{future::Future, pin::Pin};
use subc_client_rs::{HandlerOutcome, RequestCtx, RouteBindRequest};
use subc_protocol::manifest::{ManagementOperation, ManagementOperationKind};
use subc_protocol::Principal;

pub const READ: &str = "callosum.restore_read";
pub const WATCH: &str = "callosum.restore_watch";
pub const TODO_SET: &str = "callosum.restore_todo_set";

const OPERATIONS: [(&str, &str, &str, ManagementOperationKind); 3] = [
    (
        READ,
        "Read restore status",
        "See the computer's restore progress, recent restores and what is left to do.",
        ManagementOperationKind::Query,
    ),
    (
        WATCH,
        "Watch restore progress",
        "See the current restore status and receive new snapshots as it changes.",
        ManagementOperationKind::Query,
    ),
    (
        TODO_SET,
        "Mark a restore task",
        "Tick or untick a task left after a restore.",
        ManagementOperationKind::Mutate,
    ),
];

pub fn operations() -> impl Iterator<Item = ManagementOperation> {
    OPERATIONS
        .into_iter()
        .map(|(name, _, description, kind)| ManagementOperation {
            name: name.into(),
            description: Some(description.into()),
            kind,
        })
}

pub fn declaration() -> Value {
    let operations: Vec<_> = OPERATIONS
        .into_iter()
        .map(|(name, title, description, _)| {
            json!({"surface": "management", "name": name, "audience": ["phone", "app"],
            "title": title, "description": description})
        })
        .chain(crate::computer_read::phone_operations())
        .chain(crate::computer_update::phone_operations())
        .collect();
    json!({"version": 1, "phone_operations": operations})
}

pub(crate) fn is_operation(module: &str, method: &str) -> bool {
    module == "callosum" && matches!(method, READ | WATCH | TODO_SET)
}

pub enum ServiceError {
    NotReady,
    Refused {
        code: String,
        message: String,
        detail: Option<Value>,
    },
}

pub type StatusStream = Pin<Box<dyn Stream<Item = Value> + Send>>;

#[async_trait::async_trait]
pub trait RestoreService: Send + Sync {
    async fn restore_status(&self) -> Result<Value, ServiceError>;
    async fn restore_watch(&self) -> Result<StatusStream, ServiceError>;
    async fn restore_todo(&self, id: &str, done: bool) -> Result<(), ServiceError>;
}

pub(crate) fn is_self(principal: Option<&Principal>) -> bool {
    matches!(principal, Some(Principal::Reserved { module_id }) if module_id == "callosum")
}

/// `peer_bind`: what [`is_restore_peer_bind`] said about the caller's route.
pub(crate) fn may_ask(caller: Option<&Principal>, peer_bind: bool) -> bool {
    matches!(caller, Some(Principal::Direct)) || (is_self(caller) && peer_bind)
}

pub fn is_restore_peer_bind(request: &RouteBindRequest) -> bool {
    // The daemon attests the opening module, not the harness. Only when this
    // module opened the route does its harness identify the paired device class.
    is_self(request.principal.as_ref())
        && (request.identity.harness.starts_with("fed-app:")
            || (request.identity.harness.starts_with("fed-phone:")
                && request.peer_build() == Some(subc_protocol::BUILD_CLASS_PRODUCTION)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TodoParams<'a> {
    id: &'a str,
    done: bool,
}

pub async fn handle(
    service: Option<&dyn RestoreService>,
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
    service: Option<&dyn RestoreService>,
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
            "restore status requires a direct caller or eligible paired app",
        );
    }
    let todo = match method {
        READ | WATCH if params.as_object().is_some_and(|params| params.is_empty()) => None,
        TODO_SET if params.is_object() => match TodoParams::deserialize(params) {
            Ok(todo) => Some(todo),
            Err(_) => return error("bad_request", "restore to-do params must be {id, done}"),
        },
        TODO_SET => return error("bad_request", "restore to-do params must be {id, done}"),
        _ => {
            return error(
                "bad_request",
                "restore status and watch require empty object params",
            )
        }
    };
    let Some(service) = service else {
        return service_error(ServiceError::NotReady);
    };
    if let Some(todo) = todo {
        return match service.restore_todo(todo.id, todo.done).await {
            Ok(()) => HandlerOutcome::Response(b"{}".to_vec()),
            Err(err) => service_error(err),
        };
    }
    if method == READ {
        return match service.restore_status().await {
            Ok(mut status) => {
                let Some(object) = status.as_object_mut() else {
                    return error("executor_error", "restore status is not an object");
                };
                object.remove("op");
                HandlerOutcome::Response(status_bytes(&status))
            }
            Err(err) => service_error(err),
        };
    }

    relay(service.restore_watch(), service_error, emit, cancelled).await
}

/// Pass on each notice from the service's watch until the watch closes, delivery fails or the
/// request is cancelled.
pub(crate) async fn relay<E, F: Future<Output = bool>>(
    open: impl Future<Output = Result<StatusStream, E>>,
    refusal: impl FnOnce(E) -> HandlerOutcome,
    mut emit: impl FnMut(Vec<u8>) -> F,
    cancelled: impl Future<Output = ()>,
) -> HandlerOutcome {
    tokio::pin!(cancelled);
    let mut watch = tokio::select! {
        biased;
        () = &mut cancelled => return HandlerOutcome::Streamed,
        result = open => match result {
            Ok(watch) => watch,
            Err(err) => return refusal(err),
        },
    };
    loop {
        let status = tokio::select! {
            biased;
            () = &mut cancelled => return HandlerOutcome::Streamed,
            status = watch.next() => status,
        };
        let Some(status) = status else {
            return HandlerOutcome::Streamed;
        };
        tokio::select! {
            biased;
            () = &mut cancelled => return HandlerOutcome::Streamed,
            sent = emit(status_bytes(&status)) => if !sent { return HandlerOutcome::Streamed; },
        }
    }
}

pub(crate) fn status_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("restore status JSON serializes")
}

pub(crate) fn error(code: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

fn service_error(err: ServiceError) -> HandlerOutcome {
    match err {
        ServiceError::NotReady => error("not_ready", "restore status service is not ready"),
        ServiceError::Refused {
            code,
            message,
            detail: Some(detail),
        } => HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        },
        ServiceError::Refused {
            code,
            message,
            detail: None,
        } => HandlerOutcome::Error { code, message },
    }
}

#[cfg(test)]
#[path = "restore_status_tests.rs"]
pub(crate) mod tests;
