//! The question raised here when a phone asks to introduce two computers.

use super::{introduce::introduce_question, RemotePairHub};
use crate::{
    blocking::run_blocking,
    runtime::wake::Deadline,
    sharing::error,
    subc::{own_key_bind_identity, ConsumerDispatchShared},
};
use fed_core::identity::PublicKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{future::Future, sync::Arc, time::Duration};
use subc_client_rs::{CallOptions, HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};
use subc_protocol::{Principal, RouteTarget};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

pub const OPERATION: &str = "callosum.introduce_confirm_local";
const QUESTION_LIMIT: Duration = Duration::from_secs(300);
// Give the local call time to resolve the computers' names and relay the answer.
const CALL_LIMIT: Duration = Duration::from_secs(310);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    left: String,
    right: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    Yes,
    Declined,
    TimedOut,
    HeldBack,
    AppOnly,
    Unavailable,
}

impl Answer {
    fn confirmed(self) -> Result<(), &'static str> {
        Err(match self {
            Self::Yes => return Ok(()),
            Self::Declined => "the introduction was declined",
            Self::TimedOut => "nobody answered the introduction question in time",
            Self::HeldBack => "this computer held back the introduction question",
            Self::AppOnly => {
                "this computer's safety level allows this change only from the Alfonso app"
            }
            Self::Unavailable => "this computer could not ask the introduction question",
        })
    }
}

/// Only an explicit yes through the owned local route authorizes the caller to
/// proceed. The caller still has to recheck authority and store the change.
pub async fn ask(
    client: &ConsumerDispatchShared,
    left: PublicKey,
    right: PublicKey,
) -> Result<(), &'static str> {
    let body = json!({"method": OPERATION, "params": Params {
        left: left.to_hex(),
        right: right.to_hex(),
    }});
    call_local(client, body.to_string().into_bytes())
        .await
        .and_then(|reply| serde_json::from_slice::<Answer>(&reply).ok())
        .unwrap_or(Answer::Unavailable)
        .confirmed()
}

async fn call_local(client: &ConsumerDispatchShared, body: Vec<u8>) -> Option<Vec<u8>> {
    const CANCEL_WRITE_LIMIT: Duration = Duration::from_secs(1);
    let consumer = client.bus_consumer()?;
    let opts = CallOptions {
        // Leave time to send CANCEL before the SDK discards the reply future.
        timeout: CALL_LIMIT + CANCEL_WRITE_LIMIT,
        route_retry_deadline: CALL_LIMIT,
        ..CallOptions::default()
    };
    let route = consumer
        .open_route(
            RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            own_key_bind_identity(),
            opts.clone(),
        )
        .await
        .ok()?;

    let abandoned = CancellationToken::new();
    let _abandon_on_drop = abandoned.clone().drop_guard();
    // Dropping the SDK's reply future would just stop listening. Keep it alive
    // until the local caller's CANCEL can be written, so the prompt is withdrawn.
    tokio::spawn(async move {
        let (cancel, reply) = consumer.request_cancellable_with_reply(&route, body, false, opts);
        tokio::pin!(reply);
        tokio::select! {
            biased;
            () = abandoned.cancelled() => {},
            () = sleep(CALL_LIMIT) => {},
            result = &mut reply => return result.ok().map(|reply| reply.into_body()),
        }
        let _ = timeout(CANCEL_WRITE_LIMIT, cancel.cancel()).await;
        None
    })
    .await
    .ok()
    .flatten()
}

/// A separate local operation lets the service tie the question to the route
/// that is waiting for it, without making `callosum.introduce` callable by modules.
pub async fn handle(
    hub: Option<&Arc<RemotePairHub>>,
    caller: Option<&Principal>,
    params: &Value,
    handle: Option<&ModuleHandle>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    if !matches!(caller, Some(Principal::Reserved { module_id }) if module_id == "callosum") {
        return error(
            "fed_not_authorized",
            "callosum.introduce_confirm_local requires reserved:callosum",
        );
    }
    let keys = serde_json::from_value::<Params>(params.clone())
        .ok()
        .and_then(|params| {
            let left = PublicKey::from_hex(&params.left).ok()?;
            let right = PublicKey::from_hex(&params.right).ok()?;
            (left != right).then_some((left, right))
        });
    let Some((left, right)) = keys else {
        return error("fed_bad_request", "expected two distinct computer keys");
    };
    let Some((hub, config, handle)) = hub.and_then(|hub| Some((hub, hub.config()?, handle?)))
    else {
        return error("fed_not_ready", "introductions are not ready");
    };

    let store = Arc::clone(&hub.store);
    let Ok(Ok((Some(left), Some(right)))) =
        run_blocking("name computers to introduce", move || {
            let computers = store.introduction_computers()?;
            let name = |key| {
                computers
                    .iter()
                    .find(|(computer, _)| *computer == key)
                    .map(|(_, name)| name.clone())
            };
            Ok::<_, cortexkit_store::StoreError>((name(left), name(right)))
        })
        .await
    else {
        return reply(Answer::Unavailable);
    };

    let summary = introduce_question(&left, &right);
    let route = ctx.route_handle();
    // The local introduction uses the normal enrollment audience. Only a
    // question about a computer introduced from elsewhere excludes devices.
    let answer = wait_for_answer(handle.ask_operator(summary.enrollment(), &route), async {
        tokio::select! {
            () = ctx.cancelled() => {},
            () = config.shutdown.cancelled() => {},
        }
    })
    .await;
    reply(answer)
}

fn reply(answer: Answer) -> HandlerOutcome {
    HandlerOutcome::Response(serde_json::to_vec(&answer).expect("serialize introduction answer"))
}

async fn wait_for_answer<T>(
    prompt: impl Future<Output = Result<T, OperatorConfirmError>>,
    ended: impl Future<Output = ()>,
) -> Answer {
    let deadline = Deadline::after(QUESTION_LIMIT);
    let answer = tokio::select! {
        biased;
        () = ended => return Answer::Unavailable,
        () = tokio::time::sleep_until(deadline.timer) => return Answer::TimedOut,
        answer = prompt => answer,
    };
    use OperatorConfirmError as E;
    match answer {
        // A suspended computer can wake to a reply before its timer runs.
        Ok(_) if deadline.passed() => Answer::TimedOut,
        Ok(_) => Answer::Yes,
        Err(E::Declined) => Answer::Declined,
        Err(E::PresenceTimedOut) => Answer::TimedOut,
        Err(E::Backoff { .. }) => Answer::HeldBack,
        Err(E::PresenceAppOnly) => Answer::AppOnly,
        Err(_) => Answer::Unavailable,
    }
}

#[cfg(test)]
#[path = "introduction_question_tests.rs"]
pub(crate) mod tests;
