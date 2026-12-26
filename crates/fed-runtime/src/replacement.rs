//! The `replacement/v1` local management surface: `callosum.replacement_read`,
//! `callosum.replacement_watch` and `callosum.replacement_keep`. These operations
//! never leave this computer and read and write only the local store row.

use std::{future::Future, sync::Arc};

use serde::Deserialize;
use serde_json::{json, Value};
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};
use subc_protocol::Principal;

use crate::{
    devices_watch::{run_on_signals, until_ended, ChangeSignals},
    store::{FedStore, KeepReplacement, Replacement, ReplacementState},
    trust_confirmation::{fit_prompt, refused, NO_CHANGE},
};

pub const REPLACEMENT_CAPABILITY: &str = "replacement/v1";

fn error(code: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.to_owned(),
        message: message.to_owned(),
    }
}

fn not_ready() -> HandlerOutcome {
    error(
        "fed_not_ready",
        "could not read whether this computer was replaced",
    )
}

fn bad_request(message: &str) -> HandlerOutcome {
    error("fed_bad_request", message)
}

fn not_current() -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: "fed_bad_request".to_owned(),
        message: "id does not name this computer's current replacement".to_owned(),
        detail: json!({"reason": "not_current"}),
    }
}

fn response(value: &Value) -> HandlerOutcome {
    HandlerOutcome::Response(serde_json::to_vec(value).expect("replacement reply serializes"))
}

fn is_id_hex(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn empty_params(value: &Value) -> Result<(), HandlerOutcome> {
    if value["params"]
        .as_object()
        .is_some_and(|params| params.is_empty())
    {
        Ok(())
    } else {
        Err(bad_request("params must be an empty object"))
    }
}

fn body(row: Option<Replacement>) -> Value {
    json!({"replacement": row})
}

/// The question "Verify it's you" asks before keeping this computer as a new
/// one. The daemon refuses prompts over 200 characters, so a long name shrinks
/// and the fixed words around it stay whole.
pub fn question(by: Option<&str>) -> String {
    match by.map(fed_core::pairing::display_safe).map(|n| n.trim().to_owned()).filter(|n| !n.is_empty()) {
        Some(name) => fit_prompt(&[&name], |names| {
            format!(
                "Keep this computer as a new one? The Fonsos and sign-ins that {} took over stay there.",
                names[0]
            )
        }),
        None => {
            "Keep this computer as a new one? The Fonsos and sign-ins that your other computer took over stay there."
                .to_owned()
        }
    }
}

const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// The calendar day and month name of a service time in UTC, so the sentence
/// does not depend on the timezone the computer happens to run in.
fn day_and_month(at_ms: u64) -> (u64, &'static str) {
    let days = at_ms / 86_400_000 + 719_468;
    let era = days / 146_097;
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (day, MONTH_NAMES[(month - 1) as usize])
}

/// The plain health summary while this computer is `replaced`. A name is text
/// for the person, so characters the daemon's summary rule refuses are removed
/// before it goes in. `kept` has no summary of its own.
pub(crate) fn health_summary(row: &Replacement) -> Option<String> {
    if row.state != ReplacementState::Replaced {
        return None;
    }
    let (day, month) = day_and_month(row.at_ms);
    match row
        .by
        .as_deref()
        .map(fed_core::pairing::display_safe)
        .map(|name| {
            name.chars()
                .map(|ch| {
                    if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}' | '{' | '[' | '`') {
                        ' '
                    } else {
                        ch
                    }
                })
                .collect::<String>()
        })
        .map(|name| name.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|name| !name.is_empty())
    {
        Some(name) => Some(fit_prompt(&[&name], |names| {
            format!(
                "This computer was replaced by {} on {day} {month}. Its Fonsos work there now.",
                names[0]
            )
        })),
        None => Some(format!(
            "This computer was replaced by another of your computers on {day} {month}. Its Fonsos work there now."
        )),
    }
}

/// `callosum.replacement_read`: local only, any local caller.
pub async fn handle_read(
    store: Option<Arc<FedStore>>,
    _caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    if let Err(refusal) = empty_params(value) {
        return refusal;
    }
    let Some(store) = store else {
        return not_ready();
    };
    match crate::blocking::run_blocking("replacement read", move || store.replacement()).await {
        Ok(Ok(row)) => response(&body(row)),
        Ok(Err(_)) | Err(_) => not_ready(),
    }
}

pub async fn handle_watch(
    store: Option<Arc<FedStore>>,
    runtime: Option<Arc<crate::runtime::RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    serve_watch(
        store,
        caller,
        value,
        |bytes| async move { ctx.emit(bytes).await.is_ok() },
        until_ended(runtime.as_ref(), ctx),
        crate::devices_watch::NOTICE_INTERVAL,
        crate::management_watch::LOCAL_BACKSTOP,
    )
    .await
}

pub(crate) async fn serve_watch<E, EF>(
    store: Option<Arc<FedStore>>,
    _caller: Option<&Principal>,
    value: &Value,
    emit: E,
    ended: impl Future<Output = ()>,
    interval: std::time::Duration,
    backstop: std::time::Duration,
) -> HandlerOutcome
where
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    if let Err(refusal) = empty_params(value) {
        return refusal;
    }
    let mut signals = ChangeSignals::default();
    if let Some(store) = &store {
        signals = signals.with(store.management_signals.subscribe_replacement());
    }
    let read = move || {
        let store = store.clone();
        async move {
            let store = store.ok_or_else(not_ready)?;
            let row = crate::blocking::run_blocking("replacement watch read", move || {
                store.replacement()
            })
            .await
            .map_err(|_| not_ready())?
            .map_err(|_| not_ready())?;
            Ok(body(row))
        }
    };
    run_on_signals(read, emit, ended, signals, interval, backstop, Value::clone).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeepParams {
    id: String,
}

pub async fn handle_keep(
    store: Option<Arc<FedStore>>,
    caller: Option<&Principal>,
    value: &Value,
    handle: Option<&ModuleHandle>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let route = ctx.route_handle();
    serve_keep(
        store,
        caller,
        value,
        |question| async move {
            let handle = handle.ok_or(OperatorConfirmError::PresenceUnavailable)?;
            handle
                .confirm_operation(&question, &route, crate::REPLACEMENT_KEEP_OPERATION)
                .await
        },
        ctx.cancelled(),
    )
    .await
}

pub(crate) async fn serve_keep<F, Fut, C>(
    store: Option<Arc<FedStore>>,
    caller: Option<&Principal>,
    value: &Value,
    confirm: F,
    cancelled: C,
) -> HandlerOutcome
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
    C: Future<Output = ()>,
{
    if !matches!(caller, Some(Principal::Direct)) {
        return error(
            "fed_not_authorized",
            "callosum.replacement_keep requires a direct caller",
        );
    }
    let Ok(params) = serde_json::from_value::<KeepParams>(value["params"].clone()) else {
        return bad_request(
            "callosum.replacement_keep requires params {\"id\": <32 lowercase hex>}",
        );
    };
    if !is_id_hex(&params.id) {
        return HandlerOutcome::ErrorWithDetail {
            code: "fed_bad_request".to_owned(),
            message: "id must be 32 lowercase hex characters".to_owned(),
            detail: json!({"reason": "invalid_id"}),
        };
    }
    let Some(store) = store else {
        return not_ready();
    };
    let read_store = Arc::clone(&store);
    let row = match crate::blocking::run_blocking("replacement keep read", move || {
        read_store.replacement()
    })
    .await
    {
        Ok(Ok(row)) => row,
        Ok(Err(_)) | Err(_) => return not_ready(),
    };
    let Some(row) = row.filter(|row| row.id == params.id) else {
        return not_current();
    };
    if row.state == ReplacementState::Kept {
        // Already kept: success without asking anybody.
        return response(&body(Some(row)));
    }

    let mut cancelled = std::pin::pin!(cancelled);
    let answer = tokio::select! {
        biased;
        () = &mut cancelled => Err(OperatorConfirmError::OperationInvalid),
        result = confirm(question(row.by.as_deref())) => result,
    };
    if let Err(refusal) = answer {
        return refused(&refusal, NO_CHANGE);
    }

    match crate::blocking::run_blocking("replacement keep write", move || {
        store.keep_replacement(&params.id)
    })
    .await
    {
        Ok(Ok(KeepReplacement::Kept(row))) => {
            let name = row.by.as_deref().unwrap_or("");
            // `name` is a local-only field that problem reports never print.
            tracing::info!(target: "replacement", name = %name, "this computer was kept as a new one after being replaced");
            response(&body(Some(row)))
        }
        Ok(Ok(KeepReplacement::AlreadyKept(row))) => response(&body(Some(row))),
        Ok(Ok(KeepReplacement::NotCurrent)) => not_current(),
        Ok(Err(_)) | Err(_) => not_ready(),
    }
}

#[cfg(test)]
#[path = "replacement_tests.rs"]
mod replacement_tests;
