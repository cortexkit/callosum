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

/// Facts from the local service about this installation, read once at startup.
/// There are none from a service that doesn't know copied computers yet.
pub struct DeviceCopyFacts {
    /// `None` where the system has no lasting id, for example in a container.
    pub system_id_hash: Option<String>,
    pub counts_since_ms: Option<u64>,
}

impl DeviceCopyFacts {
    pub fn header(&self, own_key: fed_core::identity::PublicKey) -> Option<String> {
        use sha2::{Digest, Sha256};
        let system = self.system_id_hash.as_ref()?.to_ascii_lowercase();
        let input = format!("ck-account-copy|v1|{}|{system}", own_key.to_hex());
        let hash = hex::encode(Sha256::digest(input.as_bytes()));
        Some(format!(
            "v1 {} {}",
            &hash[..32],
            self.counts_since_ms.unwrap_or(0)
        ))
    }
}

/// Why the local service didn't take a report.
#[derive(Debug)]
pub enum CopyServiceError {
    /// The person has decided about this computer since, so the report is out
    /// of date and never needed again.
    Superseded,
    Unanswered(String),
}

impl std::fmt::Display for CopyServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Superseded => f.write_str("the person has decided about this computer since"),
            Self::Unanswered(error) => f.write_str(error),
        }
    }
}

/// Reports account answers to the local service that owns machine-copy choices.
#[async_trait::async_trait]
pub trait CopyService: Send + Sync {
    async fn replaced(&self, at_ms: u64, same_key: bool) -> Result<(), CopyServiceError>;
    async fn account_told(&self, counts_since_ms: u64) -> Result<(), CopyServiceError>;
}

/// Report a replacement already present at start, and each later replacement.
/// The service may already have the row if a previous reply was lost.
pub async fn report_copy_to_service(
    secrets: Arc<crate::secret_source::SecretSource>,
    service: &dyn CopyService,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let Some((counts_since_ms, mut account_told)) = secrets.copy_notification() else {
        return;
    };
    let store = secrets.store();
    let account = async {
        if counts_since_ms == 0 || account_told.wait_for(|told| *told).await.is_err() {
            return;
        }
        // The service holds the other parts of this computer until it has this report.
        let mut pause = std::time::Duration::from_secs(5);
        while let Err(error) = service.account_told(counts_since_ms).await {
            tracing::debug!(target: "replacement", %error, "could not report the first successful account contact");
            if matches!(error, CopyServiceError::Superseded) {
                return;
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(std::time::Duration::from_secs(300));
        }
    };
    let replacements = async {
        let mut changes = store.management_signals.subscribe_replacement();
        let mut acknowledged = None;
        loop {
            let mut retry = false;
            changes.borrow_and_update();
            let store = store.clone();
            match crate::blocking::run_blocking("replacement notification read", move || {
                store.replacement()
            })
            .await
            {
                Ok(Ok(Some(row)))
                    if row.state == ReplacementState::Replaced
                        && acknowledged != Some(row.at_ms) =>
                {
                    match service.replaced(row.at_ms, row.same_key).await {
                        Ok(()) => acknowledged = Some(row.at_ms),
                        Err(error @ CopyServiceError::Superseded) => {
                            tracing::warn!(target: "replacement", %error, "the service keeps this computer running, although its account says that it was replaced");
                            acknowledged = Some(row.at_ms);
                        }
                        Err(error) => {
                            tracing::debug!(target: "replacement", %error, "could not report that this computer was replaced");
                            retry = true;
                        }
                    }
                }
                Ok(Ok(_)) => {}
                _ => retry = true,
            }
            if retry {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            } else if changes.changed().await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        biased;
        () = shutdown.cancelled() => {},
        _ = async { tokio::join!(account, replacements) } => {},
    }
}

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
pub fn question(by: Option<&str>) -> crate::trust_confirmation::Question {
    use crate::trust_confirmation::Question;
    use cortexkit_causes::Value as Word;
    match by.map(fed_core::pairing::display_safe).map(|n| n.trim().to_owned()).filter(|n| !n.is_empty()) {
        Some(name) => fit_prompt(&[&name], |names| {
            let name = &names[0];
            Question::new("keep_replaced_computer",
                format!("Keep this computer as a new one? The Fonsos and sign-ins that {name} took over stay there."),
                [("identity", Word::choice("named")), ("target", Word::name(name))])
        }),
        None => Question::new("keep_replaced_computer",
            "Keep this computer as a new one? The Fonsos and sign-ins that your other computer took over stay there.",
            [("identity", Word::choice("unnamed"))]),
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

/// The health sentence while this computer is `replaced`; `kept` has none. A person
/// can copy it into a public report, so it doesn't name the other computer.
pub(crate) fn health_summary(row: &Replacement) -> Option<String> {
    (row.state == ReplacementState::Replaced).then(|| {
        let (day, month) = day_and_month(row.at_ms);
        format!(
            "This computer was replaced by another of your computers on {day} {month}. Keep using \
             the other computer. Keeping this one as new can delete Fonsos and chats here."
        )
    })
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
    run_on_signals(
        read,
        emit,
        ended,
        signals,
        interval,
        backstop,
        crate::watch_snapshot::Snapshot::from_value,
    )
    .await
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
                .ask_operator(
                    question.operation(crate::REPLACEMENT_KEEP_OPERATION),
                    &route,
                )
                .await
                .map(drop)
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
    F: FnOnce(crate::trust_confirmation::Question) -> Fut,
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
