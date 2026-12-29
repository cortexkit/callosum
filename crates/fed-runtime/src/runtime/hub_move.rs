//! A change of the main computer that a person confirmed, made only while Agents and
//! Projects holds Fonso moves back.
//!
//! The order is what makes it safe. The person is asked first, so a question that stays
//! open holds nothing up. Then a random request key is saved, the hold is requested
//! under it, and one transaction writes the choice and deletes the key. A key that is
//! still saved therefore proves that its choice was never written, and only then may
//! the hold be cancelled. A cancellation names its key, so it can't end a hold that
//! something else asked for.
//!
//! [`change`] is the whole flow. Its caller has checked who asks, and says whether the
//! person has to be asked.

use super::hub::{pairing_changed, Committed, HubTarget};
use super::*;
use crate::{
    cause_reply::refused,
    fleet_carrier::ENTORHINAL_MODULE,
    store::{EffectiveHubChoice, EffectiveHubRole, HubMovePlan, HubMoveWrite},
    subc::LocalManagementCallError,
    trust_confirmation::Question,
};
use fed_core::{
    causes::{internal_fault, not_in_account, not_paired, part_not_answering, Started},
    frame::valid_machine_id,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};
use subc_protocol::Principal;

pub const READ: &str = "callosum.hub_move_read";
pub const MOVE: &str = "callosum.hub_move";
/// Says that both operations exist, not that Agents and Projects can hold moves now.
pub const CAPABILITY: &str = "hub-move/v1";

/// Agents and Projects lets this module request and cancel a hold.
const HOLD_CAPABILITY: &str = "hub-move-callosum/v1";
const UNAVAILABLE: &str = "hub_move_unavailable";
const HOLD_CALL_TIMEOUT: Duration = Duration::from_secs(10);
const RECOVERY_INTERVAL: Duration = Duration::from_secs(60);

/// Agents and Projects on this computer, which keeps Fonsos from moving between
/// computers while the main computer changes.
#[async_trait::async_trait]
pub(crate) trait MoveHolds: Send + Sync {
    /// Whether the running Agents and Projects takes requests from this module.
    async fn usable(&self) -> bool;
    async fn call(&self, body: Vec<u8>) -> Result<Vec<u8>, LocalManagementCallError>;
}

struct LocalHolds(Arc<Shared>);

#[async_trait::async_trait]
impl MoveHolds for LocalHolds {
    async fn usable(&self) -> bool {
        self.0
            .catalog
            .running_module_provides(ENTORHINAL_MODULE, [HOLD_CAPABILITY])
            .await
            == Some([true])
    }

    async fn call(&self, body: Vec<u8>) -> Result<Vec<u8>, LocalManagementCallError> {
        use crate::subc::LocalManagementCall;
        self.0
            .dispatch
            .call_management_with_error(ENTORHINAL_MODULE, body, HOLD_CALL_TIMEOUT)
            .await
    }
}

/// Names the effective choice the caller saw, including a leave and rejoin that
/// restores the same shared choice.
pub(crate) fn shown_main(computer: &str, role: &EffectiveHubRole) -> String {
    let (kind, generation, set_by) = match &role.choice {
        EffectiveHubChoice::Shared(Some(hub)) => (
            hub.choice.kind.as_str(),
            hub.choice.generation.to_string(),
            Some(hub.choice.set_by.as_str()),
        ),
        EffectiveHubChoice::Shared(None) => ("absent", "0".into(), None),
        EffectiveHubChoice::Detached(hub) => ("computer", hub.generation.clone(), None),
    };
    let mut choice = json!({
        "computer": computer,
        "kind": kind,
        "fingerprint": role.fingerprint(),
        "generation": generation,
        "set_by": set_by,
    });
    if role.role_revision != 0 {
        choice["role_revision"] = json!(role.role_revision.to_string());
    }
    let canonical = serde_jcs::to_vec(&choice).expect("strings and nulls serialize");
    hex::encode(Sha256::digest(canonical))
}

fn ok() -> HandlerOutcome {
    HandlerOutcome::Response(b"{}".to_vec())
}

fn plain(code: &str, message: &str) -> HandlerOutcome {
    crate::sharing::error(code, message)
}

fn choice_changed(fingerprint: Option<String>) -> HandlerOutcome {
    let code = "hub_choice_changed";
    let message = "The main computer was changed meanwhile. Check it, then try again.";
    match fingerprint {
        Some(fingerprint) => HandlerOutcome::ErrorWithDetail {
            code: code.into(),
            message: message.into(),
            detail: json!({ "fingerprint": fingerprint }),
        },
        None => plain(code, message),
    }
}

fn rejoin_unavailable() -> HandlerOutcome {
    plain(
        "hub_leave_unavailable",
        "Update Connected Devices before using another computer's hub.",
    )
}

/// A failure in this module that certainly left the choice of the main computer unchanged.
fn failed(message: &str) -> HandlerOutcome {
    refused(
        "fed_target_unavailable",
        message,
        internal_fault().with_started(Started::NO),
    )
}

fn unreadable() -> HandlerOutcome {
    failed("Couldn't read the main computer. Try again.")
}

fn unsaved() -> HandlerOutcome {
    failed("Couldn't save the main computer. It is unchanged.")
}

fn unknown() -> HandlerOutcome {
    refused(
        "fed_target_unavailable",
        "The main computer may have changed. Check it before you try again.",
        internal_fault().with_started(Started::UNKNOWN),
    )
}

/// Why the plan that the person saw can't be carried out any more.
fn overtaken(write: HubMoveWrite, target: Option<fed_core::causes::Value>) -> HandlerOutcome {
    match write {
        HubMoveWrite::ChoiceChanged(fingerprint) => choice_changed(fingerprint),
        HubMoveWrite::Detached => rejoin_unavailable(),
        HubMoveWrite::TargetChanged => match target {
            Some(target) => pairing_changed(target),
            None => outside_account(),
        },
        HubMoveWrite::NameChanged => plain(
            "fed_target_unavailable",
            "The computer has another name now. The main computer is unchanged. Check the name, then try again.",
        ),
        HubMoveWrite::HoldEnded => {
            failed("The change took too long. The main computer is unchanged. Try again.")
        }
        HubMoveWrite::NotPending | HubMoveWrite::Done => unsaved(),
    }
}

fn outside_account() -> HandlerOutcome {
    refused(
        "fed_not_ready",
        "this computer was removed from its account",
        not_in_account(),
    )
}

pub async fn read(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    if let Err(refusal) =
        crate::hub::authorize(caller, true).and_then(|()| crate::hub::empty_params(value))
    {
        return refusal;
    }
    let Some(runtime) = runtime else {
        return plain("fed_not_ready", "the main computer is not ready");
    };
    let read = crate::blocking::run_blocking("main computer choice read", move || {
        let role = runtime.hub_role()?;
        let mut reply = json!({"shown_main": shown_main(&runtime.own_fingerprint(), &role)});
        // The effective choice, also when that computer can't be used from here.
        if let Some(fingerprint) = role.fingerprint() {
            reply["fingerprint"] = json!(fingerprint);
        }
        Ok::<_, StoreError>(reply)
    })
    .await;
    match read {
        Ok(Ok(reply)) => {
            HandlerOutcome::Response(serde_json::to_vec(&reply).expect("hub move read reply"))
        }
        _ => unreadable(),
    }
}

/// Serve `callosum.hub_move` for a direct caller.
pub async fn handle(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    handle: Option<&ModuleHandle>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let holds = runtime
        .as_ref()
        .map(|runtime| Arc::new(LocalHolds(Arc::clone(&runtime.shared))) as Arc<dyn MoveHolds>);
    let route = ctx.route_handle();
    direct(runtime.zip(holds), caller, value, |question| async move {
        let Some(handle) = handle else {
            return Err(OperatorConfirmError::ConnectionLost);
        };
        tokio::select! {
            biased;
            _ = ctx.cancelled() => Err(OperatorConfirmError::OperationInvalid),
            answer = handle.ask_operator(question.enrollment(), &route) => answer.map(drop),
        }
    })
    .await
}

pub(crate) async fn direct<F, Fut>(
    ready: Option<(Arc<RendezvousRuntime>, Arc<dyn MoveHolds>)>,
    caller: Option<&Principal>,
    value: &Value,
    confirm: F,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    if let Err(refusal) = crate::hub::authorize(caller, true) {
        return refusal;
    }
    let Some(request) = Request::parse(&value["params"]) else {
        return plain(
            "fed_bad_request",
            "exactly shown_main and either self: true or fingerprint are required",
        );
    };
    let Some((runtime, holds)) = ready else {
        return plain("fed_not_ready", "the main computer is not ready");
    };
    // The same setting as for `callosum.hub_set`. Its other ways around the question
    // are for setup and for a pairing just made, and don't apply here.
    let ask = runtime.access_settings().confirm_hub_change;
    change(runtime, request, holds, ask, |question| async move {
        crate::sharing::direct_confirmation(confirm(question).await)
    })
    .await
}

pub(crate) struct Request {
    /// The wanted main computer, or `None` for this one.
    pub fingerprint: Option<String>,
    pub shown_main: String,
}

impl Request {
    fn parse(params: &Value) -> Option<Self> {
        let params = params.as_object().filter(|params| params.len() == 2)?;
        let shown_main = params.get("shown_main")?.as_str().filter(|shown| {
            shown.len() == 64
                && shown
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })?;
        let fingerprint = match (params.get("self"), params.get("fingerprint")) {
            (Some(Value::Bool(true)), None) => None,
            (None, Some(fingerprint)) => {
                Some(fingerprint.as_str().filter(|fp| valid_machine_id(fp))?)
            }
            _ => return None,
        };
        Some(Self {
            fingerprint: fingerprint.map(str::to_owned),
            shown_main: shown_main.to_owned(),
        })
    }
}

/// The wanted computer as the person is asked about it.
struct Wanted {
    target: HubTarget,
    plan: HubMovePlan,
    name: String,
}

impl RendezvousRuntime {
    /// `None` if the wanted computer is the main one already.
    fn hub_move_lookup(&self, request: Request) -> Result<Option<Wanted>, HandlerOutcome> {
        let own = self.shared.keypair.public();
        let store = &self.shared.store;
        let role = self.hub_role().map_err(|_| unreadable())?;
        // Before the target, because whoever saw another choice has to look again anyway.
        if shown_main(&own.fingerprint(), &role) != request.shown_main {
            return Err(choice_changed(role.fingerprint().map(str::to_owned)));
        }
        let wanted = request.fingerprint.unwrap_or_else(|| own.fingerprint());
        if matches!(role.choice, EffectiveHubChoice::Detached(_)) {
            return if role.fingerprint() == Some(&wanted) {
                Ok(None)
            } else {
                Err(rejoin_unavailable())
            };
        }
        let target = self.hub_target(Some(wanted.clone()))?;
        let plan = store
            .hub_move_plan(own, target.peer_key())
            .map_err(|_| unreadable())?;
        if !plan.role().same_choice(&role) {
            return Err(choice_changed(plan.role().fingerprint().map(str::to_owned)));
        }
        if !plan.target_is_eligible() {
            return Err(match target.cause_target() {
                Some(target) => refused(
                    "fed_not_paired",
                    "hub must be a paired computer",
                    not_paired(target),
                ),
                None => outside_account(),
            });
        }
        if role.fingerprint() == Some(&wanted) {
            return Ok(None);
        }
        let name = plan.target_name().unwrap_or(&target.name).to_owned();
        Ok(Some(Wanted { target, plan, name }))
    }
}

/// Make the wanted computer the main one. Nothing has started, and nobody was asked, if
/// this answers `hub_move_unavailable`.
pub(crate) async fn change<F, Fut>(
    runtime: Arc<RendezvousRuntime>,
    request: Request,
    holds: Arc<dyn MoveHolds>,
    ask: bool,
    confirm: F,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    let lookup = Arc::clone(&runtime);
    let wanted = match crate::blocking::run_blocking("main computer lookup", move || {
        lookup.hub_move_lookup(request)
    })
    .await
    {
        Ok(Ok(Some(wanted))) => wanted,
        Ok(Ok(None)) => return ok(),
        Ok(Err(refusal)) => return refusal,
        Err(_) => return unreadable(),
    };
    if !holds.usable().await {
        return plain(
            UNAVAILABLE,
            "Agents and Projects on this computer can't take part in this change now.",
        );
    }
    if ask {
        let question = crate::hub::hub_question(Some(&wanted.name));
        if let Err(refusal) = confirm(question).await {
            return crate::trust_confirmation::refused(&refusal, "The main computer is unchanged.");
        }
    }
    // Its own task, because a caller that goes away must not leave a hold behind or
    // stop between the hold and the choice.
    tokio::spawn(carry_out(runtime, wanted, holds))
        .await
        .unwrap_or_else(|_| unknown())
}

/// Hold Fonso moves back, write the choice, and end the hold only if the choice was
/// certainly not written.
async fn carry_out(
    runtime: Arc<RendezvousRuntime>,
    wanted: Wanted,
    holds: Arc<dyn MoveHolds>,
) -> HandlerOutcome {
    let store = Arc::clone(&runtime.shared.store);
    let _turn = store.hub_move_turn.lock().await;
    let not_holding = || {
        refused(
            "fed_target_unavailable",
            "Agents and Projects didn't confirm that it holds Fonso moves back. The main computer is unchanged. Try again.",
            part_not_answering(
                fed_core::causes::target(&runtime.own_fingerprint(), None),
                fed_core::causes::Value::thing(ENTORHINAL_MODULE),
            )
            .with_started(Started::NO),
        )
    };
    if !cancel_pending(&store, holds.as_ref()).await {
        return not_holding();
    }
    let Wanted { target, plan, name } = wanted;
    let cause_target = target.cause_target();
    let key = format!("{:032x}", rand::random::<u128>());
    match on_store(&store, {
        let (plan, key) = (plan.clone(), key.clone());
        move |store| store.hub_move_begin(&plan, &key)
    })
    .await
    {
        Some(HubMoveWrite::Done) => {}
        Some(write) => return overtaken(write, cause_target),
        None => return unsaved(),
    }
    let answer = holds.call(hold_call("hub.admit_move", &key)).await;
    let now = i64::try_from(fed_core::time::now_ms()).unwrap_or(i64::MAX);
    let outcome = match read_admission(answer, now) {
        Admission::Refused(refusal) => {
            // No hold exists under this key, so there is nothing to cancel.
            let key = key.clone();
            if on_store(&store, move |store| store.hub_move_forget(&key))
                .await
                .is_none()
            {
                spawn_recovery(Arc::clone(&runtime.shared), holds);
            }
            return refusal.unwrap_or_else(not_holding);
        }
        Admission::Unclear => not_holding(),
        Admission::Held { until_ms } => {
            let current = Arc::clone(&runtime);
            let key = key.clone();
            runtime
                .commit_target(target, move |store, own, peer| {
                    // A name that isn't saved can't be checked in the transaction.
                    if plan.target_name().is_none() {
                        let wanted = peer.map_or_else(|| own.to_owned(), |peer| peer.fingerprint());
                        if !current
                            .hub_target(Some(wanted))
                            .is_ok_and(|target| target.name == name)
                        {
                            return Ok(Committed::Refused(overtaken(
                                HubMoveWrite::NameChanged,
                                cause_target,
                            )));
                        }
                    }
                    Ok(match store.hub_move_commit(&plan, &key, until_ms) {
                        Ok(HubMoveWrite::Done) => Committed::Changed,
                        Ok(write) => Committed::Refused(overtaken(write, cause_target)),
                        // The key says below whether it was written after all.
                        Err(_) => Committed::Refused(unsaved()),
                    })
                })
                .await
        }
    };
    if matches!(outcome, HandlerOutcome::Response(_)) {
        return outcome;
    }
    // An error alone doesn't tell whether the transaction went through. The key does.
    match on_store(&store, |store| store.hub_move_pending()).await {
        Some(None) => {
            runtime.shared.health.own_record_sessions().record_changed();
            ok()
        }
        Some(Some(_)) => {
            if !cancel_pending(&store, holds.as_ref()).await {
                spawn_recovery(Arc::clone(&runtime.shared), holds);
            }
            outcome
        }
        None => {
            spawn_recovery(Arc::clone(&runtime.shared), holds);
            unknown()
        }
    }
}

async fn on_store<T: Send + 'static>(
    store: &Arc<FedStore>,
    work: impl FnOnce(&FedStore) -> Result<T, StoreError> + Send + 'static,
) -> Option<T> {
    let store = Arc::clone(store);
    match crate::blocking::run_blocking("main computer move", move || work(&store)).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(error)) => {
            tracing::warn!(target: "runtime", %error, "could not use the saved state of a main computer change");
            None
        }
        Err(_) => None,
    }
}

enum Admission {
    Held {
        until_ms: i64,
    },
    /// Agents and Projects said that it doesn't hold anything under this key. Holds the
    /// answer for the caller, if this refusal has one of its own.
    Refused(Option<HandlerOutcome>),
    /// It may hold moves back, or may still start to.
    Unclear,
}

fn hold_call(method: &str, key: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"method": method, "params": {"request_key": key}}))
        .expect("strings serialize")
}

/// What the answer to `hub.admit_move` says at `now_ms`.
fn read_admission(answer: Result<Vec<u8>, LocalManagementCallError>, now_ms: i64) -> Admission {
    let error = match answer {
        Ok(reply) => {
            let reply: Value = serde_json::from_slice(&reply).unwrap_or_default();
            let result = &reply["result"];
            return match result["hold_until_ms"].as_i64() {
                Some(until_ms) if result["admitted"] == true && until_ms > now_ms => {
                    Admission::Held { until_ms }
                }
                _ => Admission::Unclear,
            };
        }
        Err(error) => error,
    };
    // Only what this module publishes goes on to the caller, never the text or an
    // unknown member that Agents and Projects sent.
    let code = error.code.as_deref().unwrap_or_default();
    let message = match code {
        "agent_move_open" => {
            "A Fonso is moving to another computer. Wait until it has arrived, then try again."
        }
        "backfill_incomplete" => {
            "This computer hasn't received everything from the main computer yet. Try again later."
        }
        "hub_move_held" => {
            "Another change of the main computer isn't finished yet. Try again later."
        }
        "request_key_reused" => "This change was already ended. Try again.",
        _ => {
            tracing::warn!(target: "runtime", error = %code, "Agents and Projects didn't confirm a hold on Fonso moves");
            // These codes turn the request itself away, so there is no hold. A
            // cancellation would be turned away, too, and never settle the key.
            return if matches!(
                code,
                "write_not_permitted" | "caller_forbidden" | "invalid_request" | "invalid_params"
            ) {
                Admission::Refused(None)
            } else {
                Admission::Unclear
            };
        }
    };
    let until = error
        .detail
        .as_ref()
        .and_then(|detail| detail["hold_until_ms"].as_i64())
        .filter(|_| code == "hub_move_held");
    Admission::Refused(Some(match until {
        Some(until) => HandlerOutcome::ErrorWithDetail {
            code: code.into(),
            message: message.into(),
            detail: json!({ "hold_until_ms": until }),
        },
        None => plain(code, message),
    }))
}

/// Whether the answer to `hub.cancel_move` settles the key. It does even if nothing was
/// cleared: a hold that isn't there has nothing left to end.
fn settles(answer: &Result<Vec<u8>, LocalManagementCallError>) -> bool {
    answer.as_ref().is_ok_and(|reply| {
        serde_json::from_slice::<Value>(reply)
            .is_ok_and(|reply| reply["result"]["cleared"].is_boolean())
    })
}

/// End the hold of the pending key, if one is saved, and forget the key. The caller has
/// `hub_move_turn`, so no running change can still use the key. False means that the
/// key stays saved for another try.
async fn cancel_pending(store: &Arc<FedStore>, holds: &dyn MoveHolds) -> bool {
    let key = match on_store(store, |store| store.hub_move_pending()).await {
        Some(Some(key)) => key,
        Some(None) => return true,
        None => return false,
    };
    if !holds.usable().await {
        return false;
    }
    let answer = holds.call(hold_call("hub.cancel_move", &key)).await;
    if !settles(&answer) {
        let code = answer.err().and_then(|error| error.code);
        tracing::warn!(target: "runtime", error = %code.as_deref().unwrap_or("no usable answer"),
            "could not end the hold of an unfinished main computer change; trying again later");
        return false;
    }
    on_store(store, move |store| store.hub_move_forget(&key))
        .await
        .is_some()
}

/// After a start, end the hold of a change that was cut off before its choice was saved.
pub fn spawn_hub_move_recovery(shared: Arc<Shared>) -> tokio::task::JoinHandle<()> {
    let holds = Arc::new(LocalHolds(Arc::clone(&shared)));
    spawn_recovery(shared, holds)
}

fn spawn_recovery(shared: Arc<Shared>, holds: Arc<dyn MoveHolds>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::select! {
            () = shared.shutdown.cancelled() => {}
            () = recover(&shared, holds.as_ref()) => {}
        }
    })
}

async fn recover(shared: &Shared, holds: &dyn MoveHolds) {
    let mut registration = shared.catalog.entorhinal_registration();
    loop {
        // Mark it seen first, so a restart during the attempt causes another one.
        registration.borrow_and_update();
        {
            let _turn = shared.store.hub_move_turn.lock().await;
            if cancel_pending(&shared.store, holds).await {
                return;
            }
        }
        // The sender lives as long as `shared`. Without a change, try again anyway.
        let _ = tokio::time::timeout(RECOVERY_INTERVAL, registration.changed()).await;
    }
}

#[cfg(test)]
#[path = "hub_move_tests.rs"]
mod tests;
