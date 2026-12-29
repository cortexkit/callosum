//! Local hub discovery and account-wide hub choice.
use crate::runtime::RendezvousRuntime;
pub(crate) use fed_base::hub::{AfterPairingChoice, UnconfirmedSelfChoice};
use fed_core::frame::{valid_machine_id, HubAnnouncement, HubPin};
use serde_json::{json, Value};
use std::sync::Arc;
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};
use subc_protocol::Principal;

/// The capability for `after_pairing` in `callosum.hub_set`.
pub const HUB_SET_AFTER_PAIRING_CAPABILITY: &str = "hub-set-after-pairing/v1";

/// Don't create durable leave or admission state until upgrade and undo tests
/// prove a rollback cannot discard it.
pub const HUB_LEAVE_ACTIVATION: HubLeaveActivation = HubLeaveActivation(false);

#[derive(Clone, Copy)]
pub struct HubLeaveActivation(bool);

impl HubLeaveActivation {
    pub const fn enabled(self) -> bool {
        self.0
    }

    #[cfg(test)]
    pub(crate) const fn for_test(enabled: bool) -> Self {
        Self(enabled)
    }
}

/// The hub computer sees its own choice before ck-bus has published a pin:
/// ck-bus sets up the hub only after it reads `source: "self"`, and the pin
/// exists only after that setup. So a self choice without a pin omits
/// `spki_sha256`. Another computer's choice stays hidden until it has a pin,
/// because a leaf can't verify a hub it has no pin for.
///
/// `candidates` is always empty. A hub listens only on its own computer, so
/// ck-bus reaches another computer's hub only through a leaf bridge. The member
/// stays because readers of the published reply may expect it.
pub fn read_body(hub: &HubAnnouncement, is_self: bool) -> Value {
    match (&hub.choice.fingerprint, &hub.pin) {
        (Some(fingerprint), pin) if hub.choice.kind == "computer" && (pin.is_some() || is_self) => {
            role_body(
                fingerprint,
                &hub.choice.generation.to_string(),
                pin.as_ref(),
                is_self,
            )
        }
        _ => json!({"hub": null}),
    }
}

pub(crate) fn role_body(
    fingerprint: &str,
    generation: &str,
    pin: Option<&HubPin>,
    is_self: bool,
) -> Value {
    let mut body = json!({
        "source": if is_self { "self" } else { "peer" }, "fingerprint": fingerprint,
        "generation": generation,
        "candidates": [],
    });
    if let Some(pin) = pin {
        body["spki_sha256"] = json!(pin.spki_sha256);
    }
    json!({ "hub": body })
}

pub(crate) fn authorize(caller: Option<&Principal>, direct: bool) -> Result<(), HandlerOutcome> {
    if if direct {
        matches!(caller, Some(Principal::Direct))
    } else {
        matches!(caller, Some(Principal::Reserved { module_id }) if module_id == "ckbus")
    } {
        Ok(())
    } else {
        Err(crate::cause_reply::refused(
            "fed_not_authorized",
            "caller may not access the hub operation",
            fed_core::causes::not_from_this_program(),
        ))
    }
}

pub(crate) fn empty_params(value: &Value) -> Result<(), HandlerOutcome> {
    if value["params"]
        .as_object()
        .is_some_and(|params| params.is_empty())
    {
        Ok(())
    } else {
        Err(crate::sharing::error(
            "fed_bad_request",
            "empty object params required",
        ))
    }
}

pub(crate) async fn read_reply(
    runtime: Option<Arc<RendezvousRuntime>>,
) -> Result<Value, HandlerOutcome> {
    let runtime = runtime
        .ok_or_else(|| crate::sharing::error("fed_not_ready", "hub inventory is not ready"))?;
    match crate::blocking::run_blocking("hub read", move || runtime.hub_legacy_bus_read()).await {
        Ok(Ok(Some(body))) => Ok(body),
        Ok(Ok(None)) => Err(crate::sharing::error(
            "fed_not_ready",
            "hub inventory is not ready",
        )),
        _ => Err(crate::cause_reply::refused(
            "fed_target_unavailable",
            "could not read hub inventory",
            fed_core::causes::internal_fault(),
        )),
    }
}

pub async fn read(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    if let Err(refusal) = authorize(caller, false).and_then(|()| empty_params(value)) {
        return refusal;
    }
    match read_reply(runtime).await {
        Ok(body) => HandlerOutcome::Response(serde_json::to_vec(&body).expect("hub reply")),
        Err(refusal) => refusal,
    }
}

pub async fn watch(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let ended = crate::devices_watch::until_ended(runtime.as_ref(), ctx);
    serve(
        runtime.clone(),
        caller,
        value,
        |body| async move { ctx.emit(body).await.is_ok() },
        ended,
        crate::devices_watch::SIGNALLED_BACKSTOP,
    )
    .await
}

/// Serve `callosum.hub_watch`. The hub body changes when the hub choice or
/// pin changes, or when roster, tombstone or registry state changes, and each
/// of those raises a signal the watch follows; `backstop` covers writes from
/// another process.
pub(crate) async fn serve<E, EF>(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    emit: E,
    ended: impl std::future::Future<Output = ()>,
    backstop: std::time::Duration,
) -> HandlerOutcome
where
    E: FnMut(Vec<u8>) -> EF,
    EF: std::future::Future<Output = bool>,
{
    if let Err(refusal) = authorize(caller, false).and_then(|()| empty_params(value)) {
        return refusal;
    }
    let signals = match &runtime {
        Some(runtime) => {
            let signals = runtime.management_signals();
            crate::devices_watch::ChangeSignals::default()
                .with(signals.subscribe_hub())
                .with(signals.subscribe_pairing())
        }
        None => crate::devices_watch::ChangeSignals::default(),
    };
    crate::devices_watch::run_on_signals(
        || read_reply(runtime.clone()),
        emit,
        ended,
        signals,
        crate::devices_watch::NOTICE_INTERVAL,
        backstop,
        Value::clone,
    )
    .await
}

pub async fn account_pin_read(
    source: Option<Arc<crate::secret_source::SecretSource>>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    if let Err(refusal) = authorize(caller, false).and_then(|()| empty_params(value)) {
        return refusal;
    }
    let read = crate::blocking::run_blocking("account pin read", move || {
        let Some(source) = source else {
            return Err(crate::cause_reply::refused(
                "fed_not_ready",
                "computer is not enrolled",
                fed_core::causes::not_in_account(),
            ));
        };
        source
            .account_pin()
            .map_err(|_| {
                crate::sharing::error("fed_target_unavailable", "could not read enrollment")
            })?
            .ok_or_else(|| {
                crate::cause_reply::refused(
                    "fed_not_ready",
                    "computer is not enrolled",
                    fed_core::causes::not_in_account(),
                )
            })
    })
    .await;
    match read {
        Ok(Ok(body)) => {
            HandlerOutcome::Response(serde_json::to_vec(&body).expect("account pin reply"))
        }
        Ok(Err(refusal)) => refusal,
        Err(_) => crate::sharing::error("fed_target_unavailable", "could not read enrollment"),
    }
}

pub async fn set(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    handle: &ModuleHandle,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let route = ctx.route_handle();
    set_with(runtime, caller, value, |summary| async move {
        tokio::select! {
            biased;
            _ = ctx.cancelled() => Err(OperatorConfirmError::OperationInvalid),
            answer = handle.ask_operator(summary.enrollment(), &route) => answer.map(drop),
        }
    })
    .await
}

pub(crate) async fn set_with<F, Fut>(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    confirm: F,
) -> HandlerOutcome
where
    F: FnOnce(crate::trust_confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    if let Err(refusal) = authorize(caller, true) {
        return refusal;
    }
    let Some(params) = value["params"].as_object() else {
        return crate::sharing::error("fed_bad_request", "choose exactly one hub selector");
    };
    let only_if_lone = params.contains_key("only_if_lone");
    let after_pairing = params.contains_key("after_pairing");
    if after_pairing {
        if params.len() != 2
            || params.get("after_pairing") != Some(&Value::Bool(true))
            || !(params.contains_key("fingerprint") || params.get("self") == Some(&json!(true)))
        {
            return crate::sharing::error(
                "fed_bad_request",
                "after_pairing must be true and used with only fingerprint or self: true",
            );
        }
    } else if only_if_lone {
        if params.len() != 2
            || params.get("self") != Some(&Value::Bool(true))
            || params.get("only_if_lone") != Some(&Value::Bool(true))
        {
            return crate::sharing::error(
                "fed_bad_request",
                "only_if_lone must be true and used with only self: true",
            );
        }
    } else if params.len() != 1 {
        return crate::sharing::error("fed_bad_request", "choose exactly one hub selector");
    }
    let Some(runtime) = runtime else {
        return crate::sharing::error("fed_not_ready", "hub choice is not ready");
    };
    if only_if_lone {
        // Setup must not fall through to confirmation. The write transaction
        // decides whether any computer or hub choice is already recorded.
        return runtime.hub_set_self_unconfirmed().await;
    }
    if after_pairing {
        let fingerprint = match params.get("fingerprint") {
            None => runtime.own_fingerprint(),
            Some(fingerprint) => match fingerprint.as_str().filter(|fp| valid_machine_id(fp)) {
                Some(fingerprint) => fingerprint.into(),
                None => return crate::sharing::error("fed_bad_request", "invalid hub selector"),
            },
        };
        // Never falls through to the question: a caller that gets the refusal
        // can ask the person in the ordinary way, and say so first.
        return runtime.hub_set_after_pairing(fingerprint).await;
    }
    let fingerprint = if params.get("clear") == Some(&json!(true)) {
        None
    } else if params.get("self") == Some(&json!(true)) {
        let lookup = Arc::clone(&runtime);
        match crate::blocking::run_blocking("self hub choice lookup", move || {
            lookup.hub_can_set_self_unconfirmed()
        })
        .await
        {
            Ok(Ok(true)) => return runtime.hub_set_self_unconfirmed().await,
            Ok(Ok(false)) => {}
            _ => {
                return crate::sharing::error(
                    "fed_target_unavailable",
                    "could not read hub choice or paired computers",
                )
            }
        }
        Some(runtime.own_fingerprint())
    } else if let Some(fingerprint) = params
        .get("fingerprint")
        .and_then(Value::as_str)
        .filter(|fp| valid_machine_id(fp))
    {
        Some(fingerprint.into())
    } else {
        return crate::sharing::error("fed_bad_request", "invalid hub selector");
    };
    let lookup = Arc::clone(&runtime);
    let target = match crate::blocking::run_blocking("hub target lookup", move || {
        lookup.hub_target(fingerprint)
    })
    .await
    {
        Ok(Ok(target)) => target,
        Ok(Err(refusal)) => return refusal,
        Err(_) => {
            return crate::sharing::error("fed_target_unavailable", "could not read hub target")
        }
    };
    let question = HubQuestion::Ordinary {
        ask: runtime.access_settings().confirm_hub_change,
        name: target.fingerprint.as_ref().map(|_| target.name.as_str()),
    };
    if let Err(refusal) = question.confirm(confirm, "The hub is unchanged.").await {
        return refusal;
    }
    runtime.hub_commit(target).await
}

/// A selection made without a daemon answer must not count as a fresh yes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HubConfirmation {
    AnsweredYes,
    WithoutAnswer,
}

pub(crate) enum HubQuestion<'a> {
    Ordinary {
        ask: bool,
        name: Option<&'a str>,
    },
    #[allow(dead_code, reason = "the rejoin workflow will ask this question")]
    Rejoin {
        paired_name: Option<&'a str>,
        name_withheld: bool,
    },
    #[allow(dead_code, reason = "the leave workflow will ask this question")]
    Leave {
        paired_name: Option<&'a str>,
        name_withheld: bool,
    },
}

impl HubQuestion<'_> {
    pub(crate) fn summary(&self) -> Option<crate::trust_confirmation::Question> {
        match *self {
            Self::Ordinary { ask, name } => ask.then(|| hub_question(name)),
            Self::Rejoin {
                paired_name,
                name_withheld,
            } => Some(paired_hub_question(false, paired_name, name_withheld)),
            Self::Leave {
                paired_name,
                name_withheld,
            } => Some(paired_hub_question(true, paired_name, name_withheld)),
        }
    }

    pub(crate) async fn confirm<F, Fut>(
        self,
        confirm: F,
        unchanged: &str,
    ) -> Result<HubConfirmation, HandlerOutcome>
    where
        F: FnOnce(crate::trust_confirmation::Question) -> Fut,
        Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
    {
        let Some(summary) = self.summary() else {
            return Ok(HubConfirmation::WithoutAnswer);
        };
        let answer = confirm(summary).await;
        if answer.is_ok() {
            return Ok(HubConfirmation::AnsweredYes);
        }
        // Only ordinary changes accept the Direct app's own confirmation on a platform
        // without a prompt. Rejoining or leaving requires an answer to its own question.
        let answer = if matches!(self, Self::Ordinary { .. }) {
            crate::sharing::direct_confirmation(answer)
        } else {
            answer
        };
        answer
            .map(|()| HubConfirmation::WithoutAnswer)
            .map_err(|refusal| crate::trust_confirmation::refused(&refusal, unchanged))
    }
}

fn paired_hub_question(
    leaving: bool,
    paired_name: Option<&str>,
    name_withheld: bool,
) -> crate::trust_confirmation::Question {
    use crate::trust_confirmation::{fit_prompt, Question};
    use cortexkit_causes::Value as Word;

    // The target may have a display name from discovery even when the pairing has no
    // usable name. Only the name verified with the pairing belongs in this question.
    let name = paired_name
        .filter(|_| !name_withheld)
        .map(fed_core::pairing::display_safe)
        .filter(|name| !name.is_empty());
    const KIND: &str = "choose_computer_hub";
    match (leaving, name) {
        (false, Some(name)) => fit_prompt(&[&name], |names| {
            let name = &names[0];
            Question::new(
                KIND,
                format!("Make this computer use \"{name}\" as its hub? Your other computers don't change."),
                [("choice", Word::choice("rejoin")), ("target", Word::name(name))],
            )
        }),
        (false, None) => Question::new(
            KIND,
            "Make this computer use the other computer as its hub? Your other computers don't change.",
            [("choice", Word::choice("rejoin_unnamed"))],
        ),
        (true, Some(name)) => fit_prompt(&[&name], |names| {
            let name = &names[0];
            Question::new(
                KIND,
                format!("Stop joining \"{name}\" and use this computer's own hub again? Your other computers don't change."),
                [("choice", Word::choice("leave")), ("target", Word::name(name))],
            )
        }),
        (true, None) => Question::new(
            KIND,
            "Stop joining the other computer and use this computer's own hub again? Your other computers don't change.",
            [("choice", Word::choice("leave_unnamed"))],
        ),
    }
}

pub(crate) fn hub_question(name: Option<&str>) -> crate::trust_confirmation::Question {
    use crate::trust_confirmation::Question;
    use cortexkit_causes::Value as Word;
    match name {
        Some(name) => {
            let name = fed_core::pairing::display_safe(name);
            Question::new(
                "choose_computer_hub",
                format!("Make \"{name}\" the hub for all your computers?"),
                [
                    ("choice", Word::choice("set")),
                    ("target", Word::name(name)),
                ],
            )
        }
        None => Question::new(
            "choose_computer_hub",
            "Stop using a hub for your computers?",
            [("choice", Word::choice("clear"))],
        ),
    }
}

#[cfg(test)]
#[path = "hub_tests.rs"]
mod tests;
