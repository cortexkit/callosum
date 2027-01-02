//! Direct management operations for remote pairing and its local permissions.

use crate::{
    blocking::run_blocking,
    remote_pair_runtime::RemotePairHub,
    store::{FedStore, RemotePairPermission},
    trust_confirmation, *,
};
use fed_core::{
    causes,
    identity::PublicKey,
    remote_pair::{Class, Decision},
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::{future::Future, sync::Arc};
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};
use subc_protocol::Principal;

pub const OPERATIONS: &[(&str, &str, bool)] = &[
    (
        REMOTE_PAIRING_OPEN_OPERATION,
        "Opens an attempt to pair a phone or desktop with a paired computer.",
        true,
    ),
    (
        REMOTE_PAIRING_WATCH_OPERATION,
        "Watches the current remote pairing attempt.",
        false,
    ),
    (
        REMOTE_PAIRING_CONFIRM_OPERATION,
        "Confirms or declines the remote pairing code.",
        true,
    ),
    (
        REMOTE_PAIRING_CANCEL_OPERATION,
        "Cancels the selected remote pairing attempt.",
        true,
    ),
    (
        REMOTE_PAIRING_CANDIDATES_READ_OPERATION,
        "Shows which phones and desktop apps in your account can be paired.",
        false,
    ),
    (
        REMOTE_PAIRING_PERMISSION_SET_OPERATION,
        "Sets whether a paired computer may confirm remote pairings here.",
        true,
    ),
    (
        INTRODUCE_OPERATION,
        "Introduces two computers that are paired with this one to each other.",
        true,
    ),
    (
        crate::remote_pair_runtime::introduce::ASK_OPERATION,
        "Asks the person here about a computer that another one introduces; Connected Devices only.",
        true,
    ),
    (
        crate::remote_pair_runtime::introduction_question::OPERATION,
        "Asks whether to introduce two paired computers; Connected Devices only.",
        true,
    ),
    (
        VAULT_HOLD_CLEAR_OPERATION,
        "Confirms enabling vault actions for a remotely paired phone or app here.",
        true,
    ),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    target: String,
    device: String,
    class: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    attempt_id: String,
    decision: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancel {
    attempt_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Permission {
    fingerprint: String,
    phone: bool,
    app: bool,
    /// Missing means unchanged, so that a caller that doesn't know this class
    /// neither gives nor takes it.
    computer: Option<bool>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Clear {
    fingerprint: String,
    clear: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Watch {
    attempt_id: Option<String>,
}

fn response(value: Value) -> HandlerOutcome {
    HandlerOutcome::Response(serde_json::to_vec(&value).expect("management response serializes"))
}

fn opened(attempt_id: String) -> HandlerOutcome {
    response(json!({"attempt_id": attempt_id}))
}

fn error(code: &str) -> HandlerOutcome {
    error_for_target(code, None)
}

fn error_for_target(code: &str, target: Option<causes::Value>) -> HandlerOutcome {
    let message = match code {
        "fed_not_authorized" => "remote pairing operations require a direct caller",
        "fed_bad_call" | "fed_bad_request" => "invalid remote pairing parameters",
        "fed_not_ready" => "remote pairing is not ready",
        "fed_pairing_expired" => "the selected pairing attempt is no longer current",
        "fed_pairing_not_pending" => "the attempt is not waiting for an operator answer",
        "fed_pairing_busy" => "another remote pairing attempt is active",
        "fed_not_paired" => "the selected computer is not currently paired here",
        "fed_target_unavailable" => {
            "the selected computer does not have an available remote pairing session"
        }
        "fed_not_account_device" => "The selected device can't be paired through your account.",
        "fed_class_not_allowed" => "the selected device does not match that class",
        "fed_not_allowed" => "the phone does not have a vault hold for its current pairing",
        _ => "remote pairing request refused",
    };
    let cause = match code {
        "fed_not_authorized" => Some(causes::not_from_this_program()),
        "fed_pairing_expired" => Some(causes::pairing_over()),
        "fed_pairing_busy" => Some(causes::pairing_busy(None)),
        "fed_not_account_device" => Some(causes::device_not_pairable()),
        "fed_not_paired" => target.map(causes::not_paired),
        "fed_class_not_allowed" => Some(causes::wrong_kind_of_device()),
        "fed_target_unavailable" => Some(causes::pairing_failed()),
        _ => None,
    };
    if let Some(cause) = cause {
        return crate::cause_reply::refused(code, message, cause);
    }
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

fn operator_refusal(refusal: OperatorConfirmError) -> HandlerOutcome {
    trust_confirmation::refused(&refusal, trust_confirmation::NO_CHANGE)
}

fn params<T: DeserializeOwned>(value: &Value) -> Result<T, HandlerOutcome> {
    serde_json::from_value(value.get("params").cloned().unwrap_or_else(|| json!({})))
        .map_err(|_| error("fed_bad_call"))
}

fn fingerprint(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub async fn handle(
    hub: Option<&Arc<RemotePairHub>>,
    caller: Option<&Principal>,
    value: &Value,
    allow_widening: bool,
    handle: Option<&ModuleHandle>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let route = ctx.route_handle();
    serve(
        hub,
        caller,
        value,
        allow_widening,
        |summary| async move {
            let Some(handle) = handle else {
                return Err(OperatorConfirmError::OperationInvalid);
            };
            handle
                .ask_operator(summary.enrollment(), &route)
                .await
                .map(drop)
        },
        |body| async move { ctx.emit(body).await.is_ok() },
        ctx.cancelled(),
    )
    .await
}

/// The name of a paired device here, safe to show. `None` if it has none.
fn shown_name(
    store: &FedStore,
    key: PublicKey,
) -> Result<Option<String>, cortexkit_store::StoreError> {
    Ok(store
        .paired_device_name_rows()?
        .into_iter()
        .find(|row| row.key == key)
        .and_then(|row| row.name)
        .and_then(|name| crate::devices_read::paired_display_name(&name, &key.fingerprint())))
}

/// A question that names a device with its key behind it. Only the name is
/// shortened to make the question fit.
fn device_question(
    name: &str,
    fingerprint: &str,
    question: impl Fn(&str, &str) -> crate::trust_confirmation::Question,
) -> crate::trust_confirmation::Question {
    let key = format!("{} {}", &fingerprint[..4], &fingerprint[4..8]);
    crate::trust_confirmation::fit_prompt(&[name], |names| question(&names[0], &key))
}

fn vault_hold_question(
    name: Option<&str>,
    fingerprint: &str,
) -> crate::trust_confirmation::Question {
    use crate::trust_confirmation::Question;
    use cortexkit_causes::Value as Word;
    match name {
        Some(name) => device_question(name, fingerprint, |device, key| {
            Question::new(
                "allow_device_sign_ins_and_keys",
                format!("Allow \"{device}\" (key {key}) to use sign-ins and keys here?"),
                [
                    ("identity", Word::choice("named")),
                    ("device", Word::name(device)),
                    ("key", Word::name(key)),
                ],
            )
        }),
        None => {
            let key = &fingerprint[..8];
            Question::new(
                "allow_device_sign_ins_and_keys",
                format!("Allow the device with key {key} to use sign-ins and keys here?"),
                [
                    ("identity", Word::choice("key_only")),
                    ("key", Word::name(key)),
                ],
            )
        }
    }
}

/// Asks for what is new in `after`, and says what follows from it. A phone brings
/// its own approval key, and the other computer can vouch for the key of a desktop
/// that it added. This computer doesn't ask again in either case.
fn permission_question(
    name: Option<&str>,
    fingerprint: &str,
    before: RemotePairPermission,
    after: RemotePairPermission,
) -> crate::trust_confirmation::Question {
    use cortexkit_causes::Value as Word;
    let phones = after.phone && !before.phone;
    let desktops = after.app && (!before.app || (before.one_app && !after.one_app));
    let computers = after.computer && !before.computer;
    let Some(name) = name else {
        return unnamed_permission_question(&fingerprint[..8], before, after);
    };
    let new: Vec<_> = [
        (phones, "phones"),
        (desktops, "desktop apps"),
        (computers, "computers"),
    ]
    .into_iter()
    .filter_map(|(new, class)| new.then_some(class))
    .collect();
    let classes = match new.as_slice() {
        [first @ .., last] if !first.is_empty() => format!("{} and {last}", first.join(", ")),
        _ => new.concat(),
    };
    // With computers in the same question, "they" would say it of those, too.
    let devices = match (phones, desktops) {
        (true, true) => "Phones and desktop apps",
        (true, false) => "Phones",
        (false, _) => "Desktop apps",
    };
    let follows = match (phones || desktops, computers) {
        (true, true) => format!(
            " {devices} can then confirm things here, and computers share like ones you pair by hand."
        ),
        (true, false) => " They can then confirm things here.".to_owned(),
        (false, _) => " Computers then share like ones you pair by hand.".to_owned(),
    };
    let kinds = match (phones, desktops, computers) {
        (true, true, true) => "all",
        (true, true, false) => "phones_and_desktops",
        (true, false, true) => "phones_and_computers",
        (false, true, true) => "desktops_and_computers",
        (true, false, false) => "phones",
        (false, true, false) => "desktops",
        (false, false, _) => "computers",
    };
    device_question(name, fingerprint, |computer, key| {
        crate::trust_confirmation::Question::new(
            "allow_named_computer_to_add_devices",
            format!("May \"{computer}\" (key {key}) add new {classes} to this computer?{follows}"),
            [
                ("target", Word::name(computer)),
                ("key", Word::name(key)),
                ("kinds", Word::choice(kinds)),
            ],
        )
    })
}

fn unnamed_permission_question(
    key: &str,
    before: RemotePairPermission,
    after: RemotePairPermission,
) -> crate::trust_confirmation::Question {
    use cortexkit_causes::Value as Word;
    let adds_devices = (after.phone && !before.phone)
        || (after.app && (!before.app || (before.one_app && !after.one_app)));
    let adds_computers = after.computer && !before.computer;
    let (kind, classes) = match (after.phone, after.app) {
        (true, true) => ("phones_and_desktops", "phones and desktop apps"),
        (true, false) => ("phones", "phones"),
        _ => ("desktops", "desktop apps"),
    };
    let question = if adds_devices && adds_computers {
        format!("May the computer with key {key} confirm new {classes} here? They can then confirm here. May it also add other computers? They share like one you pair by hand. One yes allows both.")
    } else if adds_devices {
        format!("May the computer with key {key} confirm new {classes} for this computer? They can then confirm things here.")
    } else {
        format!("May the computer with key {key} add other computers here? They share like one you pair by hand.")
    };
    crate::trust_confirmation::Question::new(
        "allow_unnamed_computer_to_add_devices",
        question,
        [
            ("key", Word::name(key)),
            (
                "devices",
                Word::choice(if adds_devices { kind } else { "none" }),
            ),
            (
                "computers",
                Word::choice(if adds_computers { "yes" } else { "no" }),
            ),
        ],
    )
}

#[cfg(test)]
pub(crate) fn question_samples(long: &str) -> Vec<crate::trust_confirmation::Question> {
    let key = "ab12cd34ef56";
    let before = RemotePairPermission {
        phone: false,
        app: false,
        computer: false,
        one_app: false,
    };
    let mut cases = vec![
        vault_hold_question(None, key),
        vault_hold_question(Some(long), key),
    ];
    for mask in 1..8 {
        let after = RemotePairPermission {
            phone: mask & 1 != 0,
            app: mask & 2 != 0,
            computer: mask & 4 != 0,
            one_app: false,
        };
        cases.push(permission_question(
            Some(if mask == 1 { "Studio" } else { long }),
            key,
            before,
            after,
        ));
        cases.push(permission_question(None, key, before, after));
    }
    cases
}

pub(crate) async fn serve<F, Fut, E, EF>(
    hub: Option<&Arc<RemotePairHub>>,
    caller: Option<&Principal>,
    value: &Value,
    allow_widening: bool,
    prompt: F,
    mut emit: E,
    ended: impl Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(crate::trust_confirmation::Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    if !matches!(caller, Some(Principal::Direct)) {
        return error("fed_not_authorized");
    }
    let Some(hub) = hub else {
        return error("fed_not_ready");
    };
    macro_rules! read {
        ($ty:ty) => {
            match params::<$ty>(value) {
                Ok(params) => params,
                Err(refusal) => return refusal,
            }
        };
    }
    tokio::pin!(ended);
    match value["method"].as_str().unwrap_or_default() {
        REMOTE_PAIRING_OPEN_OPERATION => {
            let params = read!(Open);
            let class = match params.class.as_str() {
                "phone" => Class::Phone,
                "app" => Class::App,
                _ => return error("fed_bad_call"),
            };
            if !fingerprint(&params.target) || !fingerprint(&params.device) {
                return error("fed_bad_call");
            }
            match hub
                .open_confirmer(&params.target, &params.device, class)
                .await
            {
                Ok(id) => opened(id),
                Err(code) => error_for_target(code, Some(causes::target(&params.target, None))),
            }
        }
        REMOTE_PAIRING_CONFIRM_OPERATION => {
            let params = read!(Confirm);
            if !fingerprint(&params.attempt_id) {
                return error("fed_bad_call");
            }
            let requested = match params.decision.as_str() {
                "confirm" => Decision::Confirm,
                "decline" => Decision::Decline,
                _ => return error("fed_bad_call"),
            };
            let answer = match hub.confirmer.take_answer(&params.attempt_id) {
                Ok(answer) => answer,
                Err(code) => return error(code),
            };
            let approved = if requested == Decision::Decline {
                Ok(())
            } else {
                crate::sharing::direct_confirmation(tokio::select! {
                    biased;
                    () = &mut ended => Err(OperatorConfirmError::OperationInvalid),
                    () = answer.ended.cancelled() => Err(OperatorConfirmError::OperationInvalid),
                    result = prompt(answer.summary) => result,
                })
            };
            let decision = if approved.is_ok() {
                requested
            } else {
                Decision::Decline
            };
            let sent = hub
                .confirmer
                .send_answer(hub, &params.attempt_id, decision)
                .await;
            if let Err(refusal) = approved {
                // The attempt was declined above, so even a backed-off prompt
                // is a refusal: no retry can reopen this attempt.
                return trust_confirmation::refused_attempt(
                    &refusal,
                    "This pairing attempt ended.",
                );
            }
            match sent {
                Ok(()) => response(json!({})),
                Err(code) => error(code),
            }
        }
        REMOTE_PAIRING_CANCEL_OPERATION => {
            let params = read!(Cancel);
            if !fingerprint(&params.attempt_id) {
                return error("fed_bad_call");
            }
            match hub.confirmer.cancel(&params.attempt_id).await {
                Ok(()) => response(json!({})),
                Err(code) => error(code),
            }
        }
        REMOTE_PAIRING_WATCH_OPERATION => {
            let params = read!(Watch);
            if params
                .attempt_id
                .as_deref()
                .is_some_and(|id| !fingerprint(id))
            {
                return error("fed_bad_call");
            }
            let mut updates = hub.confirmer.subscribe();
            // With an attempt id the watch follows only that attempt, and once
            // a newer attempt replaced it, reports its retained terminal state.
            let mut last = None;
            loop {
                let current = updates.borrow_and_update().clone();
                let state = match params.attempt_id.as_deref() {
                    None => current,
                    Some(id)
                        if current
                            .as_ref()
                            .is_some_and(|snapshot| snapshot.attempt == id) =>
                    {
                        current
                    }
                    Some(id) => match hub.confirmer.retained(id) {
                        Some(terminal) => Some(terminal),
                        // Never seen here, or ended too long ago.
                        None if last.is_none() => return error("fed_pairing_expired"),
                        None => break,
                    },
                };
                let body = state.as_ref().map(|snapshot| &snapshot.body);
                if params.attempt_id.is_none() || last.as_ref() != body {
                    let body =
                        body.map_or_else(|| br#"{"state":"idle"}"#.to_vec(), |body| body.to_vec());
                    tokio::select! {
                        biased;
                        () = &mut ended => break,
                        delivered = emit(body) => if !delivered { break; },
                    }
                }
                if state.as_ref().is_some_and(|snapshot| snapshot.terminal) {
                    break;
                }
                last = body.cloned();
                tokio::select! {
                    biased;
                    () = &mut ended => break,
                    result = updates.changed() => if result.is_err() { break; },
                }
            }
            HandlerOutcome::Streamed
        }
        REMOTE_PAIRING_CANDIDATES_READ_OPERATION => {
            read!(Empty);
            let Some(config) = hub.config() else {
                return error("fed_not_ready");
            };
            let own = config.keypair.public();
            let store = Arc::clone(&hub.store);
            let devices = run_blocking("remote pairing candidates", move || {
                store.remote_pair_devices(own)
            })
            .await;
            match devices {
                Ok(Ok(devices)) => {
                    response(json!({"devices": devices.into_iter().filter_map(|device| {
                    let class = device.class?;
                    let fingerprint = device.key.fingerprint();
                    Some(json!({"fingerprint": fingerprint, "short_fingerprint": &fingerprint[..8],
                        "name": crate::remote_pair_runtime::safe_name(device.name.as_deref().unwrap_or_default(), device.key),
                        "platform": device.platform, "class": class.as_str()}))
                }).collect::<Vec<_>>()}))
                }
                _ => error("fed_not_ready"),
            }
        }
        REMOTE_PAIRING_PERMISSION_SET_OPERATION => {
            let params = read!(Permission);
            if !fingerprint(&params.fingerprint) {
                return error("fed_bad_call");
            }
            let store = Arc::clone(&hub.store);
            let fingerprint = params.fingerprint.clone();
            let current = run_blocking("remote pairing permission snapshot", move || {
                let Some((key, _)) = store
                    .roster_entries()?
                    .into_iter()
                    .find(|(key, _)| key.fingerprint() == fingerprint)
                else {
                    return Ok(None);
                };
                let Some((generation, permission)) = store.remote_pair_permission(key)? else {
                    return Ok(None);
                };
                let name = shown_name(&store, key)?;
                Ok::<_, cortexkit_store::StoreError>(Some((key, generation, permission, name)))
            })
            .await;
            let (key, generation, expected, name) = match current {
                Ok(Ok(Some(current))) => current,
                Ok(Ok(None)) => {
                    return error_for_target(
                        "fed_not_paired",
                        Some(causes::target(&params.fingerprint, None)),
                    )
                }
                _ => return error("fed_not_ready"),
            };
            let permission = RemotePairPermission {
                phone: params.phone,
                app: params.app,
                computer: params.computer.unwrap_or(expected.computer),
                one_app: false,
            };
            let widens = (permission.phone && !expected.phone)
                || (permission.app && (!expected.app || expected.one_app))
                || (permission.computer && !expected.computer);
            if widens {
                if !allow_widening {
                    return crate::settings::app_only_refusal();
                }
                let summary =
                    permission_question(name.as_deref(), &params.fingerprint, expected, permission);
                let answer = crate::sharing::direct_confirmation(tokio::select! {
                    biased; () = &mut ended => Err(OperatorConfirmError::OperationInvalid),
                    result = prompt(summary) => result,
                });
                if let Err(refusal) = answer {
                    return operator_refusal(refusal);
                }
            }
            let hub_for_write = Arc::clone(hub);
            match run_blocking("remote pairing permission set", move || {
                let saved = hub_for_write
                    .store
                    .remote_pair_permission_set(key, generation, expected, permission)?;
                if saved && expected != permission {
                    hub_for_write.pairing_permission_changed(key, generation, permission);
                }
                Ok::<_, cortexkit_store::StoreError>(saved)
            })
            .await
            {
                Ok(Ok(true)) => {
                    if permission.app && !expected.app {
                        hub.own_app_key_allowed(key).await;
                    }
                    response(json!({}))
                }
                Ok(Ok(false)) => error_for_target(
                    "fed_not_paired",
                    Some(causes::target(&params.fingerprint, name.as_deref())),
                ),
                _ => error("fed_not_ready"),
            }
        }
        INTRODUCE_OPERATION => {
            crate::remote_pair_runtime::introduce::serve_introduce(
                hub,
                value["params"].clone(),
                allow_widening,
                prompt,
                ended,
            )
            .await
        }
        VAULT_HOLD_CLEAR_OPERATION => {
            let params = match params::<Clear>(value) {
                Ok(params) if params.clear && fingerprint(&params.fingerprint) => params,
                _ => return error("fed_bad_request"),
            };
            if !allow_widening {
                return crate::settings::app_only_refusal();
            }
            let store = Arc::clone(&hub.store);
            let fingerprint = params.fingerprint.clone();
            let current = run_blocking("remote pairing vault hold snapshot", move || {
                let Some((key, _)) = store
                    .roster_entries()?
                    .into_iter()
                    .find(|(key, _)| key.fingerprint() == fingerprint)
                else {
                    return Ok(None);
                };
                let Some(generation) = store.remote_pair_vault_hold(key)? else {
                    return Ok(None);
                };
                let name = shown_name(&store, key)?;
                Ok::<_, cortexkit_store::StoreError>(Some((key, generation, name)))
            })
            .await;
            let (key, generation, name) = match current {
                Ok(Ok(Some(current))) => current,
                Ok(Ok(None)) => return error("fed_not_allowed"),
                _ => return error("fed_not_ready"),
            };
            let summary = vault_hold_question(name.as_deref(), &params.fingerprint);
            let answer = crate::sharing::direct_confirmation(tokio::select! {
                biased; () = &mut ended => Err(OperatorConfirmError::OperationInvalid),
                result = prompt(summary) => result,
            });
            if let Err(refusal) = answer {
                return operator_refusal(refusal);
            }
            let store = Arc::clone(&hub.store);
            match run_blocking("remote pairing vault hold clear", move || {
                store.remote_pair_vault_hold_clear(key, generation)
            })
            .await
            {
                Ok(Ok(true)) => response(json!({})),
                Ok(Ok(false)) => error("fed_not_allowed"),
                _ => error("fed_not_ready"),
            }
        }
        _ => error("fed_bad_call"),
    }
}

#[cfg(test)]
#[path = "remote_pairing_tests.rs"]
mod tests;
