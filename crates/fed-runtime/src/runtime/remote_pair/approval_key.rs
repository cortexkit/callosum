use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use cortexkit_store::StoreError;
use fed_core::approval_key::{Frame, Outcome, State};
use fed_core::identity::PublicKey;
use rand::TryRngCore;
use serde::Deserialize;
use serde_json::json;
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};
use subc_protocol::approver::{ApproverKey, ApproverKind};
use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{prompt_name, Control, RemotePairHub};
use crate::approval_public_key::{fingerprint, ApprovalKey, KeyKind, RSA_SPKI_LEN};
use crate::blocking::run_blocking;
use crate::consent_key::approver_alg;
use crate::kept_yes::{self, AppRoute, Step};
use crate::roster::{DeviceClass, LocalTrust, Provenance};
use crate::sharing::error;
use crate::store::{AuditEvent, FedStore};
use crate::{trust_confirmation, APPROVAL_KEY_CONFIRM_OPERATION};

const REPLY_TIMEOUT: Duration = Duration::from_secs(30);
const P256_ENCODED_LEN: usize = 88;
const RSA_ENCODED_LEN: usize = RSA_SPKI_LEN.div_ceil(3) * 4;
/// How the audit names a step that ran on the yes to the pairing's question.
pub(crate) const CONFIRMED_BY_PAIRING: &str = "pairing_question";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    computer: String,
    device_key: String,
    approval_key: String,
    confirm: Option<String>,
    window_id: Option<i64>,
    added: Option<bool>,
}

pub(super) fn decode_key(encoded: &str) -> Option<ApprovalKey> {
    if !matches!(encoded.len(), P256_ENCODED_LEN | RSA_ENCODED_LEN) {
        return None;
    }
    ApprovalKey::parse(&STANDARD.decode(encoded).ok()?)
}

fn bad_request() -> HandlerOutcome {
    error("fed_bad_request", "expected a computer fingerprint, an app static key, and an uncompressed P-256 approval key")
}

/// The approval key that Alfonso sent, if it's one that a computer accepts.
pub(super) fn parse_key(encoded: &str) -> Result<ApprovalKey, HandlerOutcome> {
    decode_key(encoded).ok_or_else(|| {
        if encoded.len() == P256_ENCODED_LEN {
            return bad_request();
        }
        error(
            "fed_bad_request",
            "expected an uncompressed P-256 or canonical RSA-2048 approval key",
        )
    })
}

/// Whether `device` is an app of this account that may vouch for a key.
pub(super) fn enrolled(
    store: &FedStore,
    device: PublicKey,
) -> Result<Result<(), HandlerOutcome>, StoreError> {
    Ok(if store.remote_pair_account_app(device)? {
        Ok(())
    } else {
        Err(not_enrolled())
    })
}

fn unsupported_key_type() -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: "fed_approval_key_refused".into(),
        message: "the target computer does not support this approval key type; update Connected Devices on that computer".into(),
        detail: json!({"reason": "key_type_unsupported"}),
    }
}

fn not_enrolled() -> HandlerOutcome {
    error(
        "fed_not_enrolled",
        "the app is not a live approved account device",
    )
}

fn not_paired() -> HandlerOutcome {
    error(
        "fed_not_paired",
        "the target is not a current verified computer",
    )
}

fn unreachable() -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: "fed_peer_unreachable".into(),
        message: "the computer has no live approval-key session".into(),
        detail: json!({"retryable": true}),
    }
}

fn unknown() -> HandlerOutcome {
    error(
        "fed_outcome_unknown",
        "the computer did not confirm the outcome; read consent_key_status before retrying",
    )
}

pub(crate) fn remote_approval_question(name: &str) -> trust_confirmation::Question {
    trust_confirmation::Question::new(
        "allow_alfonso_to_answer_approvals",
        format!("Let Alfonso on this computer answer approvals from \"{name}\"?"),
        [("target", cortexkit_causes::Value::name(name))],
    )
}

pub async fn handle_approval_key_confirm(
    hub: Option<&Arc<RemotePairHub>>,
    (app_route, allow_widening): (Option<CancellationToken>, bool),
    params: &serde_json::Value,
    handle: Option<&ModuleHandle>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let route = ctx.route_handle();
    confirm_with_access(
        hub,
        app_route,
        params,
        ((route.channel, route.epoch), allow_widening),
        |summary| async move {
            let Some(handle) = handle else {
                return Err(OperatorConfirmError::OperationInvalid);
            };
            handle
                .ask_operator(summary.enrollment(), &ctx.route_handle())
                .await
                .map(drop)
        },
        ctx.cancelled(),
    )
    .await
}

#[cfg(test)]
pub(crate) async fn confirm<F, Fut>(
    hub: Option<&Arc<RemotePairHub>>,
    app_route: Option<CancellationToken>,
    params: &serde_json::Value,
    route: (u16, u32),
    prompt: F,
    ended: impl std::future::Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(trust_confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    confirm_with_access(hub, app_route, params, (route, true), prompt, ended).await
}

pub(super) async fn confirm_with_access<F, Fut>(
    hub: Option<&Arc<RemotePairHub>>,
    app_route: Option<CancellationToken>,
    params: &serde_json::Value,
    (route, allow_widening): ((u16, u32), bool),
    prompt: F,
    ended: impl std::future::Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(trust_confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    let added = params.get("added");
    if added.is_some_and(|value| {
        value.as_bool() != Some(true)
            || params.get("window_id").is_some()
            || params.get("confirm").is_some()
    }) {
        return bad_request();
    }
    let app_route = match trust_confirmation::trusted_desktop_route(app_route) {
        Ok(route) => route,
        Err(_) if added.is_some() => return trust_confirmation::stale(),
        Err(refusal) => return refusal,
    };
    // The person's yes comes either from a typed confirmation or from a
    // pairing, so `confirm` and `window_id` exclude each other. Neither may be
    // null.
    if params
        .get("confirm")
        .is_some_and(|ticket| !ticket.is_string() || params.get("window_id").is_some())
        || params.get("window_id").is_some_and(|id| !id.is_i64())
    {
        return bad_request();
    }
    let Ok(mut params) = serde_json::from_value::<Params>(params.clone()) else {
        return bad_request();
    };
    if hex::decode_to_slice(&params.computer, &mut [0; 16]).is_err() {
        return bad_request();
    }
    params.computer.make_ascii_lowercase();
    let Ok(device) = PublicKey::from_hex(&params.device_key) else {
        return bad_request();
    };
    let key = match parse_key(&params.approval_key) {
        Ok(key) => key,
        Err(refusal) => return refusal,
    };
    let Some(hub) = hub else {
        return if params.added.is_some() {
            trust_confirmation::stale()
        } else {
            not_paired()
        };
    };
    let added = if params.added.is_some() {
        let Some(covered) = kept_yes::added(
            &hub.store,
            &AppRoute::new(route, app_route.clone()),
            allow_widening,
            device,
            &params.computer,
        )
        .await
        else {
            return trust_confirmation::stale();
        };
        Some(covered)
    } else {
        None
    };
    let kept = match params.window_id {
        None => None,
        Some(window_id) => {
            let request = kept_yes::Request {
                window_id,
                app: *device.as_bytes(),
                route: AppRoute::new(route, app_route.clone()),
                step: Step::SendKey {
                    computer: params.computer.clone(),
                    key: key.as_bytes().to_vec(),
                },
            };
            if kept_yes::covered(&hub.store, &request).await.is_none() {
                return trust_confirmation::stale();
            }
            Some(request)
        }
    };
    let (control, name) = match hub.approval_target(device, params.computer).await {
        Ok(target) => target,
        Err(outcome) => return outcome,
    };
    if added.as_ref().is_some_and(|covered| {
        let pairing = covered.pairing;
        pairing.computer != control.key || pairing.generation != control.generation
    }) {
        return trust_confirmation::stale();
    }
    if key.kind() == KeyKind::Rsa2048 && !control.rsa_approval_key {
        return unsupported_key_type();
    }
    if let Some(request) = &kept {
        if !hub.store.kept_yeses.claim(request, control.generation) {
            return trust_confirmation::stale();
        }
    }
    let Some(_lease) = hub.approval_keys.device(device) else {
        if let Some(request) = &kept {
            hub.store.kept_yeses.give_back(request);
        }
        return error(
            "fed_busy",
            "an approval-key confirmation for this app is already open",
        );
    };
    let typed = match params
        .confirm
        .as_deref()
        .map(trust_confirmation::claim)
        .transpose()
    {
        Ok(typed) => typed,
        Err(refusal) => return refusal,
    };
    let binding = json!([
        APPROVAL_KEY_CONFIRM_OPERATION,
        route,
        device.to_hex(),
        control.key.to_hex(),
        control.generation,
        key.fingerprint(),
    ])
    .to_string();
    let summary = remote_approval_question(&name);
    let started = Instant::now();
    let mut queued = false;
    let cancelled = |queued, message| {
        if queued {
            unknown()
        } else {
            error("fed_operator_confirmation_refused", message)
        }
    };
    let work = async {
        let answer = tokio::select! { biased;
            () = control.ended.cancelled() => return Err(unreachable()),
            answer = async {
                if typed.is_some() || kept.is_some() || added.is_some() { Ok(()) } else { prompt(summary.clone()).await }
            } => answer,
        };
        trust_confirmation::authorize(answer, &summary, binding, typed.as_ref())?;
        let store = Arc::clone(&hub.store);
        if !matches!(
            run_blocking("approval app enrollment", move || store
                .remote_pair_account_app(device))
            .await,
            Ok(Ok(true))
        ) {
            return Err(if added.is_some() {
                trust_confirmation::stale()
            } else {
                not_enrolled()
            });
        }
        if let Some(covered) = &added {
            if !covered.still_current(&hub.store).await {
                return Err(trust_confirmation::stale());
            }
        }
        if !hub.current_computer(&control).await {
            return Err(unreachable());
        }
        hub.send_vouch(&control, device, key, params.approval_key, &mut queued)
            .await
    };
    let result = match tokio::select! { biased;
        () = app_route.cancelled() => Err("the trusted desktop route closed"),
        () = ended => Err("the caller cancelled confirmation"),
        result = work => Ok(result),
    } {
        Ok(result) => result,
        Err(message) => Err(cancelled(queued, message)),
    };
    // Without a queued key the other computer wasn't asked for anything.
    if let Some(request) = kept.as_ref().filter(|_| !queued) {
        hub.store.kept_yeses.give_back(request);
    }
    hub.audit_approval(
        &control,
        device,
        &result,
        started,
        kept.is_some() || added.is_some(),
    )
    .await;
    if let Some(covered) = added.filter(|_| matches!(&result, Ok(Outcome::Stored { .. }))) {
        covered.remember();
    }
    match result {
        Ok(Outcome::Stored {
            state,
            fingerprint,
            pairing_id,
        }) => HandlerOutcome::Response(
            serde_json::to_vec(
                &json!({"state": state, "fingerprint": hex::encode(fingerprint),
                "computer": control.key.to_hex(), "device_fingerprint": device.fingerprint(),
                "pairing_id": pairing_id}),
            )
            .expect("serialize approval-key reply"),
        ),
        Ok(Outcome::Refused(reason)) => HandlerOutcome::ErrorWithDetail {
            code: "fed_approval_key_refused".into(),
            message: "the target computer refused the approval key".into(),
            detail: json!({"reason": reason}),
        },
        Err(refusal) => refusal,
    }
}

type ReplyId = (PublicKey, [u8; 32], [u8; 16]);

#[derive(Default)]
pub(super) struct Pending {
    devices: Mutex<HashSet<PublicKey>>,
    replies: Mutex<HashMap<ReplyId, oneshot::Sender<Outcome>>>,
}

pub(super) struct DeviceLease<'a>(&'a Pending, PublicKey);

impl Drop for DeviceLease<'_> {
    fn drop(&mut self) {
        self.0.devices.lock().unwrap().remove(&self.1);
    }
}

struct ReplyLease<'a>(&'a Pending, ReplyId);

impl Drop for ReplyLease<'_> {
    fn drop(&mut self) {
        self.0.replies.lock().unwrap().remove(&self.1);
    }
}

impl Pending {
    pub(super) fn device(&self, device: PublicKey) -> Option<DeviceLease<'_>> {
        self.devices.lock().unwrap().insert(device).then_some(())?;
        Some(DeviceLease(self, device))
    }
}

impl Control {
    async fn send_approval_key(&self, frame: Frame) -> bool {
        tokio::select! { biased;
            () = self.ended.cancelled() => false,
            sent = self.send_header(frame.header().to_string().into_bytes()) => sent,
        }
    }
}

impl RemotePairHub {
    async fn approval_target(
        &self,
        device: PublicKey,
        fingerprint: String,
    ) -> Result<(Control, String), HandlerOutcome> {
        let store = Arc::clone(&self.store);
        let target = run_blocking("approval-key confirmation target", move || {
            if let Err(refusal) = enrolled(&store, device)? {
                return Ok(Err(refusal));
            }
            let Some(row) = store.paired_devices_snapshot()?.into_iter().find(|row| {
                row.entry.device_class == Some(DeviceClass::Computer)
                    && row.entry.provenance == Provenance::Local(LocalTrust::Verified)
                    && row.entry.effective_verified()
                    && !row.entry.resync_required
                    && !row.tombstoned
                    && row.key.fingerprint() == fingerprint
            }) else {
                return Ok(Err(not_paired()));
            };
            let name = store.paired_device_name(row.key)?;
            Ok::<_, cortexkit_store::StoreError>(Ok((row.key, row.ceremony_counter, name)))
        })
        .await;
        let (key, counter, name) = match target {
            Ok(Ok(result)) => result?,
            _ => return Err(unreachable()),
        };
        let control = self
            .controls
            .lock()
            .unwrap()
            .get(&key)
            .filter(|control| {
                control.approval_key
                    && control.generation == counter
                    && !control.ended.is_cancelled()
                    && !control.handle.is_closed()
            })
            .cloned()
            .ok_or_else(unreachable)?;
        let name = prompt_name(name.as_deref().unwrap_or(&control.name), key);
        Ok((control, name))
    }

    async fn send_vouch(
        &self,
        control: &Control,
        device: PublicKey,
        key: ApprovalKey,
        approval_key: String,
        queued: &mut bool,
    ) -> Result<Outcome, HandlerOutcome> {
        let mut request_id = [0; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut request_id)
            .map_err(|_| unreachable())?;
        let id = (control.key, control.session, request_id);
        let (sender, receiver) = oneshot::channel();
        {
            let mut replies = self.approval_keys.replies.lock().unwrap();
            let std::collections::hash_map::Entry::Vacant(slot) = replies.entry(id) else {
                return Err(unreachable());
            };
            slot.insert(sender);
        }
        let _lease = ReplyLease(&self.approval_keys, id);
        let frame = Frame::Vouch {
            request_id,
            device_key: *device.as_bytes(),
            approval_key,
        };
        let deadline = Instant::now() + REPLY_TIMEOUT;
        if !control.send_approval_key(frame).await {
            return Err(unreachable());
        }
        *queued = true;
        let outcome = tokio::select! { biased;
            result = receiver => result.map_err(|_| unknown())?,
            () = control.ended.cancelled() => return Err(unknown()),
            () = tokio::time::sleep_until(deadline) => return Err(unknown()),
        };
        if matches!(&outcome, Outcome::Stored { fingerprint: claimed, .. } if *claimed != fingerprint(key.as_bytes()))
        {
            return Err(unknown());
        }
        Ok(outcome)
    }

    /// False means the session violated the computer-only protocol boundary.
    pub(crate) async fn approval_key_frame(
        self: &Arc<Self>,
        control: &Control,
        frame: Frame,
    ) -> bool {
        if !control.approval_key || !self.current_computer(control).await {
            return false;
        }
        match frame {
            Frame::Result {
                request_id,
                outcome,
            } => {
                let id = (control.key, control.session, request_id);
                if let Some(reply) = self.approval_keys.replies.lock().unwrap().remove(&id) {
                    let _ = reply.send(outcome);
                }
            }
            Frame::Vouch {
                request_id,
                device_key,
                approval_key,
            } => {
                let ended = control.ended.clone();
                let (confirmer, generation) = (control.key, control.generation);
                let key = decode_key(&approval_key);
                if key
                    .as_ref()
                    .is_some_and(|key| key.kind() == KeyKind::Rsa2048)
                    && !control.rsa_approval_key
                {
                    return false;
                }
                if let Some(approvers) = self.approvers.get() {
                    if !approvers.before_registration().await {
                        return true;
                    }
                }
                let wanted = key.clone();
                let vouch = move |store: &FedStore| {
                    store.approval_key_vouch(
                        confirmer,
                        generation,
                        request_id,
                        device_key,
                        wanted.as_ref(),
                        || !ended.is_cancelled(),
                    )
                };
                let device = PublicKey::try_from_bytes(device_key);
                let stored = match (self.presence.get(), device) {
                    (Some(presence), Ok(device)) => {
                        presence
                            .write_key(device, vouch, |outcome| match outcome {
                                Some(Outcome::Stored {
                                    state, pairing_id, ..
                                }) => Some((*state, pairing_id.clone())),
                                _ => None,
                            })
                            .await
                    }
                    // Without the registry no watch or request can be open.
                    _ => {
                        let store = Arc::clone(&self.store);
                        run_blocking("approval-key vouch", move || vouch(&store))
                            .await
                            .unwrap_or_else(|error| Err(StoreError::Backend(error.to_string())))
                    }
                };
                let outcome = match stored {
                    Ok(Some(outcome)) => outcome,
                    Ok(None) => return false,
                    Err(_) => {
                        tracing::warn!(target: "runtime", "could not commit the approval-key vouch and its audit row");
                        return true;
                    }
                };
                if let (
                    Some(approvers),
                    Ok(device),
                    Some(key),
                    Outcome::Stored { pairing_id, .. },
                ) = (
                    self.approvers.get(),
                    PublicKey::try_from_bytes(device_key),
                    &key,
                    &outcome,
                ) {
                    let live = || !control.ended.is_cancelled() && !control.handle.is_closed();
                    if let Some(alg) = approver_alg(key).filter(|_| live()) {
                        let offer = ApproverKey::paired(
                            ApproverKind::PairedDesktop,
                            alg,
                            URL_SAFE_NO_PAD.encode(key.as_bytes()),
                            device.to_hex(),
                            pairing_id.clone(),
                            None,
                        );
                        tokio::select! { biased;
                            () = control.ended.cancelled() => {},
                            () = approvers.offer_live(offer, Some(confirmer), &live) => {},
                        }
                    }
                }
                if matches!(
                    outcome,
                    Outcome::Stored {
                        state: State::Replaced,
                        ..
                    }
                ) {
                    if let (Ok(device), Some(notices)) = (
                        PublicKey::try_from_bytes(device_key),
                        self.notices.get().cloned(),
                    ) {
                        let store = Arc::clone(&self.store);
                        self.spawn_tracked(async move {
                            let named = Arc::clone(&store);
                            let name = run_blocking("approval key replacement name", move || {
                                named.paired_device_name(device)
                            })
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .flatten()
                            .unwrap_or_else(|| device.fingerprint());
                            crate::consent_key::post_replacement_notice(
                                &store,
                                notices.as_ref(),
                                device,
                                &name,
                            )
                            .await;
                        });
                    }
                }
                let frame = Frame::Result {
                    request_id,
                    outcome,
                };
                control.send_approval_key(frame).await;
            }
        }
        true
    }

    async fn audit_approval(
        &self,
        control: &Control,
        device: PublicKey,
        result: &Result<Outcome, HandlerOutcome>,
        started: Instant,
        by_pairing: bool,
    ) {
        let (decision, outcome, reply_state) = match result {
            Ok(Outcome::Stored { state, .. }) => ("allowed", "confirmed", Some(json!(state))),
            Ok(Outcome::Refused(_)) => ("allowed", "confirmed", Some(json!("refused"))),
            Err(
                HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. },
            ) => {
                let decision = if code == "fed_outcome_unknown" {
                    "allowed"
                } else {
                    "refused"
                };
                (decision, code.as_str(), None)
            }
            Err(_) => unreachable!("confirmation errors are typed"),
        };
        let mut detail =
            json!({"device_fingerprint": device.fingerprint(), "reply_state": reply_state});
        if by_pairing {
            detail["confirmed_with"] = json!(CONFIRMED_BY_PAIRING);
        }
        self.audit_confirmation(
            APPROVAL_KEY_CONFIRM_OPERATION,
            control.key,
            (decision, outcome),
            started,
            detail,
        )
        .await;
    }

    /// Record how a confirmed step of Alfonso's with `computer` ended.
    pub(crate) async fn audit_confirmation(
        &self,
        operation: &'static str,
        computer: PublicKey,
        (decision, outcome): (&str, &str),
        started: Instant,
        detail: serde_json::Value,
    ) {
        let event = AuditEvent {
            ts_unix_ms: fed_core::time::now_ms(),
            peer_fingerprint: computer.fingerprint(),
            incarnation: String::new(),
            seq: 0,
            module: "callosum".into(),
            tool: operation.into(),
            decision: decision.into(),
            outcome: Some(outcome.into()),
            duration_ms: Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
            detail: Some(detail.to_string()),
        };
        let store = Arc::clone(&self.store);
        if !matches!(
            run_blocking("confirmation audit", move || store.append_audit(&event)).await,
            Ok(Ok(()))
        ) {
            tracing::warn!(target: "runtime", tool = operation, "could not append the audit row of a confirmation");
        }
    }
}
