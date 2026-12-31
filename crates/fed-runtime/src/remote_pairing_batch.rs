//! Local batch management and the separately authenticated device operations.
use crate::{
    forwarder::{CallSurfaceKind, DispatchOutcome},
    kept_yes::{self, AppRoute, Step},
    remote_pair_runtime::{
        approval_key::CONFIRMED_BY_PAIRING,
        batch::{Batch, Caller},
        RemotePairHub,
    },
    roster::DeviceClass,
    subscription::{ModuleWatch, ModuleWatchEnd},
    trust_confirmation,
};
use fed_core::{identity::PublicKey, remote_pair_batch::*};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::sync::Arc;
use subc_client_rs::{
    HandlerOutcome, ModuleHandle, OperatorConfirmError, OperatorReviewError, RequestCtx,
    RouteHandle,
};
use subc_protocol::{operator_review::OperatorReview, Principal};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

pub const BATCH_OPEN: &str = "callosum.remote_pairing_batch_open";
pub const BATCH_WATCH: &str = "callosum.remote_pairing_batch_watch";
pub const BATCH_CANCEL: &str = "callosum.remote_pairing_batch_cancel";
pub const OFFER_WATCH: &str = "callosum.remote_pairing_offer_watch";
pub const OFFER_ACCEPT: &str = "callosum.remote_pairing_offer_accept";
pub const OFFER_REPORT: &str = "callosum.remote_pairing_offer_report";

pub const OPERATIONS: &[(&str, &str, bool)] = &[
    (
        BATCH_OPEN,
        "Requests approval to pair a device with this computer's paired computers.",
        true,
    ),
    (
        BATCH_WATCH,
        "Watches the local results of batch remote pairing.",
        false,
    ),
    (
        BATCH_CANCEL,
        "Cancels unconfirmed children in a local pairing batch.",
        true,
    ),
    (
        OFFER_WATCH,
        "Watches batch remote pairing offers for this device.",
        false,
    ),
    (
        OFFER_ACCEPT,
        "Accepts or excludes the offered computers, once per batch.",
        true,
    ),
    (
        OFFER_REPORT,
        "Reports this device's transcript for an accepted window.",
        true,
    ),
];

/// Lets the trusted desktop app on this computer run one-step pairing itself.
/// It relies on the daemon's `operator_app` stamp, which is set only from the
/// app's own signed identity on each connection; the daemon's tests pin that it
/// can't be claimed by another program, by a TCP client or in a `route.open`
/// body. On Linux the daemon stamps only an app that it trusts and started
/// itself, and Windows doesn't deliver the stamp by default. Without the stamp
/// the case stays unreachable, whatever this switch says.
pub const LOCAL_APP_ENABLED: bool = true;
// Match the daemon's limit for a summary-only confirmation.
const MAX_PROMPT_CHARS: usize = 200;
pub const PROMPT_TOO_LONG_MESSAGE: &str = "One confirmation can't name all these computers. Open Alfonso on this computer or on a paired device and try again, or pair with them one at a time.";
const BAD: &str = "fed_bad_request";
const DENIED: &str = "fed_not_authorized";

pub(crate) fn offer_operation(module: &str, surface: CallSurfaceKind, op: &str) -> bool {
    module == "callosum"
        && surface == CallSurfaceKind::Management
        && matches!(op, OFFER_WATCH | OFFER_ACCEPT | OFFER_REPORT)
}

pub(crate) fn class_admits(class: Option<DeviceClass>) -> bool {
    matches!(class, Some(DeviceClass::Phone | DeviceClass::App))
}

#[derive(Deserialize)]
struct Request<T> {
    #[serde(rename = "method")]
    _method: String,
    params: T,
}

fn params<T: DeserializeOwned>(body: &[u8]) -> Result<T, &'static str> {
    serde_json::from_slice::<Request<T>>(body)
        .map(|request| request.params)
        .map_err(|_| BAD)
}

pub(crate) fn encode(value: &impl Serialize) -> Vec<u8> {
    // Keep response member order consistent with the published v1 vectors.
    let value = serde_json::to_value(value).expect("closed pairing response");
    serde_json::to_vec(&value).expect("JSON response")
}

fn error(code: &'static str) -> HandlerOutcome {
    crate::sharing::error(code, "batch remote pairing request refused")
}

fn reply<T: Serialize>(result: Result<T, &'static str>) -> HandlerOutcome {
    match result {
        Ok(value) => HandlerOutcome::Response(encode(&value)),
        Err(code) => error(code),
    }
}

fn stamped(
    enabled: bool,
    route: Option<CancellationToken>,
) -> Result<CancellationToken, &'static str> {
    if !enabled {
        return Err(DENIED);
    }
    route.filter(|route| !route.is_cancelled()).ok_or(DENIED)
}

pub async fn handle(
    hub: Option<&Arc<RemotePairHub>>,
    principal: Option<&Principal>,
    (app_route, allow_widening): (Option<CancellationToken>, bool),
    op: &str,
    body: &[u8],
    handle: Option<&ModuleHandle>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let direct = matches!(principal, Some(Principal::Direct));
    let trusted = app_route
        .as_ref()
        .is_some_and(|route| !route.is_cancelled());
    let has_added = || {
        op == BATCH_OPEN
            && matches!(params::<BatchOpenParams>(body), Ok(BatchOpenParams::LocalApp(app)) if app.added.is_some())
    };
    if !direct && !trusted {
        return if has_added() {
            trust_confirmation::stale()
        } else {
            error(DENIED)
        };
    }
    macro_rules! read {
        () => {
            match params(body) {
                Ok(value) => value,
                Err(code) => return error(code),
            }
        };
    }
    let Some(hub) = hub else {
        return if has_added() {
            trust_confirmation::stale()
        } else {
            error("fed_not_paired")
        };
    };
    match op {
        BATCH_OPEN => {
            let route = ctx.route_handle();
            let params: BatchOpenParams = read!();
            let added = matches!(&params, BatchOpenParams::LocalApp(app) if app.added.is_some());
            let enabled = LOCAL_APP_ENABLED && (!added || allow_widening);
            open(
                hub,
                app_route.map(|ended| AppRoute::new((route.channel, route.epoch), ended)),
                params,
                enabled,
                |summary| async move {
                    let Some(handle) = handle else {
                        return Err(OperatorConfirmError::OperationInvalid);
                    };
                    handle
                        .ask_operator(summary.enrollment(), &ctx.route_handle())
                        .await
                        .map(drop)
                },
                handle.map(|handle| (handle, ctx.route_handle())),
                ctx.cancelled(),
            )
            .await
        }
        BATCH_WATCH => {
            let BatchIdParams { batch_id } = read!();
            let Some(batch) = hub.batches.get(batch_id) else {
                return error("fed_pairing_not_found");
            };
            let mut view = batch.subscribe();
            loop {
                let state = view.borrow_and_update().clone();
                tokio::select! { biased; () = ctx.cancelled() => break, sent = ctx.emit(encode(&state)) => if sent.is_err() { break; } }
                if state.state == BatchState::Ended {
                    break;
                }
                tokio::select! { biased; () = ctx.cancelled() => break, changed = view.changed() => if changed.is_err() { break; } }
            }
            HandlerOutcome::Streamed
        }
        BATCH_CANCEL => {
            let BatchIdParams { batch_id } = read!();
            let Some(batch) = hub.batches.get(batch_id) else {
                return error("fed_pairing_not_found");
            };
            hub.cancel_batch(&batch).await;
            reply(Ok(EmptyReply {}))
        }
        OFFER_WATCH | OFFER_ACCEPT | OFFER_REPORT => {
            let Ok(route) = stamped(LOCAL_APP_ENABLED, app_route) else {
                return error(DENIED);
            };
            if op == OFFER_WATCH {
                let request: OfferWatchParams = read!();
                let Some(cap) = request.capability else {
                    return error(DENIED);
                };
                let caller = Caller::App(cap);
                let Some(batch) = hub.batches.next_offer(&caller) else {
                    return error(DENIED);
                };
                let mut stream = OfferWatch::new(hub.clone(), caller, Some(batch));
                loop {
                    tokio::select! { biased; () = ctx.cancelled() => break, () = route.cancelled() => break,
                        notice = stream.next() => match notice {
                            Some(bytes) => if ctx.emit(bytes).await.is_err() { break; },
                            None => break,
                        }
                    }
                }
                HandlerOutcome::Streamed
            } else {
                reply(mutate(hub, op, body, None).await)
            }
        }
        _ => error(BAD),
    }
}

/// `window_id` names a computer that isn't connected, so there is nothing to
/// pair yet. The kept confirmation still counts, so the caller can try again.
fn not_connected() -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: "fed_peer_unreachable".into(),
        message: "the computer of this pairing isn't connected yet".into(),
        detail: serde_json::json!({"retryable": true}),
    }
}

pub(crate) async fn open<F, Fut>(
    hub: &Arc<RemotePairHub>,
    app_route: Option<AppRoute>,
    params: BatchOpenParams,
    enabled: bool,
    prompt: F,
    reviewer: Option<(&ModuleHandle, RouteHandle)>,
    ended: impl std::future::Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(trust_confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    let route_ended = app_route.as_ref().map(|route| route.ended().clone());
    let mut kept = None;
    let mut added = None;
    let (route_ended, typed) = match &params {
        BatchOpenParams::LocalApp(app) if app.added.is_some() => {
            let Some((computer, route)) = app.computer.zip(app_route.as_ref()) else {
                return trust_confirmation::stale();
            };
            let Ok(device) = fed_core::identity::PublicKey::try_from_bytes(app.device_key.0) else {
                return trust_confirmation::stale();
            };
            let Some(covered) =
                kept_yes::added(&hub.store, route, enabled, device, &hex::encode(computer.0)).await
            else {
                return trust_confirmation::stale();
            };
            added = Some(covered);
            (route_ended, None)
        }
        BatchOpenParams::LocalApp(app) => match stamped(enabled, route_ended) {
            Ok(ended) => {
                if let Some((window_id, route)) = app.window_id.zip(app_route) {
                    let request = kept_yes::Request {
                        window_id,
                        app: app.device_key.0,
                        route,
                        step: Step::AddApp,
                    };
                    let Some(covered) = kept_yes::covered(&hub.store, &request).await else {
                        return trust_confirmation::stale();
                    };
                    kept = Some((request, covered.computer));
                }
                (Some(ended), None)
            }
            Err(code) => return error(code),
        },
        BatchOpenParams::PairedDevice(params) => {
            let typed = if let Some(token) = params.confirm {
                match trust_confirmation::claim(&hex::encode(token.0)) {
                    Ok(ticket) => Some(ticket),
                    Err(error) => return error,
                }
            } else {
                None
            };
            (None, typed)
        }
    };
    let only = added
        .as_ref()
        .map(|covered| covered.pairing.computer)
        .or_else(|| kept.as_ref().map(|(_, computer)| *computer));
    let selection = match hub.select_batch(&params, route_ended, only).await {
        Ok(selection) => selection,
        Err(_) if typed.is_some() || added.is_some() => return trust_confirmation::stale(),
        Err(code) => return error(code),
    };
    if let Some(covered) = &added {
        if !covered.still_current(&hub.store).await {
            return trust_confirmation::stale();
        }
        match selection.first_target() {
            None => return not_connected(),
            Some((computer, generation))
                if computer == covered.pairing.computer
                    && generation == covered.pairing.generation => {}
            Some(_) => return trust_confirmation::stale(),
        }
    }
    let summary = selection.summary();
    let paired = matches!(params, BatchOpenParams::PairedDevice(_));
    let binding = paired.then(|| selection.typed_binding());
    if typed
        .as_ref()
        .is_some_and(|ticket| !ticket.matches(binding.as_deref().expect("paired approval")))
    {
        return trust_confirmation::stale();
    }
    tokio::pin!(ended);
    let review = if kept.is_some() || added.is_some() {
        // Nobody is asked, so no text has to fit.
        None
    } else if summary.english().chars().count() > MAX_PROMPT_CHARS {
        let too_long = || crate::sharing::error("fed_prompt_too_long", PROMPT_TOO_LONG_MESSAGE);
        let Some((handle, route)) =
            reviewer.filter(|(handle, _)| handle.supports_operator_review())
        else {
            return too_long();
        };
        let ready = tokio::select! { biased;
            () = &mut ended => return too_long(),
            ready = handle.operator_review_ready() => ready,
        };
        if !ready.is_ok_and(|ready| ready.desktop || ready.paired_devices) {
            return too_long();
        }
        Some((handle, route, selection.review()))
    } else {
        None
    };
    let kept = match kept {
        None => None,
        Some((request, _)) => {
            let Some((computer, generation)) = selection.first_target() else {
                return not_connected();
            };
            if !hub.store.kept_yeses.claim(&request, generation) {
                return trust_confirmation::stale();
            }
            Some((request, computer, tokio::time::Instant::now()))
        }
    };
    let asks = typed.is_none() && kept.is_none() && added.is_none();
    let batch = match hub.begin_batch(selection, asks || review.is_some()) {
        Ok(batch) => batch,
        Err(code) => {
            if let Some((request, ..)) = &kept {
                hub.store.kept_yeses.give_back(request);
            }
            return error(code);
        }
    };
    if let Some((handle, route, review)) = review {
        let answer = tokio::select! { biased;
            () = &mut ended => Err(None),
            () = batch.prompt_ended.cancelled() => Err(None),
            answer = confirm_review(handle, &route, review) => answer.map_err(Some),
        };
        return finish_prompt(hub, &batch, answer).await;
    }
    let answer = tokio::select! { biased;
        () = ended => Err(None),
        () = batch.prompt_ended.cancelled() => Err(None),
        answer = async { if asks { prompt(summary.clone()).await } else { Ok(()) } } => answer.map_err(Some),
    };
    if let Some(covered) = added.filter(|_| answer.is_ok()) {
        covered.remember();
    }
    if let (Err(Some(refusal)), Some(binding)) = (&answer, binding) {
        if crate::cpair_runtime::presence_unavailable_is_platform_absence(refusal) {
            hub.answer_batch(&batch, false).await;
            return match trust_confirmation::authorize(Err(*refusal), &summary, binding, None) {
                Err(HandlerOutcome::Error { code, .. }) if code == trust_confirmation::BACKOFF => {
                    error("fed_pairing_busy")
                }
                Err(challenge) => challenge,
                Ok(()) => unreachable!("platform absence requests typed approval"),
            };
        }
    }
    if let Some((request, computer, started)) = kept {
        if answer.is_ok() {
            hub.audit_confirmation(
                BATCH_OPEN,
                computer,
                ("allowed", "confirmed"),
                started,
                serde_json::json!({
                    "device_fingerprint": hex::encode(batch.device_fingerprint().0),
                    "confirmed_with": CONFIRMED_BY_PAIRING,
                }),
            )
            .await;
        } else {
            hub.store.kept_yeses.give_back(&request);
        }
    }
    finish_prompt(hub, &batch, answer).await
}

/// Start or end the batch as the prompt or review was answered, and reply.
/// `Err(None)` means that the batch or the calling route ended first.
///
/// Whatever the reason, an unconfirmed batch ends as declined. The caller
/// gets the batch reply only if the person declined or no longer waits for
/// an answer: "declined" is wrong for a person who wasn't asked, so every
/// other failure is a refusal that says what happened.
async fn finish_prompt(
    hub: &Arc<RemotePairHub>,
    batch: &Batch,
    answer: Result<(), Option<OperatorConfirmError>>,
) -> HandlerOutcome {
    hub.answer_batch(batch, answer.is_ok()).await;
    match answer {
        Ok(()) | Err(None | Some(OperatorConfirmError::Declined)) => reply(Ok(batch.reply())),
        Err(Some(refusal)) => trust_confirmation::refused(&refusal, "No pairing was started."),
    }
}

async fn confirm_review(
    handle: &ModuleHandle,
    route: &RouteHandle,
    (title, sections): (
        trust_confirmation::Question,
        Vec<subc_protocol::operator_review::OperatorReviewSection>,
    ),
) -> Result<(), OperatorConfirmError> {
    // No operation name: the daemon then applies the rules it has for pairing.
    // It always asks the person, and at the Locked safety level it refuses a
    // request that didn't come from the Alfonso app.
    let review = OperatorReview::new(title.english(), sections);
    let words = title.words_value();
    match handle
        .confirm_operator_review_in_words(review, words, route, None)
        .await
    {
        Ok(_) => Ok(()),
        Err(OperatorReviewError::Refused { code, .. }) => {
            tracing::debug!(code, "batch operator review refused");
            // Only refusals of the review itself arrive here. One that any
            // question can get, such as a decline, is `NotConfirmed`.
            Err(match code.as_str() {
                // The Locked safety level allows this change only from the
                // Alfonso app. A plain prompt has the reason `app_only` instead.
                "dangerous_from_terminal" => OperatorConfirmError::PresenceAppOnly,
                _ => OperatorConfirmError::PresenceUnavailable,
            })
        }
        Err(OperatorReviewError::NotConfirmed(refusal)) => {
            tracing::debug!(%refusal, "batch operator review did not return a confirmation");
            Err(refusal)
        }
        Err(_) => Err(OperatorConfirmError::PresenceUnavailable),
    }
}

fn offer_caller(
    paired: Option<Caller>,
    capability: Option<Capability>,
) -> Result<Caller, &'static str> {
    match (paired, capability) {
        (Some(caller), None) => Ok(caller),
        (Some(_), Some(_)) => Err(BAD),
        (None, Some(capability)) => Ok(Caller::App(capability)),
        (None, None) => Err(DENIED),
    }
}

async fn mutate(
    hub: &Arc<RemotePairHub>,
    op: &str,
    body: &[u8],
    paired: Option<Caller>,
) -> Result<EmptyReply, &'static str> {
    match op {
        OFFER_ACCEPT => {
            let request: OfferAcceptParams = params(body)?;
            let caller = offer_caller(paired, request.capability.clone())?;
            hub.accept_batch(&caller, request).await?;
        }
        OFFER_REPORT => {
            let request: OfferReportParams = params(body)?;
            let caller = offer_caller(paired, request.capability.clone())?;
            hub.report_batch(&caller, request).await?;
        }
        _ => return Err(BAD),
    }
    Ok(EmptyReply {})
}

pub(crate) struct PeerOffers {
    hub: Arc<RemotePairHub>,
    key: PublicKey,
    session: [u8; 32],
}

impl PeerOffers {
    pub(crate) fn new(hub: Arc<RemotePairHub>, key: PublicKey, session: [u8; 32]) -> Self {
        Self { hub, key, session }
    }

    pub(crate) async fn serve(&self, op: &str, body: &[u8]) -> DispatchOutcome {
        let result =
            if let Some(caller) = self.hub.paired_offer_caller(self.key, self.session).await {
                mutate(&self.hub, op, body, Some(caller)).await
            } else {
                Err(DENIED)
            };
        match result {
            Ok(value) => DispatchOutcome::Response {
                body: encode(&value),
                binary: false,
            },
            Err(code) => DispatchOutcome::BuiltinError {
                code,
                message: "batch remote pairing request refused".into(),
            },
        }
    }

    pub(crate) async fn watch(&self, body: &[u8]) -> Result<Box<dyn ModuleWatch>, &'static str> {
        Self::watch_params(body)?;
        let caller = self
            .hub
            .paired_offer_caller(self.key, self.session)
            .await
            .ok_or(DENIED)?;
        Ok(Box::new(OfferWatch::new(self.hub.clone(), caller, None)))
    }

    pub(crate) fn watch_params(body: &[u8]) -> Result<(), &'static str> {
        let request: OfferWatchParams = params(body)?;
        if request.capability.is_some() {
            return Err(BAD);
        }
        Ok(())
    }

    pub(crate) fn mutation_params(op: &str, body: &[u8]) -> Result<(), &'static str> {
        let capability = match op {
            OFFER_ACCEPT => params::<OfferAcceptParams>(body)?.capability,
            OFFER_REPORT => params::<OfferReportParams>(body)?.capability,
            _ => return Err(BAD),
        };
        if capability.is_some() {
            return Err(BAD);
        }
        Ok(())
    }
}

struct OfferWatch {
    hub: Arc<RemotePairHub>,
    caller: Caller,
    offers: watch::Receiver<u64>,
    batch: Option<Arc<Batch>>,
    view: Option<watch::Receiver<Option<OfferWatchReply>>>,
    previous: Option<OfferWatchReply>,
    ended: bool,
}

impl OfferWatch {
    fn new(hub: Arc<RemotePairHub>, caller: Caller, batch: Option<Arc<Batch>>) -> Self {
        Self {
            offers: hub.batches.offers(),
            view: batch.as_ref().map(|batch| batch.subscribe_offer()),
            hub,
            caller,
            batch,
            previous: None,
            ended: false,
        }
    }
}

#[async_trait::async_trait]
impl ModuleWatch for OfferWatch {
    fn unsubscribe(&mut self) {
        self.ended = true;
    }

    async fn next(&mut self) -> Option<Vec<u8>> {
        while !self.ended {
            self.offers.borrow_and_update();
            if self.batch.is_none() {
                self.batch = self.hub.batches.next_offer(&self.caller);
                self.view = self.batch.as_ref().map(|batch| batch.subscribe_offer());
            }
            if let Some((batch, view)) = self.batch.as_ref().zip(self.view.as_mut()) {
                if !self.hub.offer_admits(batch, &self.caller).await {
                    break;
                }
                let state = view.borrow_and_update().clone();
                if let Some(state) = state.filter(|state| self.previous.as_ref() != Some(state)) {
                    self.ended = state.state == BatchState::Ended;
                    let body = encode(&state);
                    self.previous = Some(state);
                    return Some(body);
                }
            }
            let owner = match &self.caller {
                Caller::Paired(control) => Some(control.ended.clone()),
                Caller::App(_) => None,
            };
            let changed = tokio::select! {
                biased;
                () = async { if let Some(owner) = owner { owner.cancelled().await; } else { std::future::pending().await } } => false,
                changed = async { if let Some(view) = &mut self.view { view.changed().await } else { std::future::pending().await } } => changed.is_ok(),
                changed = self.offers.changed() => changed.is_ok(),
            };
            if !changed {
                break;
            }
        }
        self.ended = true;
        None
    }

    async fn closed(&mut self) -> ModuleWatchEnd {
        ModuleWatchEnd::Completed
    }
}
