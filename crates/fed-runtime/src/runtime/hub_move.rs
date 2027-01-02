//! A change of the main computer that a person confirmed, made only while Agents and
//! Projects holds Fonso moves back.
//!
//! An open question holds nothing up. A withdrawal settles earlier work before asking;
//! no selection saves its own key or requests its hold until after the question. One
//! transaction writes the choice and consumes the pending key.
//! Only a still-pending key may be cancelled. A persistent commit replaces it
//! with a notification that recovery sends with the saved value.
//!
//! [`change`] is the whole flow. Its caller has checked who asks, and says whether the
//! person has to be asked.

use super::hub::{pairing_changed, Committed, HubTarget};
use super::hub_provider::{
    AdmissionHold, ArchivedNames, HubProvider, HubReply, HubRequest, ProviderError,
    ProviderRequirement,
};
use super::hub_sessions::PeerHubAnnouncement;
use super::*;
use crate::{
    cause_reply::refused,
    fleet_carrier::ENTORHINAL_MODULE,
    hub::{
        AfterPairingChoice, HubConfirmation, HubLeaveActivation, HubQuestion, HUB_LEAVE_ACTIVATION,
    },
    store::{
        AccountHubMoveIssue, EffectiveHubChoice, EffectiveHubRole, HubMoveHold,
        HubMoveNotification, HubMovePlan, HubMoveRecovery, HubMoveRefinement, HubMoveTarget,
        HubMoveTurn, HubMoveWrite, PendingHubMove,
    },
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
/// Says that both operations exist, not that Fonsos and Projects can hold moves now.
pub const CAPABILITY: &str = "hub-move/v1";

/// Fonsos and Projects lets this module request and cancel a hold.
const HOLD_CAPABILITY: &str = "hub-move-callosum/v1";
const TARGET_NOT_JOINED: &str = "target_not_joined";
const UNAVAILABLE: &str = "hub_move_unavailable";
const HOLD_CALL_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const RECOVERY_INTERVAL: Duration = Duration::from_secs(60);
/// What held up the main computer change after an account move, for example a Fonso on its way to
/// another computer, usually ends without a new registration of Fonsos and Projects.
const ACCOUNT_MOVE_RETRY: Duration = Duration::from_secs(10 * 60);
const RESTORED_HUB_RETRY: Duration = Duration::from_secs(15);

/// Fonsos and Projects on this computer, which keeps Fonsos from moving between
/// computers while the main computer changes.
#[async_trait::async_trait]
pub(crate) trait MoveHolds: Send + Sync {
    /// Whether the running Fonsos and Projects takes requests from this module.
    async fn usable(&self) -> bool;
    async fn call(&self, body: Vec<u8>) -> Result<Vec<u8>, LocalManagementCallError>;
    async fn connect(
        self: Arc<Self>,
        requirement: ProviderRequirement,
    ) -> Result<Box<dyn PinnedHolds>, ProviderError>;
}

#[async_trait::async_trait]
pub(crate) trait PinnedHolds: Send + Sync {
    fn pin(&self) -> Option<&subc_control::RouteTargetPin> {
        None
    }

    fn checks_membership(&self) -> bool {
        false
    }

    fn supports_own_lists(&self) -> bool {
        false
    }

    async fn call(&self, request: HubRequest<'_>) -> Result<HubReply, ProviderError>;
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

    async fn connect(
        self: Arc<Self>,
        requirement: ProviderRequirement,
    ) -> Result<Box<dyn PinnedHolds>, ProviderError> {
        Ok(Box::new(LocalPinnedHolds {
            provider: HubProvider::connect(&self.0.catalog, requirement).await?,
            dispatch: Arc::clone(&self.0.dispatch),
        }))
    }
}

struct LocalPinnedHolds {
    provider: HubProvider,
    dispatch: Arc<crate::subc::ConsumerDispatchShared>,
}

#[async_trait::async_trait]
impl PinnedHolds for LocalPinnedHolds {
    fn pin(&self) -> Option<&subc_control::RouteTargetPin> {
        Some(self.provider.pin())
    }

    fn checks_membership(&self) -> bool {
        self.provider.checks_membership()
    }

    fn supports_own_lists(&self) -> bool {
        self.provider.supports_own_lists()
    }

    async fn call(&self, request: HubRequest<'_>) -> Result<HubReply, ProviderError> {
        self.provider.call(&self.dispatch, request).await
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
    choice_changed_because(
        fingerprint,
        "The main computer was changed meanwhile. Check it, then try again.",
    )
}

fn choice_changed_because(fingerprint: Option<String>, message: &str) -> HandlerOutcome {
    let code = "hub_choice_changed";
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
        "Update Connected Devices before you sync with another computer.",
    )
}

pub(super) fn not_covered() -> HandlerOutcome {
    plain(
        "fed_hub_confirmation_required",
        "The pairing doesn't cover this choice of the main computer. Confirm it.",
    )
}

fn clear_held() -> HandlerOutcome {
    plain(
        "hub_move_held",
        "Another change of the main computer isn't finished yet. Try again later.",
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
        HubMoveWrite::MachineChanged => plain(
            "fed_target_unavailable",
            "The computer's identity has changed. The main computer is unchanged. Check it, then try again.",
        ),
        HubMoveWrite::ConfirmationRequired => not_covered(),
        HubMoveWrite::LeaveAborting => plain("hub_leave_aborting", "The previous cancellation is still being ended. Try again later."),
        HubMoveWrite::LeavePending => plain("hub_leave_pending", "The previous cancellation is still being finished. Try again later."),
        HubMoveWrite::HoldEnded => {
            failed("The change took too long. The main computer is unchanged. Try again.")
        }
        HubMoveWrite::NotPending | HubMoveWrite::Done | HubMoveWrite::HoldOutstanding | HubMoveWrite::PersistentRequired => unsaved(),
    }
}

pub(super) fn outside_account() -> HandlerOutcome {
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
    let holds = runtime.as_ref().map(|runtime| local_holds(runtime));
    let route = ctx.route_handle();
    direct(
        runtime.zip(holds),
        caller,
        value,
        HUB_LEAVE_ACTIVATION,
        |question| async move {
            let Some(handle) = handle else {
                return Err(OperatorConfirmError::ConnectionLost);
            };
            tokio::select! {
                biased;
                _ = ctx.cancelled() => Err(OperatorConfirmError::OperationInvalid),
                answer = handle.ask_operator(question.enrollment(), &route) => answer.map(drop),
            }
        },
    )
    .await
}

pub(crate) fn local_holds(runtime: &RendezvousRuntime) -> Arc<dyn MoveHolds> {
    Arc::new(LocalHolds(Arc::clone(&runtime.shared)))
}

pub(crate) async fn direct<F, Fut>(
    ready: Option<(Arc<RendezvousRuntime>, Arc<dyn MoveHolds>)>,
    caller: Option<&Principal>,
    value: &Value,
    activation: HubLeaveActivation,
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
    change(runtime, request, holds, ask, activation, confirm).await
}

pub(crate) struct Request {
    /// The wanted main computer, or `None` for this one.
    pub fingerprint: Option<String>,
    pub shown_main: String,
    account_move: Option<String>,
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
            account_move: None,
        })
    }
}

/// The choice as the person is asked about it.
struct Wanted {
    target: HubTarget,
    plan: HubMovePlan,
    name: String,
    session: Option<Arc<PeerHubAnnouncement>>,
}

struct RequestedChoice {
    role: EffectiveHubRole,
    fingerprint: Option<String>,
    selection: Selection,
    account_move: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Selection {
    Move,
    SetSelf,
    SetExplicit,
    AfterPairing,
}

impl Selection {
    fn unchanged(self) -> &'static str {
        match self {
            Self::Move => "The main computer is unchanged.",
            _ => "Nothing has changed.",
        }
    }
}

impl RendezvousRuntime {
    /// `None` if the request doesn't need to change the choice.
    fn hub_selection_lookup(
        &self,
        request: RequestedChoice,
        targeted: bool,
    ) -> Result<Option<Wanted>, HandlerOutcome> {
        let RequestedChoice {
            role,
            fingerprint,
            selection,
            account_move,
        } = request;
        let own = self.shared.keypair.public();
        let store = &self.shared.store;
        let target = match self.hub_target(fingerprint.clone()) {
            Ok(target) => target,
            Err(refusal) => {
                let current = self.hub_role().map_err(|_| unreadable())?;
                if !current.same_choice(&role) {
                    return Err(choice_changed(current.fingerprint().map(str::to_owned)));
                }
                return Err(refusal);
            }
        };
        let wanted = match (fingerprint.as_ref(), target.peer_key()) {
            (_, Some(peer)) => HubMoveTarget::Peer(peer),
            (Some(_), None) => HubMoveTarget::Own,
            (None, None) => HubMoveTarget::Clear,
        };
        let plan = match (targeted, selection) {
            (true, Selection::AfterPairing) => store.hub_after_pairing_move_plan(own, wanted),
            (true, _) => store.hub_targeted_move_plan(own, wanted),
            (false, _) => store.hub_move_plan(own, target.peer_key()),
        }
        .map_err(|_| unreadable())?;
        if !plan.role().same_choice(&role) {
            return Err(choice_changed(plan.role().fingerprint().map(str::to_owned)));
        }
        if !plan.target_is_eligible() {
            return Err(match target.cause_target() {
                Some(target) => refused(
                    "fed_not_paired",
                    "The main computer must be a paired computer.",
                    not_paired(target),
                ),
                None => outside_account(),
            });
        }
        if selection != Selection::SetExplicit && role.fingerprint() == fingerprint.as_deref() {
            return Ok(None);
        }
        if wanted == HubMoveTarget::Clear && plan.target_machine_id().is_none() {
            return Err(plain(
                "fed_not_ready",
                "This computer doesn't have a machine ID yet. Try again later.",
            ));
        }
        if plan.after_pairing_choice() == Some(AfterPairingChoice::ConfirmationRequired) {
            return Err(not_covered());
        }
        let rejoin = if let Some(peer) = target.peer_key().filter(|_| plan.is_rejoin()) {
            let current = || role.fingerprint().map(str::to_owned);
            let evidence = self
                .shared
                .health
                .hub_sessions()
                .read(peer, plan.target_pairing())
                .ok_or_else(|| choice_changed(current()))?;
            if evidence.detached {
                return Err(choice_changed_because(
                    current(),
                    "The other computer doesn't sync with other computers. Choose another one.",
                ));
            }
            if evidence
                .hub
                .as_ref()
                .is_none_or(|hub| hub.choice.kind == "none")
            {
                return Err(choice_changed_because(current(),
                    "The other computer doesn't say which one is its main computer. Choose its main computer again there, by its fingerprint, and confirm it. Then try again."));
            }
            if evidence.own_hub(peer).is_none() {
                return Err(choice_changed(current()));
            }
            Some(evidence)
        } else {
            None
        };
        let name = plan.target_name().unwrap_or(&target.name).to_owned();
        let plan = match account_move {
            Some(id) => plan.with_confirmed_account_move(id),
            None => plan,
        };
        Ok(Some(Wanted {
            target,
            plan,
            name,
            session: rejoin,
        }))
    }
}

async fn selection_role(runtime: &RendezvousRuntime) -> Result<EffectiveHubRole, HandlerOutcome> {
    match selection_snapshot(runtime).await {
        Some(Ok(role)) => Ok(role),
        Some(Err(_)) => {
            // A running leave owns the turn until it has resolved its local write.
            let mut turn = runtime.shared.store.hub_move_turn.lock().await;
            role_under_turn(runtime, &mut turn).await
        }
        None => {
            let turn = runtime.shared.store.hub_move_turn.lock().await;
            Err(if turn.leave_commit_unknown {
                overtaken(HubMoveWrite::LeavePending, None)
            } else {
                unreadable()
            })
        }
    }
}

async fn selection_snapshot(
    runtime: &RendezvousRuntime,
) -> Option<Result<EffectiveHubRole, HubMoveWrite>> {
    let own = runtime.shared.keypair.public();
    on_store(&runtime.shared.store, move |store| {
        store.hub_selection_role(own)
    })
    .await
}

async fn role_under_turn(
    runtime: &RendezvousRuntime,
    turn: &mut HubMoveTurn,
) -> Result<EffectiveHubRole, HandlerOutcome> {
    match selection_snapshot(runtime).await {
        Some(role) => {
            turn.leave_commit_unknown = false;
            role.map_err(|write| overtaken(write, None))
        }
        None if turn.leave_commit_unknown => Err(overtaken(HubMoveWrite::LeavePending, None)),
        None => Err(unreadable()),
    }
}

fn reader_binding(clear: bool) -> HandlerOutcome {
    if clear {
        clear_held()
    } else {
        plain(
            UNAVAILABLE,
            "Update Connected Devices before changing the main computer.",
        )
    }
}

async fn reader_preflight(
    runtime: &RendezvousRuntime,
    holds: &Arc<dyn MoveHolds>,
    clear: bool,
) -> Result<(), HandlerOutcome> {
    let saved = on_store(&runtime.shared.store, FedStore::hub_move_recovery)
        .await
        .ok_or_else(unreadable)?;
    if saved.null_binding
        || saved.notification.is_some()
        || saved.pending.is_some_and(|key| key.targeted)
    {
        // A reader must resolve new durable state before it can take the old path.
        let _turn = reader_turn(runtime, holds, clear, None).await?;
    }
    Ok(())
}

pub(super) async fn reader_turn<'a>(
    runtime: &'a RendezvousRuntime,
    holds: &Arc<dyn MoveHolds>,
    clear: bool,
    after_pairing: Option<&str>,
) -> Result<tokio::sync::MutexGuard<'a, HubMoveTurn>, HandlerOutcome> {
    let store = &runtime.shared.store;
    let mut turn = store.hub_move_turn.lock().await;
    let role = role_under_turn(runtime, &mut turn).await?;
    if let Some(fingerprint) = after_pairing {
        if let Some(answer) = detached_selection(&role, Some(fingerprint), true, false) {
            return Err(answer);
        }
        if role.fingerprint() == Some(fingerprint) {
            return Err(ok());
        }
    }
    if matches!(role.choice, EffectiveHubChoice::Detached(_)) {
        return Err(choice_changed(role.fingerprint().map(str::to_owned)));
    }
    settle_reader_state(runtime, holds, clear, &mut turn).await?;
    Ok(turn)
}

async fn settle_reader_state(
    runtime: &RendezvousRuntime,
    holds: &Arc<dyn MoveHolds>,
    clear: bool,
    _turn: &mut HubMoveTurn,
) -> Result<(), HandlerOutcome> {
    let store = &runtime.shared.store;
    let blocked = || {
        if clear {
            clear_held()
        } else {
            not_holding(&runtime.own_fingerprint())
        }
    };
    let saved = on_store(store, FedStore::hub_move_recovery)
        .await
        .ok_or_else(blocked)?;
    let null_binding =
        if saved.pending.is_some_and(|key| key.targeted) || saved.notification.is_some() {
            if !settle_previous(store, holds, &runtime.shared.health).await {
                return Err(blocked());
            }
            on_store(store, FedStore::hub_move_recovery)
                .await
                .ok_or_else(blocked)?
                .null_binding
        } else {
            saved.null_binding
        };
    if null_binding {
        return Err(reader_binding(clear));
    }
    Ok(())
}

fn detached_selection(
    role: &EffectiveHubRole,
    wanted: Option<&str>,
    after_pairing: bool,
    active: bool,
) -> Option<HandlerOutcome> {
    if !matches!(role.choice, EffectiveHubChoice::Detached(_)) {
        return None;
    }
    Some(match wanted {
        Some(wanted) if role.fingerprint() == Some(wanted) => ok(),
        None => plain("hub_detached", "This computer is its own main computer."),
        Some(_) if after_pairing => not_covered(),
        Some(_) if !active => rejoin_unavailable(),
        Some(_) => return None,
    })
}

/// Make the wanted computer the main one. Nothing has started, and nobody was asked, if
/// this answers `hub_move_unavailable`.
pub(crate) async fn change<F, Fut>(
    runtime: Arc<RendezvousRuntime>,
    request: Request,
    holds: Arc<dyn MoveHolds>,
    ask: bool,
    activation: HubLeaveActivation,
    confirm: F,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    let role = match selection_role(&runtime).await {
        Ok(role) => role,
        Err(refusal) => return refusal,
    };
    let own = runtime.own_fingerprint();
    if shown_main(&own, &role) != request.shown_main {
        return choice_changed(role.fingerprint().map(str::to_owned));
    }
    let fingerprint = request.fingerprint.unwrap_or(own);
    if let Some(answer) = detached_selection(&role, Some(&fingerprint), false, activation.enabled())
    {
        return answer;
    }
    select(
        runtime,
        RequestedChoice {
            role,
            fingerprint: Some(fingerprint),
            selection: Selection::Move,
            account_move: request.account_move,
        },
        holds,
        ask,
        activation,
        confirm,
    )
    .await
}

pub(crate) enum SetSelector {
    ThisComputer { only_if_lone: bool },
    Fingerprint(String),
    AfterPairing(String),
    Clear,
}

/// A matching live hello is only a candidate. The admission plan rechecks the
/// pairing, both choices and the TLS pin before the write.
async fn restored_hub(
    runtime: &Arc<RendezvousRuntime>,
    fingerprint: Option<String>,
    activation: HubLeaveActivation,
) -> Option<Wanted> {
    let runtime = Arc::clone(runtime);
    crate::blocking::run_blocking("find the recovered main computer", move || {
        let own = runtime.shared.keypair.public();
        let store = &runtime.shared.store;
        let pin = store.hub_read().ok().flatten()?.pin?.spki_sha256;
        let sessions = runtime.shared.health.hub_sessions();
        for (peer, session) in sessions.own_hub_announcements() {
            let peer_id = peer.fingerprint();
            if fingerprint
                .as_ref()
                .is_some_and(|wanted| wanted != &peer_id)
                || session.own_pin(peer) != Some(&pin)
            {
                continue;
            }
            let Some(hub) = session.own_hub(peer) else {
                continue;
            };
            let Ok(plan) = store.hub_restored_after_pairing_move_plan(
                own,
                peer,
                activation.enabled(),
                hub.clone(),
            ) else {
                continue;
            };
            if plan.after_pairing_choice() != Some(AfterPairingChoice::Chosen)
                || plan.target_pairing() != Some(session.pairing)
            {
                continue;
            }
            let Ok(target) = runtime.hub_target(Some(peer_id)) else {
                continue;
            };
            if target.peer_key() != Some(peer) {
                continue;
            }
            return Some(Wanted {
                name: plan.target_name().unwrap_or(&target.name).to_owned(),
                plan,
                target,
                session: Some(session),
            });
        }
        None
    })
    .await
    .ok()
    .flatten()
}

pub(crate) async fn select_set<F, Fut>(
    runtime: Arc<RendezvousRuntime>,
    selector: SetSelector,
    holds: Arc<dyn MoveHolds>,
    activation: HubLeaveActivation,
    confirm: F,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    let role = match selection_role(&runtime).await {
        Ok(role) => role,
        Err(refusal) => return refusal,
    };
    let fingerprint = match &selector {
        SetSelector::ThisComputer { .. } => Some(runtime.own_fingerprint()),
        SetSelector::Fingerprint(fingerprint) | SetSelector::AfterPairing(fingerprint) => {
            Some(fingerprint.clone())
        }
        SetSelector::Clear => None,
    };
    if let Some(answer) = detached_selection(
        &role,
        fingerprint.as_deref(),
        matches!(selector, SetSelector::AfterPairing(_)),
        activation.enabled(),
    ) {
        return answer;
    }
    if let SetSelector::AfterPairing(fingerprint) = &selector {
        if !runtime.shared.store.kept_yeses.locked().await {
            if let Some(wanted) =
                restored_hub(&runtime, Some(fingerprint.clone()), activation).await
            {
                return admit_selection(
                    runtime,
                    wanted,
                    Selection::AfterPairing,
                    holds,
                    false,
                    activation.enabled(),
                    confirm,
                )
                .await;
            }
        }
    }
    if let SetSelector::ThisComputer { only_if_lone } = selector {
        if only_if_lone
            || !activation.enabled()
            || matches!(role.choice, EffectiveHubChoice::Shared(None))
        {
            let mut turn = runtime.shared.store.hub_move_turn.lock().await;
            match role_under_turn(&runtime, &mut turn).await {
                Ok(role) => {
                    if let Some(answer) = detached_selection(
                        &role,
                        fingerprint.as_deref(),
                        false,
                        activation.enabled(),
                    ) {
                        return answer;
                    }
                    // Settle newer move state before testing for a first standalone choice.
                    if !activation.enabled() && role.fingerprint() != fingerprint.as_deref() {
                        if let Err(refusal) =
                            settle_reader_state(&runtime, &holds, false, &mut turn).await
                        {
                            return refusal;
                        }
                    }
                }
                Err(refusal) => return refusal,
            }
            if only_if_lone {
                return runtime.hub_set_self_unconfirmed(activation.enabled()).await;
            }
            let lookup = Arc::clone(&runtime);
            match crate::blocking::run_blocking("self hub choice lookup", move || {
                lookup.hub_can_set_self_unconfirmed()
            })
            .await
            {
                Ok(Ok(true)) => {
                    return runtime.hub_set_self_unconfirmed(activation.enabled()).await
                }
                Ok(Ok(false)) => {}
                _ => {
                    return plain(
                        "fed_target_unavailable",
                        "Couldn't read the main computer. Try again.",
                    )
                }
            }
        }
    }
    if !activation.enabled() {
        return legacy_set(runtime, selector, fingerprint, holds, confirm).await;
    }
    let selection = match selector {
        SetSelector::ThisComputer { .. } => Selection::SetSelf,
        SetSelector::Fingerprint(_) | SetSelector::Clear => Selection::SetExplicit,
        SetSelector::AfterPairing(_) => Selection::AfterPairing,
    };
    if selection == Selection::AfterPairing && runtime.shared.store.kept_yeses.locked().await {
        return not_covered();
    }
    let ask = selection != Selection::AfterPairing && runtime.access_settings().confirm_hub_change;
    select(
        runtime,
        RequestedChoice {
            role,
            fingerprint,
            selection,
            account_move: None,
        },
        holds,
        ask,
        activation,
        confirm,
    )
    .await
}

async fn legacy_set<F, Fut>(
    runtime: Arc<RendezvousRuntime>,
    selector: SetSelector,
    fingerprint: Option<String>,
    holds: Arc<dyn MoveHolds>,
    confirm: F,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    if let SetSelector::AfterPairing(fingerprint) = selector {
        return runtime.hub_set_after_pairing(fingerprint, &holds).await;
    }
    let lookup = Arc::clone(&runtime);
    let target = match crate::blocking::run_blocking("hub target lookup", move || {
        lookup.hub_target(fingerprint)
    })
    .await
    {
        Ok(Ok(target)) => target,
        Ok(Err(refusal)) => return refusal,
        Err(_) => {
            return plain(
                "fed_target_unavailable",
                "Couldn't read the main computer. Try again.",
            )
        }
    };
    let clear = matches!(selector, SetSelector::Clear);
    if let Err(refusal) = reader_preflight(&runtime, &holds, clear).await {
        return refusal;
    }
    let question = HubQuestion::Ordinary {
        ask: runtime.access_settings().confirm_hub_change,
        name: target.fingerprint.as_ref().map(|_| target.name.as_str()),
    };
    let confirmed = match question.confirm(confirm, "Nothing has changed.").await {
        Ok(confirmation) => confirmation == HubConfirmation::AnsweredYes,
        Err(refusal) => return refusal,
    };
    let _turn = match reader_turn(&runtime, &holds, clear, None).await {
        Ok(turn) => turn,
        Err(refusal) => return refusal,
    };
    runtime.hub_commit(target, confirmed).await
}

async fn select<F, Fut>(
    runtime: Arc<RendezvousRuntime>,
    request: RequestedChoice,
    holds: Arc<dyn MoveHolds>,
    ask: bool,
    activation: HubLeaveActivation,
    confirm: F,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    let targeted = activation.enabled();
    let selection = request.selection;
    if request.fingerprint.is_none() {
        // A withdrawal can't start while a previous hold is unresolved. Wait for any
        // running change, but release the turn before asking the operator.
        let mut turn = runtime.shared.store.hub_move_turn.lock().await;
        let current = match role_under_turn(&runtime, &mut turn).await {
            Ok(role) => role,
            Err(refusal) => return refusal,
        };
        if let Some(answer) = detached_selection(&current, None, false, targeted) {
            return answer;
        }
        if let Err(refusal) = settle_for_clear(&runtime, &holds).await {
            return refusal;
        }
    }
    let lookup = Arc::clone(&runtime);
    let wanted = match crate::blocking::run_blocking("main computer lookup", move || {
        lookup.hub_selection_lookup(request, targeted)
    })
    .await
    {
        Ok(Ok(Some(wanted))) => wanted,
        Ok(Ok(None)) => return ok(),
        Ok(Err(refusal)) => return refusal,
        Err(_) => return unreadable(),
    };
    admit_selection(runtime, wanted, selection, holds, ask, targeted, confirm).await
}

async fn admit_selection<F, Fut>(
    runtime: Arc<RendezvousRuntime>,
    wanted: Wanted,
    selection: Selection,
    holds: Arc<dyn MoveHolds>,
    ask: bool,
    targeted: bool,
    confirm: F,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    if !targeted {
        if let Err(refusal) = reader_preflight(&runtime, &holds, false).await {
            return refusal;
        }
    }
    let unavailable = |message| plain(UNAVAILABLE, message);
    // Keep the provider from the capability check through the question.
    let pinned = if targeted {
        match Arc::clone(&holds)
            .connect(ProviderRequirement::TargetAdmission)
            .await
        {
            Ok(pinned) => Some(pinned),
            Err(_) => {
                return unavailable("Update Fonsos and Projects before changing the main computer.")
            }
        }
    } else if holds.usable().await {
        None
    } else {
        return unavailable(
            "Fonsos and Projects on this computer can't take part in this change now.",
        );
    };
    let own_lists = wanted.plan.can_start_own_lists()
        && pinned
            .as_ref()
            .is_some_and(|pinned| pinned.supports_own_lists());
    if own_lists && wanted.plan.target_machine_id().is_none() {
        return plain(
            "fed_not_ready",
            "This computer doesn't have a machine ID yet. Try again later.",
        );
    }
    let question = if own_lists {
        HubQuestion::StartOwnMainComputer
    } else if wanted.plan.is_rejoin() {
        HubQuestion::Rejoin {
            paired_name: wanted.plan.target_name(),
            name_withheld: wanted.plan.target_name_withheld(),
        }
    } else {
        HubQuestion::Ordinary {
            ask,
            name: wanted
                .target
                .fingerprint
                .as_ref()
                .map(|_| wanted.name.as_str()),
        }
    };
    let confirmed = match question.confirm(confirm, selection.unchanged()).await {
        Ok(confirmation) => confirmation == HubConfirmation::AnsweredYes,
        Err(refusal) => return refusal,
    };
    let wanted = Wanted {
        plan: if own_lists {
            wanted.plan.with_own_lists()
        } else {
            wanted.plan
        }
        .with_confirmation(confirmed),
        ..wanted
    };
    // A caller that goes away after the question must not stop the write or its abort.
    tokio::spawn(
        async move { carry_out(runtime, wanted, selection, &holds, pinned.as_deref()).await },
    )
    .await
    .unwrap_or_else(|_| unknown())
}

/// With `hub_move_turn` held, resolve earlier work before checking for a null binding.
async fn settle_for_clear(
    runtime: &RendezvousRuntime,
    holds: &Arc<dyn MoveHolds>,
) -> Result<(), HandlerOutcome> {
    let store = &runtime.shared.store;
    if !settle_previous(store, holds, &runtime.shared.health).await {
        return Err(clear_held());
    }
    match on_store(store, FedStore::hub_move_recovery).await {
        Some(saved) if !saved.null_binding => Ok(()),
        _ => Err(clear_held()),
    }
}

/// Hold Fonso moves back, write the choice, and end the hold only if the choice was
/// certainly not written.
async fn carry_out(
    runtime: Arc<RendezvousRuntime>,
    wanted: Wanted,
    selection: Selection,
    holds: &Arc<dyn MoveHolds>,
    pinned: Option<&dyn PinnedHolds>,
) -> HandlerOutcome {
    let store = Arc::clone(&runtime.shared.store);
    let mut turn = store.hub_move_turn.lock().await;
    if let Err(refusal) = role_under_turn(&runtime, &mut turn).await {
        return refusal;
    }
    let clear = wanted.target.fingerprint.is_none();
    let no_hold = || not_holding(&runtime.own_fingerprint());
    if clear {
        if let Err(refusal) = settle_for_clear(&runtime, holds).await {
            return refusal;
        }
    } else if !settle_previous(&store, holds, &runtime.shared.health).await {
        return no_hold();
    }
    if pinned.is_none() {
        match on_store(&store, FedStore::hub_move_recovery).await {
            Some(saved) if saved.null_binding => return reader_binding(false),
            Some(_) => {}
            None => return no_hold(),
        }
    }
    let Wanted {
        target,
        plan,
        name,
        session,
    } = wanted;
    let cause_target = target.cause_target();
    let key = format!("{:032x}", rand::random::<u128>());
    match on_store(&store, {
        let (plan, key) = (plan.clone(), key.clone());
        let expected = session.clone();
        let runtime = Arc::clone(&runtime);
        move |store| {
            let sessions = runtime.shared.health.hub_sessions();
            store.hub_move_begin_checked(&plan, &key, |peer, pairing| {
                expected.as_ref().is_some_and(|expected| {
                    sessions.lock_current(peer, pairing, expected).is_some()
                })
            })
        }
    })
    .await
    {
        Some(HubMoveWrite::Done) => {}
        Some(HubMoveWrite::HoldOutstanding) => return if clear { clear_held() } else { no_hold() },
        Some(write) => return overtaken(write, cause_target),
        None => {
            store.hub_move_wake.notify_one();
            return unsaved();
        }
    }
    let admission = if let Some(pinned) = pinned {
        let answer = pinned
            .call(HubRequest::AdmitMove {
                request_key: &key,
                target_machine_id: plan.target_machine_id(),
                target_must_be_member: !plan.own_lists()
                    && selection == Selection::Move
                    && plan.has_shared_main()
                    && pinned.checks_membership(),
                own_lists: plan.own_lists(),
                join_id: None,
            })
            .await;
        let own_lists_refusal = match &answer {
            Err(ProviderError::Refused { code, .. }) if plan.own_lists() => {
                super::hub_leave::own_lists_refusal(code)
            }
            _ => None,
        };
        match (own_lists_refusal, answer) {
            (Some(refusal), _) => Admission::Refused(Some(refusal)),
            (_, Err(ProviderError::Refused { code, .. })) if code == TARGET_NOT_JOINED => {
                tracing::info!(target: "runtime", %code, "Fonsos and Projects refused admission");
                let here = target.fingerprint.as_deref() == Some(&runtime.own_fingerprint());
                Admission::Refused(Some(plain(&code, &not_joined(here, &name))))
            }
            (_, answer) => read_targeted_admission(answer, now_ms()),
        }
    } else {
        let answer = holds.call(hold_call("hub.admit_move", &key)).await;
        read_admission(answer, now_ms())
    };
    let persistent = matches!(admission, Admission::Held(HubMoveHold::Persistent));
    let outcome = match admission {
        Admission::Refused(refusal) => {
            // No hold exists under this key, so there is nothing to cancel.
            let key = key.clone();
            if on_store(&store, move |store| store.hub_move_forget(&key))
                .await
                .is_none()
            {
                store.hub_move_wake.notify_one();
            }
            return refusal.unwrap_or_else(no_hold);
        }
        Admission::Unclear => no_hold(),
        // A withdrawal has no hub ID to hand off. End only this fresh hold.
        Admission::Held(HubMoveHold::Persistent) if clear => clear_held(),
        Admission::Held(hold) => {
            let current = Arc::clone(&runtime);
            let key = key.clone();
            let targeted = pinned.is_some();
            let executor = tokio::runtime::Handle::current();
            runtime
                .commit_target(target, !targeted, move |store, own, peer| {
                    // A name that isn't saved can't be checked in the transaction.
                    if !targeted && plan.target_name().is_none() {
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
                    // This read is asynchronous, so do it on the blocking worker before
                    // entering the write transaction rather than while holding SQLite.
                    if selection == Selection::AfterPairing
                        && executor.block_on(store.kept_yeses.locked())
                    {
                        return Ok(Committed::Refused(not_covered()));
                    }
                    Ok(
                        match store.hub_move_commit_hold(&plan, &key, hold, |peer, pairing| {
                            let sessions = current.shared.health.hub_sessions();
                            let announced = match session {
                                Some(expected) => expected,
                                None => sessions.read(peer, pairing)?,
                            };
                            let hub = announced.own_hub(peer)?.clone();
                            Some((sessions.lock_current(peer, pairing, &announced)?, hub))
                        }) {
                            Ok(HubMoveWrite::Done) => Committed::Changed,
                            Ok(
                                HubMoveWrite::PersistentRequired | HubMoveWrite::HoldOutstanding,
                            ) if clear => Committed::Refused(clear_held()),
                            Ok(
                                HubMoveWrite::PersistentRequired | HubMoveWrite::HoldOutstanding,
                            ) => Committed::Refused(not_holding(own)),
                            Ok(write) => Committed::Refused(overtaken(write, cause_target)),
                            // The key says below whether it was written after all.
                            Err(_) => Committed::Refused(unsaved()),
                        },
                    )
                })
                .await
        }
    };
    if matches!(outcome, HandlerOutcome::Response(_)) {
        if persistent {
            store.hub_move_wake.notify_one();
        }
        return outcome;
    }
    // An error alone doesn't tell whether the transaction went through. The key does.
    match on_store(&store, FedStore::hub_move_recovery).await {
        Some(saved)
            if saved.pending.is_none()
                && (!persistent
                    || saved
                        .notification
                        .as_ref()
                        .is_some_and(|sent| sent.request_key == key)) =>
        {
            if persistent {
                store.hub_move_wake.notify_one();
            }
            runtime.shared.health.own_record_sessions().record_changed();
            ok()
        }
        Some(saved)
            if saved
                .pending
                .as_ref()
                .is_some_and(|pending| pending.request_key == key) =>
        {
            let pending = saved.pending.expect("the matching key was just checked");
            if !cancel_key(&store, holds, pending).await {
                store.hub_move_wake.notify_one();
            }
            outcome
        }
        _ => {
            store.hub_move_wake.notify_one();
            unknown()
        }
    }
}

fn not_holding(own: &str) -> HandlerOutcome {
    refused(
        "fed_target_unavailable",
        "Fonsos and Projects didn't confirm that it holds Fonso moves back. The main computer is unchanged. Try again.",
        part_not_answering(
            fed_core::causes::target(own, None),
            fed_core::causes::Value::thing(ENTORHINAL_MODULE),
        )
        .with_started(Started::NO),
    )
}

fn now_ms() -> i64 {
    i64::try_from(fed_core::time::now_ms()).unwrap_or(i64::MAX)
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
    Held(HubMoveHold),
    /// Fonsos and Projects said that it doesn't hold anything under this key. Holds the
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
                    Admission::Held(HubMoveHold::Timed(until_ms))
                }
                _ => Admission::Unclear,
            };
        }
        Err(error) => error,
    };
    // Only what this module publishes goes on to the caller, never the text or an
    // unknown member that Fonsos and Projects sent.
    let code = error.code.as_deref().unwrap_or_default();
    let until = error
        .detail
        .as_ref()
        .and_then(|detail| detail["hold_until_ms"].as_i64());
    admission_refusal(code, until)
}

fn read_targeted_admission(answer: Result<HubReply, ProviderError>, now_ms: i64) -> Admission {
    match answer {
        Ok(HubReply::Admission(AdmissionHold::Persistent)) => {
            Admission::Held(HubMoveHold::Persistent)
        }
        Ok(HubReply::Admission(AdmissionHold::Timed(until))) if until > now_ms => {
            Admission::Held(HubMoveHold::Timed(until))
        }
        Err(ProviderError::NotSent(_)) => Admission::Refused(None),
        Err(ProviderError::Refused {
            code,
            archived_names,
            ..
        }) if matches!(
            code.as_str(),
            "join_archived_agents_present" | "join_agent_archived_in_fleet"
        ) =>
        {
            tracing::info!(target: "runtime", %code, "Fonsos and Projects refused admission");
            Admission::Refused(Some(plain(
                &code,
                &archived_refusal(&code, archived_names.as_ref()),
            )))
        }
        Err(ProviderError::Refused {
            code,
            hold_until_ms,
            ..
        }) => admission_refusal(&code, hold_until_ms),
        _ => Admission::Unclear,
    }
}

fn not_joined(here: bool, name: &str) -> String {
    if here {
        "This computer isn't in sync with your other computers yet. Run ck hub join here first."
            .into()
    } else {
        format!("{name} isn't in sync with your computers yet. Run ck hub join there first.")
    }
}

fn archived_refusal(code: &str, names: Option<&ArchivedNames>) -> String {
    let names = names.filter(|names| !names.shown.is_empty());
    match (code, names) {
        ("join_archived_agents_present", None) => "Restore the archived Fonsos on this computer before joining another group.".into(),
        ("join_archived_agents_present", Some(names)) if names.total == 1 => format!("Restore the archived Fonso {} on this computer before joining another group.", names.shown[0]),
        ("join_archived_agents_present", Some(names)) => format!("Restore these archived Fonsos on this computer before joining another group: {}.", fed_core::phrases::english_names(&names.shown, names.total)),
        (_, None) => "A Fonso of this computer is archived in the group you want to join. Restore it there first.".into(),
        (_, Some(names)) if names.total == 1 => format!("A Fonso of this computer is archived in the group you want to join: {}. Restore it there first.", names.shown[0]),
        (_, Some(names)) => format!("These Fonsos of this computer are archived in the group you want to join: {}. Restore them there first.", fed_core::phrases::english_names(&names.shown, names.total)),
    }
}

fn admission_refusal(code: &str, until: Option<i64>) -> Admission {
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
        "recovery_open" => {
            "Your computers are still bringing their shared permissions together. Turn on the ones that are off, wait until that has ended, then try again."
        }
        _ => {
            // These codes turn the request itself away, so there is no hold. A
            // cancellation would be turned away, too, and never settle the key.
            return if matches!(
                code,
                "write_not_permitted" | "caller_forbidden" | "invalid_request" | "invalid_params"
            ) {
                tracing::info!(target: "runtime", %code, "Fonsos and Projects refused admission");
                Admission::Refused(None)
            } else {
                tracing::warn!(target: "runtime", error = %code, "Fonsos and Projects didn't confirm a hold on Fonso moves");
                Admission::Unclear
            };
        }
    };
    tracing::info!(target: "runtime", %code, "Fonsos and Projects refused admission");
    let until = until.filter(|_| code == "hub_move_held");
    Admission::Refused(Some(match until {
        Some(until) => HandlerOutcome::ErrorWithDetail {
            code: code.into(),
            message: message.into(),
            detail: json!({ "hold_until_ms": until }),
        },
        None => plain(code, message),
    }))
}

pub(super) async fn cancel_key(
    store: &Arc<FedStore>,
    holds: &Arc<dyn MoveHolds>,
    pending: PendingHubMove,
) -> bool {
    let requirement = if pending.targeted {
        ProviderRequirement::TargetAdmission
    } else {
        ProviderRequirement::LegacyCancellation
    };
    let Ok(pinned) = Arc::clone(holds).connect(requirement).await else {
        return false;
    };
    let answer = pinned
        .call(HubRequest::CancelMove {
            request_key: &pending.request_key,
            targeted: pending.targeted,
        })
        .await;
    // Both boolean answers settle it: an ended or unknown key has no hold left.
    if !matches!(answer, Ok(HubReply::Cleared(_))) {
        tracing::warn!(target: "runtime", error = %notification_failure(answer.err()),
            "could not end the hold of an unfinished main computer change; trying again later");
        return false;
    }
    on_store(store, move |store| {
        store.hub_move_forget(&pending.request_key)
    })
    .await
    .is_some()
}

#[derive(Default)]
pub(super) struct NotificationFailures {
    key: String,
    reasons: HashSet<String>,
}

impl NotificationFailures {
    fn log(&mut self, key: &str, reason: String) {
        if self.key != key {
            self.key = key.to_owned();
            self.reasons.clear();
        }
        if self.reasons.insert(reason.clone()) {
            tracing::warn!(target: "runtime", error = %reason,
                "could not deliver the saved notification of a main computer change; trying again later");
        }
    }
}

fn notification_failure(error: Option<ProviderError>) -> String {
    match error {
        Some(ProviderError::Unavailable) => "registration unavailable".into(),
        Some(ProviderError::Unsupported) => "registration unsupported".into(),
        Some(ProviderError::InvalidRequest) => "invalid saved request".into(),
        Some(ProviderError::NotSent(code)) => {
            format!("not sent: {}", code.as_deref().unwrap_or("no code"))
        }
        Some(ProviderError::Unclear(code)) => {
            format!("outcome unknown: {}", code.as_deref().unwrap_or("no code"))
        }
        Some(ProviderError::Refused { code, .. }) => format!("refused: {code}"),
        Some(ProviderError::MalformedReply) | None => "no usable reply".into(),
    }
}

/// With `hub_move_turn` held, settle the abandoned key or deliver the saved
/// notification. An acknowledged null binding does not block a new move.
pub(super) async fn settle_previous(
    store: &Arc<FedStore>,
    holds: &Arc<dyn MoveHolds>,
    health: &HealthState,
) -> bool {
    let Some(saved) = on_store(store, FedStore::hub_move_recovery).await else {
        return false;
    };
    settle_saved(store, holds, health, saved).await
}

/// Settle a move snapshot read while holding the same hub-move lock used for delivery.
pub(super) async fn settle_saved(
    store: &Arc<FedStore>,
    holds: &Arc<dyn MoveHolds>,
    health: &HealthState,
    saved: HubMoveRecovery,
) -> bool {
    if let Some(pending) = saved.pending {
        if !cancel_key(store, holds, pending).await {
            return false;
        }
    }
    let Some(sent) = saved.notification else {
        return true;
    };
    deliver(store, holds, health, sent, false).await
}

async fn deliver(
    store: &Arc<FedStore>,
    holds: &Arc<dyn MoveHolds>,
    health: &HealthState,
    sent: HubMoveNotification,
    refining: bool,
) -> bool {
    let answer = match Arc::clone(holds)
        .connect(ProviderRequirement::TargetAdmission)
        .await
    {
        Ok(pinned) => {
            if refining {
                // Connecting can wait for the local daemon. Recheck after it
                // in case a leave, merge or superseding move committed meanwhile.
                let expected = HubMoveRefinement::Saved(sent.clone());
                match on_store(store, FedStore::hub_move_refinement).await {
                    Some(current) if current.as_ref() == Some(&expected) => {}
                    Some(_) => return true,
                    None => return false,
                }
            }
            pinned
                .call(HubRequest::MoveCommitted {
                    request_key: &sent.request_key,
                    target_hub_id: sent.target_hub_id.as_deref(),
                })
                .await
        }
        Err(error) => Err(error),
    };
    if !matches!(answer, Ok(HubReply::Acknowledged)) {
        if let Ok(mut failures) = health.hub_move_notification_failures.lock() {
            failures.log(&sent.request_key, notification_failure(answer.err()));
        }
        return false;
    }
    on_store(store, move |store| {
        if refining {
            store.hub_move_acknowledge_refinement(&sent)
        } else {
            store.hub_move_acknowledge(&sent)
        }
    })
    .await
    .is_some()
}

/// Send refinements without the lock that serializes moves and leaves. A
/// superseding move or leave can commit before the reply, and the acknowledgment
/// must then do nothing.
async fn refine(shared: &Shared, holds: &Arc<dyn MoveHolds>) -> bool {
    let store = &shared.store;
    let Some(state) = on_store(store, FedStore::hub_move_refinement).await else {
        return false;
    };
    let sent = match state {
        None => return true,
        Some(HubMoveRefinement::Saved(sent)) => sent,
        Some(HubMoveRefinement::WaitingForPin {
            request_key,
            target_fingerprint,
        }) => {
            if target_fingerprint == shared.keypair.public().fingerprint() {
                let read = async {
                    let request = super::hub::HubPinRead::capture(shared).await?;
                    let pin = request.read(shared, None).await?;
                    request.publish(shared, pin).await
                };
                if read.await.is_err() {
                    return false;
                }
            } else {
                let sessions = shared.health.hub_sessions();
                let Some((peer, announced)) = sessions.refinement_candidate(&target_fingerprint)
                else {
                    return true;
                };
                let Some(pin) = announced.own_pin(peer).map(str::to_owned) else {
                    return true;
                };
                let health = Arc::clone(&shared.health);
                if on_store(store, move |store| {
                    store.hub_move_refine_peer(&request_key, peer, |pairing| {
                        Some((
                            health
                                .hub_sessions()
                                .lock_current(peer, pairing, &announced)?,
                            pin,
                        ))
                    })
                })
                .await
                .is_none()
                {
                    return false;
                }
            }
            match on_store(store, FedStore::hub_move_refinement).await {
                Some(Some(HubMoveRefinement::Saved(sent))) => sent,
                Some(_) => return true,
                None => return false,
            }
        }
    };
    deliver(store, holds, &shared.health, sent, true).await
}

/// Recover unfinished moves and leaves, regardless of activation.
pub fn spawn_hub_move_recovery(runtime: Arc<RendezvousRuntime>) -> tokio::task::JoinHandle<()> {
    let shared = Arc::clone(&runtime.shared);
    let holds: Arc<dyn MoveHolds> = Arc::new(LocalHolds(Arc::clone(&shared)));
    let registration = shared.catalog.entorhinal_registration();
    tokio::spawn(async move {
        tokio::select! {
            () = shared.shutdown.cancelled() => {}
            () = recover_moves(&shared, &holds, false, registration, Some((&runtime, HUB_LEAVE_ACTIVATION))) => {}
        }
    })
}

#[cfg(test)]
async fn recover(shared: &Shared, holds: &Arc<dyn MoveHolds>, stop_when_settled: bool) {
    recover_on_registration(
        shared,
        holds,
        stop_when_settled,
        shared.catalog.entorhinal_registration(),
    )
    .await;
}

#[cfg(test)]
async fn recover_on_registration(
    shared: &Shared,
    holds: &Arc<dyn MoveHolds>,
    stop_when_settled: bool,
    registration: crate::subc::CatalogRegistration,
) {
    recover_moves(shared, holds, stop_when_settled, registration, None).await;
}

async fn recover_moves(
    shared: &Shared,
    holds: &Arc<dyn MoveHolds>,
    stop_when_settled: bool,
    mut registration: crate::subc::CatalogRegistration,
    account_move: Option<(&Arc<RendezvousRuntime>, HubLeaveActivation)>,
) {
    use super::hub_leave::{recover_finalize, recover_leave_under_turn, Registrations};
    let mut catalog = shared.catalog_tx.subscribe();
    let mut hub_updates = shared.store.management_signals.subscribe_hub();
    let sessions = shared.health.hub_sessions();
    let mut attempted_account_move = None;
    let mut retry_restoration = None;
    loop {
        // Mark it seen first, so a restart during the attempt causes another one.
        if registration.has_changed().unwrap_or(false) {
            let _ = registration.changed().await;
            attempted_account_move = None;
        }
        let ento = registration.borrow().clone();
        catalog.borrow_and_update();
        let registrations = Registrations::read(shared, ento);
        let bus_registration = registrations.bus.clone();
        hub_updates.borrow_and_update();
        let (moves_settled, leave) = {
            let mut turn = shared.store.hub_move_turn.lock().await;
            let leave = recover_leave_under_turn(&shared.store, holds, &mut turn).await;
            (
                settle_previous(&shared.store, holds, &shared.health).await,
                leave,
            )
        };
        let abort_unsettled = leave.is_err();
        let retry_finalize = if let Ok(Some((revision, pending))) = leave {
            recover_finalize(shared, holds, revision, pending, registrations).await
        } else {
            None
        };
        let move_settled = moves_settled && refine(shared, holds).await;
        if move_settled {
            if let Some((runtime, activation)) = account_move {
                recover_account_move(runtime, holds, &mut attempted_account_move, activation).await;
                if retry_restoration.is_none_or(|at| tokio::time::Instant::now() >= at) {
                    retry_restoration = recover_restored_hub(runtime, holds, activation)
                        .await
                        .then(|| tokio::time::Instant::now() + RESTORED_HUB_RETRY);
                }
            }
        }
        let retry = !move_settled || abort_unsettled;
        if stop_when_settled && !retry && retry_finalize.is_none() {
            return;
        }
        tokio::select! {
            () = shared.store.hub_move_wake.notified() => {}
            () = sessions.installed_pin.notified(), if move_settled => {}
            _ = hub_updates.changed(), if move_settled => {}
            // A new registration may have the required capability again.
            _ = registration.changed() => { attempted_account_move = None; }
            () = tokio::time::sleep(ACCOUNT_MOVE_RETRY), if attempted_account_move.is_some() => {
                attempted_account_move = None;
            }
            () = tokio::time::sleep_until(retry_restoration.unwrap_or_else(tokio::time::Instant::now)), if move_settled && retry_restoration.is_some() => {}
            _ = catalog.wait_for(|value| super::hub::ckbus_target_pin(value) != bus_registration) => {}
            () = tokio::time::sleep(RECOVERY_INTERVAL), if retry => {}
            () = tokio::time::sleep_until(retry_finalize.unwrap_or_else(tokio::time::Instant::now)), if retry_finalize.is_some() => {}
        }
    }
}

async fn recover_restored_hub(
    runtime: &Arc<RendezvousRuntime>,
    holds: &Arc<dyn MoveHolds>,
    activation: HubLeaveActivation,
) -> bool {
    if runtime.shared.store.kept_yeses.locked().await {
        return false;
    }
    let Some(wanted) = restored_hub(runtime, None, activation).await else {
        return false;
    };
    !matches!(
        admit_selection(
            Arc::clone(runtime),
            wanted,
            Selection::AfterPairing,
            Arc::clone(holds),
            false,
            activation.enabled(),
            |_| async { Err(OperatorConfirmError::OperationInvalid) },
        )
        .await,
        HandlerOutcome::Response(_)
    )
}

/// Try the saved account decision once per registration and then every ten minutes. The
/// ordinary move journal still owns the hold and the notification, including when a provider
/// disappears mid-move.
async fn recover_account_move(
    runtime: &Arc<RendezvousRuntime>,
    holds: &Arc<dyn MoveHolds>,
    attempted: &mut Option<String>,
    activation: HubLeaveActivation,
) {
    let store = &runtime.shared.store;
    let Some(Some(saved)) = on_store(store, FedStore::account_hub_move).await else {
        *attempted = None;
        return;
    };
    if attempted.as_ref() == Some(&saved.id) {
        return;
    }
    let role = match selection_role(runtime).await {
        Ok(role) => role,
        Err(_) => return,
    };
    *attempted = Some(saved.id.clone());
    let request = Request {
        shown_main: shown_main(&runtime.own_fingerprint(), &role),
        fingerprint: None,
        account_move: Some(saved.id.clone()),
    };
    let issue = match change(
        Arc::clone(runtime),
        request,
        Arc::clone(holds),
        false,
        activation,
        |_| async { Err(OperatorConfirmError::OperationInvalid) },
    )
    .await
    {
        HandlerOutcome::Response(_) => return,
        HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => {
            match code.as_str() {
                "agent_move_open" => AccountHubMoveIssue::AgentMoveOpen,
                "backfill_incomplete" => AccountHubMoveIssue::BackfillIncomplete,
                _ => AccountHubMoveIssue::Unavailable,
            }
        }
        _ => AccountHubMoveIssue::Unavailable,
    };
    on_store(store, move |store| {
        store.note_account_hub_move_issue(&saved.id, issue)
    })
    .await;
}

#[cfg(test)]
#[path = "hub_move_tests.rs"]
pub(super) mod tests;
