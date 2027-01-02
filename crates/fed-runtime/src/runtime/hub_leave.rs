//! Proof and confirmation for leaving an unfinished join, and recovery of the local switch.

#[path = "hub_leave_finalize.rs"]
mod finalize;
pub(super) use finalize::{recover_finalize, FinalizeRetries, Registrations};

use super::hub_move::{cancel_key, outside_account, settle_saved, MoveHolds, PinnedHolds};
use super::hub_provider::{
    AdmissionHold, HubReply, HubRequest, HubStatus, LeavePreview, OwnHub, ProviderError,
    ProviderRequirement,
};
use super::RendezvousRuntime;
use crate::hub::{self, HubLeaveActivation, HubQuestion};
pub(super) use crate::store::HubLeaveCommit as LeaveCommit;
use crate::store::{
    FedStore, HubLeaveBegin, HubLeaveIntent, HubLeaveStatus, HubLeaveTarget, HubLeaveTargetRead,
    HubMoveTurn, OwnListsLeavePlan, PendingHubLeave, PendingHubMove,
};
use crate::trust_confirmation::Question;
use cortexkit_store::StoreError;
use serde_json::Value;
use std::{future::Future, sync::Arc};
use subc_client_rs::{HandlerOutcome, ModuleHandle, OperatorConfirmError, RequestCtx};
use subc_protocol::Principal;

pub const LEAVE: &str = "callosum.hub_leave";
pub const CAPABILITY: &str = "hub-leave/v1";

pub(super) struct PreparedLeave {
    pub(super) intent: HubLeaveIntent,
    pub(super) reservation_id: String,
}

/// The commit must compare the exact intent and target in one immediate transaction,
/// then atomically replace the intent with the detachment and reservation. Return an
/// error only for a definite rollback, and `SaveUnknown` if COMMIT may have landed.
/// The caller still owns the hub-move turn and must not activate or finalize until
/// the detachment is known saved, including after an uncertain COMMIT.
pub(super) trait CommitLeave: Send + Sync {
    fn commit(
        &self,
        store: &FedStore,
        own_fingerprint: &str,
        prepared: &PreparedLeave,
        previous_generation: &str,
    ) -> Result<LeaveCommit, StoreError>;
}

pub(super) struct StoreCommit;

impl CommitLeave for StoreCommit {
    fn commit(
        &self,
        store: &FedStore,
        own_fingerprint: &str,
        prepared: &PreparedLeave,
        previous_generation: &str,
    ) -> Result<LeaveCommit, StoreError> {
        store.hub_leave_commit(
            own_fingerprint,
            &prepared.intent,
            &prepared.reservation_id,
            previous_generation,
        )
    }
}

/// Serve `callosum.hub_leave` for a direct caller.
pub async fn handle(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    handle: Option<&ModuleHandle>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let route = ctx.route_handle();
    direct(
        runtime,
        caller,
        value,
        hub::HUB_LEAVE_ACTIVATION,
        None,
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
        Some(Arc::new(StoreCommit)),
    )
    .await
}

pub(super) async fn direct<F, Fut>(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    activation: HubLeaveActivation,
    holds: Option<Arc<dyn MoveHolds>>,
    confirm: F,
    commit: Option<Arc<dyn CommitLeave>>,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    if let Err(refusal) = hub::authorize(caller, true).and_then(|()| hub::empty_params(value)) {
        return without_detail(refusal);
    }
    let Some(runtime) = runtime else {
        return error("fed_not_ready", "The main computer is not ready.");
    };
    let holds = holds.unwrap_or_else(|| super::hub_move::local_holds(&runtime));
    let proof = match before_question(&runtime, &holds, activation).await {
        Ok(BeforeQuestion::Ask(proof)) => *proof,
        Ok(BeforeQuestion::AskOwnLists(proof)) => {
            let question = HubQuestion::CancelJoinAndGoOnAlone {
                paired_name: proof.plan.target_name.as_deref(),
            };
            if let Err(refusal) = question.confirm(confirm, "Nothing has changed.").await {
                return without_detail(refusal);
            }
            return tokio::spawn(
                async move { leave_with_own_lists(&runtime, &holds, *proof).await },
            )
            .await
            .unwrap_or_else(|_| pending());
        }
        Ok(BeforeQuestion::Resume(resume)) => {
            return tokio::spawn(async move { resume.run(&runtime.shared, &holds).await })
                .await
                .unwrap_or_else(|_| pending());
        }
        Err(outcome) => return outcome,
    };
    if let Err(refusal) = (HubQuestion::Leave {
        paired_name: proof.target.target_name.as_deref(),
        name_withheld: false,
    })
    .confirm(confirm, "Nothing has changed.")
    .await
    {
        return without_detail(refusal);
    }
    // Nothing durable was written while the caller could still decline. From here
    // on, a disconnected caller must not interrupt the prepare or its cleanup.
    tokio::spawn(async move {
        let store = &runtime.shared.store;
        let mut turn = store.hub_move_turn.lock().await;
        let prepared = match prepare(&runtime, &holds, proof, &mut turn).await {
            Ok(prepared) => prepared,
            Err(outcome) => return outcome,
        };
        let saved = match commit_prepared(&runtime, &holds, prepared, commit, &mut turn).await {
            Ok((role_revision, leave)) => finalize::start(&runtime.shared, role_revision, leave),
            Err(outcome) => return outcome,
        };
        drop(turn);
        saved.run(&runtime.shared, &holds).await
    })
    .await
    .unwrap_or_else(|_| pending())
}

struct Proof {
    target: HubLeaveTarget,
    own: OwnHub,
    preview: LeavePreview,
    ento: Box<dyn PinnedHolds>,
}

struct OwnListsProof {
    plan: Arc<OwnListsLeavePlan>,
    join_id: String,
    admission: Box<dyn PinnedHolds>,
}

enum BeforeQuestion {
    Ask(Box<Proof>),
    AskOwnLists(Box<OwnListsProof>),
    Resume(finalize::Finalize),
}

async fn before_question(
    runtime: &RendezvousRuntime,
    holds: &Arc<dyn MoveHolds>,
    activation: HubLeaveActivation,
) -> Result<BeforeQuestion, HandlerOutcome> {
    let store = &runtime.shared.store;
    let target = {
        // A running move can change which computer the leave would cancel.
        // Wait for that move before reading the choice.
        let mut turn = store.hub_move_turn.lock().await;
        match read_status(store, &mut turn).await? {
            HubLeaveStatus::Pending {
                role_revision,
                leave,
            } => {
                return Ok(BeforeQuestion::Resume(finalize::start(
                    &runtime.shared,
                    role_revision,
                    leave,
                )));
            }
            state => check_outstanding(store, holds, state).await?,
        }
        if !activation.enabled() {
            return Err(error(
                "hub_leave_unavailable",
                "Update Connected Devices before cancelling this join.",
            ));
        }
        let own = runtime.own_fingerprint();
        let target = on_store(store, move |store| store.hub_leave_target(&own)).await?;
        if target == HubLeaveTargetRead::NoRemoteChoice {
            return Err(no_join());
        }
        settle_move(runtime, holds).await?;
        target
    };
    let bus = Arc::clone(holds)
        .connect(ProviderRequirement::OwnHubRead)
        .await
        .map_err(|why| before_intent(Program::Bus, why))?;
    let Some(own) = read_own_hub(&*bus).await? else {
        return before_own_lists_question(runtime, holds).await;
    };
    let status = read_bus_status(&*bus).await?;
    let ento = Arc::clone(holds)
        .connect(ProviderRequirement::Leave)
        .await
        .map_err(|why| before_intent(Program::Ento, why))?;
    let preview = match ento.call(HubRequest::LeavePreview).await {
        Ok(HubReply::LeavePreview(preview)) => preview,
        Ok(_) => return Err(unusable(Program::Ento)),
        Err(why) => return Err(before_intent(Program::Ento, why)),
    };
    let HubLeaveTargetRead::Remote(target) = target else {
        return Err(unproved_before_question("target_pin_unavailable"));
    };
    if !matches_upstream(&target, &status) {
        return Err(unproved_before_question("bus_hub_mismatch"));
    }
    if preview.hub_id != target.pin.spki_sha256 {
        return Err(unproved_before_question("preview_hub_mismatch"));
    }
    if preview.installed_hub_id != own.hub_id {
        return Err(unproved_before_question("preview_installed_hub_mismatch"));
    }
    Ok(BeforeQuestion::Ask(Box::new(Proof {
        target,
        own,
        preview,
        ento,
    })))
}

async fn before_own_lists_question(
    runtime: &RendezvousRuntime,
    holds: &Arc<dyn MoveHolds>,
) -> Result<BeforeQuestion, HandlerOutcome> {
    let admission = Arc::clone(holds)
        .connect(ProviderRequirement::TargetAdmission)
        .await
        .ok()
        .filter(|provider| provider.supports_own_lists())
        .ok_or_else(unreadable_hub)?;
    let preview = Arc::clone(holds)
        .connect(ProviderRequirement::Leave)
        .await
        .map_err(|why| before_intent(Program::Ento, why))?;
    if preview.pin() != admission.pin() {
        return Err(not_ready());
    }
    let key = runtime.shared.keypair.public();
    if runtime.router.transiently_tombstoned(key)
        || on_store(&runtime.shared.store, move |store| {
            store.rdv_is_tombstoned(key)
        })
        .await?
    {
        return Err(outside_account());
    }
    let own = runtime.own_fingerprint();
    let plan = on_store(&runtime.shared.store, move |store| {
        store.hub_own_lists_leave_plan(&own)
    })
    .await?
    .ok_or_else(no_join)?;
    if plan.machine_id.is_none() {
        return Err(not_ready());
    }
    let join_id = match preview.call(HubRequest::LeavePreviewForOwnLists).await {
        Ok(HubReply::JoinId(join_id)) => join_id,
        Ok(_) => return Err(unusable(Program::Ento)),
        Err(why) => return Err(before_own_lists_intent(why)),
    };
    Ok(BeforeQuestion::AskOwnLists(Box::new(OwnListsProof {
        plan: Arc::new(plan),
        join_id,
        admission,
    })))
}

fn matches_upstream(target: &HubLeaveTarget, status: &HubStatus) -> bool {
    status.hub_id.as_deref() == Some(&target.pin.spki_sha256)
        && status.generation.as_deref() == Some(&target.generation.to_string())
}

async fn read_bus(bus: &dyn PinnedHolds) -> Result<(OwnHub, HubStatus), HandlerOutcome> {
    let own = read_own_hub(bus).await?.ok_or_else(unreadable_hub)?;
    Ok((own, read_bus_status(bus).await?))
}

async fn read_own_hub(bus: &dyn PinnedHolds) -> Result<Option<OwnHub>, HandlerOutcome> {
    match bus.call(HubRequest::OwnHubRead).await {
        Ok(HubReply::OwnHub(own)) => Ok(own),
        Ok(_) => Err(unusable(Program::Bus)),
        Err(why) => Err(before_intent(Program::Bus, why)),
    }
}

async fn read_bus_status(bus: &dyn PinnedHolds) -> Result<HubStatus, HandlerOutcome> {
    match bus.call(HubRequest::HubStatus).await {
        Ok(HubReply::HubStatus(status)) => Ok(status),
        Ok(_) => Err(unusable(Program::Bus)),
        Err(why) => Err(before_intent(Program::Bus, why)),
    }
}

async fn leave_with_own_lists(
    runtime: &RendezvousRuntime,
    holds: &Arc<dyn MoveHolds>,
    proof: OwnListsProof,
) -> HandlerOutcome {
    let store = &runtime.shared.store;
    let mut turn = store.hub_move_turn.lock().await;
    match read_status(store, &mut turn).await {
        Ok(state) => {
            if let Err(outcome) = check_outstanding(store, holds, state).await {
                return outcome;
            }
        }
        Err(outcome) => return outcome,
    }
    if let Err(outcome) = settle_move(runtime, holds).await {
        return outcome;
    }
    let own = runtime.own_fingerprint();
    let key = format!("{:032x}", rand::random::<u128>());
    match on_store(store, {
        let (own, plan, key) = (own.clone(), Arc::clone(&proof.plan), key.clone());
        move |store| store.hub_own_lists_leave_begin(&own, &plan, &key)
    })
    .await
    {
        Ok(HubLeaveBegin::Saved) => {}
        Ok(HubLeaveBegin::Changed) => return report_changed(),
        Ok(HubLeaveBegin::MoveHeld) => return move_held(),
        Ok(HubLeaveBegin::Outstanding(state)) => {
            return check_outstanding(store, holds, state)
                .await
                .err()
                .unwrap_or_else(store_error);
        }
        Ok(HubLeaveBegin::SaveUnknown) | Err(_) => {
            store.hub_move_wake.notify_one();
            return pending();
        }
    }
    let pending_move = PendingHubMove {
        request_key: key.clone(),
        targeted: true,
        target_machine_id: proof.plan.machine_id.clone(),
        own_lists: true,
    };
    let admission = proof
        .admission
        .call(HubRequest::AdmitMove {
            request_key: &key,
            target_machine_id: pending_move.target_machine_id.as_deref(),
            target_must_be_member: false,
            own_lists: true,
            join_id: Some(&proof.join_id),
        })
        .await;
    match admission {
        Ok(HubReply::Admission(AdmissionHold::Persistent)) => {}
        Err(why @ (ProviderError::NotSent(_) | ProviderError::Refused { .. })) => {
            let refusal = before_own_lists_intent(why);
            if on_store(store, move |store| store.hub_move_forget(&key))
                .await
                .is_err()
            {
                store.hub_move_wake.notify_one();
            }
            return refusal;
        }
        _ => return cancel_own_lists(store, holds, pending_move, move_held()).await,
    }
    let own = runtime.shared.keypair.public();
    if runtime.router.transiently_tombstoned(own) {
        return cancel_own_lists(store, holds, pending_move, outside_account()).await;
    }
    let commit = on_store(store, {
        let key = key.clone();
        move |store| store.hub_own_lists_leave_commit(own, &proof.plan, &key)
    })
    .await;
    match commit {
        Ok(LeaveCommit::Saved) => {}
        Ok(LeaveCommit::Changed) => {
            return cancel_own_lists(store, holds, pending_move, report_changed()).await;
        }
        Ok(LeaveCommit::OutsideAccount) => {
            return cancel_own_lists(store, holds, pending_move, outside_account()).await;
        }
        Ok(LeaveCommit::SaveUnknown) | Err(_) => {
            // The move key is either still pending or was replaced by the notification.
            match on_store(store, FedStore::hub_move_recovery).await {
                Ok(saved)
                    if saved
                        .notification
                        .as_ref()
                        .is_some_and(|sent| sent.request_key == key) => {}
                Ok(saved) if saved.pending.as_ref() == Some(&pending_move) => {
                    return cancel_own_lists(store, holds, pending_move, store_error()).await;
                }
                _ => {
                    store.hub_move_wake.notify_one();
                    return pending();
                }
            }
        }
    }
    runtime.shared.health.own_record_sessions().record_changed();
    store.hub_move_wake.notify_one();
    success()
}

async fn cancel_own_lists(
    store: &Arc<FedStore>,
    holds: &Arc<dyn MoveHolds>,
    pending_move: PendingHubMove,
    refusal: HandlerOutcome,
) -> HandlerOutcome {
    if !cancel_key(store, holds, pending_move).await {
        store.hub_move_wake.notify_one();
    }
    refusal
}

async fn prepare(
    runtime: &RendezvousRuntime,
    holds: &Arc<dyn MoveHolds>,
    proof: Proof,
    turn: &mut HubMoveTurn,
) -> Result<PreparedLeave, HandlerOutcome> {
    let store = &runtime.shared.store;
    check_outstanding(store, holds, read_status(store, turn).await?).await?;
    settle_move(runtime, holds).await?;
    let intent = HubLeaveIntent {
        request_key: format!("{:032x}", rand::random::<u128>()),
        join_id: proof.preview.join_id.clone(),
        fleet_id: proof.preview.fleet_id.clone().unwrap_or_default(),
        own_hub_id: proof.own.hub_id,
        own_generation: proof.own.generation,
        target: proof.target,
    };
    let saved = intent.clone();
    let own = runtime.own_fingerprint();
    let write = crate::blocking::run_blocking("save main computer leave intent", {
        let store = Arc::clone(store);
        move || store.hub_leave_begin(&own, &saved)
    })
    .await;
    match write {
        Ok(Ok(HubLeaveBegin::Saved)) => {}
        Ok(Ok(HubLeaveBegin::Changed)) => return Err(report_changed()),
        Ok(Ok(HubLeaveBegin::MoveHeld)) => return Err(move_held()),
        Ok(Ok(HubLeaveBegin::Outstanding(state))) => {
            check_outstanding(store, holds, state).await?;
            return Err(store_error());
        }
        Ok(Err(why)) => {
            log_store_error(&why);
            return Err(store_error());
        }
        Ok(Ok(HubLeaveBegin::SaveUnknown)) | Err(_) => {
            reconcile_intent_save(store, holds, &intent.request_key).await;
            return Err(pending());
        }
    }
    let reply = proof
        .ento
        .call(HubRequest::LeavePrepare {
            request_key: &intent.request_key,
            preview: &proof.preview,
        })
        .await;
    let refusal = match reply {
        Ok(HubReply::LeavePrepared(prepared)) if prepared.installed_hub_id == intent.own_hub_id => {
            return Ok(PreparedLeave {
                intent,
                reservation_id: prepared.reservation_id,
            });
        }
        Err(ProviderError::Refused { code, .. }) => {
            leave_refusal(&code).unwrap_or_else(report_changed)
        }
        _ => report_changed(),
    };
    Err(abort_or_refuse(store, holds, &intent.request_key, refusal).await)
}

async fn commit_prepared(
    runtime: &RendezvousRuntime,
    holds: &Arc<dyn MoveHolds>,
    prepared: PreparedLeave,
    commit: Option<Arc<dyn CommitLeave>>,
    turn: &mut HubMoveTurn,
) -> Result<(u64, PendingHubLeave), HandlerOutcome> {
    let store = &runtime.shared.store;
    let key = prepared.intent.request_key.clone();
    let own = runtime.own_fingerprint();
    let Some((previous_generation, bus)) =
        prove_prepared(store, holds, &own, &prepared.intent).await
    else {
        return Err(abort_or_refuse(store, holds, &key, report_changed()).await);
    };
    let Some(commit) = commit else {
        return Err(abort_or_refuse(store, holds, &key, report_changed()).await);
    };
    let role_revision = prepared.intent.target.role_revision + 1;
    let expected = PendingHubLeave {
        request_key: key.clone(),
        reservation_id: prepared.reservation_id.clone(),
        own_hub_id: prepared.intent.own_hub_id.clone(),
    };
    // This proof can release a projection only once the store has the exact
    // detachment that this commit would save.
    super::hub::BusReadiness::record(
        &runtime.shared,
        bus.pin(),
        role_revision,
        &expected,
        Some(&expected.own_hub_id),
    );
    let store_for_commit = Arc::clone(store);
    match crate::blocking::run_blocking("commit main computer leave", move || {
        commit.commit(&store_for_commit, &own, &prepared, &previous_generation)
    })
    .await
    {
        Ok(Ok(LeaveCommit::Saved)) => Ok((role_revision, expected)),
        Ok(Ok(LeaveCommit::Changed)) => {
            Err(abort_or_refuse(store, holds, &key, report_changed()).await)
        }
        Ok(Ok(LeaveCommit::OutsideAccount)) => {
            Err(abort_or_refuse(store, holds, &key, outside_account()).await)
        }
        Ok(Err(why)) => {
            log_store_error(&why);
            Err(abort_or_refuse(store, holds, &key, store_error()).await)
        }
        Ok(Ok(LeaveCommit::SaveUnknown)) | Err(_) => {
            turn.leave_commit_unknown = true;
            match read_status(store, turn).await {
                Ok(HubLeaveStatus::Intent(saved)) if saved == key => {
                    // The exact intent survived. A committed detachment would have replaced it.
                    Err(abort_or_refuse(store, holds, &key, store_error()).await)
                }
                Ok(HubLeaveStatus::Pending {
                    role_revision: saved,
                    leave,
                }) if saved == role_revision && leave == expected => Ok((saved, leave)),
                _ => {
                    store.hub_move_wake.notify_one();
                    Err(pending())
                }
            }
        }
    }
}

async fn prove_prepared(
    store: &Arc<FedStore>,
    holds: &Arc<dyn MoveHolds>,
    own_fingerprint: &str,
    intent: &HubLeaveIntent,
) -> Option<(String, Box<dyn PinnedHolds>)> {
    let bus = Arc::clone(holds)
        .connect(ProviderRequirement::OwnHubRead)
        .await
        .ok()?;
    let (own, status) = read_bus(&*bus).await.ok()?;
    if own.hub_id != intent.own_hub_id || !matches_upstream(&intent.target, &status) {
        return None;
    }
    let own_fingerprint = own_fingerprint.to_owned();
    let target = on_store(store, move |store| store.hub_leave_target(&own_fingerprint))
        .await
        .ok()?;
    match target {
        HubLeaveTargetRead::Remote(current) if current == intent.target => Some((
            own.generation
                .unwrap_or_else(|| current.generation.to_string()),
            bus,
        )),
        _ => None,
    }
}

async fn read_status(
    store: &Arc<FedStore>,
    turn: &mut HubMoveTurn,
) -> Result<HubLeaveStatus, HandlerOutcome> {
    match on_store_named(
        store,
        "read main computer leave status",
        FedStore::hub_leave_status,
    )
    .await
    {
        Ok(status) => {
            turn.leave_commit_unknown = false;
            Ok(status)
        }
        Err(_) if turn.leave_commit_unknown => Err(pending()),
        Err(refusal) => Err(refusal),
    }
}

pub(super) async fn recover_leave_under_turn(
    store: &Arc<FedStore>,
    holds: &Arc<dyn MoveHolds>,
    turn: &mut HubMoveTurn,
) -> Result<Option<(u64, PendingHubLeave)>, ()> {
    match read_status(store, turn).await {
        Ok(HubLeaveStatus::Intent(key)) if abort_intent(store, holds, &key).await => Ok(None),
        Ok(HubLeaveStatus::Pending {
            role_revision,
            leave,
        }) => Ok(Some((role_revision, leave))),
        Ok(HubLeaveStatus::None | HubLeaveStatus::Finalized { .. }) => Ok(None),
        Ok(HubLeaveStatus::Intent(_)) | Err(_) => Err(()),
    }
}

async fn settle_move(
    runtime: &RendezvousRuntime,
    holds: &Arc<dyn MoveHolds>,
) -> Result<(), HandlerOutcome> {
    let store = &runtime.shared.store;
    let saved = on_store(store, FedStore::hub_move_recovery).await?;
    if settle_saved(store, holds, &runtime.shared.health, saved).await {
        Ok(())
    } else {
        Err(move_held())
    }
}

async fn check_outstanding(
    store: &Arc<FedStore>,
    holds: &Arc<dyn MoveHolds>,
    state: HubLeaveStatus,
) -> Result<(), HandlerOutcome> {
    match state {
        HubLeaveStatus::None => Ok(()),
        HubLeaveStatus::Intent(key) => {
            // This call found an earlier intent. Even a clean abort doesn't make
            // it a fresh request with permission to ask another question.
            abort_or_wake(store, holds, &key).await;
            Err(aborting())
        }
        HubLeaveStatus::Pending { .. } => Err(pending()),
        HubLeaveStatus::Finalized { .. } => Err(success()),
    }
}

pub(super) async fn reconcile_intent_save(
    store: &Arc<FedStore>,
    holds: &Arc<dyn MoveHolds>,
    key: &str,
) {
    // No prepare went out. If the save did land, settle that exact key rather
    // than treat the newly durable intent as permission to prepare.
    match on_store(store, FedStore::hub_leave_status).await {
        Ok(HubLeaveStatus::Intent(saved)) if saved == key => {
            abort_or_wake(store, holds, key).await;
        }
        Err(_) => store.hub_move_wake.notify_one(),
        _ => {}
    }
}

async fn abort_or_refuse(
    store: &Arc<FedStore>,
    holds: &Arc<dyn MoveHolds>,
    key: &str,
    refusal: HandlerOutcome,
) -> HandlerOutcome {
    if abort_or_wake(store, holds, key).await {
        refusal
    } else {
        aborting()
    }
}

async fn abort_or_wake(store: &Arc<FedStore>, holds: &Arc<dyn MoveHolds>, key: &str) -> bool {
    if abort_intent(store, holds, key).await {
        true
    } else {
        store.hub_move_wake.notify_one();
        false
    }
}

/// With the hub-move lock held, settle an intent known not to have committed.
async fn abort_intent(store: &Arc<FedStore>, holds: &Arc<dyn MoveHolds>, key: &str) -> bool {
    let Ok(ento) = Arc::clone(holds).connect(ProviderRequirement::Leave).await else {
        return false;
    };
    if !matches!(
        ento.call(HubRequest::LeaveAbort { request_key: key }).await,
        Ok(HubReply::Acknowledged)
    ) {
        return false;
    }
    let saved = key.to_owned();
    if matches!(
        on_store(store, move |store| {
            store.hub_leave_forget_intent(&saved)
        })
        .await,
        Ok(true)
    ) {
        return true;
    }
    match on_store(store, FedStore::hub_leave_status).await {
        Ok(HubLeaveStatus::Intent(saved)) => saved != key,
        Ok(_) => true,
        Err(_) => false,
    }
}

async fn on_store<T: Send + 'static>(
    store: &Arc<FedStore>,
    work: impl FnOnce(&FedStore) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, HandlerOutcome> {
    on_store_named(store, "main computer leave", work).await
}

async fn on_store_named<T: Send + 'static>(
    store: &Arc<FedStore>,
    label: &'static str,
    work: impl FnOnce(&FedStore) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, HandlerOutcome> {
    let store = Arc::clone(store);
    match crate::blocking::run_blocking(label, move || work(&store)).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(why)) => {
            log_store_error(&why);
            Err(store_error())
        }
        Err(_) => Err(store_error()),
    }
}

fn log_store_error(why: &StoreError) {
    tracing::warn!(target: "runtime", %why, "could not use the saved state of a main computer leave");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Program {
    Bus,
    Ento,
}

fn before_intent(program: Program, why: ProviderError) -> HandlerOutcome {
    // The answer to the person has no room for which part said what.
    let code = match &why {
        ProviderError::Unavailable => "unavailable",
        ProviderError::Unsupported => "unsupported",
        ProviderError::InvalidRequest => "invalid_request",
        ProviderError::MalformedReply => "malformed_reply",
        ProviderError::NotSent(code) => code.as_deref().unwrap_or("not_sent"),
        ProviderError::Unclear(code) => code.as_deref().unwrap_or("unclear"),
        ProviderError::Refused { code, .. } => code,
    };
    let module = match program {
        Program::Bus => "ckbus",
        Program::Ento => crate::fleet_carrier::ENTORHINAL_MODULE,
    };
    tracing::info!(target: "runtime", module_code = %module, code = %code,
        "an unfinished join isn't cancelled yet: another part gave no usable answer");
    match why {
        ProviderError::NotSent(Some(code)) | ProviderError::Unclear(Some(code))
            if code == "caller_forbidden" =>
        {
            unusable(program)
        }
        ProviderError::Unavailable | ProviderError::NotSent(_) | ProviderError::Unclear(_) => {
            not_ready()
        }
        ProviderError::Unsupported => error(
            "hub_leave_unavailable",
            match program {
                Program::Bus => "Update CortexKit before cancelling this join.",
                Program::Ento => "Update Fonsos and Projects before cancelling this join.",
            },
        ),
        ProviderError::Refused { code, .. } => match (program, code.as_str()) {
            (_, "not_ready" | "hub_not_ready") => not_ready(),
            (Program::Bus, "hub_record_unreadable") => unreadable_hub(),
            (Program::Ento, code) => leave_refusal(code).unwrap_or_else(|| unusable(program)),
            _ => unusable(program),
        },
        ProviderError::MalformedReply | ProviderError::InvalidRequest => unusable(program),
    }
}

fn before_own_lists_intent(why: ProviderError) -> HandlerOutcome {
    if let ProviderError::Refused { code, .. } = &why {
        if let Some(refusal) = own_lists_refusal(code) {
            return refusal;
        }
    }
    before_intent(Program::Ento, why)
}

pub(super) fn own_lists_refusal(code: &str) -> Option<HandlerOutcome> {
    match code {
        "computer_removed" => Some(error(
            "computer_removed",
            "This computer was removed from your account, so its Fonsos may work on another computer now. They rest here.",
        )),
        "join_report_changed" | "no_join_pending" | "join_not_cancellable" => leave_refusal(code),
        _ => None,
    }
}

fn leave_refusal(code: &str) -> Option<HandlerOutcome> {
    Some(match code {
        "no_join_pending" => no_join(),
        "join_not_cancellable" => error(
            "join_not_cancellable",
            "This join can no longer be cancelled.",
        ),
        "hub_has_other_members" => error(
            "hub_has_other_members",
            "Other computers still sync through this computer. To make it the main computer again, run ck hub move with this computer's name.",
        ),
        "join_report_changed" => report_changed(),
        "hub_move_held" => move_held(),
        "request_key_reused" => error(
            "request_key_reused",
            "Fonsos and Projects could not use this cancellation request. Try again.",
        ),
        "hub_not_ready" => not_ready(),
        _ => return None,
    })
}

fn error(code: &'static str, text: &'static str) -> HandlerOutcome {
    crate::sharing::error(code, text)
}

fn without_detail(refusal: HandlerOutcome) -> HandlerOutcome {
    match refusal {
        HandlerOutcome::ErrorWithDetail { code, message, .. } => {
            HandlerOutcome::Error { code, message }
        }
        refusal => refusal,
    }
}

fn unusable(program: Program) -> HandlerOutcome {
    error(
        "fed_target_unavailable",
        match program {
            Program::Bus => "CortexKit couldn't say whether this join can be cancelled. Try again.",
            Program::Ento => {
                "Fonsos and Projects could not report whether this join can be cancelled."
            }
        },
    )
}

fn no_join() -> HandlerOutcome {
    error("no_join_pending", "There is no unfinished join to cancel.")
}

fn unreadable_hub() -> HandlerOutcome {
    error(
        "hub_record_unreadable",
        "CortexKit couldn't read what this computer had before.",
    )
}

fn not_ready() -> HandlerOutcome {
    error(
        "hub_not_ready",
        "This computer isn't ready to cancel the join. Try again.",
    )
}

fn unproved_before_question(code: &'static str) -> HandlerOutcome {
    tracing::info!(target: "runtime", code = %code,
        "an unfinished join isn't cancelled yet: the hub proof did not match");
    not_ready()
}

fn report_changed() -> HandlerOutcome {
    error(
        "join_report_changed",
        "This computer couldn't confirm what would change if it stopped syncing. Try again.",
    )
}

fn store_error() -> HandlerOutcome {
    error(
        "fed_store_error",
        "Connected Devices could not read or save this cancellation.",
    )
}

fn move_held() -> HandlerOutcome {
    error(
        "hub_move_held",
        "A previous change of the main computer has not finished. Try again later.",
    )
}

fn aborting() -> HandlerOutcome {
    error(
        "hub_leave_aborting",
        "The previous cancellation is still being ended. Try again later.",
    )
}

fn success() -> HandlerOutcome {
    HandlerOutcome::Response(b"{}".to_vec())
}

fn pending() -> HandlerOutcome {
    pending_with_detail(None)
}

fn pending_with_detail(hub_setup_error: Option<String>) -> HandlerOutcome {
    const CODE: &str = "hub_leave_pending";
    const MESSAGE: &str = "The cancellation has not finished. Try again later.";
    match hub_setup_error {
        Some(text) => HandlerOutcome::ErrorWithDetail {
            code: CODE.into(),
            message: MESSAGE.into(),
            detail: serde_json::json!({"hub_setup_error": text}),
        },
        None => error(CODE, MESSAGE),
    }
}
