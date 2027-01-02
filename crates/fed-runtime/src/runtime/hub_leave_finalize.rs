use super::{on_store_named, pending, pending_with_detail, success, HubReply, HubRequest, Program};
use super::{HubLeaveStatus, MoveHolds, PendingHubLeave, ProviderError, ProviderRequirement};
use crate::runtime::hub::{ckbus_target_pin, BusReadiness, HUB_PIN_FAST_RETRIES};
use crate::runtime::hub_move::RECOVERY_INTERVAL;
use crate::runtime::Shared;
use crate::store::FedStore;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use subc_client_rs::HandlerOutcome;
use subc_control::RouteTargetPin;
use tokio::time::Instant;

#[derive(Clone, PartialEq, Eq)]
pub(in crate::runtime) struct Registrations {
    pub(in crate::runtime) bus: Option<RouteTargetPin>,
    ento: Option<fed_core::catalog::JsonDocument>,
}

impl Registrations {
    pub(in crate::runtime) fn read(
        shared: &Shared,
        ento: Option<fed_core::catalog::JsonDocument>,
    ) -> Self {
        Self {
            bus: ckbus_target_pin(&shared.catalog_tx.borrow()),
            ento,
        }
    }

    fn current(shared: &Shared) -> Self {
        Self::read(
            shared,
            shared.catalog.entorhinal_registration().borrow().clone(),
        )
    }

    fn replaced(&self, before: &Self, program: Option<Program>) -> bool {
        (program != Some(Program::Ento) && self.bus.is_some() && self.bus != before.bus)
            || (program != Some(Program::Bus) && self.ento.is_some() && self.ento != before.ento)
    }
}

#[derive(Default)]
pub(in crate::runtime) struct FinalizeRetries(Mutex<RetryState>);

#[derive(Default)]
struct RetryState {
    role_revision: Option<u64>,
    logged: BTreeSet<(&'static str, String)>,
    schedule: Option<Schedule>,
}

enum Schedule {
    Running(Arc<()>),
    Wait {
        registrations: Registrations,
        retry_at: Option<Instant>,
        permanent: Option<Program>,
    },
}

enum Reason {
    Provider(ProviderError),
    OwnHubMissing,
    OwnHubChanged,
    OwnHubNotLinked,
    SaveUnconfirmed,
    ReadUnavailable,
}

struct Failure {
    reason: Reason,
    program: Option<Program>,
    permanent: bool,
    setup_error: Option<String>,
}

impl Failure {
    fn provider(program: Program, reason: ProviderError) -> Self {
        let permanent = match &reason {
            ProviderError::Unsupported | ProviderError::InvalidRequest => true,
            ProviderError::Refused { code, .. } => !matches!(
                code.as_str(),
                "not_ready" | "hub_not_ready" | "hub_move_held"
            ),
            ProviderError::NotSent(code) | ProviderError::Unclear(code) => {
                code.as_deref() == Some("caller_forbidden")
            }
            ProviderError::Unavailable | ProviderError::MalformedReply => false,
        };
        Self {
            reason: Reason::Provider(reason),
            program: Some(program),
            permanent,
            setup_error: None,
        }
    }

    fn local(reason: Reason) -> Self {
        Self {
            reason,
            program: None,
            permanent: false,
            setup_error: None,
        }
    }

    fn missing_own(reason: Reason) -> Self {
        Self {
            reason,
            program: Some(Program::Bus),
            permanent: true,
            setup_error: None,
        }
    }

    /// One lowercase word, as a log line may carry it in public. Details such as
    /// a new hold deadline are left out: they are no new reason to warn.
    fn reason_word(&self) -> &str {
        match &self.reason {
            Reason::Provider(
                ProviderError::Refused { code, .. }
                | ProviderError::NotSent(Some(code))
                | ProviderError::Unclear(Some(code)),
            ) => code,
            Reason::Provider(ProviderError::Unavailable) => "unavailable",
            Reason::Provider(ProviderError::Unsupported) => "unsupported",
            Reason::Provider(ProviderError::InvalidRequest) => "invalid_request",
            Reason::Provider(ProviderError::MalformedReply) => "malformed_reply",
            Reason::Provider(ProviderError::NotSent(None)) => "not_sent",
            Reason::Provider(ProviderError::Unclear(None)) => "unclear",
            Reason::OwnHubMissing => "own_hub_missing",
            Reason::OwnHubChanged => "own_hub_changed",
            Reason::OwnHubNotLinked => "own_hub_not_linked",
            Reason::SaveUnconfirmed => "save_unconfirmed",
            Reason::ReadUnavailable => "read_unavailable",
        }
    }

    fn module_name(&self) -> &'static str {
        match self.program {
            Some(Program::Bus) => "ckbus",
            Some(Program::Ento) => "entorhinal",
            None => "callosum",
        }
    }
}

enum Attempt {
    Saved,
    Replaced,
    Pending(Failure),
}

pub(super) struct Finalize {
    role_revision: u64,
    leave: PendingHubLeave,
    ticket: Arc<()>,
}

fn retries(shared: &Shared) -> std::sync::MutexGuard<'_, RetryState> {
    shared
        .health
        .hub_leave_retries
        .0
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn record_role(shared: &Shared, state: &mut RetryState, role_revision: u64) {
    if state.role_revision.is_none_or(|seen| seen < role_revision) {
        *state = RetryState {
            role_revision: Some(role_revision),
            ..RetryState::default()
        };
        // A commit can first be proved by recovery after an uncertain store read.
        shared.health.own_record_sessions().record_changed();
    }
}

pub(super) fn start(shared: &Shared, role_revision: u64, leave: PendingHubLeave) -> Finalize {
    let mut state = retries(shared);
    record_role(shared, &mut state, role_revision);
    Finalize::claim(&mut state, role_revision, leave)
}

pub(in crate::runtime) async fn recover_finalize(
    shared: &Shared,
    holds: &Arc<dyn MoveHolds>,
    role_revision: u64,
    leave: PendingHubLeave,
    registrations: Registrations,
) -> Option<Instant> {
    let finalize = {
        let mut state = retries(shared);
        record_role(shared, &mut state, role_revision);
        if state.role_revision != Some(role_revision) {
            return None;
        }
        match &state.schedule {
            Some(Schedule::Running(_)) => return None,
            Some(Schedule::Wait {
                registrations: before,
                retry_at,
                permanent,
            }) if !registrations.replaced(before, *permanent)
                && retry_at.is_none_or(|at| Instant::now() < at) =>
            {
                return *retry_at
            }
            _ => {}
        }
        Finalize::claim(&mut state, role_revision, leave)
    };
    let answer = finalize.attempt(shared, holds).await;
    finalize.complete(shared, registrations, &answer)
}

impl Finalize {
    fn claim(state: &mut RetryState, role_revision: u64, leave: PendingHubLeave) -> Self {
        let ticket = Arc::new(());
        state.schedule = Some(Schedule::Running(Arc::clone(&ticket)));
        Self {
            role_revision,
            leave,
            ticket,
        }
    }

    /// Direct callers get the fast schedule. Recovery uses the slower interval
    /// after that and does not send anything on a timer for permanent failures.
    pub(super) async fn run(self, shared: &Shared, holds: &Arc<dyn MoveHolds>) -> HandlerOutcome {
        let mut delays = HUB_PIN_FAST_RETRIES.into_iter();
        loop {
            let registrations = Registrations::current(shared);
            let answer = self.attempt(shared, holds).await;
            let retry = matches!(
                &answer,
                Attempt::Pending(Failure {
                    permanent: false,
                    ..
                })
            );
            if retry && self.is_latest(&retries(shared)) {
                if let Some(delay) = delays.next() {
                    tokio::time::sleep(delay).await;
                    if !self.is_latest(&retries(shared)) {
                        return match self.still_pending(shared).await {
                            Err(Attempt::Saved) => success(),
                            _ => pending(),
                        };
                    }
                    continue;
                }
            }
            self.complete(shared, registrations, &answer);
            shared.store.hub_move_wake.notify_one();
            return match answer {
                Attempt::Saved => success(),
                Attempt::Pending(failure) => pending_with_detail(failure.setup_error),
                Attempt::Replaced => pending(),
            };
        }
    }

    fn complete(
        &self,
        shared: &Shared,
        registrations: Registrations,
        answer: &Attempt,
    ) -> Option<Instant> {
        let mut state = retries(shared);
        if state.role_revision != Some(self.role_revision) {
            return None;
        }
        if let Attempt::Pending(failure) = answer {
            let (module_name, reason) = (failure.module_name(), failure.reason_word());
            if failure.permanent && state.logged.insert((module_name, reason.to_owned())) {
                tracing::warn!(target: "runtime", module_name, reason,
                    "leaving the unfinished join with a main computer can't be completed yet");
            }
        }
        if !self.is_latest(&state) {
            return None;
        }
        let Attempt::Pending(failure) = answer else {
            state.schedule = None;
            return None;
        };
        let retry_at = (!failure.permanent).then(|| Instant::now() + RECOVERY_INTERVAL);
        state.schedule = Some(Schedule::Wait {
            registrations,
            retry_at,
            permanent: if failure.permanent {
                failure.program
            } else {
                None
            },
        });
        retry_at
    }

    fn is_latest(&self, state: &RetryState) -> bool {
        matches!(&state.schedule, Some(Schedule::Running(ticket)) if Arc::ptr_eq(ticket, &self.ticket))
    }

    async fn attempt(&self, shared: &Shared, holds: &Arc<dyn MoveHolds>) -> Attempt {
        if let Err(state) = self.still_pending(shared).await {
            return state;
        }
        let status = match self.prove_local_hub(shared, holds).await {
            Ok(status) => status,
            Err(failure) => return Attempt::Pending(failure),
        };
        let setup_error = status.hub_setup_error;
        if !status.linked || status.hub_id.as_deref() != Some(&self.leave.own_hub_id) {
            return Attempt::Pending(Failure {
                setup_error,
                ..Failure::local(Reason::OwnHubNotLinked)
            });
        }
        let acknowledgment = async {
            let ento = Arc::clone(holds)
                .connect(ProviderRequirement::Leave)
                .await?;
            match ento
                .call(HubRequest::LeaveFinalize {
                    request_key: &self.leave.request_key,
                    reservation_id: &self.leave.reservation_id,
                })
                .await?
            {
                HubReply::Acknowledged => Ok(()),
                _ => Err(ProviderError::MalformedReply),
            }
        }
        .await;
        if let Err(why) = acknowledgment {
            return Attempt::Pending(Failure {
                setup_error,
                ..Failure::provider(Program::Ento, why)
            });
        }
        let leave = self.leave.clone();
        let role_revision = self.role_revision;
        let write = on_store_named(
            &shared.store,
            "save main computer leave finalization",
            move |store| store.hub_leave_finish(role_revision, &leave),
        )
        .await;
        if matches!(write, Ok(true)) {
            return Attempt::Saved;
        }
        // A missing update can be a late acknowledgment. A failed write can
        // also have landed; only the durable state can prove completion.
        match self.still_pending(shared).await {
            Err(Attempt::Pending(_)) | Ok(()) => Attempt::Pending(Failure {
                setup_error,
                ..Failure::local(Reason::SaveUnconfirmed)
            }),
            Err(state) => state,
        }
    }

    async fn still_pending(&self, shared: &Shared) -> Result<(), Attempt> {
        let state = on_store_named(
            &shared.store,
            "read committed main computer leave",
            FedStore::hub_leave_status,
        )
        .await;
        match state {
            Ok(HubLeaveStatus::Pending {
                role_revision,
                leave,
            }) if role_revision == self.role_revision && leave == self.leave => Ok(()),
            Ok(HubLeaveStatus::Finalized { role_revision })
                if role_revision == self.role_revision =>
            {
                Err(Attempt::Saved)
            }
            Ok(_) => Err(Attempt::Replaced),
            Err(_) => Err(Attempt::Pending(Failure::local(Reason::ReadUnavailable))),
        }
    }

    async fn prove_local_hub(
        &self,
        shared: &Shared,
        holds: &Arc<dyn MoveHolds>,
    ) -> Result<super::HubStatus, Failure> {
        let bus_failure = |why| Failure::provider(Program::Bus, why);
        let bus = Arc::clone(holds)
            .connect(ProviderRequirement::OwnHubRead)
            .await
            .map_err(bus_failure)?;
        let own = match bus
            .call(HubRequest::OwnHubRead)
            .await
            .map_err(bus_failure)?
        {
            HubReply::OwnHub(own) => own,
            _ => return Err(bus_failure(ProviderError::MalformedReply)),
        };
        // The bus may need the projection before it can report a link. Wake
        // the watch after the own-record read, not after the link or the
        // finalization acknowledgment from Agents and Projects.
        BusReadiness::record(
            shared,
            bus.pin(),
            self.role_revision,
            &self.leave,
            own.as_ref().map(|own| own.hub_id.as_str()),
        );
        match own {
            Some(own) if own.hub_id == self.leave.own_hub_id => {}
            Some(_) => return Err(Failure::missing_own(Reason::OwnHubChanged)),
            None => return Err(Failure::missing_own(Reason::OwnHubMissing)),
        }
        let HubReply::HubStatus(status) =
            bus.call(HubRequest::HubStatus).await.map_err(bus_failure)?
        else {
            return Err(bus_failure(ProviderError::MalformedReply));
        };
        // A reply already in flight can outlast the bus that proved the link.
        // A replacement must prove its own link before we notify Agents and Projects.
        if ckbus_target_pin(&shared.catalog_tx.borrow()).as_ref() != bus.pin() {
            return Err(bus_failure(ProviderError::Unavailable));
        }
        Ok(status)
    }
}
