//! Module-owned start reservations and the handover to durable browser state.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::Duration,
};

use cortexkit_fed_client::approvals::removal_other::RemovalClient;
use fed_core::{
    identity::PublicKey,
    time::{now_ms, SleepClock},
};
use tokio::{net::TcpListener, sync::watch};

use crate::{
    blocking::run_blocking,
    rdv_renew::Renewal,
    runtime::Shared,
    secret_source::{
        vault::Vault, RemovalOtherCredentialError as CredentialError,
        RemovalOtherCredentialSnapshot, SecretSource,
    },
    store::removal_other::{
        RemovalOtherChange, RemovalOtherClaim, RemovalOtherKind, RemovalOtherOperation,
        RemovalOtherStep, RemovalOtherTime, RemovalOtherWrite, RemovalOtherWriteResult,
    },
};

mod items;
mod reply;
mod start;
mod time;

pub use reply::{StartError, StartReason, State, StateError, StateReply};
use start::StartItems;
use time::ServiceTime;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartInput {
    pub id: String,
    pub target_fingerprint: String,
    pub kind: RemovalOtherKind,
    pub method: String,
}

impl StartInput {
    fn matches(&self, app: &str, claim: &RemovalOtherClaim) -> bool {
        claim.app == app
            && claim.target.kind == self.kind
            && claim.method == self.method
            && fingerprint(&claim.target.keys.x25519_pubkey_hex).as_ref()
                == Some(&self.target_fingerprint)
    }
}

fn fingerprint(key: &str) -> Option<String> {
    PublicKey::from_hex(key).ok().map(|key| key.fingerprint())
}

/// Each route can be closed independently for the life of this coordinator.
#[derive(Clone, Copy)]
pub enum RemovalRoute {
    FeatureCheck,
    Start,
    CompletionChallenge,
    Complete,
    RemovalChallenge,
    FinalPost,
    TimeCheck,
}

impl RemovalRoute {
    fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

struct Ticket {
    input: StartInput,
    app: String,
    credential: RemovalOtherCredentialSnapshot,
}

struct Pending {
    ticket: Arc<Ticket>,
    // An id reservation alone is invisible to state and cancel.
    claim: Option<RemovalOtherClaim>,
    listener: Option<TcpListener>,
    time: Option<ServiceTime>,
    result: watch::Sender<Option<StartCompletion>>,
}

struct Accepted {
    attempt: String,
    listener: Option<TcpListener>,
    time: ServiceTime,
    items: StartItems,
}

#[derive(Default)]
struct Run {
    pending: HashMap<String, Pending>,
    accepted: HashMap<String, Accepted>,
}

#[derive(Clone)]
struct StartCompletion {
    result: Result<StateReply, StartError>,
    retry_until: Option<Duration>,
}

impl From<Result<StateReply, StartError>> for StartCompletion {
    fn from(result: Result<StateReply, StartError>) -> Self {
        Self {
            result,
            retry_until: None,
        }
    }
}

impl StartCompletion {
    fn at(self, tick: Duration) -> Result<StateReply, StartError> {
        self.result.map_err(|mut error| {
            error.retry_after_ms = self
                .retry_until
                .map(|until| time::milliseconds(until.saturating_sub(tick)));
            error
        })
    }
}

/// One coordinator per module run. The map lock orders ownership changes and
/// their short SQLite commits; it does not cover a list read, vault I/O, or HTTP.
pub struct RemovalOther {
    enabled: bool,
    shared: Arc<Shared>,
    secrets: Arc<SecretSource>,
    client: RemovalClient,
    renewal: Arc<Renewal>,
    vault: Arc<dyn Vault>,
    clock: Arc<dyn SleepClock>,
    closed_routes: AtomicU8,
    run: Mutex<Run>,
}

impl RemovalOther {
    pub fn new(
        enabled: bool,
        shared: Arc<Shared>,
        secrets: Arc<SecretSource>,
        client: RemovalClient,
        renewal: Arc<Renewal>,
        vault: Arc<dyn Vault>,
        clock: Arc<dyn SleepClock>,
    ) -> Arc<Self> {
        Arc::new(Self {
            enabled,
            shared,
            secrets,
            client,
            renewal,
            vault,
            clock,
            closed_routes: AtomicU8::new(0),
            run: Mutex::new(Run::default()),
        })
    }

    fn run(&self) -> Result<MutexGuard<'_, Run>, StateError> {
        self.run.lock().map_err(|_| StateError::Unavailable)
    }

    pub fn route_closed(&self, route: RemovalRoute) -> bool {
        self.closed_routes.load(Ordering::Acquire) & route.bit() != 0
    }

    pub fn observe_status(&self, route: RemovalRoute, status: Option<u16>) {
        if status == Some(426) {
            self.closed_routes.fetch_or(route.bit(), Ordering::AcqRel);
        }
    }

    fn start_blocked(&self) -> bool {
        self.closed_routes.load(Ordering::Acquire) & !RemovalRoute::TimeCheck.bit() != 0
    }

    /// The vault sweep reads these after listing the items and before reading
    /// SQLite, so it sees a pre-acceptance owner or its durable successor.
    pub fn live_claims(&self) -> Result<Vec<(String, String)>, StateError> {
        Ok(self
            .run()?
            .pending
            .values()
            .filter_map(|pending| {
                let claim = pending.claim.as_ref()?;
                Some((claim.id.clone(), claim.attempt_id.clone()))
            })
            .collect())
    }

    #[allow(
        dead_code,
        reason = "the browser task will take over the accepted socket"
    )]
    pub(crate) fn take_listener(&self, id: &str, attempt: &str) -> Option<TcpListener> {
        let mut run = self.run().ok()?;
        let accepted = run.accepted.get_mut(id)?;
        if accepted.attempt != attempt {
            return None;
        }
        let operation = self.shared.store.removal_other_get(id).ok()??;
        if operation.claim.attempt_id != attempt
            || !matches!(
                operation.step,
                RemovalOtherStep::Browser {
                    phase: crate::store::removal_other::RemovalOtherBrowser::Waiting { .. },
                    ..
                }
            )
        {
            accepted.listener = None;
            return None;
        }
        accepted.listener.take()
    }

    pub async fn state(self: &Arc<Self>, app: &str, id: &str) -> Result<StateReply, StateError> {
        self.read_or_cancel(app, id, false).await
    }

    pub async fn cancel(self: &Arc<Self>, app: &str, id: &str) -> Result<StateReply, StateError> {
        self.read_or_cancel(app, id, true).await
    }

    async fn read_or_cancel(
        self: &Arc<Self>,
        app: &str,
        id: &str,
        cancel: bool,
    ) -> Result<StateReply, StateError> {
        let (this, app, id) = (Arc::clone(self), app.to_owned(), id.to_owned());
        run_blocking("device removal status", move || {
            this.read_or_cancel_sync(&app, &id, cancel)
        })
        .await
        .map_err(|_| StateError::Unavailable)?
    }

    fn read_or_cancel_sync(
        &self,
        app: &str,
        id: &str,
        cancel: bool,
    ) -> Result<StateReply, StateError> {
        let mut run = self.run()?;
        let (reply, cleanup) = self
            .secrets
            .with_removal_other_credential(|credential| {
                let account = &credential.sign_in().account_id;
                if let Some(pending) = run.pending.get(id) {
                    let claim = pending
                        .claim
                        .as_ref()
                        .filter(|claim| {
                            claim.app == app
                                && pending.ticket.credential.sign_in().account_id == *account
                        })
                        .ok_or(StateError::NotFound)?;
                    if !cancel {
                        return Ok((StateReply::starting(claim), None));
                    }
                    let local = now_ms();
                    let tick = self.clock.now();
                    let time = pending
                        .time
                        .unwrap_or_else(|| ServiceTime::new(local, tick))
                        .sample(local, tick);
                    let result = self
                        .shared
                        .store
                        .removal_other_cancel_start(
                            claim.clone(),
                            pending.ticket.credential.sign_in().clone(),
                            time,
                            local,
                        )
                        .map_err(|_| StateError::Unavailable)?;
                    let RemovalOtherWriteResult::Applied(operation) = result else {
                        return Err(StateError::Unavailable);
                    };
                    let reply = StateReply::from_operation(&operation, time.service_time_ms);
                    if let Some(pending) = run.pending.remove(id) {
                        pending.result.send_replace(Some(Ok(reply.clone()).into()));
                    }
                    return Ok((reply, None));
                }
                let operation = self
                    .shared
                    .store
                    .removal_other_for_owner(id, account, app)
                    .map_err(|_| StateError::Unavailable)?
                    .ok_or(StateError::NotFound)?;
                let service_now = self.service_now(&run, &operation);
                let operation = if cancel
                    && matches!(
                        operation.step,
                        RemovalOtherStep::Browser { .. } | RemovalOtherStep::Review { .. }
                    ) {
                    let result = self
                        .shared
                        .store
                        .removal_other_write(&operation, now_ms(), |_| RemovalOtherWrite {
                            change: RemovalOtherChange::Cancel,
                            time: Some(
                                ServiceTime::new(service_now, self.clock.now())
                                    .sample(now_ms(), self.clock.now()),
                            ),
                            schedule: None,
                        })
                        .map_err(|_| StateError::Unavailable)?;
                    match result {
                        RemovalOtherWriteResult::Applied(operation) => *operation,
                        RemovalOtherWriteResult::Stale
                        | RemovalOtherWriteResult::InvalidTransition => self
                            .shared
                            .store
                            .removal_other_for_owner(id, account, app)
                            .map_err(|_| StateError::Unavailable)?
                            .ok_or(StateError::NotFound)?,
                        _ => return Err(StateError::Unavailable),
                    }
                } else {
                    operation
                };
                let cleanup = if matches!(operation.step, RemovalOtherStep::Finished(_)) {
                    run.accepted.remove(id).map(|accepted| accepted.items)
                } else {
                    None
                };
                Ok((StateReply::from_operation(&operation, service_now), cleanup))
            })
            .map_err(state_credential_error)??;
        drop(run);
        if let Some(items) = cleanup {
            // The state has committed. Vault availability cannot hold up the reply.
            let vault = Arc::clone(&self.vault);
            let _task =
                crate::blocking::start_blocking("device removal start cleanup", move || {
                    items.erase(vault.as_ref())
                });
        }
        Ok(reply)
    }

    fn service_now(&self, run: &Run, operation: &RemovalOtherOperation) -> u64 {
        let tick = self.clock.now();
        run.accepted
            .get(&operation.claim.id)
            .filter(|entry| entry.attempt == operation.claim.attempt_id)
            .map_or_else(
                || ServiceTime::from_stored(operation.time, now_ms(), tick).now(tick),
                |entry| entry.time.now(tick),
            )
    }
}

fn state_credential_error(error: CredentialError) -> StateError {
    match error {
        CredentialError::SignedOut => StateError::NotFound,
        _ => StateError::Unavailable,
    }
}

fn start_credential_error(error: CredentialError) -> StartError {
    match error {
        CredentialError::SignedOut => StartReason::NotEnrolled,
        _ => StartReason::Unavailable,
    }
    .into()
}
