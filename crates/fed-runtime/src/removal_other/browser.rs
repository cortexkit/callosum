use std::io;

use tokio::{
    task::JoinSet,
    time::{sleep, timeout},
};

use super::{
    items::{CodeItem, HandItem, ItemKind, ProofItem, UrlItem},
    loopback, *,
};
use crate::store::removal_other::{
    RemovalOtherBrowser as Phase, RemovalOtherRefusal as Refusal, RemovalOtherRequest as Request,
    RemovalOtherSchedule as Schedule, FINISHED_RETENTION_MS,
};

mod completion;
mod confirm;
mod review;
mod send;

pub use confirm::ConfirmationStop;
pub(super) use send::SendRun;

const CHECK_INTERVAL: Duration = Duration::from_secs(1);
const INITIAL_WAIT: Duration = Duration::from_secs(5);
const MAX_WAIT: Duration = Duration::from_secs(900);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BrowserError {
    Store,
    Vault,
    Credential,
    Registry,
    Worker,
}

impl BrowserError {
    fn code(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Vault => "vault",
            Self::Credential => "credential",
            Self::Registry => "registry",
            Self::Worker => "worker",
        }
    }
}

type BrowserResult<T> = Result<T, BrowserError>;

pub(super) struct WaitingMaterial {
    hand: HandItem,
    pub(super) url: UrlItem,
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct MaintenanceCounts {
    pub(super) reconciles: std::sync::atomic::AtomicUsize,
    pub(super) scans: std::sync::atomic::AtomicUsize,
    pub(super) sweeps_completed: std::sync::atomic::AtomicUsize,
}

struct BrowserGuard {
    removal: Arc<RemovalOther>,
    id: String,
    attempt: String,
    completed: bool,
}

impl Drop for BrowserGuard {
    fn drop(&mut self) {
        if let Ok(mut run) = self.removal.run() {
            if let Some(slot) = run
                .accepted
                .get_mut(&self.id)
                .filter(|slot| slot.attempt == self.attempt)
            {
                slot.running = false;
                slot.listener_bound = false;
                slot.listener = None;
                slot.waiting = None;
                if !self.completed {
                    slot.retry_tick = self.removal.clock.now().saturating_add(INITIAL_WAIT);
                    slot.recovered = false;
                }
            }
        }
        self.removal.maintenance_wake.notify_one();
        self.removal.sweep_wake.notify_one();
    }
}

struct MaintenanceGuard<'a>(&'a AtomicBool);

impl Drop for MaintenanceGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl RemovalOther {
    #[cfg(test)]
    pub(super) fn spawn_browser_for_test(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
    ) -> tokio::task::JoinHandle<()> {
        let (guard, listener) = self.browser_slot(op).unwrap().unwrap();
        let this = Arc::clone(self);
        tokio::spawn(async move { this.drive_browser(guard, listener).await.unwrap() })
    }

    /// Run one maintenance supervisor for this module. Dropping it stops its
    /// browser workers; a subsequent supervisor recovers only durable steps.
    pub async fn run_browser_maintenance(self: &Arc<Self>) {
        if self.maintenance_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let _running = MaintenanceGuard(&self.maintenance_running);
        let mut tasks = JoinSet::new();
        let mut sweep_started = false;
        let mut reconcile_at = Duration::ZERO;
        let mut reconcile_delay = INITIAL_WAIT;
        loop {
            if !self.startup_reconciled.load(Ordering::Acquire) && self.clock.now() >= reconcile_at
            {
                let this = Arc::clone(self);
                let before = self.clock.now();
                // A failed credential read does not stop deadline checks or make
                // unfinished material eligible for sweeping.
                match blocking("device removal startup reconciliation", move || {
                    this.browser_reconcile_startup()
                })
                .await
                {
                    Ok(()) => {
                        if sweep_started {
                            self.sweep_wake.notify_one();
                        }
                    }
                    Err(reason) => {
                        self.log_browser_error(reason);
                        reconcile_at = before.saturating_add(reconcile_delay);
                        reconcile_delay = reconcile_delay.saturating_mul(2).min(MAX_WAIT);
                    }
                }
            }
            let this = Arc::clone(self);
            let scan = blocking("device removal browser recovery", move || {
                this.browser_scan()
            })
            .await;
            let scan_delay = match scan {
                Ok((operations, purge_wait)) => {
                    let delay = (!operations.is_empty())
                        .then_some(INITIAL_WAIT)
                        .into_iter()
                        .chain(purge_wait)
                        .min();
                    for op in operations {
                        if let Ok(Some((guard, listener))) = self.browser_slot(&op) {
                            let removal = Arc::clone(self);
                            tasks
                                .spawn(async move { removal.drive_browser(guard, listener).await });
                        }
                    }
                    delay
                }
                Err(reason) => {
                    self.log_browser_error(reason);
                    Some(INITIAL_WAIT)
                }
            };
            if !sweep_started {
                let removal = Arc::clone(self);
                tasks.spawn(async move { removal.run_vault_sweep().await });
                sweep_started = true;
            }
            let reconcile_wait = (!self.startup_reconciled.load(Ordering::Acquire))
                .then(|| reconcile_at.saturating_sub(self.clock.now()));
            let delay = scan_delay.into_iter().chain(reconcile_wait).min();
            let timer = sleep(delay.unwrap_or_default());
            tokio::pin!(timer);
            loop {
                tokio::select! {
                    _ = &mut timer, if delay.is_some() => break,
                    _ = self.maintenance_wake.notified() => break,
                    _ = self.reconcile_wake.notified(), if reconcile_wait.is_some() => {
                        reconcile_at = Duration::ZERO;
                        break;
                    }
                    // The worker's guard already wakes the scan on exit.
                    result = tasks.join_next(), if !tasks.is_empty() => {
                        match result {
                            Some(Ok(Err(reason))) => self.log_browser_error(reason),
                            Some(Err(_)) => self.log_browser_error(BrowserError::Worker),
                            _ => {},
                        }
                    }
                }
            }
        }
    }

    async fn run_vault_sweep(self: Arc<Self>) -> BrowserResult<()> {
        let mut delay = INITIAL_WAIT;
        loop {
            let this = Arc::clone(&self);
            let before = self.clock.now();
            match blocking("device removal vault sweep", move || {
                this.sweep_browser_vault()
            })
            .await
            {
                Ok(()) => {
                    #[cfg(test)]
                    self.maintenance_counts
                        .sweeps_completed
                        .fetch_add(1, Ordering::Relaxed);
                    delay = INITIAL_WAIT;
                    self.sweep_wake.notified().await;
                }
                Err(reason) => {
                    self.log_browser_error(reason);
                    let retry_at = before.saturating_add(delay);
                    while self.clock.now() < retry_at {
                        sleep(
                            retry_at
                                .saturating_sub(self.clock.now())
                                .min(CHECK_INTERVAL),
                        )
                        .await;
                    }
                    delay = delay.saturating_mul(2).min(MAX_WAIT);
                }
            }
        }
    }

    pub(super) fn browser_reconcile_startup(&self) -> BrowserResult<()> {
        #[cfg(test)]
        self.maintenance_counts
            .reconciles
            .fetch_add(1, Ordering::Relaxed);
        self.secrets
            .removal_other_reconcile_startup(now_ms())
            .map_err(|error| match error {
                CredentialError::Store(_) => BrowserError::Store,
                _ => BrowserError::Credential,
            })?;
        self.startup_reconciled.store(true, Ordering::Release);
        Ok(())
    }

    fn browser_scan(&self) -> BrowserResult<(Vec<RemovalOtherOperation>, Option<Duration>)> {
        #[cfg(test)]
        self.maintenance_counts
            .scans
            .fetch_add(1, Ordering::Relaxed);
        let mut ops = self
            .shared
            .store
            .removal_other_operations()
            .map_err(|_| BrowserError::Store)?;
        let local = now_ms();
        let purge_at = ops
            .iter()
            .filter_map(|op| op.finished_at_ms)
            .map(|finished| finished.saturating_add(FINISHED_RETENTION_MS));
        let mut wait = None;
        let mut purge = false;
        for at in purge_at {
            if at <= local {
                purge = true;
            } else {
                let until = Duration::from_millis(at - local);
                wait = Some(wait.map_or(until, |prior: Duration| prior.min(until)));
            }
        }
        if purge {
            self.shared
                .store
                .removal_other_purge(local)
                .map_err(|_| BrowserError::Store)?;
            ops.retain(|op| {
                op.finished_at_ms
                    .is_none_or(|at| at.saturating_add(FINISHED_RETENTION_MS) > local)
            });
            self.sweep_wake.notify_one();
        }
        let by_id: HashMap<_, _> = ops.iter().map(|op| (&op.claim.id, op)).collect();
        let mut run = self.run().map_err(|_| BrowserError::Registry)?;
        run.accepted.retain(|id, slot| {
            if slot.running {
                return true;
            }
            let Some(op) = by_id
                .get(id)
                .filter(|op| op.claim.attempt_id == slot.attempt)
            else {
                // Acceptance may have handed over this listener after the store scan.
                if slot.listener.is_none() && slot.browser_unfinished {
                    self.sweep_wake.notify_one();
                }
                return slot.listener.is_some();
            };
            let browser_unfinished = !matches!(op.step, RemovalOtherStep::Finished(_));
            if slot.browser_unfinished && !browser_unfinished {
                // A sign-in transaction can finish a row with no worker to wake the sweep.
                self.sweep_wake.notify_one();
            }
            slot.browser_unfinished = browser_unfinished;
            if matches!(op.step, RemovalOtherStep::Finished(_)) {
                slot.listener = None;
                slot.listener_bound = false;
                slot.waiting = None;
            }
            true
        });
        // Even a terminal reply can have a service wait still counting down.
        // Re-anchor retained rows once per run instead of rereading the wall clock.
        let (local, tick) = (now_ms(), self.clock.now());
        for op in &ops {
            run.accepted
                .entry(op.claim.id.clone())
                .or_insert_with(|| Accepted::from_stored(op, local, tick));
        }
        Ok((
            ops.into_iter()
                .filter(|op| !matches!(op.step, RemovalOtherStep::Finished(_)))
                .collect(),
            wait,
        ))
    }

    fn browser_slot(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
    ) -> BrowserResult<Option<(BrowserGuard, Option<TcpListener>)>> {
        let id = &op.claim.id;
        let mut run = self.run().map_err(|_| BrowserError::Registry)?;
        let slot = run
            .accepted
            .entry(id.clone())
            .or_insert_with(|| Accepted::from_stored(op, now_ms(), self.clock.now()));
        if slot.running || slot.attempt != op.claim.attempt_id || self.clock.now() < slot.retry_tick
        {
            return Ok(None);
        }
        if browser_deadline(op).is_some()
            && slot.listener.is_none()
            && !self.browser_deadline_at(op, slot.time.now(self.clock.now()))
            && !due(
                op,
                Request::BrowserRecovery,
                slot.time.now(self.clock.now()),
            )
        {
            return Ok(None);
        }
        slot.running = true;
        Ok(Some((
            BrowserGuard {
                removal: Arc::clone(self),
                id: id.clone(),
                attempt: slot.attempt.clone(),
                completed: false,
            },
            slot.listener.take(),
        )))
    }

    async fn drive_browser(
        self: Arc<Self>,
        mut guard: BrowserGuard,
        listener: Option<TcpListener>,
    ) -> BrowserResult<()> {
        let result = self.browser_steps(&guard, listener).await;
        guard.completed = result.is_ok();
        result
    }

    async fn browser_steps(
        self: Arc<Self>,
        guard: &BrowserGuard,
        mut listener: Option<TcpListener>,
    ) -> BrowserResult<()> {
        let mut recovering = true;
        loop {
            let (this, id) = (Arc::clone(&self), guard.id.clone());
            let Some(mut op) = blocking("device removal browser step", move || {
                this.browser_read(&id)
            })
            .await?
            else {
                return Ok(());
            };
            if op.claim.attempt_id != guard.attempt
                || matches!(op.step, RemovalOtherStep::Finished(_))
            {
                return Ok(());
            }
            match op.step {
                RemovalOtherStep::Confirming { .. } => {
                    self.recover_confirmation(op).await?;
                    continue;
                }
                RemovalOtherStep::Removing { .. } => {
                    self.drive_send(op).await?;
                    continue;
                }
                _ => {}
            }
            if !self.enabled && matches!(op.step, RemovalOtherStep::Browser { .. }) {
                self.finish_browser(op, refuse(Refusal::RestartRequired))
                    .await?;
                return Ok(());
            }
            if self.browser_expired(&op) {
                self.finish_browser(op, RemovalOtherChange::Expire).await?;
                return Ok(());
            }
            if recovering {
                let at = self.browser_time(&op).now(self.clock.now());
                let schedule = next_schedule(&op, Request::BrowserRecovery, at, None);
                let this = Arc::clone(&self);
                let Some(updated) = blocking("device removal recovery wait", move || {
                    this.browser_write(
                        &op,
                        RemovalOtherChange::Record,
                        Some((Request::BrowserRecovery, schedule)),
                    )
                })
                .await?
                else {
                    return Ok(());
                };
                op = updated;
                recovering = false;
            }
            let this = Arc::clone(&self);
            let observed = op.clone();
            match blocking("device removal browser identity", move || {
                this.browser_identity(&observed)
            })
            .await
            {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(BrowserError::Credential) => {
                    self.browser_pause(&op).await;
                    continue;
                }
                Err(error) => return Err(error),
            }
            match op.step {
                RemovalOtherStep::Browser {
                    phase: Phase::Waiting { .. },
                    ..
                } => self.wait_callback(&op, &mut listener).await?,
                RemovalOtherStep::Browser {
                    phase: Phase::CodeSaved,
                    ..
                } => self.complete_browser(&op).await?,
                RemovalOtherStep::Browser {
                    phase: Phase::CompletionMayHaveBeenSent,
                    ..
                } => self.recover_proof(&op).await?,
                RemovalOtherStep::Browser {
                    phase: Phase::ProofSaved,
                    ..
                }
                | RemovalOtherStep::Review { current: None, .. }
                    if self.enabled =>
                {
                    self.request_review(&op).await?
                }
                RemovalOtherStep::Review {
                    current: Some(_), ..
                } if self.enabled => self.check_review_proof(&op).await?,
                RemovalOtherStep::Review { .. } => self.browser_pause(&op).await,
                _ => return Ok(()),
            }
        }
    }

    async fn wait_callback(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
        listener: &mut Option<TcpListener>,
    ) -> BrowserResult<()> {
        let material = match self.waiting_material(op).await {
            Ok(Some(material)) => material,
            Ok(None) => {
                self.finish_browser(op.clone(), refuse(Refusal::RestartRequired))
                    .await?;
                return Ok(());
            }
            Err(BrowserError::Vault) => {
                self.browser_pause(op).await;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let port = material.hand.port;
        if listener.is_none() {
            *listener = match loopback::bind_listener(port) {
                Ok(socket) => Some(socket),
                Err(_) => {
                    self.finish_browser(op.clone(), refuse(Refusal::RestartRequired))
                        .await?;
                    return Ok(());
                }
            };
            self.note_listener(op, true)?;
        }
        let socket = listener.as_ref().expect("listener was just bound");
        if socket.local_addr().map(|addr| addr.port()).ok() != Some(port) {
            self.finish_browser(op.clone(), refuse(Refusal::RestartRequired))
                .await?;
            return Ok(());
        }
        self.note_browser_recovered(op);
        let accept = timeout(self.browser_pause_for(op), socket.accept()).await;
        let mut stream = match accept {
            Ok(Ok((stream, _))) => stream,
            Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => return Ok(()),
            Ok(Err(_)) => return Err(BrowserError::Worker),
            Err(_) => return Ok(()),
        };
        let callback = loopback::read_callback(
            &mut stream,
            port,
            &material.url.flow_id,
            &material.hand.handoff_secret,
        )
        .await;
        let accepted = if let Some(callback) = callback {
            let (this, observed) = (Arc::clone(self), op.clone());
            let flow_id = material.url.flow_id.clone();
            blocking("device removal callback storage", move || match callback {
                loopback::Callback::Declined => this
                    .browser_commit(&observed, RemovalOtherChange::Cancel, None)
                    .map(|op| {
                        matches!(
                            op.map(|op| op.step),
                            Some(RemovalOtherStep::Finished(
                                crate::store::removal_other::RemovalOtherFinished::Cancelled
                            ))
                        )
                    }),
                loopback::Callback::Code(code) => this.put_browser_item(
                    &observed,
                    ItemKind::Code,
                    &CodeItem {
                        v: 1,
                        flow_id,
                        code,
                    },
                    RemovalOtherChange::SaveCallback {
                        expires_at_ms: browser_deadline(&observed).unwrap_or(0),
                    },
                ),
            })
            .await
            .unwrap_or(false)
        } else {
            false
        };
        if accepted {
            self.note_listener(op, false)?;
            drop(material);
            self.maintenance_wake.notify_one();
            loopback::accepted(
                stream,
                listener.take().expect("callback had a listener"),
                port,
            )
            .await;
        } else {
            loopback::refused(&mut stream).await;
        }
        Ok(())
    }

    pub(super) fn cached_waiting(&self, id: &str, attempt: &str) -> Option<Arc<WaitingMaterial>> {
        self.run()
            .ok()?
            .accepted
            .get(id)
            .filter(|slot| slot.attempt == attempt)?
            .waiting
            .clone()
    }

    async fn waiting_material(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
    ) -> BrowserResult<Option<Arc<WaitingMaterial>>> {
        if let Some(material) = self.cached_waiting(&op.claim.id, &op.claim.attempt_id) {
            return Ok(Some(material));
        }
        let (this, observed) = (Arc::clone(self), op.clone());
        blocking("device removal callback material", move || {
            let lock = this.item_lock(&observed.claim.id);
            let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            let hand: Option<HandItem> = this.get_item(&observed, ItemKind::Hand)?;
            let url: Option<UrlItem> = this.get_item(&observed, ItemKind::Url)?;
            let Some((hand, url)) = hand.zip(url).filter(|(hand, url)| {
                hand.port != 0
                    && loopback::valid_token(&hand.handoff_secret)
                    && this
                        .client
                        .valid_approval_url(&url.approval_url, &url.flow_id)
            }) else {
                return Ok(None);
            };
            let mut run = this.run().map_err(|_| BrowserError::Registry)?;
            if !this.browser_current(&observed)? {
                return Ok(None);
            }
            let Some(slot) = run
                .accepted
                .get_mut(&observed.claim.id)
                .filter(|slot| slot.attempt == observed.claim.attempt_id && slot.running)
            else {
                return Ok(None);
            };
            let material = Arc::new(WaitingMaterial { hand, url });
            slot.waiting = Some(Arc::clone(&material));
            Ok(Some(material))
        })
        .await
    }

    fn note_listener(&self, op: &RemovalOtherOperation, bound: bool) -> BrowserResult<()> {
        if let Some(slot) = self
            .run()
            .map_err(|_| BrowserError::Registry)?
            .accepted
            .get_mut(&op.claim.id)
        {
            if slot.attempt == op.claim.attempt_id {
                slot.listener_bound = bound;
                if !bound {
                    slot.waiting = None;
                }
            }
        }
        Ok(())
    }

    fn note_browser_recovered(&self, op: &RemovalOtherOperation) {
        if let Ok(mut run) = self.run() {
            if let Some(slot) = run
                .accepted
                .get_mut(&op.claim.id)
                .filter(|slot| slot.attempt == op.claim.attempt_id && !slot.recovered)
            {
                slot.recovered = true;
                self.sweep_wake.notify_one();
            }
        }
    }

    pub(super) fn browser_recovered(&self, op: &RemovalOtherOperation) -> BrowserResult<bool> {
        let run = self.run().map_err(|_| BrowserError::Registry)?;
        Ok(run
            .accepted
            .get(&op.claim.id)
            .is_some_and(|slot| slot.attempt == op.claim.attempt_id && slot.recovered))
    }

    pub(super) fn browser_current(&self, op: &RemovalOtherOperation) -> BrowserResult<bool> {
        Ok(self.browser_read(&op.claim.id)?.is_some_and(|current| {
            current.revision == op.revision && current.claim.attempt_id == op.claim.attempt_id
        }))
    }

    fn browser_read(&self, id: &str) -> BrowserResult<Option<RemovalOtherOperation>> {
        self.shared
            .store
            .removal_other_get(id)
            .map_err(|_| BrowserError::Store)
    }

    pub(super) fn browser_identity(&self, op: &RemovalOtherOperation) -> BrowserResult<bool> {
        let current = self
            .secrets
            .removal_other_credential_snapshot()
            .map_err(|_| BrowserError::Credential)?;
        let actor = self
            .secrets
            .removal_other_actor()
            .map_err(|_| BrowserError::Credential)?;
        Ok(current.sign_in() == &op.sign_in && actor == op.claim.actor)
    }

    fn browser_time(&self, op: &RemovalOtherOperation) -> ServiceTime {
        self.run()
            .ok()
            .and_then(|run| {
                run.accepted
                    .get(&op.claim.id)
                    .filter(|slot| slot.attempt == op.claim.attempt_id)
                    .map(|slot| slot.time)
            })
            .unwrap_or_else(|| ServiceTime::from_stored(op.time, now_ms(), self.clock.now()))
    }

    fn note_browser_date(
        &self,
        op: &RemovalOtherOperation,
        route: RemovalRoute,
        reply: &cortexkit_fed_client::approvals::removal_other::Reply<impl Sized>,
        sent: Duration,
        received: Duration,
    ) {
        self.observe_status(route, reply.status);
        if let Ok(mut run) = self.run() {
            if let Some(slot) = run
                .accepted
                .get_mut(&op.claim.id)
                .filter(|slot| slot.attempt == op.claim.attempt_id)
            {
                slot.time.observe_date(reply.date_ms(), sent, received);
            }
        }
    }

    pub(super) fn browser_expired(&self, op: &RemovalOtherOperation) -> bool {
        self.browser_deadline_at(
            op,
            self.browser_time(op)
                .now(self.clock.now())
                .max(op.time.service_time_ms),
        )
    }

    fn browser_deadline_at(&self, op: &RemovalOtherOperation, at: u64) -> bool {
        browser_deadline(op).is_some_and(|deadline| at >= deadline)
    }

    fn browser_pause_for(&self, op: &RemovalOtherOperation) -> Duration {
        let now = self.browser_time(op).now(self.clock.now());
        let remaining = browser_deadline(op).map_or(CHECK_INTERVAL, |deadline| {
            Duration::from_millis(deadline.saturating_sub(now))
        });
        remaining.min(CHECK_INTERVAL)
    }

    async fn browser_pause(&self, op: &RemovalOtherOperation) {
        sleep(self.browser_pause_for(op)).await;
    }

    pub(super) fn browser_commit(
        &self,
        op: &RemovalOtherOperation,
        change: RemovalOtherChange,
        schedule: Option<(Request, Schedule)>,
    ) -> BrowserResult<Option<RemovalOtherOperation>> {
        let time = self.browser_time(op);
        self.secrets
            .with_removal_other_credential(|credential| {
                if credential.sign_in() != &op.sign_in
                    || self
                        .secrets
                        .removal_other_actor()
                        .map_err(|_| BrowserError::Credential)?
                        != op.claim.actor
                {
                    return Ok(None);
                }
                self.browser_write_at(op, change, schedule, time)
            })
            .map_err(|_| BrowserError::Credential)?
    }

    fn browser_write(
        &self,
        op: &RemovalOtherOperation,
        change: RemovalOtherChange,
        schedule: Option<(Request, Schedule)>,
    ) -> BrowserResult<Option<RemovalOtherOperation>> {
        self.browser_write_at(op, change, schedule, self.browser_time(op))
    }

    fn browser_write_at(
        &self,
        op: &RemovalOtherOperation,
        change: RemovalOtherChange,
        schedule: Option<(Request, Schedule)>,
        time: ServiceTime,
    ) -> BrowserResult<Option<RemovalOtherOperation>> {
        let changes_vault_ownership = matches!(
            change,
            RemovalOtherChange::SaveCallback { .. }
                | RemovalOtherChange::SaveProof { .. }
                | RemovalOtherChange::CompletionNotSent
                | RemovalOtherChange::Cancel
                | RemovalOtherChange::Expire
                | RemovalOtherChange::Refuse { .. }
        );
        let result = self
            .shared
            .store
            .removal_other_write(op, now_ms(), |_| {
                let sampled = time.sample(now_ms(), self.clock.now());
                let change = match change {
                    RemovalOtherChange::SaveCallback { expires_at_ms } => {
                        RemovalOtherChange::SaveCallback {
                            expires_at_ms: expires_at_ms
                                .min(sampled.service_time_ms.saturating_add(300_000)),
                        }
                    }
                    RemovalOtherChange::Cancel
                        if self.browser_deadline_at(op, sampled.service_time_ms) =>
                    {
                        RemovalOtherChange::Expire
                    }
                    RemovalOtherChange::MarkCompletion
                        if self.route_closed(RemovalRoute::Complete) =>
                    {
                        RemovalOtherChange::Record
                    }
                    change => change,
                };
                RemovalOtherWrite {
                    change,
                    time: Some(sampled),
                    schedule,
                }
            })
            .map_err(|_| BrowserError::Store)?;
        match result {
            RemovalOtherWriteResult::Applied(operation) => {
                if changes_vault_ownership {
                    // The blocking write can commit after its waiting task is gone.
                    self.sweep_wake.notify_one();
                }
                Ok(Some(*operation))
            }
            RemovalOtherWriteResult::Stale | RemovalOtherWriteResult::InvalidTransition => Ok(None),
            _ => Err(BrowserError::Store),
        }
    }

    async fn finish_browser(
        self: &Arc<Self>,
        op: RemovalOtherOperation,
        change: RemovalOtherChange,
    ) -> BrowserResult<()> {
        let refusal = match change {
            RemovalOtherChange::Expire => None,
            RemovalOtherChange::Refuse {
                reason,
                retry_at_ms,
            } => Some((reason, retry_at_ms)),
            _ => return Err(BrowserError::Store),
        };
        let this = Arc::clone(self);
        let finished = retry_store("device removal browser outcome", move || {
            let change = refusal.map_or(RemovalOtherChange::Expire, |(reason, retry_at_ms)| {
                RemovalOtherChange::Refuse {
                    reason,
                    retry_at_ms,
                }
            });
            this.browser_write(&op, change, None)
        })
        .await;
        if finished.is_some() {
            self.maintenance_wake.notify_one();
        }
        Ok(())
    }
}

impl RemovalOther {
    pub(super) fn log_removal_view_error(&self) {
        self.log_browser_error(BrowserError::Store);
    }

    fn log_browser_error(&self, reason: BrowserError) {
        let bit = 1 << (reason as u8);
        if self.maintenance_errors.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
            tracing::warn!(target: "device-removal", reason = reason.code(), "device removal browser maintenance will retry");
        }
    }
}

fn browser_deadline(op: &RemovalOtherOperation) -> Option<u64> {
    match &op.step {
        RemovalOtherStep::Browser { expires_at_ms, .. } => Some(*expires_at_ms),
        RemovalOtherStep::Review {
            proof_expires_at_ms,
            current,
        } => Some(
            current
                .as_ref()
                .map_or(*proof_expires_at_ms, |review| review.expires_at_ms),
        ),
        _ => None,
    }
}

fn due(op: &RemovalOtherOperation, request: Request, at: u64) -> bool {
    op.schedules
        .get(&request)
        .is_none_or(|schedule| at >= schedule.next_at_ms)
}

fn next_schedule(
    op: &RemovalOtherOperation,
    request: Request,
    now: u64,
    retry_at_ms: Option<u64>,
) -> Schedule {
    let step = op
        .schedules
        .get(&request)
        .map_or(0, |previous| previous.step);
    let delay = retry_delay(step);
    Schedule {
        step: step.saturating_add(1),
        next_at_ms: now
            .saturating_add(time::milliseconds(delay))
            .max(retry_at_ms.unwrap_or(0)),
    }
}

fn retry_delay(step: u32) -> Duration {
    INITIAL_WAIT.saturating_mul(1 << step.min(8)).min(MAX_WAIT)
}

fn refuse(reason: Refusal) -> RemovalOtherChange {
    RemovalOtherChange::Refuse {
        reason,
        retry_at_ms: None,
    }
}

async fn blocking<T: Send + 'static>(
    name: &'static str,
    action: impl FnOnce() -> BrowserResult<T> + Send + 'static,
) -> BrowserResult<T> {
    run_blocking(name, action)
        .await
        .map_err(|_| BrowserError::Worker)?
}

/// A lost local write must not permit another request or discard the answer
/// to one that was already sent. A successful stale check also ends the retry.
async fn retry_store<T: Send + 'static>(
    label: &'static str,
    action: impl Fn() -> BrowserResult<T> + Send + Sync + 'static,
) -> T {
    let action = Arc::new(action);
    let mut delay = INITIAL_WAIT;
    loop {
        let action = Arc::clone(&action);
        if let Ok(result) = blocking(label, move || action()).await {
            return result;
        }
        sleep(delay).await;
        delay = delay.saturating_mul(2).min(MAX_WAIT);
    }
}
