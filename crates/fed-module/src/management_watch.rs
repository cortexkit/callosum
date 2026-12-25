//! Event-driven local snapshots for pairing candidates and pending approvals.

use crate::{
    computer_pairing,
    device_approvals::{self, ApprovalSnapshot},
    runtime::RendezvousRuntime,
};
use serde_json::{json, Value};
use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};
use subc_client_rs::{HandlerOutcome, RequestCtx};
use subc_protocol::Principal;
use tokio::sync::{watch, Notify};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const BACKSTOP: Duration = Duration::from_secs(300);
const BLANK_RETRY_INITIAL: Duration = Duration::from_secs(5);
const BLANK_RETRY_CAP: Duration = Duration::from_secs(60);
const CACHE_GRACE: Duration = Duration::from_secs(30);
pub(crate) const LOCAL_BACKSTOP: Duration = Duration::from_secs(10);

/// Revisions carry no account data. They only wake readers after a commit.
#[derive(Default)]
pub struct Signals {
    candidates: watch::Sender<u64>,
    pub(crate) account_online: crate::account_online::AccountOnline,
    automatic_shares: watch::Sender<Vec<crate::sharing::AutomaticShareDisplay>>,
    approvals: watch::Sender<u64>,
    join_ack_outbox: watch::Sender<u64>,
    hub: watch::Sender<u64>,
    /// This computer began or stopped standing outside the shared permissions.
    shared_permissions: watch::Sender<u64>,
    device_removed: watch::Sender<u64>,
    remote_pairing: watch::Sender<u64>,
    /// An introduction between two computers changed in this process.
    introductions: watch::Sender<u64>,
    exposure_recovery: tokio::sync::Notify,
    assertion_grace: tokio::sync::Notify,
    durable_roster: watch::Sender<u64>,
    external_revision: Mutex<std::sync::Weak<ExternalRevision>>,
    diagnostics_maintenance: tokio::sync::Notify,
    device_configuration: watch::Sender<u64>,
    /// A QR pairing window changed in this process. Writes from another
    /// process send nothing, so readers keep a slow backstop.
    qr: watch::Sender<u64>,
    qr_proof_checks: crate::qr_pairing::ProofChecks,
    android_proofs: crate::android_proof::AndroidProofs,
}

/// A single, connection-relative SQLite version for all local watch feeds.
pub(crate) struct ExternalRevision {
    changed: watch::Receiver<u64>,
    stop: tokio_util::sync::CancellationToken,
    /// The probe's read-only connection to the store file. Dropping the last
    /// owner closes it at once, not when the probe task next wakes, so the
    /// file isn't held open after the store itself has closed (Windows
    /// refuses to delete or replace a file another handle still has open).
    connection: Arc<Mutex<Option<rusqlite::Connection>>>,
}

impl ExternalRevision {
    pub(crate) fn changes(&self) -> watch::Receiver<u64> {
        self.changed.clone()
    }
}

impl Drop for ExternalRevision {
    fn drop(&mut self) {
        // Cancel before taking the connection: a probe that takes the lock
        // afterwards sees the cancellation and doesn't reopen it.
        self.stop.cancel();
        crate::lock_poison::lock(&self.connection).take();
    }
}

impl Signals {
    pub(crate) fn external_revision(
        &self,
        path: std::path::PathBuf,
        cadence: Duration,
    ) -> Arc<ExternalRevision> {
        let mut current = crate::lock_poison::lock(&self.external_revision);
        if let Some(probe) = current.upgrade() {
            return probe;
        }
        let (notify, changed) = watch::channel(0u64);
        let stop = tokio_util::sync::CancellationToken::new();
        let connection = Arc::new(Mutex::new(None));
        let keep = Arc::new(ExternalRevision {
            changed,
            stop: stop.clone(),
            connection: Arc::clone(&connection),
        });
        *current = Arc::downgrade(&keep);
        tokio::spawn(async move {
            let mut last = None;
            loop {
                let path = path.clone();
                let connection = Arc::clone(&connection);
                let closed = stop.clone();
                let sample = crate::blocking::run_blocking("external store revision", move || {
                    let mut connection = crate::lock_poison::lock(&connection);
                    if closed.is_cancelled() {
                        return Err(rusqlite::Error::InvalidQuery);
                    }
                    if connection.is_none() {
                        *connection = Some(rusqlite::Connection::open_with_flags(
                            path,
                            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                        )?);
                    }
                    connection
                        .as_ref()
                        .expect("revision connection opened")
                        .query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
                })
                .await
                .ok()
                .and_then(Result::ok);
                // A failed observation is not evidence that the store stayed unchanged.
                if sample.is_none() || sample != last {
                    notify.send_modify(|rev| *rev = rev.wrapping_add(1));
                }
                last = sample;
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(cadence) => {},
                }
            }
        });
        keep
    }
}
/// Run one local management read on the blocking pool. These reads hold no
/// state worth keeping across a failure, so a panicked or cancelled lookup
/// answers `fed_internal` (already logged by `run_blocking`) instead of
/// taking the management handler down with it.
pub async fn blocking_management_read(
    label: &'static str,
    read: impl FnOnce() -> HandlerOutcome + Send + 'static,
) -> HandlerOutcome {
    crate::blocking::run_blocking(label, read)
        .await
        .unwrap_or_else(|_| HandlerOutcome::Error {
            code: "fed_internal".to_string(),
            message: format!("{label} failed"),
        })
}

impl Signals {
    pub(crate) fn hub_changed(&self) {
        self.hub
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn subscribe_hub(&self) -> watch::Receiver<u64> {
        self.hub.subscribe()
    }

    pub(crate) fn shared_permissions_changed(&self) {
        self.shared_permissions
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn subscribe_shared_permissions(&self) -> watch::Receiver<u64> {
        self.shared_permissions.subscribe()
    }

    pub fn pairing_changed(&self) {
        self.candidates
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn set_automatic_shares(&self, shares: Vec<crate::sharing::AutomaticShareDisplay>) {
        if self.automatic_shares.send_if_modified(|current| {
            if *current == shares {
                return false;
            }
            *current = shares;
            true
        }) {
            self.pairing_changed();
        }
    }

    pub(crate) fn automatic_shares(&self) -> Vec<crate::sharing::AutomaticShareDisplay> {
        self.automatic_shares.borrow().clone()
    }

    pub(crate) fn subscribe_pairing(&self) -> watch::Receiver<u64> {
        self.candidates.subscribe()
    }
    pub(crate) fn remote_pairing_changed(&self) {
        self.pairing_changed();
        self.diagnostics_changed();
        self.remote_pairing
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn subscribe_remote_pairing(&self) -> watch::Receiver<u64> {
        self.remote_pairing.subscribe()
    }

    pub(crate) fn introductions_changed(&self) {
        self.diagnostics_changed();
        self.introductions
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn subscribe_introductions(&self) -> watch::Receiver<u64> {
        self.introductions.subscribe()
    }

    pub(crate) fn request_exposure_recovery(&self) {
        self.exposure_recovery.notify_one();
    }

    pub(crate) async fn exposure_recovery_requested(&self) {
        self.exposure_recovery.notified().await;
    }

    pub(crate) fn reschedule_assertion_grace(&self) {
        self.assertion_grace.notify_one();
    }

    pub(crate) async fn assertion_grace_changed(&self) {
        self.assertion_grace.notified().await;
    }

    pub(crate) fn durable_roster_changed(&self) {
        self.durable_roster
            .send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    pub(crate) fn subscribe_durable_roster(&self) -> watch::Receiver<u64> {
        self.durable_roster.subscribe()
    }

    pub(crate) fn vault_hold_revision(&self) -> (u64, u64) {
        (*self.remote_pairing.borrow(), *self.durable_roster.borrow())
    }
    /// A registry write committed. `pairing_changed` is false when it changed
    /// only timestamps or addresses, which no watch shows.
    pub(crate) fn registry_changed(&self, cards_changed: bool, pairing_changed: bool) {
        if pairing_changed {
            self.pairing_changed();
        }
        if cards_changed {
            self.approvals_changed();
        }
    }
    pub(crate) fn has_pairing_listener(&self) -> bool {
        self.candidates.receiver_count() != 0
    }
    pub(crate) fn approvals_changed(&self) {
        self.approvals
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }
    pub(crate) fn has_approvals_listener(&self) -> bool {
        self.approvals.receiver_count() != 0
    }
    pub(crate) fn join_ack_outbox_changed(&self) {
        self.join_ack_outbox
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }
    pub(crate) fn join_ack_outbox_changes(&self) -> watch::Receiver<u64> {
        self.join_ack_outbox.subscribe()
    }
    pub(crate) fn device_removed_changed(&self) {
        self.device_removed
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }
    pub(crate) fn device_removed_changes(&self) -> watch::Receiver<u64> {
        self.device_removed.subscribe()
    }

    pub(crate) fn notify_device_configuration(&self) {
        self.device_configuration
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub fn device_configuration_changes(&self) -> watch::Receiver<u64> {
        self.device_configuration.subscribe()
    }

    pub(crate) fn qr_proof_checks(&self) -> &crate::qr_pairing::ProofChecks {
        &self.qr_proof_checks
    }

    pub(crate) fn android_proofs(&self) -> &crate::android_proof::AndroidProofs {
        &self.android_proofs
    }

    pub(crate) fn qr_changed(&self) {
        self.diagnostics_changed();
        self.qr
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn diagnostics_changed(&self) {
        self.diagnostics_maintenance.notify_one();
    }

    pub(crate) async fn diagnostics_maintenance_requested(&self) {
        self.diagnostics_maintenance.notified().await;
    }

    pub(crate) fn subscribe_qr(&self) -> watch::Receiver<u64> {
        self.qr.subscribe()
    }
}

pub async fn handle_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    pairing: Option<&Arc<computer_pairing::LocalPairing>>,
    cloud: Option<&device_approvals::Cloud>,
    caller: Option<&Principal>,
    value: &Value,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    serve(
        runtime,
        pairing,
        cloud,
        caller,
        value,
        |body| async move { ctx.emit(body).await.is_ok() },
        crate::devices_watch::until_ended(runtime, ctx),
    )
    .await
}

pub(crate) async fn serve<E, EF>(
    runtime: Option<&Arc<RendezvousRuntime>>,
    pairing: Option<&Arc<computer_pairing::LocalPairing>>,
    cloud: Option<&device_approvals::Cloud>,
    caller: Option<&Principal>,
    value: &Value,
    emit: E,
    ended: impl Future<Output = ()>,
) -> HandlerOutcome
where
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    if let Err(refusal) = device_approvals::authorize(caller) {
        return refusal;
    }
    if !value["params"]
        .as_object()
        .is_some_and(|params| params.is_empty())
    {
        return error("fed_bad_request", "watch requires empty object params");
    }
    let Some(runtime) = runtime else {
        return error("fed_not_ready", "local management watch is not ready");
    };
    match value["method"].as_str() {
        Some(crate::PAIRING_CANDIDATES_WATCH_OPERATION) => {
            let Some(pairing) = pairing else {
                return error("fed_not_ready", "computer pairing is not ready yet");
            };
            candidates(
                pairing,
                runtime.management_signals().subscribe_pairing(),
                runtime.management_signals().account_online.subscribe(),
                runtime.external_store_revision(LOCAL_BACKSTOP),
                emit,
                ended,
            )
            .await
        }
        Some(device_approvals::WATCH) => {
            let Some(cloud) = cloud else {
                return error(
                    "fed_not_ready",
                    "device approval credential is not configured",
                );
            };
            let reader = cloud.clone();
            let subscription = cloud.watch.subscribe(
                move || {
                    let reader = reader.clone();
                    async move { device_approvals::tagged_snapshot(&reader).await }
                },
                runtime.management_signals().approvals.subscribe(),
                cloud.accounts.clone(),
                runtime.shutdown_signal(),
            );
            snapshots(
                subscription.snapshots.clone(),
                |snapshot| subscription.visible(snapshot),
                PartialEq::ne,
                emit,
                ended,
            )
            .await
        }
        _ => error("fed_bad_request", "unknown local management watch"),
    }
}

fn error(code: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

/// Whether two candidate lists differ in more than when a device was last
/// seen. That time moves on by itself and is worth no notice of its own; the
/// next notice carries the new one.
fn candidates_differ(a: &Value, b: &Value) -> bool {
    let without_last_seen = |list: &Value| {
        let mut list = list.clone();
        for device in list["devices"].as_array_mut().into_iter().flatten() {
            if let Some(device) = device.as_object_mut() {
                device.remove("last_seen_ms");
            }
        }
        list
    };
    without_last_seen(a) != without_last_seen(b)
}

/// Send only changed full snapshots, folding updates inside the notice
/// interval. `differ` says whether a snapshot is a change from the last one
/// sent.
async fn snapshots<T, E, EF>(
    mut updates: watch::Receiver<Option<T>>,
    visible: impl Fn(Option<T>) -> Option<Value>,
    differ: impl Fn(&Value, &Value) -> bool,
    mut emit: E,
    ended: impl Future<Output = ()>,
) -> HandlerOutcome
where
    T: Clone,
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    tokio::pin!(ended);
    let changed = |current: &Option<Value>, last: &Option<Value>| match (current, last) {
        (Some(current), Some(last)) => differ(current, last),
        (current, last) => current.is_some() != last.is_some(),
    };
    let mut last = None;
    let mut next = Instant::now();
    loop {
        let snapshot = updates.borrow_and_update().clone();
        let snapshot = visible(snapshot);
        if snapshot.is_some() && changed(&snapshot, &last) {
            tokio::select! { biased; () = &mut ended => return HandlerOutcome::Streamed, () = tokio::time::sleep_until(next) => {} }
            // Read after the wait so several changes become one current snapshot.
            let current = updates.borrow_and_update().clone();
            let current = visible(current);
            if changed(&current, &last) {
                if let Some(ref snapshot) = current {
                    let body =
                        serde_json::to_vec(snapshot).expect("management snapshot serializes");
                    let delivered = tokio::select! { biased; () = &mut ended => return HandlerOutcome::Streamed, result = emit(body) => result };
                    if !delivered {
                        return HandlerOutcome::Streamed;
                    }
                    next = Instant::now() + crate::devices_watch::NOTICE_INTERVAL;
                    last = current;
                }
            }
        }
        tokio::select! {
            biased;
            () = &mut ended => return HandlerOutcome::Streamed,
            result = updates.changed() => if result.is_err() { return HandlerOutcome::Streamed; },
        }
    }
}

async fn candidates<E, EF>(
    pairing: &Arc<computer_pairing::LocalPairing>,
    changes: watch::Receiver<u64>,
    online: watch::Receiver<crate::account_online::Reports>,
    probe: Arc<ExternalRevision>,
    emit: E,
    ended: impl Future<Output = ()>,
) -> HandlerOutcome
where
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    let (snapshots_tx, snapshots_rx) = watch::channel(None);
    let refresh = candidate_updates(changes, online, probe.changes(), &snapshots_tx, || async {
        computer_pairing::candidates(Some(pairing), &json!({"params":{}})).await
    });
    tokio::select! {
        outcome = refresh => outcome,
        outcome = snapshots(snapshots_rx, std::convert::identity, candidates_differ, emit, ended) => outcome,
    }
}

async fn candidate_updates<Snapshot>(
    mut changes: watch::Receiver<u64>,
    mut online: watch::Receiver<crate::account_online::Reports>,
    mut external: watch::Receiver<u64>,
    snapshots: &watch::Sender<Option<Value>>,
    read_snapshot: impl Fn() -> Snapshot,
) -> HandlerOutcome
where
    Snapshot: Future<Output = HandlerOutcome>,
{
    let mut last_read: Option<Instant> = None;
    loop {
        if let Some(read_at) = last_read {
            // Fold a burst of signals (every registry or roster write raises
            // one) into one read per notice interval.
            tokio::time::sleep_until(read_at + crate::devices_watch::NOTICE_INTERVAL).await;
        }
        changes.borrow_and_update();
        online.borrow_and_update();
        external.borrow_and_update();
        let snapshot = read_snapshot().await;
        last_read = Some(Instant::now());
        match snapshot {
            HandlerOutcome::Response(body) => {
                snapshots
                    .send_replace(Some(serde_json::from_slice(&body).expect("candidate JSON")));
            }
            refusal => return refusal,
        }
        let changed = tokio::select! {
            changed = changes.changed() => changed,
            changed = online.changed() => changed,
            changed = external.changed() => changed,
        };
        if changed.is_err() {
            return HandlerOutcome::Streamed;
        }
    }
}

#[derive(Default)]
pub(crate) struct ApprovalsHub {
    state: Mutex<HubState>,
    wake: Notify,
}
#[derive(Default)]
struct HubState {
    snapshots: watch::Sender<Option<ApprovalSnapshot>>,
    subscribers: usize,
    idle_since: Option<Instant>,
    running: bool,
    needs_refresh: bool,
    in_flight: bool,
}
struct Subscription {
    hub: Arc<ApprovalsHub>,
    snapshots: watch::Receiver<Option<ApprovalSnapshot>>,
    accounts: watch::Receiver<Option<String>>,
}
impl Subscription {
    fn visible(&self, snapshot: Option<ApprovalSnapshot>) -> Option<Value> {
        visible_approval_snapshot(snapshot, &self.accounts)
    }
}

fn visible_approval_snapshot(
    snapshot: Option<ApprovalSnapshot>,
    accounts: &watch::Receiver<Option<String>>,
) -> Option<Value> {
    snapshot
        .filter(|snapshot| snapshot.account == *accounts.borrow())
        .map(|snapshot| snapshot.body)
}

fn discard_previous_account(
    snapshots: &watch::Sender<Option<ApprovalSnapshot>>,
    account: &Option<String>,
) {
    snapshots.send_if_modified(|current| {
        if current
            .as_ref()
            .is_some_and(|snapshot| snapshot.account != *account)
        {
            *current = None;
            true
        } else {
            false
        }
    });
}
impl Drop for Subscription {
    fn drop(&mut self) {
        let mut state = self.hub.state.lock().unwrap();
        state.subscribers -= 1;
        if state.subscribers == 0 {
            state.idle_since = Some(Instant::now());
        }
        self.hub.wake.notify_one();
    }
}

impl ApprovalsHub {
    fn subscribe<R, RF>(
        self: &Arc<Self>,
        read: R,
        changes: watch::Receiver<u64>,
        accounts: watch::Receiver<Option<String>>,
        shutdown: CancellationToken,
    ) -> Subscription
    where
        R: Fn() -> RF + Send + 'static,
        RF: Future<Output = Result<ApprovalSnapshot, HandlerOutcome>> + Send,
    {
        let current_account = accounts.borrow().clone();
        let mut state = self.state.lock().unwrap();
        discard_previous_account(&state.snapshots, &current_account);
        if state.subscribers == 0
            && state
                .idle_since
                .is_some_and(|idle| idle.elapsed() >= CACHE_GRACE)
        {
            state.snapshots.send_replace(None);
        }
        if !state.in_flight && state.snapshots.borrow().is_none() {
            state.needs_refresh = true;
        }
        state.subscribers += 1;
        state.idle_since = None;
        let snapshots = state.snapshots.subscribe();
        if !state.running {
            state.running = true;
            let hub = Arc::clone(self);
            let changes_to_account = accounts.clone();
            tokio::spawn(async move {
                hub.refresh(read, changes, changes_to_account, shutdown)
                    .await;
            });
        }
        self.wake.notify_one();
        Subscription {
            hub: Arc::clone(self),
            snapshots,
            accounts,
        }
    }

    async fn refresh<R, RF>(
        self: Arc<Self>,
        read: R,
        mut changes: watch::Receiver<u64>,
        mut accounts: watch::Receiver<Option<String>>,
        shutdown: CancellationToken,
    ) where
        R: Fn() -> RF,
        RF: Future<Output = Result<ApprovalSnapshot, HandlerOutcome>>,
    {
        changes.borrow_and_update();
        let mut active_account = accounts.borrow_and_update().clone();
        let mut pending = std::mem::take(&mut self.state.lock().unwrap().needs_refresh);
        let mut next = Instant::now() + BACKSTOP;
        let mut blank_retry = BLANK_RETRY_INITIAL;
        loop {
            let current_account = accounts.borrow_and_update().clone();
            if active_account != current_account {
                active_account = current_account;
                discard_previous_account(&self.state.lock().unwrap().snapshots, &active_account);
                blank_retry = BLANK_RETRY_INITIAL;
                pending = true;
            }
            let wake = self.wake.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            let idle = self.state.lock().unwrap().idle_since;
            if let Some(idle) = idle {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    // A subscriber that arrives with no snapshot to show asks
                    // for a read; keep that request for when the wait ends.
                    () = &mut wake => {
                        pending |= std::mem::take(&mut self.state.lock().unwrap().needs_refresh);
                    }
                    () = tokio::time::sleep_until(idle + CACHE_GRACE) => {
                        let mut state = self.state.lock().unwrap();
                        if state.subscribers == 0 {
                            state.snapshots.send_replace(None);
                            state.running = false;
                            return;
                        }
                    }
                }
                continue;
            }
            if pending {
                {
                    let mut state = self.state.lock().unwrap();
                    if state.subscribers == 0 {
                        continue;
                    }
                    state.needs_refresh = false;
                    state.in_flight = true;
                }
                // One in-flight refresh belongs to the hub, not to any one
                // subscriber. Joining it never starts another cloud request.
                // A blocking HTTP request already started cannot be cancelled
                // by dropping its future. Let it finish even if the last route
                // leaves, so a reconnect cannot overlap it with another read.
                let result = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => None,
                    result = read() => Some(result),
                };
                self.state.lock().unwrap().in_flight = false;
                if shutdown.is_cancelled() {
                    break;
                }
                if let Some(result) = result {
                    let current_account = accounts.borrow().clone();
                    let delay = match result {
                        Ok(snapshot) if snapshot.account == current_account => {
                            self.state
                                .lock()
                                .unwrap()
                                .snapshots
                                .send_if_modified(|current| {
                                    if current.as_ref() == Some(&snapshot) {
                                        return false;
                                    }
                                    *current = Some(snapshot);
                                    true
                                });
                            blank_retry = BLANK_RETRY_INITIAL;
                            BACKSTOP
                        }
                        Ok(_) => BACKSTOP,
                        Err(_) => {
                            let visible = self
                                .state
                                .lock()
                                .unwrap()
                                .snapshots
                                .borrow()
                                .as_ref()
                                .is_some_and(|snapshot| snapshot.account == current_account);
                            if visible {
                                tracing::warn!(target: "management-watch", "device approvals watch refresh failed; retaining the last snapshot");
                                BACKSTOP
                            } else {
                                let delay = blank_retry;
                                blank_retry = (blank_retry * 2).min(BLANK_RETRY_CAP);
                                tracing::warn!(target: "management-watch", retry_seconds = delay.as_secs(), "device approvals watch has no snapshot; retrying the refresh");
                                delay
                            }
                        }
                    };
                    pending = false;
                    next = Instant::now() + delay;
                }
                continue;
            }
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                () = &mut wake => {
                    pending |= std::mem::take(&mut self.state.lock().unwrap().needs_refresh);
                }
                result = changes.changed() => {
                    if result.is_err() { break; }
                    pending = true;
                }
                () = approval_account_changed(&mut accounts) => {},
                () = tokio::time::sleep_until(next) => pending = true,
            }
        }
        let mut state = self.state.lock().unwrap();
        state.snapshots.send_replace(None);
        state.running = false;
    }
}

async fn approval_account_changed(accounts: &mut watch::Receiver<Option<String>>) {
    if accounts.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
#[path = "management_watch_tests.rs"]
mod tests;
