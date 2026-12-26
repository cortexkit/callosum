//! Event-driven local snapshots for pairing candidates and pending approvals.

use crate::{
    computer_pairing,
    device_approvals::{self, ApprovalSnapshot},
    runtime::RendezvousRuntime,
};
pub(crate) use fed_store::management_watch::{ExternalRevision, Signals};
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

/// Held by the hub's one refresh task, for which `HubState::running` stands. If the
/// task ends without clearing that, because a read has panicked, this does it, so
/// that the next list to be opened starts a new task. The open lists end, because
/// nothing would come any more.
struct RefreshMark {
    hub: Arc<ApprovalsHub>,
    /// The task has cleared `running` itself.
    given_back: bool,
}

impl Drop for RefreshMark {
    fn drop(&mut self) {
        if self.given_back {
            return;
        }
        let mut state = crate::lock_poison::lock(&self.hub.state);
        state.running = false;
        state.in_flight = false;
        state.snapshots = watch::Sender::default();
        drop(state);
        tracing::error!(target: "management-watch",
            "the refresh of the device approvals watch ended early; the open lists end");
    }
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
        let mut mark = RefreshMark {
            hub: Arc::clone(&self),
            given_back: false,
        };
        changes.borrow_and_update();
        let mut active_account = accounts.borrow_and_update().clone();
        let mut pending = std::mem::take(&mut self.state.lock().unwrap().needs_refresh);
        let mut next = Instant::now() + BACKSTOP;
        let mut retry = BLANK_RETRY_INITIAL;
        // Whether something has changed that no read has seen yet.
        let mut outdated = false;
        loop {
            let current_account = accounts.borrow_and_update().clone();
            if active_account != current_account {
                active_account = current_account;
                discard_previous_account(&self.state.lock().unwrap().snapshots, &active_account);
                retry = BLANK_RETRY_INITIAL;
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
                            mark.given_back = true;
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
                            retry = BLANK_RETRY_INITIAL;
                            outdated = false;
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
                            if visible && !outdated {
                                tracing::warn!(target: "management-watch", "device approvals watch refresh failed; retaining the last snapshot");
                                BACKSTOP
                            } else {
                                let delay = retry;
                                retry = (retry * 2).min(BLANK_RETRY_CAP);
                                tracing::warn!(target: "management-watch", retry_seconds = delay.as_secs(), "device approvals watch has no current snapshot; retrying the refresh");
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
                    outdated = true;
                    pending = true;
                }
                () = approval_account_changed(&mut accounts) => {},
                () = tokio::time::sleep_until(next) => pending = true,
            }
        }
        let mut state = self.state.lock().unwrap();
        state.snapshots.send_replace(None);
        state.running = false;
        mark.given_back = true;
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
