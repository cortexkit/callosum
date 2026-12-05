//! `callosum.devices_watch`: the local device inventory as a watch, so the
//! desktop and terminal apps can follow device status instead of polling
//! `callosum.devices_read`.
//!
//! The first notice is the exact `callosum.devices_read` reply body, sent at
//! once. After that the watch re-reads the same inventory and sends a fresh
//! full snapshot when something a client shows has changed, at most once per
//! [`NOTICE_INTERVAL`].
//!
//! Change detection re-reads the inventory once per interval. The runtime
//! keeps no change signal for any of the fields: tunnel and carrier live in
//! `HealthState` entries that are overwritten in place, trust comes from the
//! roster cache plus tombstone reads from the store, `release_build` is a
//! per-session flag, and the `self` section mixes health, the candidate
//! address watch, the expose-profile gauge and the local catalog. The re-read
//! is the same lookup `devices_read` runs, on the blocking pool, so no store
//! read happens on an async worker.

use crate::{devices_read, runtime::RendezvousRuntime, DEVICES_WATCH_OPERATION};
use futures_util::future::BoxFuture;
use serde_json::Value;
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use subc_client_rs::{HandlerOutcome, RequestCtx};
use subc_protocol::Principal;
use tokio::sync::watch;

/// Shortest time between two notices, and how often the inventory is re-read
/// while nothing changes.
pub const NOTICE_INTERVAL: Duration = Duration::from_secs(1);

/// How long a watch driven by change signals goes without a signal before it
/// re-reads anyway. It catches what no signal reports: a write by another
/// process (the `ck` CLI opens the store itself) and inputs that change with
/// time alone, such as an expiring address.
pub(crate) const SIGNALLED_BACKSTOP: Duration = Duration::from_secs(30);

/// Per-device fields that change without anything a client shows changing:
/// the tunnel transition time, the last authenticated inbound record and the
/// live subscription count. A change to only these sends no notice; a notice
/// sent for another reason still carries their current values.
const UNWATCHED_DEVICE_FIELDS: [&str; 3] =
    ["since_unix_ms", "last_seen_unix_ms", "subscriptions_live"];

/// Serve one `callosum.devices_watch` request on its management route.
///
/// The watch ends with `StreamEnd` when the request is cancelled or its route
/// is torn down (both resolve `ctx.cancelled()`), when the daemon starts
/// draining this module, or when the process starts shutting down. The drain
/// matters most: the daemon tells subscribers `route.closing` but sends this
/// module only `module.draining`, and it does not wait for subscriptions
/// before it tears the route down. Ending at the drain notice is what lets
/// the `StreamEnd` still reach the subscriber; after teardown nothing can.
pub async fn handle_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    listen_addr: Option<SocketAddr>,
    lan_addrs: impl FnMut() -> Option<Vec<String>>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    serve(
        runtime,
        caller,
        value,
        listen_addr,
        lan_addrs,
        |notice| async move { ctx.emit(notice).await.is_ok() },
        until_ended(runtime, ctx),
        NOTICE_INTERVAL,
    )
    .await
}

pub(crate) async fn until_ended(runtime: Option<&Arc<RendezvousRuntime>>, ctx: &RequestCtx) {
    let shutdown = runtime
        .map(|runtime| runtime.shutdown_signal())
        .unwrap_or_default();
    let drain = runtime.map(|runtime| runtime.serving_drain());
    let draining = async {
        match &drain {
            Some(drain) => drain.draining().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = ctx.cancelled() => {}
        _ = shutdown.cancelled() => {}
        () = draining => {}
    }
}

/// [`handle_value`] with the notice sink and the end signal passed in, so
/// tests and the published sample generator drive the production path
/// without a daemon. `emit` returns false once nobody is reading.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve<E, EF>(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    listen_addr: Option<SocketAddr>,
    mut lan_addrs: impl FnMut() -> Option<Vec<String>>,
    emit: E,
    ended: impl Future<Output = ()>,
    interval: Duration,
) -> HandlerOutcome
where
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    if let Err(refusal) = check_request(caller, value) {
        return refusal;
    }
    let runtime = runtime.cloned();
    let read = move || {
        let runtime = runtime.clone();
        // Read the addresses before the lookup starts, as devices_read does,
        // so the candidate watch is never borrowed across an await.
        let lan_addrs = lan_addrs();
        async move { devices_read::read_reply(runtime.as_ref(), listen_addr, lan_addrs).await }
    };
    run(read, emit, ended, interval).await
}

/// Same params and caller rules as `callosum.devices_read`: empty object
/// params, and only the daemon-stamped direct route principal.
fn check_request(caller: Option<&Principal>, value: &Value) -> Result<(), HandlerOutcome> {
    if value["method"] != DEVICES_WATCH_OPERATION
        || !value["params"]
            .as_object()
            .is_some_and(|params| params.is_empty())
    {
        return Err(HandlerOutcome::Error {
            code: "fed_bad_request".into(),
            message: "callosum.devices_watch requires empty object params".into(),
        });
    }
    // Request JSON cannot claim to be the operator; only the route identity
    // the daemon stamped at bind time counts.
    if !matches!(caller, Some(Principal::Direct)) {
        return Err(HandlerOutcome::Error {
            code: "fed_not_authorized".into(),
            message: "callosum.devices_watch requires a direct caller".into(),
        });
    }
    Ok(())
}

/// The watch loop over any inventory reader.
///
/// The first snapshot is sent as soon as it is read. Each later read starts
/// `interval` after the previous read or notice finished, so two notices are
/// always at least `interval` apart and every change inside that window is
/// folded into the next snapshot. A snapshot is sent only when it differs
/// from the last one sent outside [`UNWATCHED_DEVICE_FIELDS`], which also
/// means a snapshot identical to the previous notice is never sent.
///
/// A failed read ends the watch with the same typed refusal
/// `callosum.devices_read` would answer; the client can subscribe again.
/// Every other end is `Streamed`, which the SDK turns into `StreamEnd`.
pub(crate) async fn run<R, RF, E, EF>(
    read: R,
    emit: E,
    ended: impl Future<Output = ()>,
    interval: Duration,
) -> HandlerOutcome
where
    R: FnMut() -> RF,
    RF: Future<Output = Result<Value, HandlerOutcome>>,
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    run_with_key(read, emit, ended, interval, change_key).await
}

pub(crate) async fn run_with_key<R, RF, E, EF>(
    mut read: R,
    mut emit: E,
    ended: impl Future<Output = ()>,
    interval: Duration,
    change_key: impl Fn(&Value) -> Value,
) -> HandlerOutcome
where
    R: FnMut() -> RF,
    RF: Future<Output = Result<Value, HandlerOutcome>>,
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    tokio::pin!(ended);
    let mut last_sent: Option<Value> = None;
    loop {
        if last_sent.is_some() {
            tokio::select! {
                biased;
                () = &mut ended => return HandlerOutcome::Streamed,
                () = tokio::time::sleep(interval) => {}
            }
        }
        let snapshot = tokio::select! {
            biased;
            () = &mut ended => return HandlerOutcome::Streamed,
            snapshot = read() => snapshot,
        };
        let snapshot = match snapshot {
            Ok(snapshot) => snapshot,
            Err(refusal) => return refusal,
        };
        let key = change_key(&snapshot);
        if last_sent.as_ref() == Some(&key) {
            continue;
        }
        let body = serde_json::to_vec(&snapshot).expect("inventory snapshot serializes");
        let delivered = tokio::select! {
            biased;
            () = &mut ended => return HandlerOutcome::Streamed,
            delivered = emit(body) => delivered,
        };
        if !delivered {
            return HandlerOutcome::Streamed;
        }
        last_sent = Some(key);
    }
}

/// One input a signal-driven watch follows: a `watch` channel whose new
/// value only means "read again".
trait ChangeSignal: Send {
    /// Treat the current value as seen, so only a later change wakes.
    fn mark_seen(&mut self);
    /// Resolves at the next change. A channel whose sender is gone never
    /// changes again, so it never resolves.
    fn changed(&mut self) -> BoxFuture<'_, ()>;
}

impl<T: Send + Sync + 'static> ChangeSignal for watch::Receiver<T> {
    fn mark_seen(&mut self) {
        drop(self.borrow_and_update());
    }

    fn changed(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if watch::Receiver::changed(self).await.is_err() {
                std::future::pending::<()>().await;
            }
        })
    }
}

/// The change signals one watch follows.
#[derive(Default)]
pub(crate) struct ChangeSignals(Vec<Box<dyn ChangeSignal>>);

impl ChangeSignals {
    pub(crate) fn with<T: Send + Sync + 'static>(mut self, signal: watch::Receiver<T>) -> Self {
        self.0.push(Box::new(signal));
        self
    }

    fn mark_seen(&mut self) {
        for signal in &mut self.0 {
            signal.mark_seen();
        }
    }

    async fn changed(&mut self) {
        if self.0.is_empty() {
            return std::future::pending().await;
        }
        futures_util::future::select_all(self.0.iter_mut().map(|signal| signal.changed())).await;
    }
}

/// The watch loop for an inventory whose inputs announce their changes.
///
/// The first snapshot is sent as soon as it is read. After that the loop
/// reads again only when one of `signals` changed, or when `backstop` passed
/// without any, and never sooner than `interval` after the previous read: a
/// burst of signals inside that window is folded into one read. As in
/// [`run_with_key`], a snapshot is sent only when its `change_key` differs
/// from the last one sent, and a failed read ends the watch with its refusal.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_on_signals<R, RF, E, EF>(
    mut read: R,
    mut emit: E,
    ended: impl Future<Output = ()>,
    mut signals: ChangeSignals,
    interval: Duration,
    backstop: Duration,
    change_key: impl Fn(&Value) -> Value,
) -> HandlerOutcome
where
    R: FnMut() -> RF,
    RF: Future<Output = Result<Value, HandlerOutcome>>,
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    tokio::pin!(ended);
    let mut last_sent: Option<Value> = None;
    let mut last_read: Option<tokio::time::Instant> = None;
    loop {
        if let Some(read_at) = last_read {
            tokio::select! {
                biased;
                () = &mut ended => return HandlerOutcome::Streamed,
                () = signals.changed() => {}
                () = tokio::time::sleep_until(read_at + backstop) => {}
            }
            tokio::select! {
                biased;
                () = &mut ended => return HandlerOutcome::Streamed,
                () = tokio::time::sleep_until(read_at + interval) => {}
            }
        }
        // Seen before the read starts, so a change made during the read wakes
        // the next one.
        signals.mark_seen();
        let snapshot = tokio::select! {
            biased;
            () = &mut ended => return HandlerOutcome::Streamed,
            snapshot = read() => snapshot,
        };
        last_read = Some(tokio::time::Instant::now());
        let snapshot = match snapshot {
            Ok(snapshot) => snapshot,
            Err(refusal) => return refusal,
        };
        let key = change_key(&snapshot);
        if last_sent.as_ref() == Some(&key) {
            continue;
        }
        let body = serde_json::to_vec(&snapshot).expect("inventory snapshot serializes");
        let delivered = tokio::select! {
            biased;
            () = &mut ended => return HandlerOutcome::Streamed,
            delivered = emit(body) => delivered,
        };
        if !delivered {
            return HandlerOutcome::Streamed;
        }
        last_sent = Some(key);
    }
}

/// The snapshot without [`UNWATCHED_DEVICE_FIELDS`]: what decides whether a
/// new snapshot is worth a notice.
fn change_key(snapshot: &Value) -> Value {
    let mut key = snapshot.clone();
    if let Some(devices) = key["devices"].as_array_mut() {
        for device in devices.iter_mut().filter_map(Value::as_object_mut) {
            for field in UNWATCHED_DEVICE_FIELDS {
                device.remove(field);
            }
        }
    }
    key
}

#[cfg(test)]
#[path = "devices_watch_tests.rs"]
mod tests;
