//! Local remote-tool targets for prefrontal, backed by registered re-exports.

use crate::{
    runtime::RendezvousRuntime,
    watch_snapshot::{masked_key, Reply, Snapshot},
    REMOTE_PROVIDERS_READ_OPERATION, REMOTE_PROVIDERS_WATCH_OPERATION,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{future::Future, sync::Arc, time::Duration};
use subc_client_rs::{HandlerOutcome, RequestCtx};
use subc_protocol::Principal;

#[derive(Debug, Serialize)]
pub(crate) struct Computer {
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub box_id: Option<String>,
    pub name: String,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub away_since_ms: Option<String>,
    pub modules: Vec<String>,
    /// `Some(false)` while nobody knows which modules this computer offers here, so that
    /// `modules` can be empty or incomplete. Left out otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modules_known: Option<bool>,
}

/// Shared by reads and watches for this process, not a count of store writes.
#[derive(Default)]
pub(crate) struct Revision {
    version: u64,
    last: Option<Inventory>,
}

struct Inventory {
    change: Reply,
    reachable: Vec<bool>,
    snapshot: Snapshot,
}

impl Revision {
    #[cfg(test)]
    pub(crate) fn snapshot(&mut self, computers: Vec<Computer>) -> Value {
        self.snapshot_reply(computers).body.value()
    }

    pub(crate) fn snapshot_reply(&mut self, mut computers: Vec<Computer>) -> Snapshot {
        computers.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        for computer in &mut computers {
            computer.modules.sort();
            computer.modules.dedup();
        }
        let mut snapshot = json!({"computers": computers});
        let change = change_key(&snapshot);
        let same_revision = self.last.as_ref().filter(|last| last.change == change);
        let reachable = || computers.iter().map(|row| row.reachable);
        if let Some(last) = same_revision {
            if reachable().eq(last.reachable.iter().copied()) {
                return last.snapshot.clone();
            }
        } else {
            self.version = self
                .version
                .checked_add(1)
                .expect("inventory revision exhausted");
        }
        snapshot["version"] = json!(self.version.to_string());
        // The inventory revision already compares every field that can wake a watch.
        let key = same_revision.map_or_else(
            || Reply::new(&self.version),
            |last| last.snapshot.key.clone(),
        );
        let snapshot = Snapshot::new(Reply::new(&snapshot), key);
        self.last = Some(Inventory {
            change,
            reachable: reachable().collect(),
            snapshot: snapshot.clone(),
        });
        snapshot
    }
}

pub(crate) fn change_key(snapshot: &Value) -> Reply {
    // A tunnel flap is not an inventory change. Keep the away state once the grace period ends.
    masked_key(snapshot, "computers", &["reachable"])
}

fn check_request(
    caller: Option<&Principal>,
    value: &Value,
    operation: &str,
) -> Result<(), HandlerOutcome> {
    if operation == REMOTE_PROVIDERS_READ_OPERATION {
        authorize_read(caller)?;
    } else {
        authorize_watch(caller)?;
    }
    if value["method"] != operation
        || !value["params"]
            .as_object()
            .is_some_and(|params| params.is_empty())
    {
        return Err(error(
            "fed_bad_request",
            "remote providers require empty object params",
        ));
    }
    Ok(())
}

/// Modules allowed to read the remote-provider inventory on demand. The
/// Spending Tracker (astrocyte) reads the list on demand with a short cache;
/// it does not watch, so it needs no watch access.
const READ_CALLERS: &[&str] = &["prefrontal", "astrocyte"];

pub fn authorize_read(caller: Option<&Principal>) -> Result<(), HandlerOutcome> {
    // Only the daemon-stamped local reserved principals count; request JSON
    // cannot grant access. Refuse before parsing params or looking up runtime state.
    if !matches!(caller, Some(Principal::Reserved { module_id }) if READ_CALLERS.contains(&module_id.as_str()))
    {
        return Err(error(
            "fed_not_authorized",
            "remote providers require reserved:prefrontal or reserved:astrocyte",
        ));
    }
    Ok(())
}

pub fn authorize_watch(caller: Option<&Principal>) -> Result<(), HandlerOutcome> {
    // Only the daemon-stamped local reserved principal counts; request JSON
    // cannot grant access. Refuse before parsing params or looking up runtime state.
    if !matches!(caller, Some(Principal::Reserved { module_id }) if module_id == "prefrontal") {
        return Err(error(
            "fed_not_authorized",
            "remote providers require reserved:prefrontal",
        ));
    }
    Ok(())
}

fn error(code: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

pub async fn handle_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    if let Err(refusal) = check_request(caller, value, REMOTE_PROVIDERS_READ_OPERATION) {
        return refusal;
    }
    match read_reply(runtime).await {
        Ok(reply) => HandlerOutcome::Response(reply.body.to_vec()),
        Err(refusal) => refusal,
    }
}

fn not_looked_yet() -> HandlerOutcome {
    error(
        "fed_not_ready",
        "the modules of the paired computers aren't known yet",
    )
}

async fn read_reply(runtime: Option<&Arc<RendezvousRuntime>>) -> Result<Snapshot, HandlerOutcome> {
    let Some(runtime) = runtime.cloned() else {
        return Err(error("fed_not_ready", "peer runtimes are not ready yet"));
    };
    match crate::blocking::run_blocking("remote providers read", move || {
        runtime
            .remote_providers_ready()
            .then(|| runtime.remote_providers_snapshot())
            .transpose()
    })
    .await
    {
        Ok(Ok(Some(reply))) => Ok(reply),
        Ok(Ok(None)) => Err(not_looked_yet()),
        _ => Err(error(
            "fed_target_unavailable",
            "could not read remote providers",
        )),
    }
}

pub async fn handle_watch_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    serve_watch(
        runtime,
        caller,
        value,
        |notice| async move { ctx.emit(notice).await.is_ok() },
        crate::devices_watch::until_ended(runtime, ctx),
        crate::devices_watch::NOTICE_INTERVAL,
        crate::devices_watch::SIGNALLED_BACKSTOP,
    )
    .await
}

/// The watch re-reads when the inventory can have changed: a roster,
/// tombstone, registry or peer-runtime change (the pairing signal), or a
/// paired computer's re-exported providers or away state changing, which is
/// how a computer going away and coming back reaches prefrontal within the
/// notice interval. `backstop` covers writes by another process.
pub(crate) async fn serve_watch<E, EF>(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    emit: E,
    ended: impl Future<Output = ()>,
    interval: Duration,
    backstop: Duration,
) -> HandlerOutcome
where
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    if let Err(refusal) = check_request(caller, value, REMOTE_PROVIDERS_WATCH_OPERATION) {
        return refusal;
    }
    let signals = match runtime {
        Some(runtime) => runtime.remote_providers_change_signals(),
        None => crate::devices_watch::ChangeSignals::default(),
    };
    crate::devices_watch::run_on_signals(
        || read_reply(runtime),
        emit,
        ended,
        signals,
        interval,
        backstop,
        std::convert::identity,
    )
    .await
}

#[cfg(test)]
#[path = "remote_providers_tests.rs"]
mod tests;
