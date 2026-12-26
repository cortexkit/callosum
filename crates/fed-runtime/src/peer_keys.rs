//! Caller-filtered local reads and watches over the peer-key snapshot.

use crate::{
    management_watch::blocking_management_read,
    runtime::{self, PeerKeys, RendezvousRuntime},
};
use serde_json::Value;
use std::{
    future::Future,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use subc_client_rs::{HandlerOutcome, RequestCtx};
use subc_protocol::Principal;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

pub const PEER_KEYS_LOOKUP: &str = "peer keys lookup";

struct Snapshot {
    pairing_revision: u64,
    peers: Result<Arc<[PeerKeys]>, ReadFailure>,
}

/// Why there is no list. A reader hears it as a refusal, because it would take
/// an empty list for the news that nobody is paired any more.
#[derive(Clone, Copy)]
enum ReadFailure {
    Store,
    Task,
}

impl ReadFailure {
    fn refusal(self) -> HandlerOutcome {
        match self {
            Self::Store => HandlerOutcome::Error {
                code: "fed_target_unavailable".into(),
                message: "could not read peer keys".into(),
            },
            Self::Task => lookup_failed(),
        }
    }
}

/// One caller-neutral reader for all open key watches. It stops on the last
/// watch's departure; the individual feeds never contain another caller's view.
#[derive(Default)]
pub(crate) struct PeerKeyFeed {
    live: Mutex<Weak<FeedHandle>>,
}

struct FeedHandle {
    snapshots: watch::Receiver<Option<Arc<Snapshot>>>,
    stop: CancellationToken,
}

impl Drop for FeedHandle {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl PeerKeyFeed {
    fn join(&self, runtime: &Arc<RendezvousRuntime>, backstop: Duration) -> Arc<FeedHandle> {
        let mut live = crate::lock_poison::lock(&self.live);
        if let Some(handle) = live.upgrade() {
            return handle;
        }
        let (publish, snapshots) = watch::channel(None);
        let stop = CancellationToken::new();
        tokio::spawn(refresh_feed(
            Arc::clone(runtime),
            publish,
            stop.clone(),
            backstop,
        ));
        let handle = Arc::new(FeedHandle { snapshots, stop });
        *live = Arc::downgrade(&handle);
        handle
    }
}

async fn refresh_feed(
    runtime: Arc<RendezvousRuntime>,
    publish: watch::Sender<Option<Arc<Snapshot>>>,
    stop: CancellationToken,
    backstop: Duration,
) {
    let mut changes = runtime.management_signals().subscribe_pairing();
    let probe = runtime.external_store_revision(backstop);
    let mut external = probe.changes();
    let feed = async {
        loop {
            let pairing_revision = *changes.borrow_and_update();
            external.borrow_and_update();
            let reader = Arc::clone(&runtime);
            let result =
                crate::blocking::run_blocking(PEER_KEYS_LOOKUP, move || reader.peer_keys_read())
                    .await;
            let peers: Result<Arc<[PeerKeys]>, _> = match result {
                Ok(Ok(peers)) => Ok(Arc::from(peers)),
                Ok(Err(_)) => Err(ReadFailure::Store),
                Err(_) => Err(ReadFailure::Task),
            };
            let failed = peers.is_err();
            publish.send_replace(Some(Arc::new(Snapshot {
                pairing_revision,
                peers,
            })));
            if failed {
                return;
            }
            let next_read = tokio::time::Instant::now() + crate::devices_watch::NOTICE_INTERVAL;
            tokio::select! {
                changed = changes.changed() => if changed.is_err() { return; },
                changed = external.changed() => if changed.is_err() { return; },
            }
            tokio::time::sleep_until(next_read).await;
        }
    };
    tokio::select! {
        biased;
        () = stop.cancelled() => {},
        () = feed => {},
    }
}

pub async fn local_peer_keys_read(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<Principal>,
) -> HandlerOutcome {
    blocking_management_read(PEER_KEYS_LOOKUP, move || {
        handle_local_peer_keys_read(runtime.as_deref(), caller.as_ref())
    })
    .await
}

pub async fn handle_watch(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<Principal>,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    local_peer_keys_watch(
        runtime,
        caller,
        |body| async move { ctx.emit(body).await.is_ok() },
        crate::devices_watch::until_ended(runtime, ctx),
        crate::management_watch::LOCAL_BACKSTOP,
    )
    .await
}

async fn local_peer_keys_watch<E, EF>(
    runtime: Option<&Arc<RendezvousRuntime>>,
    caller: Option<Principal>,
    mut emit: E,
    ended: impl Future<Output = ()>,
    backstop: Duration,
) -> HandlerOutcome
where
    E: FnMut(Vec<u8>) -> EF,
    EF: Future<Output = bool>,
{
    let Some(runtime) = runtime else {
        return handle_local_peer_keys_read(None, caller.as_ref());
    };
    let opening_revision = *runtime.management_signals().subscribe_pairing().borrow();
    let feed = runtime.peer_keys_feed.join(runtime, backstop);
    let mut snapshots = feed.snapshots.clone();
    let mut last = None;
    tokio::pin!(ended);
    loop {
        let snapshot = snapshots.borrow_and_update().clone();
        // A new watch must not replay a cached projection from before a
        // pairing commit it already knows about. The shared reader will
        // pick up that commit even if it is still folding a burst of signals.
        match snapshot.as_deref() {
            Some(Snapshot {
                peers: Err(failure),
                ..
            }) => return failure.refusal(),
            Some(Snapshot {
                pairing_revision,
                peers: Ok(peers),
            }) if last.is_some()
                || pairing_revision.wrapping_sub(opening_revision) <= u64::MAX / 2 =>
            {
                let body = response_body(peers, caller.as_ref());
                if last.as_ref() != Some(&body) {
                    let delivered = tokio::select! {
                        biased;
                        () = &mut ended => return HandlerOutcome::Streamed,
                        delivered = emit(body.clone()) => delivered,
                    };
                    if !delivered {
                        return HandlerOutcome::Streamed;
                    }
                    last = Some(body);
                }
            }
            _ => {}
        }
        tokio::select! {
            biased;
            () = &mut ended => return HandlerOutcome::Streamed,
            changed = snapshots.changed() => if changed.is_err() { return lookup_failed(); },
        }
    }
}

fn lookup_failed() -> HandlerOutcome {
    HandlerOutcome::Error {
        code: "fed_internal".into(),
        message: format!("{PEER_KEYS_LOOKUP} failed"),
    }
}

pub fn handle_local_peer_keys_read(
    runtime: Option<&RendezvousRuntime>,
    caller: Option<&Principal>,
) -> HandlerOutcome {
    let Some(runtime) = runtime else {
        return HandlerOutcome::Error {
            code: "fed_not_ready".to_string(),
            message: "peer runtimes are not ready yet".to_string(),
        };
    };
    match runtime.peer_keys_read() {
        Ok(peers) => HandlerOutcome::Response(response_body(&peers, caller)),
        Err(_) => ReadFailure::Store.refusal(),
    }
}

fn response_body(peers: &[PeerKeys], caller: Option<&Principal>) -> Vec<u8> {
    serde_json::to_vec(&peer_keys_response(peers, caller))
        .expect("peer keys response serialization cannot fail")
}

/// `{"peers":[{fingerprint, machine_id?, key_record?, registry_platform?, class?, pairing_id?}]}`, where `key_record`
/// is `{"keys": {kind: {"pub": hex, "version": "<decimal>"}}}`, each kind with
/// its own version. A field is omitted when this computer holds no value for
/// that peer; it is never sent empty.
pub fn peer_keys_response(peers: &[PeerKeys], caller: Option<&Principal>) -> Value {
    const RESTRICTED_KINDS: &[(&str, &[&str])] = &[
        (runtime::VAULT_TRANSFER_KIND, &["claustrum"]),
        (runtime::FLEET_EPOCH_WRAP_KIND, &["claustrum"]),
        // Engram seals agent-move keys to the same public key. The vault's
        // `credential.open` checks a caller-specific prefix in the encryption
        // context, so neither module can open the other's payloads.
        (runtime::BUS_SEAL_KIND, &["ckbus", "claustrum", "engram"]),
    ];
    let reserved_module = match caller {
        Some(Principal::Reserved { module_id }) => Some(module_id.as_str()),
        _ => None,
    };
    let vault =
        matches!(caller, Some(Principal::Reserved { module_id }) if module_id == "claustrum");
    let peers: Vec<Value> = peers
        .iter()
        .map(|peer| {
            let mut entry = serde_json::json!({ "fingerprint": peer.public_key.fingerprint() });
            if vault {
                let class = peer.device_class.map_or("unknown", |class| class.as_str());
                entry["class"] = Value::String(class.to_string());
                entry["pairing_id"] = Value::String(peer.pairing_id.clone());
            }
            if let Some(machine_id) = &peer.machine_id {
                entry["machine_id"] = Value::String(machine_id.clone());
            }
            if let Some(record) = &peer.key_record {
                let mut record = record.to_wire();
                {
                    let keys = record["keys"]
                        .as_object_mut()
                        .expect("key record keys are an object");
                    for (kind, allowed) in RESTRICTED_KINDS {
                        if !reserved_module.is_some_and(|module| allowed.contains(&module)) {
                            keys.remove(*kind);
                        }
                    }
                }
                if record["keys"]
                    .as_object()
                    .is_some_and(|keys| !keys.is_empty())
                {
                    entry["key_record"] = record;
                }
            }
            if let Some(platform) = peer
                .registry_platform
                .as_ref()
                .filter(|value| !value.is_empty())
            {
                entry["registry_platform"] = Value::String(platform.clone());
            }
            entry
        })
        .collect();
    serde_json::json!({ "peers": peers })
}

#[cfg(test)]
#[path = "peer_keys_watch_tests.rs"]
mod tests;
