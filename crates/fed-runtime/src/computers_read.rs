//! Names and durable machine bindings for local fleet cards.

use std::{collections::HashSet, sync::Arc};

use cortexkit_store::StoreError;
use fed_core::identity::{DeviceKeypair, PublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subc_client_rs::HandlerOutcome;
use subc_protocol::Principal;

use crate::{
    blocking::run_blocking, devices_read::resolve_account_name,
    paired_devices_read::PairedTombstone, sharing::error, store::FedStore,
};

pub const OPERATION: &str = "callosum.computers_read";
const MAX_MACHINE_IDS: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    machine_ids: Option<Vec<String>>,
}

/// Which members a caller gets on the rows of paired computers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Members {
    /// Names and ids.
    Names,
    /// Also the connection.
    Connection,
    /// Also who vouched for the pairing: a person here, or another computer.
    Pairing,
    /// Also the account, the connection, and which computers were removed from the account.
    Everything,
}

impl Members {
    /// `None` for a caller that may not read this at all.
    fn of(caller: Option<&Principal>) -> Option<Self> {
        match caller? {
            Principal::Direct => Some(Self::Names),
            Principal::Reserved { module_id } => match module_id.as_str() {
                "cingulate" | "cerebellum" | "plexus" => Some(Self::Names),
                "claustrum" => Some(Self::Connection),
                "entorhinal" => Some(Self::Pairing),
                "engram" => Some(Self::Everything),
                _ => None,
            },
            _ => None,
        }
    }
}

#[derive(Serialize)]
struct Computer {
    machine_id: String,
    fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_by_person: Option<bool>,
    /// Who introduced it, if the pairing came through another computer. Only
    /// the nearest one: nobody may follow it from computer to computer, because
    /// after an unpairing and a new pairing two computers can name each other.
    #[serde(skip_serializing_if = "Option::is_none")]
    introduced_by: Option<crate::store::IntroducedBy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    same_account: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connected: Option<bool>,
    /// The pairing is over for the other computer, so waiting for it is no use.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pair_again: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_seen_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enrollment_id: Option<String>,
}

/// What this process knows about a paired computer's connection.
pub struct Connection {
    pub connected: bool,
    /// It said that this computer isn't paired with it any more.
    pub refuses_this_computer: bool,
    /// When this process last heard from the computer. None until it has: the
    /// time isn't stored, so a restart forgets it.
    pub last_seen_ms: Option<u64>,
}

/// A paired computer whose account tombstone still applies.
#[derive(Serialize)]
struct Removed {
    machine_id: String,
    fingerprint: String,
    removal_id: String,
    removed_at_ms: u64,
    #[serde(rename = "self", skip_serializing_if = "Option::is_none")]
    removal_self: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enrollment_id: Option<String>,
}

#[derive(Serialize)]
struct Own {
    #[serde(flatten)]
    computer: Computer,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    left_account_id: Option<String>,
}

#[derive(Serialize)]
struct Reply {
    #[serde(rename = "self")]
    own: Own,
    computers: Vec<Computer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    removed: Option<Vec<Removed>>,
}

pub async fn handle_value(
    store: Arc<FedStore>,
    keypair: Option<&DeviceKeypair>,
    caller: Option<&Principal>,
    value: &Value,
    connection: impl Fn(PublicKey) -> Option<Connection> + Send + 'static,
    system_name: Option<String>,
) -> HandlerOutcome {
    let Some(members) = Members::of(caller) else {
        // Preserve the published refusal for existing callers.
        return error(
            "fed_not_authorized",
            "callosum.computers_read requires reserved:cingulate, reserved:cerebellum, reserved:claustrum or a direct caller",
        );
    };
    let params = &value["params"];
    if value["method"] != OPERATION || params.get("machine_ids").is_some_and(|ids| !ids.is_array())
    {
        return bad_request();
    }
    let Ok(params) = serde_json::from_value::<Params>(params.clone()) else {
        return bad_request();
    };
    if params
        .machine_ids
        .as_ref()
        .is_some_and(|ids| ids.len() > MAX_MACHINE_IDS)
    {
        return bad_request();
    }
    let Some(own_key) = keypair.map(DeviceKeypair::public) else {
        return not_ready();
    };
    let ids = params
        .machine_ids
        .map(|ids| ids.into_iter().collect::<HashSet<_>>());
    let reader = Arc::clone(&store);
    let result = run_blocking("computers read", move || {
        read_computers(&reader, own_key, ids.as_ref(), members, connection)
    })
    .await;
    let snapshot = match result {
        Ok(Ok(Some(snapshot))) => snapshot,
        Ok(Ok(None)) => return not_ready(),
        _ => return error("fed_target_unavailable", "could not read paired computers"),
    };
    let name = if members == Members::Everything {
        snapshot.own_account_name
    } else {
        resolve_account_name(Some(store), own_key).await
    };
    let reply = Reply {
        own: Own {
            computer: Computer {
                machine_id: snapshot.own_id,
                fingerprint: own_key.fingerprint(),
                name: name.or(system_name),
                verified_by_person: None,
                introduced_by: None,
                same_account: None,
                connected: None,
                pair_again: false,
                last_seen_ms: None,
                enrollment_id: snapshot.own_enrollment_id,
            },
            account_id: snapshot.own_account,
            left_account_id: snapshot.left_account,
        },
        computers: snapshot.computers,
        removed: snapshot.removed,
    };
    HandlerOutcome::Response(serde_json::to_vec(&reply).expect("serialize computers reply"))
}

struct Snapshot {
    own_id: String,
    own_account_name: Option<String>,
    own_account: Option<String>,
    left_account: Option<String>,
    own_enrollment_id: Option<String>,
    computers: Vec<Computer>,
    removed: Option<Vec<Removed>>,
}

fn read_computers(
    store: &FedStore,
    own_key: PublicKey,
    ids: Option<&HashSet<String>>,
    members: Members,
    connection: impl Fn(PublicKey) -> Option<Connection>,
) -> Result<Option<Snapshot>, StoreError> {
    let Some(own_id) = store.machine_id()? else {
        return Ok(None);
    };
    let own_id = own_id.to_string();
    let everything = members == Members::Everything;
    let pairing = matches!(members, Members::Pairing | Members::Everything);
    let live = matches!(members, Members::Connection | Members::Everything);
    let read = store.paired_computers(
        |id| id != own_id && ids.is_none_or(|ids| ids.contains(id)),
        everything.then_some(own_key),
    )?;
    let mut computers: Vec<_> = read
        .paired
        .into_iter()
        .filter(|peer| peer.key != own_key)
        .map(|peer| {
            let connection = live.then(|| connection(peer.key)).flatten();
            let fingerprint = peer.key.fingerprint();
            let name = peer
                .name
                .and_then(|name| crate::devices_read::paired_display_name(&name, &fingerprint));
            Computer {
                machine_id: peer.machine_id,
                fingerprint,
                name,
                verified_by_person: pairing.then_some(peer.paired_by_person),
                introduced_by: peer.introduced_by.filter(|_| pairing),
                same_account: peer.same_account,
                connected: connection.as_ref().map(|live| live.connected),
                pair_again: everything
                    && connection.as_ref().is_some_and(|live| {
                        !live.connected && (peer.ended_by_return || live.refuses_this_computer)
                    }),
                last_seen_ms: connection.and_then(|live| live.last_seen_ms),
                enrollment_id: None,
            }
        })
        .collect();
    computers.sort_by(|a, b| (&a.machine_id, &a.fingerprint).cmp(&(&b.machine_id, &b.fingerprint)));
    let mut removed = Vec::new();
    for computer in read.removed {
        let removed_at_ms = computer.removal.issued_at_ms.parse_u64();
        let id = PairedTombstone::from_record(computer.key, &computer.removal);
        removed.push(Removed {
            machine_id: computer.machine_id,
            fingerprint: id.fingerprint,
            removal_id: id.removal_id,
            removed_at_ms: removed_at_ms.map_err(|error| {
                StoreError::Backend(format!("the time of a removal is invalid: {error}"))
            })?,
            removal_self: computer.removal_self,
            enrollment_id: Some(computer.removal.enrollment_id).filter(|id| !id.is_empty()),
        });
    }
    removed.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    Ok(Some(Snapshot {
        own_id,
        own_account_name: read.own_account_name,
        own_account: read.own_account,
        left_account: read.left_account,
        own_enrollment_id: read.own_enrollment_id,
        computers,
        removed: everything.then_some(removed),
    }))
}

fn bad_request() -> HandlerOutcome {
    error(
        "fed_bad_request",
        "computers_read accepts an optional array of up to 64 machine ids",
    )
}

fn not_ready() -> HandlerOutcome {
    error(
        "fed_not_ready",
        "the local computer identity is not available",
    )
}

#[cfg(test)]
#[path = "computers_read_tests.rs"]
mod tests;
