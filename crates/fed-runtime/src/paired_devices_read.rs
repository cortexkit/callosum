use crate::{
    approval_public_key::{ApprovalKey, KeyKind},
    runtime::RendezvousRuntime,
    store::{AttestedBy, FedStore},
    PAIRED_DEVICES_READ_OPERATION, PAIRED_DEVICES_WATCH_OPERATION,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_store::StoreError;
pub(crate) use fed_base::paired_devices_read::{DeviceRemovedEvent, PairedTombstone};
use fed_core::identity::{DeviceKeypair, PublicKey};
use serde::{Deserialize as _, Serialize};
use serde_json::Value;
use std::{collections::HashSet, future::Future, sync::Arc, time::Duration};
use subc_client_rs::{HandlerOutcome, RequestCtx};
use subc_protocol::Principal;

#[derive(Debug, Serialize)]
pub(crate) struct PairedDevice {
    fingerprint: String,
    class: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pairing_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attested_by: Option<AttestedBy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    direct_pairing: Option<bool>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    approval_key: Option<PairedApprovalKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shares: Option<Vec<PairedShare>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct PairedShare {
    pub(crate) share: String,
    pub(crate) enabled: bool,
}

#[derive(Serialize)]
pub(crate) struct PairedDevices {
    devices: Vec<PairedDevice>,
    tombstones: Vec<PairedTombstone>,
    /// The removals that are over: the account let the device in anew afterwards,
    /// and it was paired here again.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    returned: Vec<PairedTombstone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    self_app: Option<PairedApprovalKey>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    own_apps: Vec<PairedOwnApp>,
    /// Whether to say that this computer was removed from its account and that
    /// the permissions shared between a person's computers don't count here.
    #[serde(skip)]
    removed_from_account: bool,
    #[serde(skip)]
    membership: Option<String>,
    #[serde(skip)]
    confirmed_account_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct PairedApprovalKey {
    approval_key_fingerprint: String,
    approval_key_source: String,
    #[serde(flatten)]
    fleet: crate::store::ApprovalKeyFleet,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    public_key: Option<PairedApprovalPublicKey>,
}

#[derive(Debug, Serialize)]
struct PairedApprovalPublicKey {
    approval_key_form: &'static str,
    approval_public_key_b64url: String,
}

#[derive(Debug, Serialize)]
struct PairedOwnApp {
    computer: String,
    pairing_id: String,
    approval_key_fingerprint: String,
    #[serde(flatten)]
    public_key: PairedApprovalPublicKey,
    fleet_records: bool,
    fleet_since_ms: u64,
}

impl PairedApprovalKey {
    fn new(identity: crate::store::ApprovalKeyIdentity, include_public_key: bool) -> Self {
        let bytes = identity.key.as_bytes();
        Self {
            approval_key_fingerprint: identity.key.fingerprint(),
            approval_key_source: identity.source,
            fleet: identity.fleet,
            public_key: include_public_key.then(|| PairedApprovalPublicKey {
                approval_key_form: approval_key_form(&identity.key),
                approval_public_key_b64url: URL_SAFE_NO_PAD.encode(bytes),
            }),
        }
    }
}

fn approval_key_form(key: &ApprovalKey) -> &'static str {
    if key.kind() == KeyKind::Rsa2048 {
        "rsa2048_spki"
    } else {
        "p256_sec1"
    }
}

fn valid_approval_public_key(form: &Value, encoded: &Value) -> bool {
    let key = encoded
        .as_str()
        .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        .and_then(|bytes| ApprovalKey::parse(&bytes));
    key.is_some_and(|key| form == approval_key_form(&key))
}

/// The vault reads pairing identities; ck-bus reads only membership facts.
pub async fn handle_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    keypair: Option<&DeviceKeypair>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    let module_id = match check_request(caller, value, PAIRED_DEVICES_READ_OPERATION) {
        Ok(module_id) => module_id,
        Err(refusal) => return refusal,
    };
    match read_reply(runtime, keypair, module_id).await {
        Ok(reply) => HandlerOutcome::Response(serde_json::to_vec(&reply).unwrap()),
        Err(refusal) => refusal,
    }
}

fn check_request<'a>(
    caller: Option<&'a Principal>,
    value: &Value,
    operation: &str,
) -> Result<&'a str, HandlerOutcome> {
    if value["method"] != operation
        || !value["params"]
            .as_object()
            .is_some_and(|params| params.is_empty())
    {
        return Err(HandlerOutcome::Error {
            code: "fed_bad_request".into(),
            message: format!("{operation} requires empty object params"),
        });
    }
    match caller {
        Some(Principal::Reserved { module_id })
            if matches!(module_id.as_str(), "claustrum" | "ckbus") =>
        {
            Ok(module_id)
        }
        _ => Err(HandlerOutcome::Error {
            code: "fed_not_authorized".into(),
            message: format!("{operation} requires reserved:claustrum or reserved:ckbus"),
        }),
    }
}

async fn read_reply(
    runtime: Option<&Arc<RendezvousRuntime>>,
    keypair: Option<&DeviceKeypair>,
    module_id: &str,
) -> Result<Value, HandlerOutcome> {
    let Some(runtime) = runtime.cloned() else {
        return Err(HandlerOutcome::Error {
            code: "fed_not_ready".into(),
            message: "peer runtimes are not ready yet".into(),
        });
    };
    let Some(keypair) = keypair else {
        return Err(HandlerOutcome::Error {
            code: "fed_not_ready".into(),
            message: "device identity is not available".into(),
        });
    };
    let caller_module = module_id.to_string();
    let read = crate::blocking::run_blocking("paired devices read", move || {
        runtime.paired_devices_read(&caller_module)
    })
    .await;
    let read = match read {
        Ok(Ok(Some(devices))) => Ok(devices),
        Ok(Ok(None)) => {
            return Err(HandlerOutcome::Error {
                code: "fed_not_ready".into(),
                message: "this module's sharing declarations are not loaded yet".into(),
            })
        }
        Ok(Err(error)) => {
            tracing::warn!(target: "callosum", %error,
                "could not read the snapshot of paired devices from the store");
            Err(())
        }
        Err(error) => {
            tracing::warn!(target: "callosum", %error,
                "the task that reads the snapshot of paired devices failed");
            Err(())
        }
    };
    let snapshot = read.map_err(|()| HandlerOutcome::Error {
        code: "fed_target_unavailable".into(),
        message: "could not read paired devices".into(),
    })?;
    let mut reply = serde_json::json!({
        "devices": snapshot.devices,
        "tombstones": snapshot.tombstones,
        "self": {"static_public_key_hex": keypair.public().to_hex()},
    });
    if !snapshot.returned.is_empty() {
        reply["returned"] = serde_json::json!(snapshot.returned);
    }
    if let Some(self_app) = snapshot.self_app {
        reply["self_app"] = serde_json::json!(self_app);
    }
    if !snapshot.own_apps.is_empty() {
        reply["own_apps"] = serde_json::json!(snapshot.own_apps);
    }
    if snapshot.removed_from_account {
        reply["self"]["removed_from_account"] = true.into();
    }
    if let Some(membership) = snapshot.membership {
        reply["self"]["membership"] = membership.into();
    }
    if module_id == "claustrum" {
        if let Some(account) = snapshot.confirmed_account_id {
            reply["self"]["confirmed_account_id"] = account.into();
        }
    }
    if let Err(reason) = validate_reply(&reply, module_id) {
        tracing::warn!(target: "callosum", reason, "paired device snapshot violates reply contract");
        return Err(HandlerOutcome::Error {
            code: "fed_not_ready".into(),
            message: "paired device snapshot is not ready".into(),
        });
    }
    Ok(reply)
}

fn validate_reply(reply: &Value, module_id: &str) -> Result<(), &'static str> {
    fn lowercase_hex(text: &str, len: usize) -> bool {
        text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    let self_key = reply["self"]["static_public_key_hex"]
        .as_str()
        .ok_or("self_key_shape")?;
    let devices = reply["devices"].as_array().ok_or("devices_shape")?;
    let tombstones = reply["tombstones"].as_array().ok_or("tombstones_shape")?;
    if !lowercase_hex(self_key, 64) {
        return Err("self_key_hex");
    }
    let removed = reply["self"].get("removed_from_account");
    match removed {
        None => {}
        Some(Value::Bool(true)) if module_id != "ckbus" => {}
        Some(_) => return Err("self_removed_from_account"),
    }
    if let Some(account) = reply["self"].get("confirmed_account_id") {
        if module_id != "claustrum"
            || removed.is_some()
            || !account.as_str().is_some_and(|id| !id.is_empty())
        {
            return Err("self_confirmed_account_id");
        }
    }
    if let Some(membership) = reply["self"].get("membership") {
        if module_id == "ckbus"
            || removed.is_some()
            || !membership
                .as_str()
                .is_some_and(|text| lowercase_hex(text, 32))
        {
            return Err("self_membership");
        }
    }
    if let Some(app) = reply.get("self_app") {
        if !app["approval_key_fingerprint"]
            .as_str()
            .is_some_and(|text| lowercase_hex(text, 64))
            || app["approval_key_source"] != "self"
            || app["fleet_records"] != true
            || !app["fleet_since_ms"].is_u64()
        {
            return Err("self_app_approval_key_metadata");
        }
        match (
            module_id,
            app.get("approval_key_form"),
            app.get("approval_public_key_b64url"),
        ) {
            ("ckbus", None, None) => {}
            ("claustrum", Some(form), Some(encoded))
                if valid_approval_public_key(form, encoded) => {}
            _ => return Err("self_app_approval_public_key"),
        }
    }
    if let Some(apps) = reply.get("own_apps") {
        let apps = apps.as_array().ok_or("own_apps_shape")?;
        if module_id != "claustrum" || apps.is_empty() {
            return Err("own_apps_scope");
        }
        let mut owners = HashSet::new();
        for app in apps {
            let computer = app["computer"].as_str().ok_or("own_app_computer")?;
            let pairing = app["pairing_id"].as_str().ok_or("own_app_pairing")?;
            if !owners.insert(computer)
                || !devices.iter().any(|row| {
                    row["class"] == "computer"
                        && row["fingerprint"] == computer
                        && row["pairing_id"] == pairing
                })
                || app["fleet_records"] != true
                || !app["fleet_since_ms"].is_u64()
                || !app["approval_key_fingerprint"]
                    .as_str()
                    .is_some_and(|text| lowercase_hex(text, 64))
                || !valid_approval_public_key(
                    &app["approval_key_form"],
                    &app["approval_public_key_b64url"],
                )
            {
                return Err("own_app_metadata");
            }
        }
    }

    let mut device_fingerprints = HashSet::with_capacity(devices.len());
    for device in devices {
        let device = device.as_object().ok_or("device_shape")?;
        let fingerprint = device
            .get("fingerprint")
            .and_then(Value::as_str)
            .ok_or("device_fingerprint")?;
        if !lowercase_hex(fingerprint, 32) {
            return Err("device_fingerprint");
        }
        if !device_fingerprints.insert(fingerprint) {
            return Err("duplicate_device");
        }
        let class = device.get("class").and_then(Value::as_str);
        if !matches!(
            class,
            Some("phone" | "sim" | "app" | "computer" | "unknown")
        ) {
            return Err("device_class");
        }
        if module_id == "ckbus" {
            // The two validated fields are the whole ck-bus projection.
            if device.len() != 2 {
                return Err("ckbus_device_shape");
            }
            continue;
        }
        let pairing_id = device
            .get("pairing_id")
            .and_then(Value::as_str)
            .ok_or("device_pairing_id")?;
        if !(1..=128).contains(&pairing_id.len())
            || !pairing_id.bytes().all(|b| matches!(b, b' '..=b'~'))
        {
            return Err("device_pairing_id");
        }
        // Without the member, the vault takes the phone for one that an older
        // version reports, and accepts a key which the phone registers itself.
        let attested_by = device
            .get("attested_by")
            .map(|kind| AttestedBy::deserialize(kind).is_ok());
        if attested_by != (class == Some("phone")).then_some(true) {
            return Err("device_attested_by");
        }
        match device.get("direct_pairing") {
            None => {}
            Some(Value::Bool(true)) if module_id == "claustrum" && class == Some("phone") => {}
            Some(_) => return Err("device_direct_pairing"),
        }
        match (
            device.get("approval_key_fingerprint"),
            device.get("approval_key_source"),
            device.get("fleet_records"),
            device.get("fleet_since_ms"),
            device.get("approval_key_form"),
            device.get("approval_public_key_b64url"),
        ) {
            (None, None, None, None, None, None) => {}
            (Some(key), Some(source), Some(fleet), Some(since), Some(form), Some(encoded))
                if matches!(
                    (class, source.as_str()),
                    (Some("app"), Some("self" | "vouched")) | (Some("phone"), Some("self"))
                ) && key.as_str().is_some_and(|text| lowercase_hex(text, 64))
                    && matches!(
                        (fleet.as_bool(), since.is_u64(), since.is_null()),
                        (Some(true), true, false) | (Some(false), false, true)
                    )
                    && (class != Some("phone") || form == "p256_sec1")
                    && valid_approval_public_key(form, encoded) => {}
            _ => return Err("device_approval_key"),
        }
        let shares = device
            .get("shares")
            .and_then(Value::as_array)
            .ok_or("shares_shape")?;
        let mut share_names = HashSet::with_capacity(shares.len());
        for share in shares {
            let name = share["share"]
                .as_str()
                .filter(|name| !name.is_empty())
                .ok_or("share_name")?;
            if !share["enabled"].is_boolean() {
                return Err("share_enabled");
            }
            if !share_names.insert(name) {
                return Err("duplicate_share");
            }
        }
    }

    let mut tombstone_fingerprints = HashSet::with_capacity(tombstones.len());
    for tombstone in tombstones {
        let fingerprint = tombstone["fingerprint"]
            .as_str()
            .ok_or("tombstone_fingerprint")?;
        if !lowercase_hex(fingerprint, 32) {
            return Err("tombstone_fingerprint");
        }
        if !tombstone["removal_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
        {
            return Err("tombstone_removal_id");
        }
        if !tombstone_fingerprints.insert(fingerprint) {
            return Err("duplicate_tombstone");
        }
    }

    let Some(returned) = reply.get("returned") else {
        return Ok(());
    };
    let returned = returned
        .as_array()
        .filter(|returned| !returned.is_empty() && module_id != "ckbus")
        .ok_or("returned_shape")?;
    let mut returned_fingerprints = HashSet::with_capacity(returned.len());
    for removal in returned {
        // The vault hands the group's key out again by this list, so a device is
        // in it only while it's paired and not removed.
        let fingerprint = removal["fingerprint"]
            .as_str()
            .filter(|text| device_fingerprints.contains(text))
            .filter(|text| !tombstone_fingerprints.contains(text))
            .ok_or("returned_fingerprint")?;
        if !removal["removal_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty() && !id.contains(":permanent:"))
        {
            return Err("returned_removal_id");
        }
        if !returned_fingerprints.insert(fingerprint) {
            return Err("duplicate_returned");
        }
    }
    Ok(())
}

/// Watch the caller-scoped inventory with the cadence, coalescing and
/// cancellation behavior of `devices_watch`.
pub async fn handle_watch_value(
    runtime: Option<&Arc<RendezvousRuntime>>,
    keypair: Option<&DeviceKeypair>,
    caller: Option<&Principal>,
    value: &Value,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    serve_watch(
        runtime,
        keypair,
        caller,
        value,
        |notice| async move { ctx.emit(notice).await.is_ok() },
        crate::devices_watch::until_ended(runtime, ctx),
        crate::devices_watch::NOTICE_INTERVAL,
        crate::devices_watch::SIGNALLED_BACKSTOP,
    )
    .await
}

/// The watch re-reads when an input can have changed: a roster, tombstone,
/// registry or approval key write (the pairing signal), a sharing switch (the device
/// configuration signal), this computer's removal from its account and its
/// return, or a catalog change that alters a module's sharing declarations.
/// It also re-reads every `backstop`, because writes by another process raise
/// no signal here.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_watch<E, EF>(
    runtime: Option<&Arc<RendezvousRuntime>>,
    keypair: Option<&DeviceKeypair>,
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
    let module_id = match check_request(caller, value, PAIRED_DEVICES_WATCH_OPERATION) {
        Ok(module_id) => module_id,
        Err(refusal) => return refusal,
    };
    let signals = match runtime {
        Some(runtime) => runtime.paired_devices_change_signals(),
        None => crate::devices_watch::ChangeSignals::default(),
    };
    crate::devices_watch::run_on_signals(
        || read_reply(runtime, keypair, module_id),
        emit,
        ended,
        signals,
        interval,
        backstop,
        crate::watch_snapshot::Snapshot::from_value,
    )
    .await
}

pub(crate) fn read_devices(
    store: &FedStore,
    sharing: &crate::runtime::SharingRegistry,
    module_id: &str,
    transiently_tombstoned: impl Fn(PublicKey) -> bool,
) -> Result<Option<PairedDevices>, StoreError> {
    let include_sharing = module_id != "ckbus";
    let snapshot = store.paired_devices_account_snapshot(include_sharing)?;
    let mut devices = Vec::new();
    let mut returned = Vec::new();
    for row in snapshot.devices {
        let state = row.device;
        if !state.entry.effective_verified()
            || state.tombstoned
            || transiently_tombstoned(state.key)
        {
            continue;
        }
        let (class, fingerprint) =
            crate::runtime::device_class_identity(state.entry.device_class, &state.key);
        if let Some(removal) = &row.ended_removal {
            returned.push(PairedTombstone::from_record(state.key, removal));
        }
        devices.push(PairedDevice {
            fingerprint,
            class,
            pairing_id: include_sharing
                .then(|| format!("{}:{}", store.incarnation(), state.ceremony_counter)),
            attested_by: row.attested_by,
            direct_pairing: (module_id == "claustrum" && row.direct_pairing).then_some(true),
            approval_key: row
                .approval_key
                .map(|key| PairedApprovalKey::new(key, true)),
            shares: if include_sharing {
                let Some(shares) =
                    sharing.module_switches(&row.approvals, state.entry.device_class, module_id)
                else {
                    return Ok(None);
                };
                Some(shares)
            } else {
                None
            },
        });
    }
    devices.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    let mut own_apps: Vec<_> = snapshot
        .own_app_keys
        .into_iter()
        .filter(|_| module_id == "claustrum")
        .filter_map(|row| {
            let computer = row.computer.fingerprint();
            let device = devices
                .binary_search_by(|row| row.fingerprint.cmp(&computer))
                .ok()?;
            if devices[device].class != "computer"
                || devices[device].pairing_id.as_deref() != Some(&row.pairing_id)
            {
                return None;
            }
            Some(PairedOwnApp {
                computer,
                pairing_id: row.pairing_id,
                approval_key_fingerprint: row.key.fingerprint(),
                public_key: PairedApprovalPublicKey {
                    approval_key_form: approval_key_form(&row.key),
                    approval_public_key_b64url: URL_SAFE_NO_PAD.encode(row.key.as_bytes()),
                },
                fleet_records: true,
                fleet_since_ms: row.fleet_since_ms,
            })
        })
        .collect();
    own_apps.sort_by(|a, b| a.computer.cmp(&b.computer));
    let mut tombstones: Vec<_> = snapshot
        .tombstones
        .into_iter()
        .map(|(key, record)| PairedTombstone::from_record(key, &record))
        .collect();
    tombstones.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    returned.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    Ok(Some(PairedDevices {
        devices,
        own_apps,
        tombstones,
        returned,
        self_app: snapshot
            .local_approval_key
            .map(|key| PairedApprovalKey::new(key, include_sharing)),
        // Only the vault decides by it, so ck-bus doesn't get it.
        removed_from_account: include_sharing && snapshot.outside_shared_permissions,
        membership: snapshot.membership,
        confirmed_account_id: (module_id == "claustrum")
            .then_some(snapshot.confirmed_account_id)
            .flatten(),
    }))
}

#[cfg(test)]
pub(crate) use tests::{
    desktop_app_paired_devices_cases, desktop_rsa_paired_devices_case,
    strip_desktop_approval_fields_for_legacy_vector,
};
#[cfg(test)]
mod tests;
