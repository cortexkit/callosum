//! The paired-session operations for managing an approval key.
//!
//! Phone sessions require current-session release proof
//! (`build_class: production`). A paired app can read or remove its key and
//! answer presence requests, but its key must be vouched for by a computer.
//! An Android phone sends its key's certificates along. They show that the key
//! asks the person before every signature; an iPhone has nothing like them.
//! None of these peer operations are forwarded to the daemon or served locally.
//!
//! The operations of the device's second key (`tap_key`) have the caller rule
//! of the status read, and are admitted and served here with the others.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_store::StoreError;
use fed_core::identity::PublicKey;
use serde_json::{json, Value};
use subc_protocol::approver::{ApproverAlg, ApproverKey, ApproverKind};
use tokio_util::sync::CancellationToken;

use crate::android_attest::Refusal;
use crate::approval_public_key::{ApprovalKey, KeyKind};
use crate::config_consent::ModuleService;
use crate::consent_statement::{key_fingerprint, uncompressed_p256_key};
use crate::forwarder::{CallSurfaceKind, DispatchOutcome};
use crate::presence::PresenceRegistry;
use crate::store::{ConsentKeyRegistration, FedStore, PhoneKeyRegistration, SessionProofRow};

/// The module these operations are addressed to.
pub const MODULE: &str = "callosum";
/// Register (or replace) the phone's config-approval key.
pub const REGISTER_OPERATION: &str = "callosum.consent_key_register";
/// Read the registered key's fingerprint.
pub const STATUS_OPERATION: &str = "callosum.consent_key_status";
/// Remove the key held by the calling device's current pairing.
pub const REMOVE_OPERATION: &str = "callosum.consent_key_remove";
/// Read whether the service counts the registered approval key.
pub const STANDING_OPERATION: &str = "callosum.approval_key_standing";
/// The fixed list of operations admitted without an exposure entry.
pub const PHONE_CONSENT_KEY_OPERATIONS: &[&str] = &[
    REGISTER_OPERATION,
    STATUS_OPERATION,
    REMOVE_OPERATION,
    STANDING_OPERATION,
];

/// Whether a call names an operation of a device's first or second key.
pub fn is_phone_consent_key_call(module: &str, surface: CallSurfaceKind, name: &str) -> bool {
    module == MODULE
        && surface == CallSurfaceKind::Management
        && (PHONE_CONSENT_KEY_OPERATIONS.contains(&name)
            || crate::tap_key::PEER_OPERATIONS.contains(&name))
}

/// Built-in operations whose caller rule takes the place of exposure.
pub(crate) fn is_approval_operation(module: &str, surface: CallSurfaceKind, name: &str) -> bool {
    is_phone_consent_key_call(module, surface, name)
        || crate::runtime::phone_management::operation(module, surface, name).is_some()
        || (module == MODULE
            && surface == CallSurfaceKind::Management
            && matches!(
                name,
                crate::presence::ANSWER | crate::presence::WATCH | crate::presence::REQUEST_STATUS
            ))
}

/// Registration and removal go through the serving ledger, so a retried
/// effect replays its recorded reply; status is a query.
pub fn is_mutating(name: &str) -> bool {
    matches!(
        name,
        REGISTER_OPERATION | REMOVE_OPERATION | crate::tap_key::REGISTER
    )
}

pub(crate) fn approval_operation_is_mutating(name: &str) -> bool {
    is_mutating(name) || crate::runtime::phone_management::requires_ledger(name)
}

/// The caller rule, read from the bind identity callosum stamps for the peer's
/// current session: a `fed-phone:` harness (the live roster class is phone)
/// and `build_class: production` (this session's release-build proof
/// verified).
pub fn identity_admits(identity: &subc_protocol::BindIdentity) -> bool {
    identity.harness.starts_with("fed-phone:")
        && identity.build_class.as_deref() == Some(subc_protocol::BUILD_CLASS_PRODUCTION)
}

pub(crate) fn approval_identity_admits(identity: &subc_protocol::BindIdentity, name: &str) -> bool {
    identity_admits(identity)
        || (name != REGISTER_OPERATION
            && !crate::runtime::phone_management::reserved(name)
            && identity.harness.starts_with("fed-app:"))
}

pub(crate) fn approval_class_admits(class: Option<crate::roster::DeviceClass>, name: &str) -> bool {
    use crate::roster::DeviceClass;
    class == Some(DeviceClass::Phone)
        || (name != REGISTER_OPERATION
            && !crate::runtime::phone_management::reserved(name)
            && class == Some(DeviceClass::App))
}

/// Add the phone's operations under module `callosum` to a catalog snapshot being
/// sent to a session the caller rule admits. `module_version` is used only
/// when the snapshot has no `callosum` entry yet.
pub fn add_to_snapshot(snapshot: &mut Value, module_version: &str) {
    add_key_operations(snapshot, module_version, PHONE_CONSENT_KEY_OPERATIONS);
    add_key_operations(snapshot, module_version, crate::tap_key::PEER_OPERATIONS);
}

pub(crate) fn add_app_operations_to_snapshot(snapshot: &mut Value, module_version: &str) {
    add_key_operations(
        snapshot,
        module_version,
        &[STATUS_OPERATION, REMOVE_OPERATION, STANDING_OPERATION],
    );
    add_key_operations(snapshot, module_version, crate::tap_key::PEER_OPERATIONS);
}

fn add_key_operations(snapshot: &mut Value, module_version: &str, names: &[&str]) {
    let operations = names
        .iter()
        .map(|name| {
            json!({
                "name": name,
                "kind": if is_mutating(name) { "mutate" } else { "query" },
            })
        })
        .collect::<Vec<_>>();
    add_management_operations(snapshot, module_version, operations);
}

pub(crate) fn add_management_operations(
    snapshot: &mut Value,
    module_version: &str,
    operations: Vec<Value>,
) {
    let Some(modules) = snapshot.get_mut("modules").and_then(Value::as_array_mut) else {
        return;
    };
    if let Some(module) = modules
        .iter_mut()
        .find(|module| module["module_id"] == MODULE)
    {
        let management = module
            .as_object_mut()
            .expect("snapshot modules are objects")
            .entry("management")
            .or_insert_with(|| json!({"operations": []}));
        if let Some(listed) = management["operations"].as_array_mut() {
            for operation in operations {
                if !listed
                    .iter()
                    .any(|existing| existing["name"] == operation["name"])
                {
                    listed.push(operation);
                }
            }
        }
    } else {
        modules.push(json!({
            "module_id": MODULE,
            "module_version": module_version,
            "management": {"operations": operations},
        }));
    }
}

/// A registration or vouch can end while the service is busy. Check `live`
/// again immediately before submitting the offer.
#[async_trait::async_trait]
pub trait LiveApproverOffers: Send + Sync {
    async fn before_registration(&self) -> bool;
    async fn offer_live(
        &self,
        device: ApproverKey,
        added_by: Option<PublicKey>,
        live: &(dyn Fn() -> bool + Send + Sync),
    );
    /// See [`crate::approvers::Approvers::standing`].
    async fn standing(&self, key: &str, device: Option<&str>) -> Option<&'static str>;
}

pub(crate) async fn standing_reply(
    key: Option<&ApprovalKey>,
    approvers: Option<&dyn LiveApproverOffers>,
    device: Option<&str>,
) -> Value {
    let Some(key) = key else {
        return json!({"approving": "no_key"});
    };
    let fingerprint = key.fingerprint();
    let standing = match approvers {
        Some(approvers) => approvers.standing(&fingerprint, device).await,
        None => None,
    };
    json!({"approving": standing.unwrap_or("not_known"), "fingerprint": fingerprint})
}

pub(crate) fn approver_alg(key: &ApprovalKey) -> Option<ApproverAlg> {
    match key.kind() {
        KeyKind::P256 => Some(ApproverAlg::P256),
        KeyKind::Rsa2048 => Some(ApproverAlg::Rsa2048),
        _ => None,
    }
}

/// Serves the key operations for an admitted device.
pub struct ConsentKeys {
    store: Arc<FedStore>,
    computer: PublicKey,
    approvers: Option<Arc<dyn LiveApproverOffers>>,
}

impl ConsentKeys {
    pub fn new(store: Arc<FedStore>, computer: PublicKey) -> Self {
        Self {
            store,
            computer,
            approvers: None,
        }
    }

    pub fn with_approvers(mut self, approvers: Arc<dyn LiveApproverOffers>) -> Self {
        self.approvers = Some(approvers);
        self
    }

    /// Serve one admitted call. `body` is the canonical management body
    /// (`{"method", "params"}`); `peer_name` names the phone in the
    /// replacement notice; `notices` reaches Core's management route.
    pub async fn serve(
        &self,
        peer: PublicKey,
        pairing_counter: Option<u64>,
        peer_name: &str,
        body: &[u8],
        notices: Arc<dyn ModuleService>,
        presence: Option<&Arc<PresenceRegistry>>,
    ) -> DispatchOutcome {
        self.serve_with_offer_session(
            peer,
            pairing_counter,
            peer_name,
            body,
            notices,
            presence,
            None,
        )
        .await
    }

    /// Calls recorded for replay can complete after the session closes. The
    /// session token gates only the offer, not registration or the recorded reply.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn serve_with_offer_session(
        &self,
        peer: PublicKey,
        pairing_counter: Option<u64>,
        peer_name: &str,
        body: &[u8],
        notices: Arc<dyn ModuleService>,
        presence: Option<&Arc<PresenceRegistry>>,
        offer_session: Option<&CancellationToken>,
    ) -> DispatchOutcome {
        let Ok(request) = serde_json::from_slice::<Value>(body) else {
            return invalid("the call body is not JSON");
        };
        let Some(pairing_counter) = pairing_counter else {
            return unavailable("this device session has no current pairing");
        };
        let params = &request["params"];
        match request["method"].as_str() {
            Some(REGISTER_OPERATION) => {
                self.register(
                    peer,
                    pairing_counter,
                    peer_name,
                    params,
                    notices,
                    presence,
                    offer_session,
                )
                .await
            }
            Some(method @ (STATUS_OPERATION | STANDING_OPERATION)) => {
                self.status(peer, pairing_counter, params, method == STANDING_OPERATION)
                    .await
            }
            Some(REMOVE_OPERATION) => remove(peer, pairing_counter, params, presence).await,
            Some(method @ (crate::tap_key::REGISTER | crate::tap_key::STATUS)) => {
                crate::tap_key::serve_peer(
                    &self.store,
                    self.computer,
                    peer,
                    pairing_counter,
                    method,
                    params,
                )
                .await
            }
            _ => invalid("unknown consent key operation"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn register(
        &self,
        peer: PublicKey,
        pairing_counter: u64,
        peer_name: &str,
        params: &Value,
        notices: Arc<dyn ModuleService>,
        presence: Option<&Arc<PresenceRegistry>>,
        offer_session: Option<&CancellationToken>,
    ) -> DispatchOutcome {
        let Some(params) = params.as_object().filter(|params| {
            params.contains_key("public_key")
                && params
                    .keys()
                    .all(|name| matches!(name.as_str(), "public_key" | "chain"))
        }) else {
            return invalid("params must be {public_key}, for an Android phone with chain");
        };
        let Some(key) = params
            .get("public_key")
            .and_then(Value::as_str)
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
            .and_then(|bytes| uncompressed_p256_key(&bytes))
        else {
            return invalid(
                "public_key must be an uncompressed SEC1 P-256 public key, unpadded base64url",
            );
        };
        let kind = Arc::clone(&self.store);
        let android = match crate::blocking::run_blocking("proof kind read", move || {
            kind.session_proof_row(peer)
        })
        .await
        {
            Ok(Ok(SessionProofRow::Android(..))) => true,
            Ok(Ok(SessionProofRow::AppAttest(..) | SessionProofRow::Absent)) => false,
            Ok(Err(_)) | Err(_) => return unavailable("the approval key could not be stored"),
        };
        let certificates = match (android, params.get("chain")) {
            (false, None) => None,
            (false, Some(_)) => {
                return invalid("params must be exactly {public_key}, without chain")
            }
            (true, None) => return certificates_missing(),
            (true, Some(chain)) => {
                let Some(chain) = decode_chain(chain) else {
                    return invalid(
                        "chain must be 1 to 10 DER certificates, unpadded base64url, and fit into 16 KiB",
                    );
                };
                let usage = crate::android_proof::AttestedUse::Approval;
                match crate::android_proof::check_key_certificates(
                    &self.store,
                    peer,
                    usage,
                    key,
                    chain,
                )
                .await
                {
                    Ok(kept) => Some(kept),
                    Err(reason) => return attestation_refused(reason),
                }
            }
        };
        if let Some(approvers) = &self.approvers {
            if !approvers.before_registration().await {
                return unavailable("could not read the current approval keys");
            }
        }
        let register = move |store: &FedStore| {
            store.phone_key_register(
                peer,
                pairing_counter,
                &key,
                certificates.as_ref(),
                fed_core::time::now_ms,
            )
        };
        let registered = match presence {
            Some(presence) => {
                presence
                    .write_key(peer, register, |registered| match registered {
                        PhoneKeyRegistration::Stored(outcome, pairing) => {
                            Some(((*outcome).into(), pairing.clone()))
                        }
                        _ => None,
                    })
                    .await
            }
            // Without the registry no watch or request can be open.
            None => {
                let store = Arc::clone(&self.store);
                crate::blocking::run_blocking("consent key register", move || register(&store))
                    .await
                    .unwrap_or_else(|error| Err(StoreError::Backend(error.to_string())))
            }
        };
        let (outcome, pairing) = match registered {
            Ok(PhoneKeyRegistration::Stored(outcome, pairing)) => (outcome, pairing),
            Ok(PhoneKeyRegistration::NotPaired) => return unavailable("this phone is not paired"),
            Ok(PhoneKeyRegistration::CertificatesMissing) => return certificates_missing(),
            // The proof changed since this session began, which is about to end.
            Ok(PhoneKeyRegistration::ProofNotAccepted) => {
                return unavailable("this phone has no accepted proof any more")
            }
            Ok(PhoneKeyRegistration::NoKeyList) => {
                tracing::info!(target: "consent", peer_id = %peer.fingerprint(),
                    "could not store the approval key of an Android phone without Google's list of withdrawn keys");
                return module_error(
                    "attestation_unavailable",
                    "Google's list of withdrawn keys could not be loaded; try again later",
                );
            }
            Ok(PhoneKeyRegistration::Revoked) => {
                tracing::info!(target: "consent", peer_id = %peer.fingerprint(),
                    "refused the approval key of an Android phone because Google withdrew one of its certificates");
                return attestation_refused(Refusal::Revoked.as_str());
            }
            Ok(PhoneKeyRegistration::SecondKey) => {
                return invalid(
                    "public_key is or was the second key of a device, which can't approve anything here",
                )
            }
            Err(error) => {
                tracing::warn!(target: "consent", %error,
                    "could not store the approval key of a device");
                return unavailable("the approval key could not be stored");
            }
        };
        let fingerprint = key_fingerprint(&key);
        let state = match outcome {
            ConsentKeyRegistration::Registered => "registered",
            ConsentKeyRegistration::AlreadyRegistered => "already_registered",
            ConsentKeyRegistration::Replaced => "replaced",
        };
        tracing::info!(target: "consent", peer_id = %peer.fingerprint(), state,
            "a phone sent its approval key");
        if let (Some(approvers), Some(session)) = (&self.approvers, offer_session) {
            let offer = ApproverKey::paired(
                ApproverKind::Phone,
                ApproverAlg::P256,
                URL_SAFE_NO_PAD.encode(key),
                peer.to_hex(),
                pairing.clone(),
                None,
            );
            let live = || !session.is_cancelled();
            tokio::select! { biased;
                () = session.cancelled() => {},
                () = approvers.offer_live(offer, None, &live) => {},
            }
        }
        if outcome == ConsentKeyRegistration::Replaced {
            let peer_name = peer_name.to_owned();
            let store = Arc::clone(&self.store);
            let notice = async move {
                post_replacement_notice(&store, notices.as_ref(), peer, &peer_name).await;
            };
            // The key is stored, and the phone may need it for a prompt that
            // is on its screen now. Don't make it wait for the notice.
            match presence {
                Some(presence) => presence.spawn_tracked(notice),
                None => notice.await,
            }
        }
        respond(json!({
            "state": state,
            "fingerprint": fingerprint,
            "computer": self.computer.to_hex(),
            "device_fingerprint": peer.fingerprint(),
            "pairing_id": pairing,
        }))
    }

    async fn status(
        &self,
        peer: PublicKey,
        pairing_counter: u64,
        params: &Value,
        standing: bool,
    ) -> DispatchOutcome {
        let refuse = |message, bad_params| {
            if standing {
                let refusal = if bad_params {
                    crate::tap_key::Refused::invalid(message)
                } else {
                    crate::tap_key::Refused::unavailable(message)
                };
                refusal.into_peer_error()
            } else if bad_params {
                invalid(message)
            } else {
                unavailable(message)
            }
        };
        if !params.as_object().is_some_and(|params| params.is_empty()) {
            return refuse("params must be {}", true);
        }
        let store = Arc::clone(&self.store);
        let pairing = crate::store::pairing_id(store.incarnation(), pairing_counter);
        let read = crate::blocking::run_blocking("consent key status", move || {
            store.consent_key_status_with_fleet(peer, pairing_counter)
        })
        .await;
        match read {
            Ok(Ok(Some(key))) if standing => {
                let device = peer.to_hex();
                respond(
                    standing_reply(
                        key.as_ref().map(|key| &key.key),
                        self.approvers.as_deref(),
                        Some(&device),
                    )
                    .await,
                )
            }
            Ok(Ok(Some(key))) => {
                let mut reply = json!({
                    "state": if key.is_some() { "registered" } else { "none" },
                    "computer": self.computer.to_hex(),
                    "device_fingerprint": peer.fingerprint(),
                    "pairing_id": pairing,
                });
                if let Some(key) = key {
                    reply["fingerprint"] = json!(key.key.fingerprint());
                    reply["fleet_records"] = json!(key.fleet.fleet_records);
                    reply["fleet_since_ms"] = json!(key.fleet.fleet_since_ms);
                }
                respond(reply)
            }
            Ok(Ok(None)) => refuse("this device is not paired", false),
            Ok(Err(error)) => {
                tracing::warn!(target: "consent", %error,
                    "could not read the approval key of a device");
                refuse("the approval key could not be read", false)
            }
            Err(_) => refuse("the approval key could not be read", false),
        }
    }
}

/// The certificates in a `chain` member.
pub(crate) fn decode_chain(chain: &Value) -> Option<Vec<Vec<u8>>> {
    let chain = chain
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()?;
    fed_core::pairing::decode_android_chain(chain.into_iter())
}

#[cfg(test)]
pub(crate) fn strip_fleet_for_legacy_vector(row: &mut Value) {
    let row = row
        .as_object_mut()
        .expect("approval key vector reply object");
    row.remove("fleet_records");
    row.remove("fleet_since_ms");
}

async fn remove(
    peer: PublicKey,
    pairing_counter: u64,
    params: &Value,
    presence: Option<&Arc<PresenceRegistry>>,
) -> DispatchOutcome {
    if !params.as_object().is_some_and(|params| params.is_empty()) {
        return invalid("params must be {}");
    }
    let Some(presence) = presence else {
        return unavailable("the approval key could not be removed");
    };
    match presence.remove_key(peer, pairing_counter).await {
        Ok(Some(removed)) => respond(json!({"state": if removed { "removed" } else { "none" }})),
        Ok(None) => unavailable("this device is not paired"),
        Err(error) => {
            tracing::warn!(target: "consent", %error,
                "could not remove the approval key of a device");
            unavailable("the approval key could not be removed")
        }
    }
}

/// Tell the person a device replaced its approval key. The registration has
/// already committed, and a failed post never undoes it. The notice key is per
/// device, so a later replacement updates the same notice.
pub(crate) async fn post_replacement_notice(
    store: &Arc<FedStore>,
    notices: &dyn ModuleService,
    peer: PublicKey,
    peer_name: &str,
) {
    let device = peer.fingerprint();
    let notice = crate::notice::attention(
        &format!("{peer_name} registered a new approval key"),
        format!("consent-key:{device}"),
    );
    crate::notice::post(store, notices, notice).await;
}

fn respond(value: Value) -> DispatchOutcome {
    DispatchOutcome::Response {
        body: serde_json::to_vec(&value).expect("JSON values serialize"),
        binary: false,
    }
}

fn module_error(code: &str, message: &str) -> DispatchOutcome {
    DispatchOutcome::ModuleError(
        serde_json::to_vec(&json!({"code": code, "message": message}))
            .expect("JSON values serialize"),
    )
}

fn certificates_missing() -> DispatchOutcome {
    module_error(
        "attestation_required",
        "an Android approval key must prove that it asks for the person",
    )
}

/// The certificates don't show what an approval key needs. The key that the
/// phone has registered stays.
fn attestation_refused(reason: &str) -> DispatchOutcome {
    DispatchOutcome::ModuleError(
        serde_json::to_vec(&json!({
            "code": "attestation_refused",
            "message": "the certificates of this approval key were refused",
            "detail": {"reason": reason},
        }))
        .expect("JSON values serialize"),
    )
}

fn invalid(message: &str) -> DispatchOutcome {
    module_error("consent_key_invalid", message)
}

fn unavailable(message: &str) -> DispatchOutcome {
    module_error("consent_key_unavailable", message)
}

#[cfg(test)]
#[path = "consent_key_tests.rs"]
pub(crate) mod tests;
