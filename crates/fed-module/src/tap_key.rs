//! A device's second key, which signs everyday lasting permissions without
//! asking the person (`tap-key-v1`).
//!
//! The first key, the approval key, signs once that the second one belongs to
//! the same device. That signature is the person's yes, so none of the calls
//! here asks. The second key signs the same statement, which shows that the
//! device really has it. Otherwise a device could register the key of another
//! one and end it there, or keep the other device from registering it. Nothing that Connected Devices checks itself accepts the second
//! key: it goes to the guards of this computer in a list of its own, and they
//! decide what it is enough for.
//!
//! A paired phone or app registers its key over its own session, under the
//! caller rules of `consent_key`. The desktop app of this computer uses the
//! local operations.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::identity::PublicKey;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use subc_client_rs::HandlerOutcome;
use tokio_util::sync::CancellationToken;

use crate::{
    android_attest::Refusal,
    android_proof::{check_key_certificates, AttestedUse},
    approval_public_key::{key_fingerprint, uncompressed_p256_key, ApprovalKey},
    blocking::run_blocking,
    forwarder::DispatchOutcome,
    store::{ConsentKeyRegistration, FedStore, TapKey, TapKeyRefusal, TapKeyRegistration},
    trust_confirmation,
};

pub const REGISTER: &str = "callosum.tap_key_register";
pub const STATUS: &str = "callosum.tap_key_status";
/// The operations of a paired device. They are admitted like those of its first
/// key, without an exposure entry.
pub const PEER_OPERATIONS: &[&str] = &[REGISTER, STATUS];

pub const LOCAL_REGISTER: &str = "callosum.local_tap_key_register";
pub const LOCAL_STATUS: &str = "callosum.local_tap_key_status";

const STATEMENT_VERSION: &str = "ck-tap-key/v1";
/// Far more than the statement needs, which has one fixed length.
const MAX_STATEMENT_BYTES: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    approval_key_fingerprint: String,
    tap_public_key_b64url: String,
    v: String,
}

/// A well-formed statement and the signatures of both keys. Whether the first
/// one is that of the registered first key is decided where that key is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignedTapKey {
    approval_key_fingerprint: String,
    public_key: [u8; 65],
    statement: Vec<u8>,
    signature: Vec<u8>,
    tap_key_signature: Vec<u8>,
}

impl SignedTapKey {
    /// Read `statement`, `signature` and `tap_key_signature` from a call's
    /// parameters.
    fn from_params(params: &Map<String, Value>) -> Result<Self, &'static str> {
        let bytes = |name: &str| {
            params
                .get(name)
                .and_then(Value::as_str)
                .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        };
        let (Some(statement), Some(signature), Some(tap_key_signature)) = (
            bytes("statement"),
            bytes("signature"),
            bytes("tap_key_signature"),
        ) else {
            return Err("statement, signature and tap_key_signature must be unpadded base64url");
        };
        Self::parse(statement, signature, tap_key_signature)
    }

    fn parse(
        statement: Vec<u8>,
        signature: Vec<u8>,
        tap_key_signature: Vec<u8>,
    ) -> Result<Self, &'static str> {
        const MALFORMED: &str = "the statement is not a canonical ck-tap-key/v1 statement";
        if statement.len() > MAX_STATEMENT_BYTES {
            return Err(MALFORMED);
        }
        let parsed: Statement = serde_json::from_slice(&statement).map_err(|_| MALFORMED)?;
        let public_key = URL_SAFE_NO_PAD
            .decode(&parsed.tap_public_key_b64url)
            .ok()
            .and_then(|bytes| uncompressed_p256_key(&bytes))
            .ok_or("the second key must be an uncompressed P-256 point in unpadded base64url")?;
        // Comparing the bytes also refuses other spellings of the same values,
        // another order, a repeated member and white space.
        let is_canonical =
            statement_bytes(&parsed.approval_key_fingerprint, &public_key) == statement;
        let is_fingerprint = parsed.approval_key_fingerprint.len() == 64
            && parsed
                .approval_key_fingerprint
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if parsed.v != STATEMENT_VERSION || !is_fingerprint || !is_canonical {
            return Err(MALFORMED);
        }
        if key_fingerprint(&public_key) == parsed.approval_key_fingerprint {
            return Err("the second key must not be the first one");
        }
        Ok(Self {
            approval_key_fingerprint: parsed.approval_key_fingerprint,
            public_key,
            statement,
            signature,
            tap_key_signature,
        })
    }

    pub(crate) fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Whether the statement is about this first key.
    pub(crate) fn names(&self, first: &ApprovalKey) -> bool {
        key_fingerprint(first.as_bytes()) == self.approval_key_fingerprint
    }

    pub(crate) fn signed_by(&self, first: &ApprovalKey) -> bool {
        first.verify(&self.statement, Some(&self.signature))
    }

    /// Whether the second key itself signed the statement that names it.
    pub(crate) fn signed_by_itself(&self) -> bool {
        ApprovalKey::parse(&self.public_key)
            .is_some_and(|key| key.verify(&self.statement, Some(&self.tap_key_signature)))
    }

    fn fingerprint(&self) -> String {
        key_fingerprint(&self.public_key)
    }
}

/// The exact bytes that both keys sign.
fn statement_bytes(approval_key_fingerprint: &str, tap_public_key: &[u8]) -> Vec<u8> {
    serde_jcs::to_vec(&json!({
        "approval_key_fingerprint": approval_key_fingerprint,
        "tap_public_key_b64url": URL_SAFE_NO_PAD.encode(tap_public_key),
        "v": STATEMENT_VERSION,
    }))
    .expect("strings serialize")
}

/// A refusal in the words of the wire, before it gets its form for a peer or a
/// local caller.
#[derive(Debug, PartialEq, Eq)]
struct Refused {
    code: &'static str,
    message: &'static str,
    reason: Option<&'static str>,
}

impl Refused {
    fn invalid(message: &'static str) -> Self {
        Self {
            code: "tap_key_invalid",
            message,
            reason: None,
        }
    }

    fn unavailable(message: &'static str) -> Self {
        Self {
            code: "tap_key_unavailable",
            message,
            reason: None,
        }
    }

    fn attestation(reason: &'static str) -> Self {
        Self {
            code: "attestation_refused",
            message: "the certificates of this second key were refused",
            reason: Some(reason),
        }
    }
}

impl From<TapKeyRefusal> for Refused {
    fn from(refusal: TapKeyRefusal) -> Self {
        let refused = |message, reason| Self {
            code: "tap_key_refused",
            message,
            reason: Some(reason),
        };
        match refusal {
            TapKeyRefusal::NoApprovalKey => refused(
                "this computer has no approval key for this device",
                "no_approval_key",
            ),
            TapKeyRefusal::OtherApprovalKey => refused(
                "the statement names another approval key",
                "other_approval_key",
            ),
            TapKeyRefusal::Signature => {
                refused("the approval key did not sign this statement", "signature")
            }
            TapKeyRefusal::TapKeySignature => refused(
                "the second key did not sign this statement",
                "tap_key_signature",
            ),
            TapKeyRefusal::FirstKey => {
                Self::invalid("this key is or was an approval key on this computer")
            }
            TapKeyRefusal::CertificatesMissing => Self {
                code: "attestation_required",
                message: "an Android second key must come with its certificates",
                reason: None,
            },
            TapKeyRefusal::CertificatesUnexpected => Self::invalid(
                "params must be exactly {statement, signature, tap_key_signature}, without chain",
            ),
            TapKeyRefusal::NoKeyList => Self {
                code: "attestation_unavailable",
                message: "Google's list of withdrawn keys could not be loaded; try again later",
                reason: None,
            },
            TapKeyRefusal::Revoked => Self::attestation(Refusal::Revoked.as_str()),
        }
    }
}

const NOT_PAIRED: &str = "this device is not paired";
const NOT_STORED: &str = "the second key could not be stored";
const NOT_READ: &str = "the second key could not be read";

fn log_store_error(error: &dyn std::fmt::Display) {
    tracing::warn!(target: "consent", %error, "could not read or store a second key");
}

/// Serve a paired device's admitted call. The caller has checked the session.
pub(crate) async fn serve_peer(
    store: &Arc<FedStore>,
    computer: PublicKey,
    peer: PublicKey,
    pairing_counter: u64,
    method: &str,
    params: &Value,
) -> DispatchOutcome {
    let served = match method {
        REGISTER => register(store, peer, pairing_counter, params).await,
        _ => status(store, peer, pairing_counter, params).await,
    };
    let mut reply = match served {
        Ok(reply) => reply,
        Err(refused) => {
            let mut body = json!({"code": refused.code, "message": refused.message});
            if let Some(reason) = refused.reason {
                body["detail"] = json!({"reason": reason});
            }
            return DispatchOutcome::ModuleError(
                serde_json::to_vec(&body).expect("JSON values serialize"),
            );
        }
    };
    reply["computer"] = json!(computer.to_hex());
    reply["device_fingerprint"] = json!(peer.fingerprint());
    reply["pairing_id"] = json!(crate::store::pairing_id(
        store.incarnation(),
        pairing_counter
    ));
    DispatchOutcome::Response {
        body: serde_json::to_vec(&reply).expect("JSON values serialize"),
        binary: false,
    }
}

async fn register(
    store: &Arc<FedStore>,
    peer: PublicKey,
    pairing_counter: u64,
    params: &Value,
) -> Result<Value, Refused> {
    let Some(params) = params.as_object().filter(|params| {
        params.keys().all(|name| {
            matches!(
                name.as_str(),
                "statement" | "signature" | "tap_key_signature" | "chain"
            )
        })
    }) else {
        return Err(Refused::invalid(
            "params must be {statement, signature, tap_key_signature}, for an Android phone with chain",
        ));
    };
    let request = SignedTapKey::from_params(params).map_err(Refused::invalid)?;
    let certificates = match params.get("chain") {
        None => None,
        Some(chain) => {
            let chain = crate::consent_key::decode_chain(chain).ok_or(Refused::invalid(
                "chain must be 1 to 10 DER certificates, unpadded base64url, and fit into 16 KiB",
            ))?;
            // Whatever refuses the call anyway spares the check of the chain and
            // the request to Google.
            let reader = Arc::clone(store);
            let asked = request.clone();
            let known = run_blocking("second key check", move || {
                reader.tap_key_objection(peer, pairing_counter, &asked)
            })
            .await;
            if let Some(objection) = finished(known, NOT_READ)? {
                return Err(objection_refused(objection));
            }
            let kept =
                check_key_certificates(store, peer, AttestedUse::Tap, request.public_key, chain)
                    .await
                    .map_err(Refused::attestation)?;
            Some(kept)
        }
    };
    let fingerprint = request.fingerprint();
    let writer = Arc::clone(store);
    let written = run_blocking("second key register", move || {
        writer.tap_key_register(
            peer,
            pairing_counter,
            &request,
            certificates.as_ref(),
            fed_core::time::now_ms,
        )
    })
    .await;
    match finished(written, NOT_STORED)? {
        TapKeyRegistration::Stored { state, .. } => {
            let state = match state {
                ConsentKeyRegistration::Registered => "registered",
                ConsentKeyRegistration::AlreadyRegistered => "already_registered",
                ConsentKeyRegistration::Replaced => "replaced",
            };
            tracing::info!(target: "consent", peer_id = %peer.fingerprint(), state,
                "a device sent its second key");
            Ok(json!({"state": state, "fingerprint": fingerprint}))
        }
        objection => Err(objection_refused(objection)),
    }
}

/// The refusal for an answer other than `Stored`.
fn objection_refused(objection: TapKeyRegistration) -> Refused {
    match objection {
        TapKeyRegistration::Refused(refusal) => refusal.into(),
        TapKeyRegistration::Stale | TapKeyRegistration::Stored { .. } => {
            Refused::unavailable(NOT_PAIRED)
        }
    }
}

async fn status(
    store: &Arc<FedStore>,
    peer: PublicKey,
    pairing_counter: u64,
    params: &Value,
) -> Result<Value, Refused> {
    if !is_empty(params) {
        return Err(Refused::invalid("params must be {}"));
    }
    let reader = Arc::clone(store);
    let read = run_blocking("second key status", move || {
        reader.tap_key_status(peer, pairing_counter)
    })
    .await;
    match finished(read, NOT_READ)? {
        Some(Some(key)) => {
            Ok(json!({"state": "registered", "fingerprint": key_fingerprint(&key.public_key)}))
        }
        Some(None) => Ok(json!({"state": "none"})),
        None => Err(Refused::unavailable(NOT_PAIRED)),
    }
}

fn is_empty(params: &Value) -> bool {
    params.as_object().is_some_and(Map::is_empty)
}

/// The result of a store call, whose errors all read alike to the caller.
fn finished<T, E: std::fmt::Display>(
    result: Result<Result<T, cortexkit_store::StoreError>, E>,
    failed: &'static str,
) -> Result<T, Refused> {
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => {
            log_store_error(&error);
            Err(Refused::unavailable(failed))
        }
        Err(error) => {
            log_store_error(&error);
            Err(Refused::unavailable(failed))
        }
    }
}

/// Serve the desktop app of this computer. `app_route` is present only on the
/// route that the daemon stamped as this app's.
pub async fn handle(
    store: Arc<FedStore>,
    app_route: Option<CancellationToken>,
    request: CancellationToken,
    value: &Value,
) -> HandlerOutcome {
    let app = match trust_confirmation::trusted_desktop_route(app_route) {
        Ok(route) => route,
        Err(refusal) => return refusal,
    };
    let served = match value["method"].as_str() {
        Some(LOCAL_REGISTER) => local_register(store, app, request, &value["params"]).await,
        Some(LOCAL_STATUS) if is_empty(&value["params"]) => local_status(store).await,
        _ => Err(Refused::invalid("params must be {}")),
    };
    match served {
        Ok(reply) => HandlerOutcome::Response(reply.to_string().into_bytes()),
        Err(refused) => {
            let code = format!("fed_{}", refused.code);
            let message = refused.message.to_owned();
            match refused.reason {
                Some(reason) => HandlerOutcome::ErrorWithDetail {
                    code,
                    message,
                    detail: json!({"reason": reason}),
                },
                None => HandlerOutcome::Error { code, message },
            }
        }
    }
}

async fn local_register(
    store: Arc<FedStore>,
    app: CancellationToken,
    request: CancellationToken,
    params: &Value,
) -> Result<Value, Refused> {
    let Some(params) = params.as_object().filter(|params| {
        params.keys().all(|name| {
            matches!(
                name.as_str(),
                "statement" | "signature" | "tap_key_signature"
            )
        })
    }) else {
        return Err(Refused::invalid(
            "params must be exactly {statement, signature, tap_key_signature}",
        ));
    };
    let signed = SignedTapKey::from_params(params).map_err(Refused::invalid)?;
    let public_key = signed.public_key().to_vec();
    let written = run_blocking("local second key register", move || {
        store.local_tap_key_register(&signed, fed_core::time::now_ms, || {
            !app.is_cancelled() && !request.is_cancelled()
        })
    })
    .await;
    match finished(written, NOT_STORED)? {
        TapKeyRegistration::Stored { registered_ms, .. } => Ok(local_reply(Some(&TapKey {
            public_key,
            registered_ms,
        }))),
        TapKeyRegistration::Refused(refusal) => Err(refusal.into()),
        TapKeyRegistration::Stale => Err(Refused::unavailable("the route or request closed")),
    }
}

async fn local_status(store: Arc<FedStore>) -> Result<Value, Refused> {
    let read = run_blocking("local second key status", move || store.local_tap_key()).await;
    finished(read, NOT_READ).map(|key| local_reply(key.as_ref()))
}

fn local_reply(key: Option<&TapKey>) -> Value {
    match key {
        Some(key) => json!({
            "registered": true,
            "fingerprint": key_fingerprint(&key.public_key),
            "registered_at_ms": key.registered_ms,
        }),
        None => json!({"registered": false}),
    }
}

/// Statements as an app makes them. The operations are tested beside those of
/// the first key, with the same paired devices.
#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};

    pub(crate) fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    pub(crate) fn public_key(seed: u8) -> [u8; 65] {
        let point = signing_key(seed).verifying_key().to_encoded_point(false);
        point.as_bytes().try_into().unwrap()
    }

    pub(crate) fn sign(seed: u8, message: &[u8]) -> Vec<u8> {
        let signature: Signature = signing_key(seed).sign(message);
        signature.to_der().as_bytes().to_vec()
    }

    /// The parameters for the second key `tap` of the first key `first`, which
    /// signs with `sign_first`.
    pub(crate) fn params(
        first: &[u8],
        tap: u8,
        sign_first: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Value {
        let statement = statement_bytes(&key_fingerprint(first), &public_key(tap));
        json!({
            "statement": URL_SAFE_NO_PAD.encode(&statement),
            "signature": URL_SAFE_NO_PAD.encode(sign_first(&statement)),
            "tap_key_signature": URL_SAFE_NO_PAD.encode(sign(tap, &statement)),
        })
    }

    /// The same for two P-256 keys, already read.
    pub(crate) fn signed(first: u8, tap: u8) -> SignedTapKey {
        let params = params(&public_key(first), tap, |bytes| sign(first, bytes));
        SignedTapKey::from_params(params.as_object().unwrap()).unwrap()
    }
}
