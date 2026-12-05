//! The joining computer's half of adding a whole computer to an account in one step
//! (device approval r4, a "computer pair").
//!
//! `ck account` drives the cloud requests and signs with the account machine key, which the
//! vault holds. Connected Devices' own keys never leave this process, so `ck account` calls
//! these four direct-only operations (`ck callosum join material|proofs|adopt|status`):
//!
//! 1. `material`: this computer's public keys, platform, push-seal key and capabilities, staged
//!    before the browser sign-in so a missing Connected Devices fails before it.
//! 2. `proofs`: Connected Devices' two possession proofs for the pair challenge. The lines are
//!    built here from structured fields, over this computer's own keys and the material staged
//!    in step 1, never from bytes the caller sends.
//! 3. `adopt`: take custody of the registered enrollment, saved as this computer's own pending
//!    enrollment so the shipped status, collect and install code finishes it.
//! 4. `status`: one status round of that enrollment, collecting and installing once it is
//!    approved. `ck account` calls it each time it checks its own half.
//!
//! The operations are as trusted as `ck callosum enroll`: any program run by the person can
//! call them. Two checks keep a stray caller from joining this computer to an account other
//! than the one this computer's vault signed into: `proofs` signs only alongside this
//! computer's own machine key (read from the vault), and `adopt` accepts only the enrollment
//! of the account and challenge `proofs` last signed for.

use std::sync::Arc;

use cortexkit_fed_client::enrollment::{
    EnrollmentError, EnrollmentOutcome, EnrollmentStore, PendingEnrollment, PushSealProvider,
};
use fed_core::rdv::{
    approval_wire::EnrollmentView,
    device_approval::{Challenge, PairApprovalFingerprint, PairMetadata, PairProof, PairProofTag},
    message::prove_pair_lines,
    FED_SERVE_CAPABILITY,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;

use crate::{
    secret_ops::Context,
    secret_source::PushSealVault,
    subc::{LocalManagementCall, OwnKeyReadError},
};

pub const MATERIAL: &str = "callosum.join_material";
pub const PROOFS: &str = "callosum.join_proofs";
pub const ADOPT: &str = "callosum.join_adopt";
pub const STATUS: &str = "callosum.join_status";

/// The vault credential holding this computer's account machine key, minted by `ck account
/// login` before it asks for the material. A replaced key takes the next number, and `ck
/// account` grants Connected Devices a read on it in the same step.
pub const MACHINE_KEY_CREDENTIAL_ID: &str = "signing:ck-account-machine:1";

/// Kept in the enrollment state table: the staged push-seal key, and once proofs were made,
/// what they were made for.
const ATTEMPT_FIELD: &str = "pair_join_attempt";

/// Refused: nothing was saved and the same input will be refused again.
pub const REFUSED: &str = "fed_join_refused";

pub fn is_operation(operation: &str) -> bool {
    matches!(operation, MATERIAL | PROOFS | ADOPT | STATUS)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    push_seal_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signed: Option<Signed>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    account: String,
    challenge_id: String,
    machine_ed25519_pubkey_hex: String,
}

#[derive(Serialize)]
struct Material {
    /// The rendezvous base this computer uses, so the registration goes where its device
    /// half will later collect.
    rendezvous_url: String,
    x25519_pubkey_hex: String,
    ed25519_pubkey_hex: String,
    platform: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    push_seal_pubkey_hex: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofsParams {
    account: String,
    flow_id: String,
    challenge_id: String,
    nonce: String,
    expires_at_ms: String,
    server_eph_x25519_pubkey: String,
    pair_approval_fingerprint: String,
    metadata_sha256: String,
    machine_ed25519_pubkey_hex: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdoptParams {
    status: String,
    enrollment: EnrollmentView,
    device_enrollment_token: String,
    challenge_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoParams {}

enum JoinError {
    /// Nothing was saved; retrying the same input is refused again.
    Refused(String, Option<Value>),
    /// The vault, the store or the cloud did not answer; retrying may succeed.
    Unavailable(String),
}

fn refused(message: impl Into<String>) -> JoinError {
    JoinError::Refused(message.into(), None)
}

fn unavailable(message: impl ToString) -> JoinError {
    JoinError::Unavailable(message.to_string())
}

/// Runs one operation; the caller holds the context's writer lock, which serializes these
/// with enrollment and withdrawal over the same staged state.
pub(crate) async fn handle(
    context: &Arc<Context>,
    operation: &str,
    params: Value,
) -> HandlerOutcome {
    let result = match operation {
        MATERIAL => match decode::<NoParams>(params) {
            Ok(_) => material(context).await,
            Err(refusal) => Err(refusal),
        },
        PROOFS => match decode::<ProofsParams>(params) {
            Ok(params) => proofs(context, params).await,
            Err(refusal) => Err(refusal),
        },
        ADOPT => match decode::<AdoptParams>(params) {
            Ok(params) => adopt(context, params).await,
            Err(refusal) => Err(refusal),
        },
        STATUS => match decode::<NoParams>(params) {
            Ok(_) => status(context).await,
            Err(refusal) => Err(refusal),
        },
        _ => return error(REFUSED, "unknown join operation", None),
    };
    match result {
        Ok(value) => HandlerOutcome::Response(serde_json::to_vec(&value).expect("join reply")),
        Err(JoinError::Refused(message, detail)) => error(REFUSED, &message, detail),
        Err(JoinError::Unavailable(message)) => error("fed_target_unavailable", &message, None),
    }
}

fn decode<T: serde::de::DeserializeOwned>(params: Value) -> Result<T, JoinError> {
    serde_json::from_value(params)
        .map_err(|error| refused(format!("invalid join parameters: {error}")))
}

fn error(code: &str, message: &str, detail: Option<Value>) -> HandlerOutcome {
    match detail {
        Some(detail) => HandlerOutcome::ErrorWithDetail {
            code: code.into(),
            message: message.into(),
            detail,
        },
        None => HandlerOutcome::Error {
            code: code.into(),
            message: message.into(),
        },
    }
}

fn vault(context: &Context) -> Result<&Arc<dyn LocalManagementCall>, JoinError> {
    context
        .vault
        .as_ref()
        .ok_or_else(|| unavailable("the vault is not connected yet"))
}

/// This computer's account machine key, as the vault holds it.
async fn machine_key(context: &Context) -> Result<String, JoinError> {
    match crate::subc::read_own_public_key(vault(context)?.as_ref(), MACHINE_KEY_CREDENTIAL_ID)
        .await
    {
        Ok((public, _)) => Ok(public),
        Err(OwnKeyReadError::NotFound(_)) => Err(refused(
            "this computer has no account machine key yet; sign in with ck account first",
        )),
        Err(OwnKeyReadError::Failed(reason)) => Err(unavailable(reason)),
    }
}

fn push(context: &Context) -> PushSealVault {
    PushSealVault {
        secrets: Arc::clone(&context.secrets),
        device_key_path: context.device_key_path.clone(),
    }
}

fn client(context: &Context) -> cortexkit_fed_client::enrollment::EnrollmentClient {
    crate::cli::enrollment::client(context.secrets.clone(), &context.device_key_path)
        .with_insecure_http(context.allow_insecure_enrollment)
}

async fn blocking<T: Send + 'static>(
    label: &'static str,
    work: impl FnOnce() -> Result<T, JoinError> + Send + 'static,
) -> Result<T, JoinError> {
    crate::blocking::run_blocking(label, work)
        .await
        .map_err(|_| unavailable("local join step could not complete"))?
}

fn read_attempt(context: &Context) -> Result<Option<Attempt>, JoinError> {
    match context.secrets.store().enrollment_field(ATTEMPT_FIELD) {
        Ok(None) | Ok(Some(Value::Null)) => Ok(None),
        Ok(Some(value)) => serde_json::from_value(value)
            .map(Some)
            .map_err(|error| unavailable(format!("unreadable join attempt: {error}"))),
        Err(error) => Err(unavailable(error)),
    }
}

fn write_attempt(context: &Context, attempt: Option<&Attempt>) -> Result<(), JoinError> {
    let value = attempt.map_or(Value::Null, |attempt| json!(attempt));
    context
        .secrets
        .store()
        .set_enrollment_field(ATTEMPT_FIELD, &value)
        .map_err(unavailable)
}

/// Capabilities and platform are the same values `ck callosum enroll` sends.
fn capabilities() -> Vec<String> {
    vec![FED_SERVE_CAPABILITY.to_owned()]
}

fn platform() -> String {
    std::env::consts::OS.to_owned()
}

async fn material(context: &Arc<Context>) -> Result<Value, JoinError> {
    match context.secrets.optional_authentication_credential() {
        Ok(None) => {}
        Ok(Some(_)) => return Err(refused("this computer has already joined an account")),
        Err(reason) => return Err(refused(reason)),
    }
    if let Some(saved) = client(context).saved_pending().await.map_err(unavailable)? {
        return Err(JoinError::Refused(
            "this computer is already waiting for a join to be approved".into(),
            Some(json!({"enrollment_id": saved.enrollment.enrollment_id})),
        ));
    }
    machine_key(context).await?;
    let context_for_store = Arc::clone(context);
    let push_key = blocking("stage join material", move || {
        let context = context_for_store;
        let push = push(&context);
        // Reuse the key a previous call staged, so every retry before the registration
        // offers the same material.
        if let Some(Attempt {
            push_seal_pubkey_hex: Some(public),
            ..
        }) = read_attempt(&context)?
        {
            if push.find_staged(&public).map_err(unavailable)?.is_some() {
                return Ok(public);
            }
        }
        let public = push.stage().map_err(unavailable)?.to_hex();
        // Keep the staged key through any pruning until an enrollment record owns it,
        // as a plain enrollment does before its registration request.
        EnrollmentStore::mark_enrollment_submission(context.secrets.as_ref(), &public)
            .map_err(unavailable)?;
        write_attempt(
            &context,
            Some(&Attempt {
                push_seal_pubkey_hex: Some(public.clone()),
                signed: None,
            }),
        )?;
        Ok(public)
    })
    .await?;
    let keys = context.secrets.keypair();
    Ok(json!(Material {
        rendezvous_url: context.control_url.trim_end_matches('/').to_owned(),
        x25519_pubkey_hex: keys.public().to_hex(),
        ed25519_pubkey_hex: keys
            .cloud_signing_public_hex()
            .ok_or_else(|| unavailable("this computer has no signing key"))?,
        platform: platform(),
        push_seal_pubkey_hex: Some(push_key),
        capabilities: capabilities(),
    }))
}

async fn proofs(context: &Arc<Context>, params: ProofsParams) -> Result<Value, JoinError> {
    let field = |error: fed_core::rdv::device_approval::Error| refused(error.to_string());
    let vault_machine = machine_key(context).await?;
    if params.machine_ed25519_pubkey_hex != vault_machine {
        return Err(refused(
            "the machine key is not this computer's account machine key",
        ));
    }
    let context_for_store = Arc::clone(context);
    let mut attempt = blocking("read join attempt", move || {
        read_attempt(&context_for_store)
    })
    .await?
    .ok_or_else(|| refused("no join material is staged; call join material first"))?;
    let push_key = attempt
        .push_seal_pubkey_hex
        .clone()
        .ok_or_else(|| refused("no join material is staged; call join material first"))?;
    let metadata = PairMetadata::new(&params.name, &platform(), Some(&push_key), capabilities())
        .map_err(field)?;
    if metadata.sha256_hex() != params.metadata_sha256 {
        return Err(refused(
            "the metadata hash does not match this computer's material and that name",
        ));
    }
    let keys = context.secrets.keypair();
    let ed25519 = keys
        .cloud_signing_public_hex()
        .ok_or_else(|| unavailable("this computer has no signing key"))?;
    let fingerprint = PairApprovalFingerprint::new(
        params.machine_ed25519_pubkey_hex.parse().map_err(field)?,
        keys.public().to_hex().parse().map_err(field)?,
        ed25519.parse().map_err(field)?,
    )
    .map_err(field)?;
    if fingerprint.approval_fingerprint_hex() != params.pair_approval_fingerprint {
        return Err(refused(
            "the pair fingerprint does not cover this computer's keys",
        ));
    }
    let proof = PairProof {
        account: params.account.parse().map_err(field)?,
        flow_id: params.flow_id.parse().map_err(field)?,
        challenge: Challenge {
            id: params.challenge_id.parse().map_err(field)?,
            nonce: params.nonce.parse().map_err(field)?,
            expires_at_ms: params.expires_at_ms.parse().map_err(field)?,
        },
        server_eph_x25519: params.server_eph_x25519_pubkey.parse().map_err(field)?,
        fingerprint,
        metadata_sha256: params.metadata_sha256.parse().map_err(field)?,
    };
    let device_proofs = prove_pair_lines(
        context.secrets.as_ref(),
        context.secrets.as_ref(),
        proof.build(PairProofTag::DeviceEd25519).as_bytes(),
        proof.build(PairProofTag::DeviceX25519).as_bytes(),
        &params.server_eph_x25519_pubkey,
    )
    .map_err(|error| refused(error.to_string()))?;
    // Record what was signed before the proofs leave, so `adopt` can tell this
    // registration from any other.
    attempt.signed = Some(Signed {
        account: params.account,
        challenge_id: params.challenge_id,
        machine_ed25519_pubkey_hex: params.machine_ed25519_pubkey_hex,
    });
    let context_for_store = Arc::clone(context);
    blocking("record join proofs", move || {
        write_attempt(&context_for_store, Some(&attempt))
    })
    .await?;
    Ok(json!(device_proofs))
}

async fn adopt(context: &Arc<Context>, params: AdoptParams) -> Result<Value, JoinError> {
    let view = params.enrollment;
    view.validate().map_err(refused)?;
    let keys = context.secrets.keypair();
    let ed25519 = keys
        .cloud_signing_public_hex()
        .ok_or_else(|| unavailable("this computer has no signing key"))?;
    if view.roster != "pair"
        || view.device_id != keys.public().to_hex()
        || view.ed25519_pubkey_hex != ed25519
        || view.state != params.status
    {
        return Err(refused(
            "the enrollment is not a computer pair of this computer's keys",
        ));
    }
    let client = client(context);
    if let Some(saved) = client.saved_pending().await.map_err(unavailable)? {
        if saved.enrollment.enrollment_id == view.enrollment_id {
            return Ok(json!({"enrollment_id": view.enrollment_id, "already_saved": true}));
        }
    }
    let context_for_store = Arc::clone(context);
    let attempt = blocking("read join attempt", move || {
        read_attempt(&context_for_store)
    })
    .await?;
    let Some(Attempt {
        push_seal_pubkey_hex: Some(push_key),
        signed: Some(signed),
    }) = attempt
    else {
        return Err(refused("this computer made no proofs for a join"));
    };
    let machine = view
        .machine
        .as_ref()
        .ok_or_else(|| refused("a computer pair names its machine key"))?;
    if signed.account != view.account
        || signed.challenge_id != params.challenge_id
        || signed.machine_ed25519_pubkey_hex != machine.ed25519_pubkey_hex
    {
        return Err(refused(
            "the enrollment is not the one this computer made its proofs for",
        ));
    }
    let enrollment_id = view.enrollment_id.clone();
    let already_saved = client
        .adopt(PendingEnrollment {
            enrollment: view,
            enrollment_token: params.device_enrollment_token,
            enrollment_token_issued_at_ms: Some(fed_core::time::now_ms()),
            control_url: context.control_url.clone(),
            push_seal_pubkey_hex: Some(push_key),
        })
        .await
        .map_err(enrollment_error)?;
    let context_for_store = Arc::clone(context);
    blocking("clear join attempt", move || {
        write_attempt(&context_for_store, None)
    })
    .await?;
    Ok(json!({"enrollment_id": enrollment_id, "already_saved": already_saved}))
}

async fn status(context: &Arc<Context>) -> Result<Value, JoinError> {
    match client(context).poll(None, 0).await {
        Ok(Some(EnrollmentOutcome::Active { .. })) => Ok(json!({"state": "active"})),
        Ok(Some(EnrollmentOutcome::Pending { enrollment, .. })) => {
            Ok(json!({"state": "pending", "enrollment_id": enrollment.enrollment_id}))
        }
        Ok(None) => match context.secrets.optional_authentication_credential() {
            Ok(Some(_)) => Ok(json!({"state": "active"})),
            Ok(None) => Ok(json!({"state": "none"})),
            Err(reason) => Err(refused(reason)),
        },
        Err(error) => Err(enrollment_error(error)),
    }
}

/// An enrollment that ended (cancelled, expired, refused) is final; anything else may pass.
fn enrollment_error(error: EnrollmentError) -> JoinError {
    match error {
        EnrollmentError::Terminal { message, .. } | EnrollmentError::Invalid(message) => {
            refused(message)
        }
        other => unavailable(other),
    }
}

// Tested end to end with the scripted rendezvous in `cli::device_approval` (`join_flow`).
