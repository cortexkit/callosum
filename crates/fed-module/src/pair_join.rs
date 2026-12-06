//! The joining computer's half of adding a whole computer to an account in one step
//! (a "computer pair" in device approval).
//!
//! `ck account` drives the cloud requests and signs with the account machine key, which the
//! vault holds. Connected Devices' own keys never leave this process, so `ck account` calls
//! these direct-only operations (`ck callosum join material|proofs|adopt|status|cancel`):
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
//! 5. `cancel`: stop the join and discard its staged key; after `adopt`, withdraw it.
//!
//! Who may call: any program the person runs, as for `ck callosum enroll`. The local user is
//! the boundary: the vault signs with the account machine key for any program of that user,
//! so nothing here can tell `ck account` from another local program. What these operations
//! guarantee is narrower: `proofs` signs only beside this computer's own machine key, read
//! from the vault under the id `material` recorded; `adopt` takes only an enrollment of the
//! account, machine key, name and challenge that `proofs` signed for; and once a join has
//! started, an ordinary enroll or login is refused until it ends, so the join cannot install
//! over another sign-in.

use std::{sync::Arc, time::Duration};

use cortexkit_fed_client::enrollment::{
    EnrollmentError, EnrollmentOutcome, EnrollmentStore, PairJoinState, PendingEnrollment,
    PushSealProvider,
};
use fed_core::rdv::{
    approval_wire::EnrollmentView,
    device_approval::{Challenge, PairApprovalFingerprint, PairMetadata, PairProof, PairProofTag},
    message::{prove_pair_lines, MessageError},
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
pub const CANCEL: &str = "callosum.join_cancel";

/// The vault credentials holding an account machine key are named
/// `signing:ck-account-machine:<n>`. `ck account login` mints the next number when the
/// account replaces a computer's key and keeps the old one, so the caller names the current
/// id and Connected Devices reads that key itself.
const MACHINE_KEY_PREFIX: &str = "signing:ck-account-machine:";

/// Kept in the enrollment state table: the staged push-seal key, and once proofs were made,
/// what they were made for.
pub(crate) const ATTEMPT_FIELD: &str = "pair_join_attempt";

/// Kept in the enrollment state table: how the last join ended, so `status` answers for
/// that join after its pending record is gone, and only for it.
pub(crate) const RESULT_FIELD: &str = "pair_join_result";

/// How many signed registrations an attempt remembers. `ck account` asks for a fresh
/// challenge when a registration reply is lost, so an earlier registration may be the one
/// the service accepted; each stays adoptable until it falls off this list.
const SIGNED_KEPT: usize = 4;

pub(crate) struct PollFloor {
    enrollment_id: String,
    since: tokio::time::Instant,
    delay: Duration,
}

/// Refused: the step cannot succeed with this input or in this state.
pub const REFUSED: &str = "fed_join_refused";

pub fn is_operation(operation: &str) -> bool {
    matches!(operation, MATERIAL | PROOFS | ADOPT | STATUS | CANCEL)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    machine_key_id: String,
    push_seal_pubkey_hex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    signed: Vec<Signed>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    challenge_id: String,
    account: String,
    machine_ed25519_pubkey_hex: String,
    name: String,
}

#[derive(Serialize)]
struct Material {
    /// The rendezvous base this computer uses, so the registration goes where its device
    /// half will later collect.
    rendezvous_url: String,
    x25519_pubkey_hex: String,
    ed25519_pubkey_hex: String,
    platform: String,
    push_seal_pubkey_hex: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MaterialParams {
    machine_key_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofsParams {
    machine_key_id: String,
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
    /// The step cannot succeed with this input or in this state.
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
/// with enrollment, login and withdrawal over the same staged state.
pub(crate) async fn handle(
    context: &Arc<Context>,
    operation: &str,
    params: Value,
) -> HandlerOutcome {
    let result = match operation {
        MATERIAL => match decode::<MaterialParams>(params) {
            Ok(params) => material(context, params).await,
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
        CANCEL => match decode::<NoParams>(params) {
            Ok(_) => cancel(context).await,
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

/// Whether a join has started and not ended: material is staged, or its enrollment is saved.
/// An ordinary enroll or login is refused meanwhile, so the join cannot later install its
/// credential over theirs, nor theirs over the join's.
pub(crate) async fn in_flight(context: &Arc<Context>) -> Result<bool, String> {
    let context_for_store = Arc::clone(context);
    let attempt = blocking("read join attempt", move || {
        read_attempt(&context_for_store)
    })
    .await
    .map_err(|error| match error {
        JoinError::Refused(message, _) | JoinError::Unavailable(message) => message,
    })?;
    if attempt.is_some() {
        return Ok(true);
    }
    Ok(client(context)
        .saved_pending()
        .await
        .map_err(|error| error.to_string())?
        .is_some_and(|saved| saved.enrollment.roster == "pair"))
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

/// `signing:ck-account-machine:<n>`, n a positive decimal with no leading zero.
fn valid_machine_key_id(id: &str) -> bool {
    id.strip_prefix(MACHINE_KEY_PREFIX).is_some_and(|n| {
        !n.is_empty()
            && n.len() <= 10
            && !n.starts_with('0')
            && n.bytes().all(|b| b.is_ascii_digit())
    })
}

/// This computer's account machine key under `id`, as the vault holds it.
async fn machine_key(context: &Context, id: &str) -> Result<String, JoinError> {
    if !valid_machine_key_id(id) {
        return Err(refused(format!(
            "machine_key_id must look like {MACHINE_KEY_PREFIX}<n>"
        )));
    }
    match crate::subc::read_own_public_key(vault(context)?.as_ref(), id).await {
        Ok((public, _)) => Ok(public),
        Err(OwnKeyReadError::NotFound(_)) => Err(refused(
            "this computer has no account machine key under that id, or no read grant on it; \
             sign in with ck account first",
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

fn read_field<T: serde::de::DeserializeOwned>(
    context: &Context,
    field: &str,
) -> Result<Option<T>, JoinError> {
    match context.secrets.store().enrollment_field(field) {
        Ok(None) | Ok(Some(Value::Null)) => Ok(None),
        Ok(Some(value)) => serde_json::from_value(value)
            .map(Some)
            .map_err(|error| unavailable(format!("unreadable {field}: {error}"))),
        Err(error) => Err(unavailable(error)),
    }
}

fn write_field<T: Serialize>(
    context: &Context,
    field: &str,
    value: Option<&T>,
) -> Result<(), JoinError> {
    let value = value.map_or(Value::Null, |value| json!(value));
    context
        .secrets
        .store()
        .set_enrollment_field(field, &value)
        .map_err(unavailable)
}

fn read_attempt(context: &Context) -> Result<Option<Attempt>, JoinError> {
    read_field(context, ATTEMPT_FIELD)
}

fn write_attempt(context: &Context, attempt: Option<&Attempt>) -> Result<(), JoinError> {
    write_field(context, ATTEMPT_FIELD, attempt)
}

/// Capabilities and platform are the same values `ck callosum enroll` sends.
fn capabilities() -> Vec<String> {
    vec![FED_SERVE_CAPABILITY.to_owned()]
}

fn platform() -> String {
    std::env::consts::OS.to_owned()
}

/// A sign-in already on this computer. A store that can't be read is reported as
/// unavailable, not as a sign-in.
fn credential_present(context: &Context) -> Result<bool, JoinError> {
    match context.secrets.optional_authentication_credential() {
        Ok(credential) => Ok(credential.is_some()),
        Err(reason) => Err(unavailable(reason)),
    }
}

async fn material(context: &Arc<Context>, params: MaterialParams) -> Result<Value, JoinError> {
    if credential_present(context)? {
        return Err(refused("this computer has already joined an account"));
    }
    if let Some(saved) = client(context).saved_pending().await.map_err(unavailable)? {
        return Err(JoinError::Refused(
            "this computer is already waiting for a join to be approved".into(),
            Some(json!({"enrollment_id": saved.enrollment.enrollment_id})),
        ));
    }
    machine_key(context, &params.machine_key_id).await?;
    let context_for_store = Arc::clone(context);
    let push_key = blocking("stage join material", move || {
        let context = context_for_store;
        let push = push(&context);
        let previous = read_attempt(&context)?;
        // Reuse the key a previous call staged, so every retry before the registration
        // offers the same material. Registrations already signed stay adoptable while the
        // machine key is the same one.
        let (attempt, newly_staged, missing_stage) = match previous {
            Some(mut attempt)
                if push
                    .find_staged(&attempt.push_seal_pubkey_hex)
                    .map_err(unavailable)?
                    .is_some() =>
            {
                if attempt.machine_key_id != params.machine_key_id {
                    attempt.machine_key_id = params.machine_key_id;
                    attempt.signed.clear();
                }
                (attempt, false, None)
            }
            previous => {
                // Prune staged sealing keys nothing still needs. A key is kept while
                // it has a reservation (an enrollment whose outcome is unknown may
                // still use it) or is the active or previously active sealing key.
                // A key staged by a write interrupted before its reservation was
                // published has none, so it is pruned here.
                let keep = context
                    .secrets
                    .uncertain_enrollment_keys()
                    .map_err(unavailable)?;
                push.prune_abandoned(&keep).map_err(unavailable)?;
                let public = push.stage().map_err(unavailable)?.to_hex();
                (
                    Attempt {
                        machine_key_id: params.machine_key_id,
                        push_seal_pubkey_hex: public,
                        signed: Vec::new(),
                    },
                    true,
                    previous.map(|attempt| attempt.push_seal_pubkey_hex),
                )
            }
        };
        // The attempt and its reservation must become durable together, before
        // the material can be returned. Clear any previously stored join result
        // in that commit.
        context
            .secrets
            .store()
            .publish_join_material(
                json!(attempt),
                newly_staged.then_some(attempt.push_seal_pubkey_hex.as_str()),
                missing_stage.as_deref(),
            )
            .map_err(unavailable)?;
        Ok(attempt.push_seal_pubkey_hex)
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
        push_seal_pubkey_hex: push_key,
        capabilities: capabilities(),
    }))
}

async fn proofs(context: &Arc<Context>, params: ProofsParams) -> Result<Value, JoinError> {
    let field = |error: fed_core::rdv::device_approval::Error| refused(error.to_string());
    let context_for_store = Arc::clone(context);
    let mut attempt = blocking("read join attempt", move || {
        read_attempt(&context_for_store)
    })
    .await?
    .ok_or_else(|| refused("no join material is staged; call join material first"))?;
    if params.machine_key_id != attempt.machine_key_id {
        return Err(refused(
            "the machine key id is not the one join material was staged for",
        ));
    }
    let vault_machine = machine_key(context, &attempt.machine_key_id).await?;
    if params.machine_ed25519_pubkey_hex != vault_machine {
        return Err(refused(
            "the machine key is not this computer's account machine key",
        ));
    }
    let metadata = PairMetadata::new(
        &params.name,
        &platform(),
        Some(&attempt.push_seal_pubkey_hex),
        capabilities(),
    )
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
    .map_err(|error| match error {
        // The key provider may answer next time; anything else is the input.
        MessageError::Provider(error) => unavailable(error),
        other => refused(other.to_string()),
    })?;
    // Record what was signed before the proofs leave, so `adopt` can tell this
    // registration from any other.
    attempt
        .signed
        .retain(|signed| signed.challenge_id != params.challenge_id);
    attempt.signed.push(Signed {
        challenge_id: params.challenge_id,
        account: params.account,
        machine_ed25519_pubkey_hex: params.machine_ed25519_pubkey_hex,
        name: params.name,
    });
    let excess = attempt.signed.len().saturating_sub(SIGNED_KEPT);
    attempt.signed.drain(..excess);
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
        || view.platform != platform()
        || view.state != params.status
    {
        return Err(refused(
            "the enrollment is not a computer pair of this computer's keys",
        ));
    }
    if credential_present(context)? {
        return Err(refused("this computer has already joined an account"));
    }
    let machine = view
        .machine
        .clone()
        .ok_or_else(|| refused("a computer pair names its machine key"))?;
    let context_for_store = Arc::clone(context);
    let attempt = blocking("read join attempt", move || {
        read_attempt(&context_for_store)
    })
    .await?;
    let client = client(context);
    let enrollment_id = view.enrollment_id.clone();
    let push_key = match attempt {
        Some(attempt) => {
            let signed = attempt
                .signed
                .iter()
                .find(|signed| signed.challenge_id == params.challenge_id)
                .ok_or_else(|| refused("this computer made no proofs for that challenge"))?;
            if signed.account != view.account
                || signed.machine_ed25519_pubkey_hex != machine.ed25519_pubkey_hex
                || signed.name != view.device_name
            {
                return Err(refused(
                    "the enrollment is not the one this computer made its proofs for",
                ));
            }
            attempt.push_seal_pubkey_hex
        }
        // A retry after a lost reply: the attempt was cleared once the enrollment was
        // saved. Only that same enrollment is acknowledged, after the client compares it.
        None => match client.saved_pending().await.map_err(unavailable)? {
            Some(saved) if saved.enrollment.enrollment_id == view.enrollment_id => saved
                .push_seal_pubkey_hex
                .ok_or_else(|| refused("the saved join has no sealing key"))?,
            _ => return Err(refused("this computer made no proofs for a join")),
        },
    };
    let already_saved = client
        .adopt(PendingEnrollment {
            enrollment: view,
            enrollment_token: params.device_enrollment_token,
            enrollment_token_issued_at_ms: Some(fed_core::time::now_ms()),
            control_url: context.control_url.clone(),
            push_seal_pubkey_hex: Some(push_key),
        })
        .await
        .map_err(|error| match error {
            // The handover itself is wrong; nothing was saved.
            EnrollmentError::Invalid(message) => refused(message),
            other => unavailable(other),
        })?;
    let context_for_store = Arc::clone(context);
    blocking("clear join attempt", move || {
        write_attempt(&context_for_store, None)
    })
    .await?;
    Ok(json!({"enrollment_id": enrollment_id, "already_saved": already_saved}))
}

async fn status(context: &Arc<Context>) -> Result<Value, JoinError> {
    let client = client(context);
    let Some(saved) = client.saved_pending().await.map_err(unavailable)? else {
        *crate::lock_poison::lock(&context.join_poll_floor) = None;
        // No join is waiting: answer for the last join that ended, and only for it.
        let context_for_store = Arc::clone(context);
        let ended = blocking("read join result", move || {
            let secrets = &context_for_store.secrets;
            let result = secrets.read_pair_join_result().map_err(unavailable)?;
            if let Some(result) = &result {
                if result.state == PairJoinState::Active {
                    let credential = secrets
                        .optional_authentication_credential()
                        .map_err(unavailable)?;
                    let current_account = credential.as_ref().and_then(|current| {
                        cortexkit_fed_client::enrollment::enrollment_account(&current.device_token)
                            .ok()
                    });
                    if current_account.as_deref() != Some(result.account.as_str()) {
                        return Ok(None);
                    }
                }
            }
            Ok(result)
        })
        .await?;
        return match ended {
            Some(result) if result.state == PairJoinState::Active => Ok(json!({
                "state": "active",
                "enrollment_id": result.enrollment_id,
                "account": result.account,
            })),
            Some(result) => Err(JoinError::Refused(
                format!(
                    "the join ended: {}",
                    result.reason.as_deref().unwrap_or("refused")
                ),
                Some(json!({"enrollment_id": result.enrollment_id})),
            )),
            None => Ok(json!({"state": "none"})),
        };
    };
    if saved.enrollment.roster != "pair" {
        return Err(refused(
            "an ordinary enrollment is waiting on this computer, not a computer join",
        ));
    }
    let enrollment_id = saved.enrollment.enrollment_id.clone();
    {
        let mut floor = crate::lock_poison::lock(&context.join_poll_floor);
        if floor.as_ref().is_some_and(|floor| {
            floor.enrollment_id == enrollment_id && floor.since.elapsed() < floor.delay
        }) {
            return Ok(json!({"state": "pending", "enrollment_id": enrollment_id}));
        }
        *floor = None;
    }
    match client.poll(None, 0).await {
        Ok(Some(EnrollmentOutcome::Active { .. })) => Ok(
            json!({"state": "active", "enrollment_id": enrollment_id, "account": saved.enrollment.account}),
        ),
        Ok(Some(EnrollmentOutcome::Pending {
            poll_errors,
            retry_after_s,
            ..
        })) if poll_errors > 0 => Err(unavailable(format!(
            "the cloud did not answer; check again in {retry_after_s} s"
        ))),
        Ok(Some(EnrollmentOutcome::Pending { retry_after_s, .. })) => {
            // Use an elapsed time so a clock correction or very large delay
            // cannot shorten the cloud's retry floor.
            *crate::lock_poison::lock(&context.join_poll_floor) = Some(PollFloor {
                enrollment_id: enrollment_id.clone(),
                since: tokio::time::Instant::now(),
                delay: Duration::from_secs(retry_after_s),
            });
            Ok(json!({"state": "pending", "enrollment_id": enrollment_id}))
        }
        // The writer lock is held since the record above was read, so it can't have
        // gone; report it as unavailable rather than guess what happened.
        Ok(None) => Err(unavailable("the join's record changed; check again")),
        Err(EnrollmentError::Terminal { message, .. }) => Err(JoinError::Refused(
            message,
            Some(json!({"enrollment_id": enrollment_id})),
        )),
        Err(
            error @ (EnrollmentError::ActiveCredentialMismatch
            | EnrollmentError::AccountKeyMismatch { .. }),
        ) => Err(JoinError::Refused(
            format!("{error}; stop this join with ck callosum join cancel"),
            Some(json!({"enrollment_id": enrollment_id})),
        )),
        // Anything else leaves the join saved, so the next round may pass.
        Err(error) => Err(unavailable(error)),
    }
}

/// Stops the join. Before `adopt`, it forgets the attempt and discards the key it staged.
/// After `adopt`, it withdraws the saved enrollment from the service, which discards the key
/// with the record.
async fn cancel(context: &Arc<Context>) -> Result<Value, JoinError> {
    let client = client(context);
    let mut stopped = false;
    if let Some(saved) = client.saved_pending().await.map_err(unavailable)? {
        if saved.enrollment.roster != "pair" {
            return Err(refused(
                "an ordinary enrollment is waiting on this computer, not a computer join",
            ));
        }
        client.withdraw_pair().await.map_err(unavailable)?;
        stopped = true;
    }
    let context_for_store = Arc::clone(context);
    let discarded = blocking("discard join attempt", move || {
        let context = context_for_store;
        let Some(attempt) = read_attempt(&context)? else {
            return Ok(false);
        };
        push(&context)
            .discard_staged(&attempt.push_seal_pubkey_hex)
            .map_err(unavailable)?;
        EnrollmentStore::clear_enrollment_submission(
            context.secrets.as_ref(),
            &attempt.push_seal_pubkey_hex,
        )
        .map_err(unavailable)?;
        write_attempt(&context, None)?;
        Ok(true)
    })
    .await?;
    Ok(json!({"cancelled": stopped || discarded}))
}

// Tested end to end with the scripted rendezvous in `cli::device_approval` (`join_flow`).
