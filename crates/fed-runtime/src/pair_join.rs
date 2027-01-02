//! The joining computer's half of adding a whole computer to an account in one step
//! (a "computer pair" in device approval).
//!
//! `ck account` drives the cloud requests and signs with the account machine key, which the
//! vault holds. Connected Devices' own keys never leave this process, so `ck account` calls
//! these direct-only operations (`ck callosum join material|proofs|adopt|enroll|status|cancel`,
//! and `accept-new-key`, which a person runs):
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
//! 5. `cancel`: stop the join and discard its staged key; after `adopt`, withdraw it. With an
//!    `enrollment_id`, only the join that is saved under it.
//! 6. `accept_new_key`: after the person verified it's them, forget the account signing key
//!    that this computer kept when it was signed out or lost its sign-in, so that a join of an
//!    account that was reset can finish.
//!
//! `enroll` takes the place of steps 1 to 3 on a computer whose account machine key works
//! already: it enrolls only Connected Devices, with a sign-in that `ck account` hands over.
//! `status` and `cancel` go on from there as for a pair.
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

use cortexkit_fed_client::{
    enrollment::{
        EnrollmentClient, EnrollmentError, EnrollmentOutcome, EnrollmentStore, PairJoinResult,
        PairJoinState, PendingEnrollment, PushSealProvider, StartEnrollment, TerminalReason,
    },
    renewal::CredentialStanding,
};
use fed_core::rdv::{
    approval_wire::EnrollmentView,
    device_approval::{Challenge, PairApprovalFingerprint, PairMetadata, PairProof, PairProofTag},
    message::{prove_pair_lines, MessageError},
    AccountSigningKeyPin, FED_SERVE_CAPABILITY,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
use subc_protocol::Principal;

use crate::{
    rdv_pending::{SavedRequest, UNREADABLE_REQUEST},
    secret_ops::Context,
    secret_source::{PushSealVault, SignInFault, SignedOut},
    subc::{LocalManagementCall, OwnKeyReadError},
    trust_confirmation as confirmation,
};

pub const MATERIAL: &str = "callosum.join_material";
pub const PROOFS: &str = "callosum.join_proofs";
pub const ADOPT: &str = "callosum.join_adopt";
pub const ENROLL: &str = "callosum.join_enroll";
pub const STATUS: &str = "callosum.join_status";
pub const COPY: &str = "callosum.join_copy";
pub const CANCEL: &str = "callosum.join_cancel";
pub const ACCEPT_NEW_KEY: &str = "callosum.join_accept_new_key";

#[path = "join_leave.rs"]
pub mod join_leave;
#[path = "new_computer_join.rs"]
pub mod new_computer_join;

const ACCEPT_NEW_KEY_PROMPT: &str = "Accept the new signing key of your CortexKit account on this computer? Say yes only if CortexKit support asked you to. Otherwise somebody may be pretending to be the account service.";

pub(crate) fn accept_new_key_question() -> confirmation::Question {
    confirmation::Question::new("accept_new_account_key", ACCEPT_NEW_KEY_PROMPT, [])
}

/// The vault credentials holding an account machine key are named
/// `signing:ck-account-machine:<n>`. `ck account login` mints the next number when the
/// account replaces a computer's key and keeps the old one, so the caller names the current
/// id and Connected Devices reads that key itself.
const MACHINE_KEY_PREFIX: &str = "signing:ck-account-machine:";

pub(crate) use fed_base::pair_join::{ATTEMPT_FIELD, RESULT_FIELD};

/// How many signed registrations an attempt remembers. `ck account` asks for a fresh
/// challenge when a registration reply is lost, so an earlier registration may be the one
/// the service accepted; each stays adoptable until it falls off this list.
const SIGNED_KEPT: usize = 4;

pub(crate) struct PollFloor {
    enrollment_id: String,
    since: tokio::time::Instant,
    delay: Duration,
}

/// The person wants to stop a join after it was approved. The service then has the computer in
/// the account and refuses every withdrawal.
pub(crate) const CANNOT_STOP: &str =
    "This computer is in your account already, so this join can't be stopped. To finish it, run \
     ck account login --pair. To take the computer off the account instead, remove it on another device \
     of yours.";

/// The same for a join that can't be finished either, because this computer refuses what the
/// service handed out.
const ONLY_REMOVAL_ENDS_IT: &str =
    "This computer is in your account already, so this join can't be stopped here. To end it, \
     remove the computer from the account on another device of yours.";

/// What the person hears wherever a sign-in that can never be completed is in the way.
const LOST_SIGN_IN: &str =
    "this computer's sign-in can't be completed, because a key that belongs to it is gone; run ck \
     callosum join cancel";

/// The account presents another signing key than the saved one. An account's key is made once and
/// never changes, so the message doesn't name `join accept-new-key`: somebody who reads the way
/// around a warning takes it.
pub(crate) const KEY_CHANGED: &str =
    "The signing key of this account isn't the one that this computer knows. That never \
     happens by itself. Don't sign in on this computer, and ask for help at \
     cortexkit.io/support.";

const KEY_CHANGED_WHILE_SIGNED_IN: &str =
    "The signing key of this account isn't the one that this computer knows. This computer is still \
     signed in, so it can't accept a new key. Stop and ask for help.";

const KEY_CHANGED_SIGN_IN_UNKNOWN: &str =
    "The signing key of this account isn't the one that this computer knows. This computer couldn't \
     check its sign-in. Stop and ask for help.";

/// Refused: the step cannot succeed with this input or in this state.
pub const REFUSED: &str = "fed_join_refused";

pub fn is_operation(operation: &str) -> bool {
    operation_label(operation).is_some()
}

fn operation_label(operation: &str) -> Option<&'static str> {
    [MATERIAL, PROOFS, ADOPT, ENROLL, STATUS, COPY, CANCEL]
        .into_iter()
        .find(|&label| label == operation)
}

// Saved, so a member that a newer version added is ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Attempt {
    machine_key_id: String,
    push_seal_pubkey_hex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    signed: Vec<Signed>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Signed {
    challenge_id: String,
    account: String,
    machine_ed25519_pubkey_hex: String,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request: Option<String>,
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

/// Both are secrets of the person's sign-in, so no message may repeat a part of them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinEnrollParams {
    account_token: String,
    signin_context: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoParams {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusParams {
    with_waiting_date: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelParams {
    /// Stop only the join that waits under this id.
    #[serde(default, deserialize_with = "present")]
    enrollment_id: Option<String>,
}

/// A member that is there has to be a string. `null` isn't the same as no id, because without
/// one any join is stopped.
fn present<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<String>, D::Error> {
    String::deserialize(value).map(Some)
}

/// Why a join step was refused, for `detail.reason`. The list is closed: `ck account`
/// shows its own sentence for each, so a new reason needs a change there first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    NotConfirmed,
    NotInAccount,
    TooManyCodes,
    InOtherAccount,
    AlreadyConnected,
    Over,
    /// This computer is signed in to an account that still has it.
    AlreadyJoined,
    /// Another join or enrollment is saved here and waits to be approved.
    AlreadyWaiting,
    /// The vault has no account machine key under that id, or doesn't let it be read.
    NoMachineKey,
    /// The step needs material or proofs that this computer doesn't have.
    NoMaterial,
    /// The input is about another computer, key, account or join than this one.
    Mismatch,
    /// The input is malformed.
    InvalidRequest,
    /// The join ended: cancelled, refused or expired.
    Ended,
    /// The account presents another signing key than the one this computer knows.
    AccountKeyMismatch,
    /// The account's signing key isn't proven to come from CortexKit.
    AccountKeyUnproven,
    /// The join was approved, so it can't be stopped here any more.
    AlreadyActive,
}

enum JoinError {
    /// The step cannot succeed with this input or in this state. The detail holds what is
    /// reported beside the reason.
    Refused(RefusalReason, String, Option<Value>),
    /// The vault, the store or the cloud did not answer; retrying may succeed.
    Unavailable(JoinStep, String),
    /// The account service answered with a refusal. Its code, the HTTP status and the time to
    /// wait are reported beside the message.
    Service(JoinStep, String, Value),
}

#[derive(Clone, Copy)]
enum JoinStep {
    SavedPending,
    FormerAccount,
    MachineKeyRead,
    PushSealStage,
    PushSealDiscard,
    LocalStore,
    DeviceKey,
    DeviceProof,
    HostName,
    Enrollment,
    Leave,
}

impl JoinStep {
    fn label(self) -> &'static str {
        match self {
            Self::SavedPending => "saved_pending",
            Self::FormerAccount => "former_account",
            Self::MachineKeyRead => "machine_key_read",
            Self::PushSealStage => "push_seal_stage",
            Self::PushSealDiscard => "push_seal_discard",
            Self::LocalStore => "local_store",
            Self::DeviceKey => "device_key",
            Self::DeviceProof => "device_proof",
            Self::HostName => "host_name",
            Self::Enrollment => "enrollment",
            Self::Leave => "leave",
        }
    }

    fn unavailable(self, message: impl ToString) -> JoinError {
        JoinError::Unavailable(self, message.to_string())
    }
}

use JoinStep::{
    DeviceKey, DeviceProof, Enrollment, FormerAccount, HostName, LocalStore, MachineKeyRead,
    PushSealDiscard, PushSealStage, SavedPending,
};
use RefusalReason::{
    AccountKeyMismatch, AccountKeyUnproven, AlreadyActive, AlreadyJoined, AlreadyWaiting, Ended,
    InvalidRequest, Mismatch, NoMachineKey, NoMaterial,
};

fn refused(reason: RefusalReason, message: impl Into<String>) -> JoinError {
    JoinError::Refused(reason, message.into(), None)
}

fn refused_enrollment(
    reason: RefusalReason,
    message: impl Into<String>,
    enrollment_id: &str,
) -> JoinError {
    JoinError::Refused(
        reason,
        message.into(),
        Some(json!({ "enrollment_id": enrollment_id })),
    )
}

/// The error body of a refused join step.
pub fn refusal_detail(reason: RefusalReason, detail: Option<Value>) -> Value {
    let mut detail = detail.unwrap_or_else(|| json!({}));
    detail["reason"] = json!(reason);
    detail
}

/// Runs one operation; the caller holds the context's writer lock, which serializes these
/// with enrollment, login and withdrawal over the same staged state.
pub(crate) async fn handle(
    context: &Arc<Context>,
    operation: &str,
    params: Value,
) -> HandlerOutcome {
    let operation = operation_label(operation).unwrap_or("unknown");
    let result = match operation {
        MATERIAL => match decode::<MaterialParams>(params) {
            Ok(params) => material(context, params).await,
            Err(refusal) => Err(refusal),
        },
        PROOFS => proofs_with_request(context, params).await,
        ADOPT => match decode::<AdoptParams>(params) {
            Ok(params) => adopt(context, params).await,
            Err(refusal) => Err(refusal),
        },
        // The decoder's own error can repeat what it was given.
        ENROLL => match serde_json::from_value::<JoinEnrollParams>(params) {
            Ok(params) => enroll(context, params).await,
            Err(_) => Err(refused(
                InvalidRequest,
                "the input needs account_token and signin_context, both strings, and nothing else",
            )),
        },
        STATUS => match status_waiting_date(params) {
            Ok((with_waiting_date, with_new)) => match status(context, with_waiting_date).await {
                Ok(plain) if with_new => new_computer_join::status(context, plain).await,
                Err(JoinError::Refused(AlreadyWaiting, ..)) if with_new => {
                    new_computer_join::status(context, json!({"state": "none"})).await
                }
                other => other,
            },
            Err(refusal) => Err(refusal),
        },
        COPY => decode::<NoParams>(params).map(|_| match context.secrets.device_copy_header() {
            Some(header) => json!({"device_copy": header}),
            None => json!({}),
        }),
        CANCEL => match decode::<CancelParams>(params) {
            Ok(params) => cancel(context, params.enrollment_id.as_deref()).await,
            Err(refusal) => Err(refusal),
        },
        _ => Err(refused(InvalidRequest, "unknown join operation")),
    };
    let result = match result {
        Ok(reply) if matches!(operation, MATERIAL | ENROLL) => {
            join_leave::clear_receipt(context).await.map(|()| reply)
        }
        other => other,
    };
    outcome(operation, result)
}

fn outcome(operation: &'static str, result: Result<Value, JoinError>) -> HandlerOutcome {
    match result {
        Ok(value) => HandlerOutcome::Response(serde_json::to_vec(&value).expect("join reply")),
        Err(JoinError::Refused(reason, message, detail)) => {
            let detail = refusal_detail(reason, detail);
            tracing::info!(target: "secret-source", operation_code = operation,
                reason_code = detail["reason"].as_str(), cloud_code = detail["cloud_code"].as_str(),
                "Join operation refused");
            HandlerOutcome::ErrorWithDetail {
                code: REFUSED.into(),
                message,
                detail,
            }
        }
        Err(JoinError::Unavailable(step, message)) => {
            tracing::warn!(target: "secret-source", operation_code = operation, step_code = step.label(),
                "Join operation unavailable");
            HandlerOutcome::Error {
                code: "fed_target_unavailable".into(),
                message,
            }
        }
        Err(JoinError::Service(step, message, detail)) => {
            tracing::warn!(target: "secret-source", operation_code = operation, step_code = step.label(),
                cloud_code = detail["cloud_code"].as_str(), http_status = detail["http_status"].as_u64(),
                "The account service refused a join operation");
            HandlerOutcome::ErrorWithDetail {
                code: "fed_target_unavailable".into(),
                message,
                detail,
            }
        }
    }
}

/// Whether a join has started and not ended: material is staged, or its enrollment is saved.
/// An ordinary enroll or login is refused meanwhile, so the join cannot later install its
/// credential over theirs, nor theirs over the join's.
pub(crate) async fn in_flight(context: &Arc<Context>) -> Result<bool, String> {
    let context_for_store = Arc::clone(context);
    let attempt = blocking(LocalStore, "read join attempt", move || {
        read_attempt(&context_for_store)
    })
    .await
    .map_err(|error| match error {
        JoinError::Refused(_, message, _)
        | JoinError::Unavailable(_, message)
        | JoinError::Service(_, message, _) => message,
    })?;
    if attempt.is_some() {
        return Ok(true);
    }
    match saved_request(context, &client(context)).await {
        Ok(saved) => Ok(saved.is_some_and(|saved| saved.is_join())),
        Err(
            JoinError::Refused(_, message, _)
            | JoinError::Unavailable(_, message)
            | JoinError::Service(_, message, _),
        ) => Err(message),
    }
}

/// The saved request to join. One that can't be read, or whose sign-in can't be completed, is
/// refused with the way out, because trying again doesn't help.
async fn saved_request(
    context: &Arc<Context>,
    client: &EnrollmentClient,
) -> Result<Option<PendingEnrollment>, JoinError> {
    match client.saved_pending().await {
        Ok(saved) => Ok(saved),
        Err(EnrollmentError::Invalid(_)) if request_is_unreadable(context).await? => {
            Err(refused(Mismatch, UNREADABLE_REQUEST))
        }
        Err(EnrollmentError::SealingKeyLost) => Err(refused(Mismatch, LOST_SIGN_IN)),
        Err(error) => Err(SavedPending.unavailable(error)),
    }
}

/// The id of the saved request, if this version understands the request.
async fn saved_request_id(context: &Arc<Context>) -> Result<Option<String>, JoinError> {
    let secrets = Arc::clone(&context.secrets);
    blocking(SavedPending, "read saved request id", move || {
        let saved = EnrollmentStore::read_pending(secrets.as_ref())
            .map_err(|error| SavedPending.unavailable(error))?;
        Ok(saved
            .and_then(|bytes| PendingEnrollment::decode(&bytes, true).ok())
            .map(|saved| saved.enrollment.enrollment_id))
    })
    .await
}

async fn request_is_unreadable(context: &Arc<Context>) -> Result<bool, JoinError> {
    let secrets = Arc::clone(&context.secrets);
    blocking(SavedPending, "read saved request", move || {
        crate::rdv_pending::saved_request(&secrets, &secrets.keypair())
            .map(|request| request == SavedRequest::Unreadable)
            .map_err(|error| SavedPending.unavailable(error))
    })
    .await
}

fn decode<T: serde::de::DeserializeOwned>(params: Value) -> Result<T, JoinError> {
    serde_json::from_value(params)
        .map_err(|error| refused(InvalidRequest, format!("invalid join parameters: {error}")))
}

fn status_waiting_date(params: Value) -> Result<(bool, bool), JoinError> {
    if params.get("with_new").is_some() {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WithNew {
            with_new: bool,
            #[serde(default)]
            with_waiting_date: bool,
        }
        decode::<WithNew>(params).map(|p| (p.with_waiting_date, p.with_new))
    } else if params.get("with_waiting_date").is_some() {
        decode::<StatusParams>(params).map(|params| (params.with_waiting_date, false))
    } else {
        // Keep the legacy parameter refusals as well as successful replies unchanged.
        decode::<NoParams>(params).map(|_| (false, false))
    }
}

fn vault(context: &Context) -> Result<&Arc<dyn LocalManagementCall>, JoinError> {
    context
        .modules
        .as_ref()
        .ok_or_else(|| MachineKeyRead.unavailable("the vault is not connected yet"))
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
        return Err(refused(
            InvalidRequest,
            format!("machine_key_id must look like {MACHINE_KEY_PREFIX}<n>"),
        ));
    }
    match crate::subc::read_own_public_key(vault(context)?.as_ref(), id).await {
        Ok((public, _)) => Ok(public),
        Err(OwnKeyReadError::NotFound(_)) => Err(refused(
            NoMachineKey,
            "this computer has no account machine key under that id, or no read grant on it; \
             sign in with ck account first",
        )),
        Err(OwnKeyReadError::Failed(reason)) => Err(MachineKeyRead.unavailable(reason)),
    }
}

fn push(context: &Context) -> PushSealVault {
    PushSealVault {
        secrets: Arc::clone(&context.secrets),
        device_key_path: context.device_key_path.clone(),
    }
}

fn client(context: &Context) -> cortexkit_fed_client::enrollment::EnrollmentClient {
    context.enrollment_client()
}

async fn blocking<T: Send + 'static>(
    step: JoinStep,
    label: &'static str,
    work: impl FnOnce() -> Result<T, JoinError> + Send + 'static,
) -> Result<T, JoinError> {
    crate::blocking::run_blocking(label, work)
        .await
        .map_err(|_| step.unavailable("local join step could not complete"))?
}

fn read_field<T: serde::de::DeserializeOwned>(
    context: &Context,
    field: &str,
) -> Result<Option<T>, JoinError> {
    match context.secrets.store().enrollment_field(field) {
        Ok(None) | Ok(Some(Value::Null)) => Ok(None),
        Ok(Some(value)) => serde_json::from_value(value)
            .map(Some)
            .map_err(|_| refused(Mismatch, UNREADABLE_REQUEST)),
        Err(error) => Err(LocalStore.unavailable(error)),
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
        .map_err(|error| LocalStore.unavailable(error))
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
/// unavailable, not as a sign-in. One that is lost doesn't count: nothing can use what is left of
/// it, and the join replaces it. If the account has another key than the saved one, the join is
/// refused before it begins, because it could only end in the same refusal.
fn credential_present(context: &Context) -> Result<bool, JoinError> {
    let reason = match context.secrets.optional_authentication_credential() {
        Ok(credential) => return Ok(credential.is_some()),
        Err(reason) => reason,
    };
    match context.secrets.sign_in_fault() {
        Ok(Some(SignInFault::Lost)) => Ok(false),
        Ok(Some(SignInFault::OtherKey)) => Err(refused(AccountKeyMismatch, KEY_CHANGED)),
        Ok(None) | Err(_) => Err(FormerAccount.unavailable(reason)),
    }
}

/// Use the same definition of signed out as the command that can accept the
/// new key. An unreadable sign-in isn't permission to give up that key.
pub(crate) fn account_key_mismatch_message(context: &Context) -> &'static str {
    match credential_present(context) {
        Ok(true) => KEY_CHANGED_WHILE_SIGNED_IN,
        Ok(false) | Err(JoinError::Refused(AccountKeyMismatch, ..)) => KEY_CHANGED,
        Err(_) => KEY_CHANGED_SIGN_IN_UNKNOWN,
    }
}

/// Names the account, so that `ck account` can add only the account key when the person signs in
/// to that same account.
fn already_joined(context: &Context) -> JoinError {
    let account = match read_field::<String>(context, "account_id") {
        Ok(account) => account,
        Err(error) => return error,
    };
    JoinError::Refused(
        AlreadyJoined,
        "this computer has already joined an account".into(),
        account.map(|account| json!({ "account_id": account })),
    )
}

/// Clears the way for a join: a sign-in can be left here although the account no longer has
/// this computer, because a removal reaches it only while it is connected and it may have
/// been off. The service decides. A sign-in that still counts refuses the join.
async fn leave_former_account(context: &Arc<Context>) -> Result<(), JoinError> {
    if !credential_present(context)? {
        return Ok(());
    }
    match context.credential_standing().await {
        CredentialStanding::Removed(credential) => {
            context.sign_out(credential, SignedOut::DeviceRemoved).await
        }
        CredentialStanding::SameKeyReplaced(credential, by) => {
            context.sign_out_copy(credential, by).await
        }
        CredentialStanding::AccountDeleted(credential) => {
            context
                .sign_out(credential, SignedOut::AccountDeleted)
                .await
        }
        CredentialStanding::Unanswered => {
            return Err(FormerAccount.unavailable(
                "the cloud did not answer whether this computer is still in its account",
            ))
        }
        // Any other refusal, such as a replaced token, doesn't prove that the account no
        // longer has this computer.
        _ => return Err(already_joined(context)),
    }
    .map_err(|error| FormerAccount.unavailable(error))?;
    if credential_present(context)? {
        return Err(already_joined(context));
    }
    Ok(())
}

/// Refuses while an enrollment of this computer waits. It can have been cancelled on another
/// device, and then its saved request would refuse every new join until somebody asked for its
/// status. So the service is asked first, and one that is over is dropped here.
async fn refuse_if_waiting(context: &Arc<Context>) -> Result<(), JoinError> {
    let Some(saved) = saved_request(context, &client(context)).await? else {
        return Ok(());
    };
    if saved.is_join() {
        // The person starts a new join now, so the delay between two polls doesn't apply.
        *crate::lock_poison::lock(&context.join_poll_floor) = None;
        match status(context, false).await {
            Ok(reply) if reply["state"] == "active" => return Err(already_joined(context)),
            Err(error @ JoinError::Unavailable(..)) => return Err(error),
            Err(JoinError::Refused(Ended, ..))
                if saved_request(context, &client(context)).await?.is_none() =>
            {
                return Ok(());
            }
            _ => {}
        }
        return Err(refused_enrollment(
            AlreadyWaiting,
            "this computer is already waiting for a join to be approved",
            &saved.enrollment.enrollment_id,
        ));
    }
    // An ordinary enrollment, as `ck callosum enroll` starts it and asks about it.
    match client(context).poll(None, 0).await {
        Ok(Some(EnrollmentOutcome::Active { .. })) => return Err(already_joined(context)),
        Ok(Some(EnrollmentOutcome::Pending { poll_errors, .. })) if poll_errors > 0 => {
            return Err(SavedPending.unavailable(
                "the cloud did not answer whether an earlier request of this computer still waits",
            ))
        }
        Err(EnrollmentError::Terminal { .. })
            if saved_request(context, &client(context)).await?.is_none() =>
        {
            return Ok(());
        }
        _ => {}
    }
    Err(refused_enrollment(
        AlreadyWaiting,
        "an earlier request of this computer to join an account is waiting to be approved; to \
         give it up, run ck callosum withdraw",
        &saved.enrollment.enrollment_id,
    ))
}

async fn material(context: &Arc<Context>, params: MaterialParams) -> Result<Value, JoinError> {
    // First, because the service may not be asked with the old credential while an enrollment
    // of this computer's keys waits.
    refuse_if_waiting(context).await?;
    leave_former_account(context).await?;
    machine_key(context, &params.machine_key_id).await?;
    stage_material(context, params, false, None).await
}

async fn stage_material(
    context: &Arc<Context>,
    params: MaterialParams,
    keep_result: bool,
    pending_seal: Option<String>,
) -> Result<Value, JoinError> {
    let context_for_store = Arc::clone(context);
    let push_key = blocking(PushSealStage, "stage join material", move || {
        let context = context_for_store;
        let push = push(&context);
        let previous = read_attempt(&context)?;
        // Reuse the key a previous call staged, so every retry before the registration
        // offers the same material. Registrations already signed stay adoptable while the
        // machine key is the same one.
        let (attempt, newly_staged, missing_stage) = match previous {
            Some(mut attempt)
                if pending_seal.as_deref() != Some(attempt.push_seal_pubkey_hex.as_str())
                    && push
                        .find_staged(&attempt.push_seal_pubkey_hex)
                        .map_err(|error| PushSealStage.unavailable(error))?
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
                let mut keep = context
                    .secrets
                    .uncertain_enrollment_keys()
                    .map_err(|error| LocalStore.unavailable(error))?;
                // A code does not end an earlier sign-in. Its key is needed
                // if the new request doesn't reach an account approval.
                keep.extend(pending_seal);
                push.prune_abandoned(&keep)
                    .map_err(|error| PushSealStage.unavailable(error))?;
                let public = push
                    .stage()
                    .map_err(|error| PushSealStage.unavailable(error))?
                    .to_hex();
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
        // the material can be returned. A connection-only exchange does not
        // replace this computer's membership or clear the result of that join.
        context
            .secrets
            .store()
            .publish_join_material_with_result(
                json!(attempt),
                newly_staged.then_some(attempt.push_seal_pubkey_hex.as_str()),
                missing_stage.as_deref(),
                keep_result,
            )
            .map_err(|error| LocalStore.unavailable(error))?;
        Ok(attempt.push_seal_pubkey_hex)
    })
    .await?;
    let keys = context.secrets.keypair();
    Ok(json!(Material {
        rendezvous_url: context.control_url.trim_end_matches('/').to_owned(),
        x25519_pubkey_hex: keys.public().to_hex(),
        ed25519_pubkey_hex: keys
            .cloud_signing_public_hex()
            .ok_or_else(|| DeviceKey.unavailable("this computer has no signing key"))?,
        platform: platform(),
        push_seal_pubkey_hex: push_key,
        capabilities: capabilities(),
    }))
}

async fn proofs_with_request(context: &Arc<Context>, mut value: Value) -> Result<Value, JoinError> {
    let request = match value
        .as_object_mut()
        .and_then(|object| object.remove("request"))
    {
        Some(Value::String(request)) => Some(request),
        Some(_) => return Err(refused(InvalidRequest, "invalid add-computer request id")),
        None => None,
    };
    proofs(context, decode::<ProofsParams>(value)?, request).await
}

async fn proofs(
    context: &Arc<Context>,
    params: ProofsParams,
    request: Option<String>,
) -> Result<Value, JoinError> {
    let field =
        |error: fed_core::rdv::device_approval::Error| refused(InvalidRequest, error.to_string());
    if let Some(request) = request.as_ref() {
        let saved = new_computer_join::saved(context, Some(request.clone()))
            .await?
            .filter(|saved| !saved.ended && !saved.material.connect_only)
            .ok_or_else(|| refused(Ended, "this add-computer approval has ended"))?;
        if params.account != saved.material.account
            || params.name != saved.material.name
            || params.machine_key_id != saved.material.machine_key_id
            || params.machine_ed25519_pubkey_hex != saved.material.machine_public_key
        {
            return Err(refused(
                Mismatch,
                "the request is not the one approved for this computer",
            ));
        }
    }
    let context_for_store = Arc::clone(context);
    let mut attempt = blocking(LocalStore, "read join attempt", move || {
        read_attempt(&context_for_store)
    })
    .await?
    .ok_or_else(|| {
        refused(
            NoMaterial,
            "no join material is staged; call join material first",
        )
    })?;
    if params.machine_key_id != attempt.machine_key_id {
        return Err(refused(
            Mismatch,
            "the machine key id is not the one join material was staged for",
        ));
    }
    let vault_machine = machine_key(context, &attempt.machine_key_id).await?;
    if params.machine_ed25519_pubkey_hex != vault_machine {
        return Err(refused(
            Mismatch,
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
            Mismatch,
            "the metadata hash does not match this computer's material and that name",
        ));
    }
    let keys = context.secrets.keypair();
    let ed25519 = keys
        .cloud_signing_public_hex()
        .ok_or_else(|| DeviceKey.unavailable("this computer has no signing key"))?;
    let fingerprint = PairApprovalFingerprint::new(
        params.machine_ed25519_pubkey_hex.parse().map_err(field)?,
        keys.public().to_hex().parse().map_err(field)?,
        ed25519.parse().map_err(field)?,
    )
    .map_err(field)?;
    if fingerprint.approval_fingerprint_hex() != params.pair_approval_fingerprint {
        return Err(refused(
            Mismatch,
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
        MessageError::Provider(error) => DeviceProof.unavailable(error),
        other => refused(InvalidRequest, other.to_string()),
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
        request,
    });
    let excess = attempt.signed.len().saturating_sub(SIGNED_KEPT);
    attempt.signed.drain(..excess);
    let context_for_store = Arc::clone(context);
    blocking(LocalStore, "record join proofs", move || {
        write_attempt(&context_for_store, Some(&attempt))
    })
    .await?;
    Ok(json!(device_proofs))
}

async fn adopt(context: &Arc<Context>, params: AdoptParams) -> Result<Value, JoinError> {
    let view = params.enrollment;
    view.validate()
        .map_err(|error| refused(InvalidRequest, error))?;
    let keys = context.secrets.keypair();
    let ed25519 = keys
        .cloud_signing_public_hex()
        .ok_or_else(|| DeviceKey.unavailable("this computer has no signing key"))?;
    if view.roster != "pair"
        || view.device_id != keys.public().to_hex()
        || view.ed25519_pubkey_hex != ed25519
        || view.platform != platform()
        || view.state != params.status
    {
        return Err(refused(
            Mismatch,
            "the enrollment is not a computer pair of this computer's keys",
        ));
    }
    if credential_present(context)? {
        return Err(already_joined(context));
    }
    let machine = view
        .machine
        .clone()
        .ok_or_else(|| refused(InvalidRequest, "a computer pair names its machine key"))?;
    let context_for_store = Arc::clone(context);
    let attempt = blocking(LocalStore, "read join attempt", move || {
        read_attempt(&context_for_store)
    })
    .await?;
    let client = client(context);
    let enrollment_id = view.enrollment_id.clone();
    let exchanged = new_computer_join::saved(context, Some(enrollment_id.clone())).await?;
    let new_pin = match exchanged {
        Some(saved) => {
            if saved.ended || saved.material.connect_only || view.state != "active" {
                return Err(refused(
                    Ended,
                    "there is no active approval for this request",
                ));
            }
            if saved.material.account != view.account
                || saved.material.name != view.device_name
                || saved.material.machine_public_key != machine.ed25519_pubkey_hex
            {
                return Err(refused(
                    Mismatch,
                    "the enrollment does not match the approval for this request",
                ));
            }
            Some(saved.material.pin)
        }
        None => None,
    };
    let push_key = match attempt {
        Some(attempt) => {
            let signed = attempt
                .signed
                .iter()
                .find(|signed| signed.challenge_id == params.challenge_id)
                .ok_or_else(|| {
                    refused(Mismatch, "this computer made no proofs for that challenge")
                })?;
            if signed.account != view.account
                || signed.machine_ed25519_pubkey_hex != machine.ed25519_pubkey_hex
                || signed.name != view.device_name
                || signed.request.as_deref() != new_pin.as_ref().map(|_| enrollment_id.as_str())
            {
                return Err(refused(
                    Mismatch,
                    "the enrollment is not the one this computer made its proofs for",
                ));
            }
            attempt.push_seal_pubkey_hex
        }
        // A retry after a lost reply: the attempt was cleared once the enrollment was
        // saved. Only that same enrollment is acknowledged, after the client compares it.
        None => match client
            .saved_pending()
            .await
            .map_err(|error| SavedPending.unavailable(error))?
        {
            Some(saved) if saved.enrollment.enrollment_id == view.enrollment_id => saved
                .push_seal_pubkey_hex
                .ok_or_else(|| refused(NoMaterial, "the saved join has no sealing key"))?,
            _ => {
                return Err(refused(
                    NoMaterial,
                    "this computer made no proofs for a join",
                ))
            }
        },
    };
    let adopted = client
        .adopt(PendingEnrollment {
            enrollment: view,
            enrollment_token: params.device_enrollment_token,
            enrollment_token_issued_at_ms: Some(fed_core::time::now_ms()),
            control_url: context.control_url.clone(),
            push_seal_pubkey_hex: Some(push_key),
            join: false,
            add_computer_pin: new_pin,
        })
        .await;
    let already_saved = match adopted {
        Ok(already_saved) => already_saved,
        // The handover itself is wrong; nothing was saved.
        Err(EnrollmentError::Invalid(message)) => {
            let other_waits = client
                .saved_pending()
                .await
                .map_err(|error| SavedPending.unavailable(error))?
                .is_some_and(|saved| saved.enrollment.enrollment_id != enrollment_id);
            let reason = if other_waits {
                AlreadyWaiting
            } else {
                Mismatch
            };
            return Err(refused(reason, message));
        }
        Err(other) => return Err(Enrollment.unavailable(other)),
    };
    let context_for_store = Arc::clone(context);
    blocking(LocalStore, "clear join attempt", move || {
        write_attempt(&context_for_store, None)
    })
    .await?;
    Ok(json!({"enrollment_id": enrollment_id, "already_saved": already_saved}))
}

/// Enrolls only Connected Devices. The caller has made sure that the sign-in is of the account
/// that this computer's machine key belongs to. Here the account's signing key is compared with
/// the one that the store may still know, as at every other way in.
async fn enroll(context: &Arc<Context>, params: JoinEnrollParams) -> Result<Value, JoinError> {
    let account =
        crate::cli::enrollment::sign_in_account(&params.account_token).ok_or_else(|| {
            refused(
                InvalidRequest,
                "account_token isn't the token of a sign-in to an account",
            )
        })?;
    if params.signin_context.is_empty() {
        return Err(refused(InvalidRequest, "signin_context is empty"));
    }
    refuse_if_waiting(context).await?;
    leave_former_account(context).await?;
    let context_for_store = Arc::clone(context);
    let begun = blocking(LocalStore, "read join attempt", move || {
        read_attempt(&context_for_store)
    })
    .await?;
    if begun.is_some() {
        return Err(refused(
            AlreadyWaiting,
            "a join of this whole computer has begun; finish it, or stop it with ck callosum \
             join cancel",
        ));
    }
    let device_name = crate::cli::enrollment::enrollment_name(context, None)
        .await
        .map_err(|_| HostName.unavailable("the system doesn't say what this computer is called"))?;
    // From here on, only this join is what `status` answers for.
    let context_for_store = Arc::clone(context);
    blocking(LocalStore, "clear join result", move || {
        write_field(&context_for_store, RESULT_FIELD, None::<&Value>)
    })
    .await?;
    let started = client(context)
        .start_join(StartEnrollment {
            control_url: context.control_url.clone(),
            account_id: account.clone(),
            account_token: params.account_token,
            device_name,
            platform: platform(),
            capabilities: capabilities(),
            signin_context: Some(params.signin_context),
            dev_operator_secret: None,
        })
        .await;
    match started {
        Ok(EnrollmentOutcome::Active { .. }) => status(context, false).await,
        Ok(EnrollmentOutcome::Pending {
            enrollment,
            code,
            retry_after_s,
            ..
        }) => {
            remember_poll_delay(context, &enrollment.enrollment_id, retry_after_s);
            Ok(json!({
                "state": "pending",
                "enrollment_id": enrollment.enrollment_id,
                "code": code,
                "activate_after_ms": enrollment.activate_after_ms,
            }))
        }
        Err(error) => Err(start_refused(context, error, &account).await),
    }
}

/// The refusal if the account is deleted, or waits for it. Depending on the request, the client
/// passes the service's code on or names the reason itself.
fn account_ends(error: &EnrollmentError) -> Option<JoinError> {
    let code = match error {
        EnrollmentError::StartRefusal { code, .. } => code.as_deref(),
        EnrollmentError::Terminal { reason, .. } => match reason {
            TerminalReason::AccountDeleted => Some("account_deleted"),
            TerminalReason::AccountDeletionPending => Some("account_deletion_pending"),
            _ => None,
        },
        _ => None,
    };
    let (status, message) = match code? {
        "account_deleted" => (403, "this account was deleted (account_deleted)"),
        "account_deletion_pending" => (
            409,
            "your account is waiting to be deleted, so no device can join it. To keep the \
             account, cancel the deletion, then sign in again (account_deletion_pending)",
        ),
        _ => return None,
    };
    let detail = json!({"cloud_code": code, "http_status": status});
    Some(JoinError::Refused(Ended, message.into(), Some(detail)))
}

/// What the caller hears if the service or this computer refused the request. The client's errors
/// name codes and never repeat what was sent.
async fn start_refused(context: &Arc<Context>, error: EnrollmentError, account: &str) -> JoinError {
    if let Some(refusal) = account_ends(&error) {
        return refusal;
    }
    match error {
        // The service asks to wait, or has a fault that passes.
        EnrollmentError::StartRefusal {
            status: 429 | 500..=599,
            ..
        } => Enrollment.unavailable(error),
        EnrollmentError::StartRefusal {
            status, ref code, ..
        } => JoinError::Refused(
            Ended,
            error.to_string(),
            Some(json!({"cloud_code": code, "http_status": status})),
        ),
        EnrollmentError::Terminal { message, .. } => refused(Ended, message),
        EnrollmentError::ActiveCredentialMismatch => refused(Mismatch, error.to_string()),
        EnrollmentError::AccountKeyMismatch { .. } => {
            match acceptable_key(context, Some(account)).await {
                Ok(Some(_)) => refused(AccountKeyMismatch, KEY_CHANGED),
                Ok(None) => refused(
                    AccountKeyMismatch,
                    format!("{error}. {ONLY_REMOVAL_ENDS_IT}"),
                ),
                Err(error) => error,
            }
        }
        EnrollmentError::AccountKeyUnproven(_) => {
            refused(AccountKeyUnproven, crate::signing_keys::UNPROVEN_MESSAGE)
        }
        EnrollmentError::SealingKeyLost => refused(Mismatch, LOST_SIGN_IN),
        error => Enrollment.unavailable(error),
    }
}

/// Use an elapsed time so a clock correction or very large delay cannot shorten the cloud's
/// retry floor.
fn remember_poll_delay(context: &Context, enrollment_id: &str, retry_after_s: u64) {
    *crate::lock_poison::lock(&context.join_poll_floor) = Some(PollFloor {
        enrollment_id: enrollment_id.to_owned(),
        since: tokio::time::Instant::now(),
        delay: Duration::from_secs(retry_after_s),
    });
}

/// The id of a finished join. An older service names none in an active reply, and `ck account`
/// refuses a reply without one. So such a join is shown with an id that is always the same for this
/// account. It is not stored, because the time in a stored id counts as the time of joining.
fn shown_id(result: &PairJoinResult) -> String {
    const DIGITS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    if !result.enrollment_id.is_empty() {
        return result.enrollment_id.clone();
    }
    let hash = Sha256::digest(format!("join without an id:{}", result.account));
    // A higher first digit wouldn't fit into the 128 bits of an id.
    let digits = hash[1..26]
        .iter()
        .map(|byte| DIGITS[usize::from(byte % 32)]);
    std::iter::once(b'0')
        .chain(digits)
        .map(char::from)
        .collect()
}

fn pending_status(enrollment: &EnrollmentView, with_waiting_date: bool) -> Value {
    let mut reply = json!({"state": "pending", "enrollment_id": enrollment.enrollment_id});
    if with_waiting_date {
        reply["activate_after_ms"] = json!(enrollment.activate_after_ms);
    }
    reply
}

async fn status(context: &Arc<Context>, with_waiting_date: bool) -> Result<Value, JoinError> {
    let client = client(context);
    let Some(saved) = saved_request(context, &client).await? else {
        *crate::lock_poison::lock(&context.join_poll_floor) = None;
        // No join is waiting: answer for the last join that ended, and only for it.
        let context_for_store = Arc::clone(context);
        let ended = blocking(LocalStore, "read join result", move || {
            let secrets = &context_for_store.secrets;
            let result = secrets
                .read_pair_join_result()
                .map_err(|error| LocalStore.unavailable(error))?;
            if let Some(result) = &result {
                if result.state == PairJoinState::Active {
                    let credential = match secrets.optional_authentication_credential() {
                        Err(_) if matches!(secrets.sign_in_fault(), Ok(Some(_))) => None,
                        credential => {
                            credential.map_err(|error| FormerAccount.unavailable(error))?
                        }
                    };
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
                "enrollment_id": shown_id(&result),
                "account": result.account,
            })),
            Some(result) => Err(refused_enrollment(
                Ended,
                format!(
                    "the join ended: {}",
                    result.reason.as_deref().unwrap_or("refused")
                ),
                &result.enrollment_id,
            )),
            None => Ok(json!({"state": "none"})),
        };
    };
    if !saved.is_join() {
        return Err(refused(
            AlreadyWaiting,
            "an ordinary enrollment is waiting on this computer, not a computer join",
        ));
    }
    let enrollment_id = saved.enrollment.enrollment_id.clone();
    if saved.add_computer_pin.is_some() && join_leave::holds_pending(context, &saved).await? {
        return Err(JoinStep::Leave.unavailable(
            "This computer is leaving its account. Run ck callosum join leave again to continue.",
        ));
    }
    // The approval may be withdrawn after the computer got it but before the next poll. When a
    // collection is already running, the service ends the request and the
    // local approval evaluator prevents its waiting rows from granting trust.
    if saved.add_computer_pin.is_some()
        && new_computer_join::saved(context, Some(enrollment_id.clone()))
            .await?
            .is_none_or(|approval| approval.ended)
    {
        client
            .discard_ended_add(&enrollment_id)
            .await
            .map_err(|error| Enrollment.unavailable(error))?;
        return Err(refused_enrollment(
            Ended,
            "the add-computer approval has ended",
            &enrollment_id,
        ));
    }
    {
        let mut floor = crate::lock_poison::lock(&context.join_poll_floor);
        if floor.as_ref().is_some_and(|floor| {
            floor.enrollment_id == enrollment_id && floor.since.elapsed() < floor.delay
        }) {
            return Ok(pending_status(&saved.enrollment, with_waiting_date));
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
        })) if poll_errors > 0 => Err(Enrollment.unavailable(format!(
            "the cloud did not answer; check again in {retry_after_s} s"
        ))),
        Ok(Some(EnrollmentOutcome::Pending {
            enrollment,
            retry_after_s,
            ..
        })) => {
            remember_poll_delay(context, &enrollment_id, retry_after_s);
            Ok(pending_status(&enrollment, with_waiting_date))
        }
        // The writer lock is held since the record above was read, so it can't have
        // gone; report it as unavailable rather than guess what happened.
        Ok(None) => Err(Enrollment.unavailable("the join's record changed; check again")),
        Err(EnrollmentError::Terminal { message, .. }) => {
            Err(refused_enrollment(Ended, message, &enrollment_id))
        }
        Err(error @ EnrollmentError::ActiveCredentialMismatch) => Err(refused_enrollment(
            Mismatch,
            format!("{error}. {ONLY_REMOVAL_ENDS_IT}"),
            &enrollment_id,
        )),
        Err(error @ EnrollmentError::AccountKeyMismatch { .. }) => {
            if saved.add_computer_pin.is_some() {
                let store = context.secrets.store();
                let request = enrollment_id.clone();
                blocking(
                    LocalStore,
                    "end the approval with a different account key",
                    move || {
                        store
                            .new_computer_join_end(&request)
                            .map_err(|_| LocalStore.unavailable("could not end the approval"))
                    },
                )
                .await?;
                return Err(refused_enrollment(
                    AccountKeyMismatch,
                    "the account signing key differs from the one approved for this computer",
                    &enrollment_id,
                ));
            }
            let acceptable = acceptable_key(context, Some(&saved.enrollment.account)).await?;
            Err(refused_enrollment(
                AccountKeyMismatch,
                if acceptable.is_some() {
                    KEY_CHANGED.to_owned()
                } else {
                    format!("{error}. {ONLY_REMOVAL_ENDS_IT}")
                },
                &enrollment_id,
            ))
        }
        // The join stays saved, so the person can try again from another network.
        Err(EnrollmentError::AccountKeyUnproven(_)) => Err(refused_enrollment(
            AccountKeyUnproven,
            crate::signing_keys::UNPROVEN_MESSAGE,
            &enrollment_id,
        )),
        // Anything else leaves the join saved, so the next round may pass.
        Err(error) => Err(Enrollment.unavailable(error)),
    }
}

/// Stops the join. Before `adopt`, it forgets the attempt and discards the key it staged.
/// After `adopt`, it withdraws the saved enrollment from the service, which discards the key
/// with the record. The reply has a `note` if the join ended only here.
///
/// With `only`, it stops nothing but the join that is saved under this id. The caller holds the
/// writer lock, so what is compared here is what is stopped.
async fn cancel(context: &Arc<Context>, only: Option<&str>) -> Result<Value, JoinError> {
    if only.is_some_and(|id| fed_core::time::ulid_time_ms(id).is_none()) {
        return Err(refused(
            InvalidRequest,
            "enrollment_id is not the id of an enrollment",
        ));
    }
    let client = client(context);
    let mut stopped = false;
    let mut note = None;
    let saved = saved_request(context, &client).await;
    if let Some(only) = only {
        let waiting = match &saved {
            Ok(Some(saved)) => Some(saved.enrollment.enrollment_id.clone()),
            // A join that isn't saved yet has no id, so its staged key stays.
            Ok(None) => return Ok(json!({"cancelled": false})),
            // It can't be read, or its sign-in can't be completed.
            Err(JoinError::Refused(..)) => saved_request_id(context).await?,
            Err(JoinError::Unavailable(step, message)) => {
                return Err(JoinError::Unavailable(*step, message.clone()))
            }
            Err(JoinError::Service(step, message, detail)) => {
                return Err(JoinError::Service(*step, message.clone(), detail.clone()))
            }
        };
        if waiting.as_deref() != Some(only) {
            return Err(JoinError::Refused(
                Mismatch,
                "another request than this one waits on this computer; nothing was cancelled"
                    .into(),
                waiting.map(|id| json!({ "enrollment_id": id })),
            ));
        }
    }
    let enrollment_id = match &saved {
        Ok(Some(saved)) => Some(saved.enrollment.enrollment_id.clone()),
        _ => None,
    };
    let waiting = match saved {
        Ok(Some(saved)) if !saved.is_join() => {
            return Err(refused(
                AlreadyWaiting,
                "an ordinary enrollment is waiting on this computer, not a computer join",
            ));
        }
        Ok(saved) => saved.is_some(),
        // Nobody can tell which kind it is, or it can never be completed. It blocks every other
        // one, so it ends here.
        Err(JoinError::Refused(..)) => true,
        Err(error) => return Err(error),
    };
    if waiting {
        match client.withdraw_pair().await {
            Ok(()) => {}
            Err(EnrollmentError::Terminal {
                reason: TerminalReason::Unconfirmed,
                message,
            }) => note = Some(message),
            Err(EnrollmentError::AlreadyActive) => {
                return Err(JoinError::Refused(
                    AlreadyActive,
                    CANNOT_STOP.into(),
                    enrollment_id.map(|id| json!({ "enrollment_id": id })),
                ))
            }
            Err(error) => return Err(Enrollment.unavailable(error)),
        }
        stopped = true;
    }
    let context_for_store = Arc::clone(context);
    let discarded = blocking(PushSealDiscard, "discard join attempt", move || {
        let context = context_for_store;
        let attempt = match read_attempt(&context) {
            Ok(Some(attempt)) => attempt,
            Ok(None) => return Ok(false),
            // Its staged key goes when the next sign-in is installed.
            Err(JoinError::Refused(..)) => {
                write_attempt(&context, None)?;
                return Ok(true);
            }
            Err(error) => return Err(error),
        };
        push(&context)
            .discard_staged(&attempt.push_seal_pubkey_hex)
            .map_err(|error| PushSealDiscard.unavailable(error))?;
        EnrollmentStore::clear_enrollment_submission(
            context.secrets.as_ref(),
            &attempt.push_seal_pubkey_hex,
        )
        .map_err(|error| LocalStore.unavailable(error))?;
        write_attempt(&context, None)?;
        Ok(true)
    })
    .await?;
    let mut reply = json!({"cancelled": stopped || discarded});
    if let Some(note) = note {
        reply["note"] = json!(note);
    }
    Ok(reply)
}

/// The account signing key that a person may give up here: the one kept when this computer
/// was removed or lost its sign-in, unless the saved join is for another account, which it
/// doesn't concern.
async fn acceptable_key(
    context: &Arc<Context>,
    joining: Option<&str>,
) -> Result<Option<KeptKey>, JoinError> {
    let context = Arc::clone(context);
    let kept = blocking(LocalStore, "read kept account key", move || {
        context
            .secrets
            .kept_account_key()
            .map_err(|error| LocalStore.unavailable(error))
    })
    .await?;
    Ok(kept.filter(|(account, _)| joining.is_none_or(|joining| joining == account)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptParams {
    /// Set by `ck callosum` when it repeats the call after a typed confirmation.
    confirm: Option<String>,
}

/// Accept that the account now has another signing key. The person verifies that it's them
/// first, because nobody else can tell a reset account from a false account service.
pub async fn accept_new_key<F, Fut>(
    context: Option<Arc<Context>>,
    caller: Option<&Principal>,
    value: &Value,
    operator: F,
) -> HandlerOutcome
where
    F: FnOnce(confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    if let Err(refusal) = crate::device_approvals::authorize(caller) {
        return refusal;
    }
    let Some(context) = context else {
        return crate::sharing::error(
            "fed_not_ready",
            "rendezvous is not configured or Connected Devices is still starting",
        );
    };
    let params: AcceptParams =
        match decode(value.get("params").cloned().unwrap_or_else(|| json!({}))) {
            Ok(params) => params,
            Err(refusal) => return outcome(ACCEPT_NEW_KEY, Err(refusal)),
        };
    let ticket = match params
        .confirm
        .as_deref()
        .map(confirmation::claim)
        .transpose()
    {
        Ok(ticket) => ticket,
        Err(refusal) => return refusal,
    };
    // The prompt can stay open for minutes, so the lock that serializes the join steps is
    // not held meanwhile. What was confirmed is compared again before anything changes.
    let offered = {
        let _writer = context.writer.lock().await;
        match key_to_accept(&context).await {
            Ok((_, key)) => key,
            Err(refusal) => return outcome(ACCEPT_NEW_KEY, Err(refusal)),
        }
    };
    if let Some((account, pin)) = &offered {
        let binding = format!(
            "accept new account key {} {account} {pin:?}",
            context.secrets.keypair().public().to_hex()
        );
        if ticket
            .as_ref()
            .is_some_and(|ticket| !ticket.matches(&binding))
        {
            return confirmation::stale();
        }
        let summary = accept_new_key_question();
        if let Err(refusal) = confirmation::authorize(
            operator(summary.clone()).await,
            &summary,
            binding,
            ticket.as_ref(),
        ) {
            return refusal;
        }
    } else if ticket.is_some() {
        return confirmation::stale();
    }
    let _writer = context.writer.lock().await;
    let (waiting, current) = match key_to_accept(&context).await {
        Ok(found) => found,
        Err(refusal) => return outcome(ACCEPT_NEW_KEY, Err(refusal)),
    };
    if current != offered {
        return confirmation::stale();
    }
    if let Some((account, pin)) = current {
        let secrets = Arc::clone(&context.secrets);
        let forgotten = blocking(LocalStore, "forget kept account key", move || {
            secrets
                .give_up_kept_key(&account, &pin)
                .map_err(|error| LocalStore.unavailable(error))
        })
        .await;
        match forgotten {
            Ok(true) => {
                tracing::info!(target: "secret-source", "The person accepted a new signing key for the account that this computer isn't signed in to any more.");
            }
            Ok(false) => return confirmation::stale(),
            Err(error) => return outcome(ACCEPT_NEW_KEY, Err(error)),
        }
    }
    if !waiting {
        return outcome(ACCEPT_NEW_KEY, Ok(json!({"state": "none"})));
    }
    // The saved join was refused for its key, so the service's poll delay doesn't apply.
    *crate::lock_poison::lock(&context.join_poll_floor) = None;
    outcome(ACCEPT_NEW_KEY, status(&context, false).await)
}

type KeptKey = (String, AccountSigningKeyPin);

/// Whether an enrollment is saved here, and the kept key that accepting would give up.
async fn key_to_accept(context: &Arc<Context>) -> Result<(bool, Option<KeptKey>), JoinError> {
    let saved = client(context)
        .saved_pending()
        .await
        .map_err(|error| SavedPending.unavailable(error))?;
    match credential_present(context) {
        Ok(true) => {
            return Err(refused(
                AlreadyJoined,
                "this computer is signed in to its account, so there is no new key to accept",
            ))
        }
        // The very state that accepting the new key ends.
        Ok(false) | Err(JoinError::Refused(AccountKeyMismatch, ..)) => {}
        Err(error) => return Err(error),
    }
    let account = saved
        .as_ref()
        .map(|saved| saved.enrollment.account.as_str());
    let key = acceptable_key(context, account).await?;
    Ok((saved.is_some(), key))
}

// Tested end to end with the scripted rendezvous in `cli::device_approval` (`join_flow`).
