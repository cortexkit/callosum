//! Direct local requests whose signatures and credentials belong to the daemon.
use std::{future::Future, path::PathBuf, sync::Arc};

use fed_core::rdv::AccountSigningKeyPin;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
use subc_protocol::Principal;

use crate::{
    rdv_renew::Renewal,
    secret_source::{SecretSource, SignedOut},
};
use cortexkit_fed_client::{
    enrollment::{enrollment_account, EnrollmentClient, SigningKeyList},
    renewal::{CheckedCredential, CredentialStanding},
    CredentialStore,
};

pub const ENROLL: &str = "callosum.enroll";
pub const LOGIN: &str = "callosum.login";
pub const SELF_REMOVAL_PREVIEW: &str = "callosum.self_removal_preview";
pub const REMOVE: &str = "callosum.device_remove";
pub const REMOVAL_CANCEL: &str = "callosum.device_removal_cancel";
pub const WITHDRAW: &str = "callosum.withdraw";

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollParams {
    #[serde(default)]
    pub resume: bool,
    #[serde(default)]
    pub poll_errors: u32,
    pub account_token: Option<String>,
    pub signin_context: Option<String>,
    pub control_url: Option<String>,
    pub device_name: Option<String>,
    pub platform: Option<String>,
    pub dev_operator_secret: Option<String>,
    #[serde(default)]
    pub fake_verifier: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginParams {
    pub device_token: String,
    pub account_signing_key: AccountSigningKeyPin,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalParams {
    pub target: Option<String>,
    pub confirmed: Option<crate::cli::device_approval::ConfirmedTarget>,
    pub removal_id: Option<String>,
    pub account_token: Option<String>,
    pub code: String,
    #[serde(default)]
    pub rotate_token: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_removal_preview_account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged_last_approver_account: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfRemovalPreview {
    pub account: String,
    pub target: crate::cli::device_approval::ConfirmedTarget,
    pub last_approver_warning: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyParams {}

enum OperationError {
    Failed(String),
    AccountKeyUnproven,
    AccountKeyMismatch(&'static str),
    DeviceTokenKeyMismatch,
    Unconfirmed,
}

impl From<String> for OperationError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

pub struct Context {
    pub(crate) secrets: Arc<SecretSource>,
    pub(crate) device_key_path: PathBuf,
    pub(crate) control_url: String,
    pub(crate) allow_insecure_enrollment: bool,
    pub(crate) store_path: PathBuf,
    /// This computer's modules, for a join: the vault has the public half of the account
    /// machine key, and Agents and Projects knows whether a Fonso ever lived here. Absent
    /// until the daemon's routes are set.
    pub(crate) modules: Option<Arc<dyn crate::subc::LocalManagementCall>>,
    pub(crate) join_poll_floor: std::sync::Mutex<Option<crate::pair_join::PollFloor>>,
    pub(crate) new_computer_join: std::sync::Mutex<crate::new_computer_join::State>,
    pub(crate) new_computer_connection: Option<NewComputerConnection>,
    pub(crate) approvers: Option<Arc<crate::approvers::Approvers>>,
    pub(crate) signing_keys: Option<Arc<dyn SigningKeyList>>,
    renewal: Arc<Renewal>,
    // Enrollment, login and withdrawal share staged state. Serialize local
    // operations so one invocation cannot publish or delete another's journal.
    pub(crate) writer: Arc<tokio::sync::Mutex<()>>,
}

type NewComputerConnection = Arc<dyn Fn(fed_core::identity::PublicKey) -> bool + Send + Sync>;

/// How long a local operation waits for the service to say whether this computer is still in
/// its account. A person is waiting in front of it.
const STANDING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

impl Context {
    pub fn new(
        secrets: Arc<SecretSource>,
        device_key_path: PathBuf,
        control_url: &str,
        allow_insecure_enrollment: bool,
        store_path: PathBuf,
        renewal: Arc<Renewal>,
    ) -> Result<Self, String> {
        let mut base = reqwest::Url::parse(control_url).map_err(|error| error.to_string())?;
        let scheme = match base.scheme() {
            "wss" | "https" => "https",
            "ws" | "http" => "http",
            _ => return Err("unsupported rendezvous URL scheme".into()),
        };
        base.set_scheme(scheme)
            .map_err(|_| "invalid rendezvous URL")?;
        base.set_path("/");
        base.set_query(None);
        base.set_fragment(None);
        if !secrets.has_credential_storage() {
            return Err("rendezvous is not configured".into());
        }
        Ok(Self {
            secrets,
            device_key_path,
            control_url: base.to_string(),
            allow_insecure_enrollment,
            store_path,
            modules: None,
            join_poll_floor: Default::default(),
            new_computer_join: Default::default(),
            new_computer_connection: None,
            approvers: None,
            signing_keys: None,
            renewal,
            writer: Default::default(),
        })
    }

    pub fn with_modules(mut self, modules: Arc<dyn crate::subc::LocalManagementCall>) -> Self {
        self.modules = Some(modules);
        self
    }

    pub fn with_approvers(mut self, approvers: Arc<crate::approvers::Approvers>) -> Self {
        self.approvers = Some(approvers);
        self
    }

    pub fn with_new_computer_connections(
        mut self,
        connected: impl Fn(fed_core::identity::PublicKey) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.new_computer_connection = Some(Arc::new(connected));
        self
    }

    /// With a list, a join has to prove the account's key.
    pub fn with_signing_keys(mut self, keys: Option<Arc<dyn SigningKeyList>>) -> Self {
        self.signing_keys = keys;
        self
    }

    pub(crate) fn enrollment_client(&self) -> EnrollmentClient {
        let client =
            crate::cli::enrollment::client(Arc::clone(&self.secrets), &self.device_key_path)
                .with_insecure_http(self.allow_insecure_enrollment);
        match &self.signing_keys {
            Some(keys) => client.with_signing_keys(Arc::clone(keys)),
            None => client,
        }
    }

    /// Ask the service once about the current credential.
    pub(crate) async fn credential_standing(&self) -> CredentialStanding {
        tokio::time::timeout(STANDING_TIMEOUT, self.renewal.standing())
            .await
            .unwrap_or(CredentialStanding::Unanswered)
    }

    pub(crate) async fn sign_out(
        self: &Arc<Self>,
        credential: CheckedCredential,
        reason: SignedOut,
    ) -> Result<(), String> {
        let context = Arc::clone(self);
        crate::blocking::run_blocking("computer sign-out", move || {
            context.sign_out_now(&credential, reason);
        })
        .await
        .map_err(|error| error.to_string())
    }

    /// Reads and writes the store and the vault, so never call it on an async worker.
    pub(crate) fn sign_out_now(&self, credential: &CheckedCredential, reason: SignedOut) {
        match reason {
            SignedOut::AccountDeleted => self
                .secrets
                .sign_out_deleted_account(&credential.account_id),
            SignedOut::DeviceRemoved => self.secrets.sign_out_removed_computer(
                &credential.device_token,
                credential.replaced_by.as_ref(),
            ),
        };
        self.renewal.host_signed_out();
    }

    pub(crate) async fn sign_out_copy(
        &self,
        credential: CheckedCredential,
        by: cortexkit_fed_client::device_copy::SameKeyReplacement,
    ) -> Result<(), String> {
        let secrets = self.secrets.clone();
        let left = crate::blocking::run_blocking("replaced copy sign-out", move || {
            secrets.sign_out_replaced_copy(&credential.device_token, by)
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
        if left {
            self.renewal.host_signed_out();
        }
        Ok(())
    }

    pub async fn handle(
        self: &Arc<Self>,
        operation: &str,
        caller: Option<&Principal>,
        params: Value,
    ) -> HandlerOutcome {
        if let Err(refusal) = authorize_operation(operation, caller) {
            return refusal;
        }
        let _writer = self.writer.lock().await;
        if operation == crate::RENAME_OPERATION {
            return crate::device_name::handle(self, params).await;
        }
        if crate::pair_join::is_operation(operation) {
            return crate::pair_join::handle(self, operation, params).await;
        }
        if crate::new_computer_join::is_step(operation) {
            return crate::new_computer_join::handle(self, operation, params).await;
        }
        if operation == REMOVE {
            let removal: RemovalParams = match serde_json::from_value(params.clone()) {
                Ok(removal) => removal,
                Err(_) => return error("fed_bad_request", "invalid removal parameters"),
            };
            // An other-computer removal checks its target against the store, so
            // the check runs on the blocking pool: a slow store must not stall
            // the async worker. It still runs before renewal so a refused
            // request never reaches the cloud, and `daemon_remove` checks again
            // after renewal because the target can change across that await.
            let preflight = {
                let context = Arc::clone(self);
                crate::blocking::run_blocking("device removal preflight", move || {
                    crate::cli::device_approval::validate_daemon_removal(&context, &removal, false)
                })
                .await
            };
            match preflight {
                Ok(Ok(())) => {}
                Ok(Err(refusal)) => {
                    use crate::cli::CliErrorKind;
                    use fed_core::causes;
                    let cause = match refusal.kind {
                        CliErrorKind::RemovalDeviceListMissing => {
                            Some(causes::device_list_missing())
                        }
                        CliErrorKind::RemovalDeviceGone => Some(causes::device_gone()),
                        CliErrorKind::RemovalKeyUnusable => Some(causes::device_key_unusable()),
                        _ => None,
                    };
                    return crate::cause_reply::attach(
                        error("fed_bad_request", &refusal.to_string()),
                        |_, _| cause,
                    );
                }
                Err(_) => {
                    return crate::cause_reply::refused(
                        "fed_target_unavailable",
                        "local operation could not complete",
                        fed_core::causes::internal_fault(),
                    )
                }
            }
            let self_revoke = operation == REMOVE
                && params["target"].as_str() == Some(&self.secrets.keypair().public().to_hex());
            if !self_revoke {
                if let Err(refusal) = self.renewal.ensure_unexpired().await {
                    return renewal_refused(&refusal);
                }
            }
        }
        let self_revoke = operation == REMOVE
            && params["target"].as_str() == Some(&self.secrets.keypair().public().to_hex());
        // A computer join in progress owns the next sign-in on this computer. Another one
        // now would be replaced when the join installs, or would replace the join's.
        if matches!(operation, ENROLL | LOGIN) {
            match crate::pair_join::in_flight(self).await {
                Ok(false) => {}
                Ok(true) => {
                    return error(
                        "fed_operation_failed",
                        "a computer join is in progress on this computer; finish it with \
                         ck account login --pair, or stop it with ck callosum join cancel",
                    )
                }
                Err(reason) => return error("fed_target_unavailable", &reason),
            }
        }
        let context = Arc::clone(self);
        let operation = operation.to_owned();
        let result = match operation.as_str() {
            ENROLL | WITHDRAW => Ok(context.run_enrollment_operation(&operation, params).await),
            _ => {
                crate::blocking::run_blocking("local secret operation", move || {
                    context.execute(&operation, params)
                })
                .await
            }
        };
        match result {
            Ok(Ok(value)) => {
                // The service may finish the removal before it closes the connection, or
                // while there is none. A removal it hasn't finished is found later, when it
                // refuses this computer's connection.
                if self_revoke && value["state"] == "retiring" {
                    let signed_out = match self.credential_standing().await {
                        CredentialStanding::Removed(credential) => {
                            self.sign_out(credential, SignedOut::DeviceRemoved).await
                        }
                        CredentialStanding::SameKeyReplaced(credential, by) => {
                            self.sign_out_copy(credential, by).await
                        }
                        _ => Ok(()),
                    };
                    if let Err(error) = signed_out {
                        tracing::warn!(target: "secret-source", %error, "could not sign out the removed computer yet");
                    }
                }
                HandlerOutcome::Response(serde_json::to_vec(&value).expect("local operation reply"))
            }
            Ok(Err(OperationError::Failed(message))) => error("fed_operation_failed", &message),
            Ok(Err(OperationError::AccountKeyUnproven)) => HandlerOutcome::ErrorWithDetail {
                code: "fed_operation_failed".into(),
                message: crate::signing_keys::UNPROVEN_MESSAGE.into(),
                detail: json!({"reason": crate::signing_keys::UNPROVEN}),
            },
            Ok(Err(OperationError::AccountKeyMismatch(message))) => {
                HandlerOutcome::ErrorWithDetail {
                    code: "fed_operation_failed".into(),
                    message: message.into(),
                    detail: json!({"reason": "account_key_mismatch"}),
                }
            }
            Ok(Err(OperationError::Unconfirmed)) => {
                crate::device_approvals::unconfirmed("fed_operation_failed")
            }
            Ok(Err(OperationError::DeviceTokenKeyMismatch)) => error(
                "fed_device_token_key_mismatch",
                "device token does not belong to this computer",
            ),
            Err(_) => error(
                "fed_target_unavailable",
                "local operation could not complete",
            ),
        }
    }

    async fn run_enrollment_operation(
        self: &Arc<Self>,
        operation: &str,
        params: Value,
    ) -> Result<Value, OperationError> {
        let decode =
            |error: serde_json::Error| format!("invalid local operation parameters: {error}");
        let result = if operation == ENROLL {
            let params: EnrollParams = serde_json::from_value(params).map_err(decode)?;
            crate::cli::enrollment::start_or_poll(self, params).await
        } else {
            let _: EmptyParams = serde_json::from_value(params).map_err(decode)?;
            crate::cli::device_approval::daemon_withdraw(self).await
        };
        if matches!(&result, Err(error) if error.kind == crate::cli::CliErrorKind::AccountKeyMismatch)
        {
            let context = Arc::clone(self);
            let message =
                crate::blocking::run_blocking("account key mismatch guidance", move || {
                    crate::pair_join::account_key_mismatch_message(&context)
                })
                .await;
            if let Ok(message) = message {
                return Err(OperationError::Failed(format!(
                    "account_key_mismatch: {message}"
                )));
            }
        }
        result.map_err(|error| {
            if error.is_account_key_unproven() {
                OperationError::AccountKeyUnproven
            } else {
                OperationError::Failed(error.to_string())
            }
        })
    }

    fn execute(&self, operation: &str, params: Value) -> Result<Value, OperationError> {
        let decode =
            |error: serde_json::Error| format!("invalid local operation parameters: {error}");
        match operation {
            LOGIN => {
                let params: LoginParams = serde_json::from_value(params).map_err(decode)?;
                if params.device_token.trim().is_empty() {
                    return Err(OperationError::Failed("device token is empty".into()));
                }
                params
                    .account_signing_key
                    .verifying_key()
                    .map_err(|error| error.to_string())?;
                #[derive(Deserialize)]
                struct Binding {
                    x25519_pubkey_hex: String,
                }
                let binding: Binding = crate::rdv_renew::decode_token_claims(&params.device_token)
                    .map_err(|error| error.to_string())?;
                if binding.x25519_pubkey_hex != self.secrets.keypair().public().to_hex() {
                    return Err(OperationError::DeviceTokenKeyMismatch);
                }
                let account =
                    enrollment_account(&params.device_token).map_err(|error| error.to_string())?;
                // Use the ordinary sign-in pin, including a key kept after sign-out.
                // `SecretSource` has another `account_pin`, which gives the pin as JSON.
                if CredentialStore::account_pin(self.secrets.as_ref())
                    .map_err(|error| error.to_string())?
                    .is_some_and(|(pinned_account, pin)| {
                        pinned_account == account && pin != params.account_signing_key
                    })
                {
                    return Err(OperationError::AccountKeyMismatch(
                        crate::pair_join::account_key_mismatch_message(self),
                    ));
                }
                self.secrets
                    .publish_sign_in(params.device_token, params.account_signing_key)?;
                self.secrets.clear_boot_recovery();
                Ok(json!({"state":"active"}))
            }
            SELF_REMOVAL_PREVIEW => {
                let target = serde_json::from_value(params).map_err(decode)?;
                let preview = crate::cli::device_approval::preview_self_removal(self, target)
                    .map_err(|error| error.to_string())?;
                serde_json::to_value(preview).map_err(|error| error.to_string().into())
            }
            REMOVE => {
                let params: RemovalParams = serde_json::from_value(params).map_err(decode)?;
                crate::cli::device_approval::daemon_remove(self, params).map_err(
                    |error| match error.kind {
                        crate::cli::CliErrorKind::Unconfirmed => OperationError::Unconfirmed,
                        _ => OperationError::Failed(error.to_string()),
                    },
                )
            }
            _ => Err(OperationError::Failed(
                "unknown local secret operation".into(),
            )),
        }
    }
}

fn error(code: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

/// The answer when this computer's sign-in has expired and couldn't be renewed: in words for the
/// person, with the time to wait if there is one.
fn renewal_refused(
    refusal: &cortexkit_fed_client::renewal::ApprovalRenewalRefusal,
) -> HandlerOutcome {
    let message = match refusal.retry_after_s {
        Some(seconds) => {
            let service = match refusal.status {
                Some(429) => "asks to wait",
                _ => "can't be reached or can't answer now",
            };
            let again = match seconds {
                0..=1 => "in a second".into(),
                2..=90 => format!("in {seconds} seconds"),
                _ => format!("in {} minutes", seconds.div_ceil(60)),
            };
            format!(
                "nothing was changed: this computer must renew its sign-in first, and the account \
                 service {service}. Try again {again}"
            )
        }
        None => format!(
            "nothing was changed: this computer couldn't renew its sign-in ({}). ck health \
             callosum says what's wrong",
            refusal.code
        ),
    };
    HandlerOutcome::ErrorWithDetail {
        code: "fed_target_unavailable".into(),
        message,
        detail: json!({
            "cloud_code": refusal.code,
            "http_status": refusal.status,
            "retry_after_s": refusal.retry_after_s,
        }),
    }
}

fn authorize_operation(operation: &str, caller: Option<&Principal>) -> Result<(), HandlerOutcome> {
    crate::device_approvals::authorize(caller).map_err(|refusal| match refusal {
        HandlerOutcome::Error { code, .. } if operation == crate::RENAME_OPERATION => {
            HandlerOutcome::Error {
                code,
                message: "renaming this computer requires a direct caller".into(),
            }
        }
        refusal => refusal,
    })
}

/// Authorize the caller before checking whether the daemon context is ready.
pub async fn handle(
    context: Option<Arc<Context>>,
    operation: &str,
    caller: Option<&Principal>,
    params: Value,
) -> HandlerOutcome {
    if let Err(refusal) = authorize_operation(operation, caller) {
        if operation == REMOVE {
            return crate::cause_reply::attach(refusal, |code, _| {
                (code == "fed_not_authorized").then(fed_core::causes::not_from_this_program)
            });
        }
        return refusal;
    }
    let Some(context) = context else {
        return error(
            "fed_not_ready",
            "rendezvous is not configured or Connected Devices is still starting",
        );
    };
    let Some(params) = params.get("params").filter(|params| params.is_object()) else {
        return error(
            "fed_bad_request",
            "local operation params must be an object",
        );
    };
    context.handle(operation, caller, params.clone()).await
}

/// Cancel a pending removal without changing the existing command reply shape.
pub async fn cancel_removal<F, Fut>(
    context: Option<Arc<Context>>,
    caller: Option<&Principal>,
    request: &Value,
    operator: F,
    cancelled: impl Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(crate::trust_confirmation::Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    use crate::cli::{device_approval, CliErrorKind};

    if let Err(refusal) = authorize_operation(REMOVAL_CANCEL, caller) {
        return refusal;
    }
    let Some(context) = context else {
        return error(
            "fed_not_ready",
            "rendezvous is not configured or Connected Devices is still starting",
        );
    };
    let Ok(params) = serde_json::from_value::<RemovalParams>(request["params"].clone()) else {
        return error("fed_bad_request", "invalid removal parameters");
    };
    let writer = context.writer.lock().await;
    if let Err(refusal) = device_approval::validate_daemon_removal(&context, &params, true) {
        return error("fed_bad_request", &refusal.to_string());
    }
    if let Err(refusal) = context.renewal.ensure_unexpired().await {
        return renewal_refused(&refusal);
    }
    let prepared = crate::blocking::run_blocking("prepare removal cancellation", {
        let context = Arc::clone(&context);
        move || device_approval::prepare_removal_cancel(&context, &params)
    })
    .await;
    let view = match prepared {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(refusal)) if refusal.kind == CliErrorKind::Usage => {
            return error("fed_bad_request", &refusal.to_string());
        }
        Ok(Err(refusal)) => return error("fed_operation_failed", &refusal.to_string()),
        Err(_) => {
            return error(
                "fed_target_unavailable",
                "local operation could not complete",
            )
        }
    };
    // The person can take minutes, and other commands shouldn't wait for that.
    drop(writer);
    tokio::pin!(cancelled);
    let summary = crate::device_approvals::keep_removal_summary(&view);
    if let Err(refusal) =
        crate::device_approvals::confirm_answer(summary, operator, &mut cancelled).await
    {
        return refusal;
    }
    let _writer = context.writer.lock().await;
    if let Err(refusal) = context.renewal.ensure_unexpired().await {
        return renewal_refused(&refusal);
    }
    tokio::select! {
        biased;
        _ = &mut cancelled => return error("fed_operator_confirmation_refused", "approval request cancelled"),
        _ = std::future::ready(()) => {}
    }
    // Send only the stored card the person answered, not a freshly fetched target.
    let submit = crate::blocking::run_blocking("submit removal cancellation", {
        let context = Arc::clone(&context);
        move || device_approval::submit_removal_cancel(&context, &view)
    })
    .await;
    match submit {
        Ok(Ok(value)) => {
            HandlerOutcome::Response(serde_json::to_vec(&value).expect("local operation reply"))
        }
        Ok(Err(refusal)) if refusal.kind == CliErrorKind::Unconfirmed => {
            crate::device_approvals::unconfirmed("fed_operation_failed")
        }
        Ok(Err(refusal)) => error("fed_operation_failed", &refusal.to_string()),
        Err(_) => error(
            "fed_target_unavailable",
            "local operation could not complete",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn secret_operations_require_a_direct_caller_before_reading_params_or_secrets() {
        for operation in [ENROLL, LOGIN, REMOVE, WITHDRAW] {
            for caller in [None, Some(Principal::Unverified)] {
                let result = handle(
                    None,
                    operation,
                    caller.as_ref(),
                    json!({"account_token":"must-not-be-used"}),
                )
                .await;
                assert!(
                    match result {
                        HandlerOutcome::Error { ref code, .. } if operation != REMOVE =>
                            code == "fed_not_authorized",
                        HandlerOutcome::ErrorWithDetail {
                            ref code,
                            ref detail,
                            ..
                        } if operation == REMOVE =>
                            code == "fed_not_authorized"
                                && detail["causes"][0]["code"] == "not_from_this_program",
                        _ => false,
                    },
                    "{operation}"
                );
            }
            assert!(
                matches!(handle(None, operation, Some(&Principal::Direct), json!({})).await, HandlerOutcome::Error { ref code, .. } if code == "fed_not_ready")
            );
        }
        for caller in [None, Some(Principal::Unverified), Some(Principal::Direct)] {
            let expected = if matches!(caller, Some(Principal::Direct)) {
                "fed_not_ready"
            } else {
                "fed_not_authorized"
            };
            let result = cancel_removal(
                None,
                caller.as_ref(),
                &json!({}),
                |_| async { panic!("a refused caller or missing context must not prompt") },
                std::future::pending(),
            )
            .await;
            assert!(matches!(result, HandlerOutcome::Error { ref code, .. } if code == expected));
        }
    }
}

#[cfg(test)]
mod login_tests {
    use super::*;

    #[tokio::test]
    async fn daemon_login_rejects_another_devices_token_without_writing() {
        let h = crate::rdv_renew::tests::Harness::new(1);
        let original = h.secrets.credential().unwrap();
        let original_file = std::fs::read(&h.path).unwrap();
        let context = Arc::new(
            Context::new(
                h.secrets.clone(),
                h.path.with_extension("identity"),
                "https://rdv.example/",
                false,
                h.path.with_extension("store"),
                h.renewal.clone(),
            )
            .unwrap(),
        );
        let other = fed_core::identity::DeviceKeypair::generate().unwrap();
        let token = crate::rdv_renew::tests::token(&other, 1_900_000_000_000);
        let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("other-pin", [8; 32]).pin();
        let result = handle(
            Some(context),
            LOGIN,
            Some(&Principal::Direct),
            json!({"params":{"device_token":token,"account_signing_key":pin}}),
        )
        .await;
        assert!(
            matches!(result, HandlerOutcome::Error { ref code, .. } if code == "fed_device_token_key_mismatch"),
            "login must refuse a token bound to another device"
        );
        let current = h.secrets.credential().unwrap();
        assert_eq!(current.device_token, original.device_token);
        assert_eq!(current.account_signing_key, original.account_signing_key);
        assert_eq!(current.tombstones, original.tombstones);
        assert_eq!(std::fs::read(&h.path).unwrap(), original_file);
    }

    /// Only the approval answer can approve a removal that is already pending.
    #[tokio::test]
    async fn a_removal_can_be_cancelled_here_but_not_confirmed() {
        let h = crate::rdv_renew::tests::Harness::new(1);
        let context = Arc::new(
            Context::new(
                h.secrets.clone(),
                h.path.with_extension("identity"),
                "https://rdv.example/",
                false,
                h.path.with_extension("store"),
                h.renewal.clone(),
            )
            .unwrap(),
        );
        let params = json!({"params": {
            "removal_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "code": "123456789012",
        }});
        let removal: RemovalParams = serde_json::from_value(params["params"].clone()).unwrap();
        assert!(
            crate::cli::device_approval::validate_daemon_removal(&context, &removal, true).is_ok()
        );
        let refused = handle(Some(context), REMOVE, Some(&Principal::Direct), params).await;
        assert!(
            matches!(&refused, HandlerOutcome::Error { code, message }
                if code == "fed_bad_request" && message.contains("device_approval_answer")),
            "{refused:?}"
        );
    }

    #[test]
    fn a_failed_renewal_says_in_words_what_to_do() {
        use cortexkit_fed_client::renewal::ApprovalRenewalRefusal;
        for (code, status, retry_after_s, expected) in [
            (
                "rate_limited",
                Some(429),
                Some(418),
                "the account service asks to wait. Try again in 7 minutes",
            ),
            (
                "renewal_unavailable",
                None,
                Some(30),
                "the account service can't be reached or can't answer now. Try again in 30 seconds",
            ),
            (
                "device_removed",
                Some(401),
                None,
                "couldn't renew its sign-in (device_removed). ck health callosum says what's wrong",
            ),
        ] {
            let HandlerOutcome::ErrorWithDetail {
                code: refused,
                message,
                detail,
            } = renewal_refused(&ApprovalRenewalRefusal {
                code,
                status,
                retry_after_s,
            })
            else {
                panic!("expected a refusal with details");
            };
            assert_eq!(refused, "fed_target_unavailable");
            assert!(message.starts_with("nothing was changed: "), "{message}");
            assert!(message.ends_with(expected), "{message}");
            assert_eq!(
                detail,
                json!({"cloud_code": code, "http_status": status, "retry_after_s": retry_after_s})
            );
        }
    }

    #[tokio::test]
    async fn daemon_login_checks_the_whole_pin_for_the_same_account_only() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let h = crate::rdv_renew::tests::Harness::new(1);
        let source = h.secrets.clone();
        let context = Arc::new(
            Context::new(
                source.clone(),
                h.path.with_extension("identity"),
                "https://rdv.example/",
                false,
                h.path.with_extension("store"),
                h.renewal.clone(),
            )
            .unwrap(),
        );
        let token = crate::rdv_renew::tests::token(&h.keypair, 1_900_000_000_000);
        let kept = &h.original.account_signing_key;
        let pin =
            fed_core::rdv::AccountSigningKeyPair::from_seed(kept.key_id.as_str(), [8; 32]).pin();
        assert_eq!(pin.key_id, kept.key_id);
        assert_ne!(&pin, kept);
        let original_file = std::fs::read(&h.path).unwrap();
        let direct = &Principal::Direct;
        let login = |token: &str, pin: &AccountSigningKeyPin| {
            handle(
                Some(context.clone()),
                LOGIN,
                Some(direct),
                json!({"params":{"device_token":token,"account_signing_key":pin}}),
            )
        };
        let result = login(&token, &pin).await;
        assert!(
            matches!(result, HandlerOutcome::ErrorWithDetail { ref code, ref message, ref detail }
            if code == "fed_operation_failed" && message.ends_with(
                "This computer is still signed in, so it can't accept a new key. Stop and ask for help.")
                && !message.contains("accept-new-key")
                && detail["reason"] == "account_key_mismatch"),
            "{result:?}"
        );
        assert_eq!(std::fs::read(&h.path).unwrap(), original_file);
        assert_eq!(&source.credential().unwrap().account_signing_key, kept);
        assert!(matches!(
            login(&token, kept).await,
            HandlerOutcome::Response(_)
        ));

        let mut claims: Value = crate::rdv_renew::decode_token_claims(&token).unwrap();
        claims["account_id"] = json!("01ARZ3NDEKTSV4RRFFQ69G5FAW");
        let token = format!(
            "{}.seal",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let result = login(&token, &pin).await;
        assert!(matches!(result, HandlerOutcome::Response(_)));
        assert_eq!(source.token().unwrap(), token);
        let current = source.credential().unwrap();
        assert_eq!(current.account_signing_key, pin);
        assert_eq!(current.tombstones, h.original.tombstones);
        let file: Value = serde_json::from_slice(&std::fs::read(&h.path).unwrap()).unwrap();
        let account = crate::rdv_control::decode_device_token_account_id(&token).unwrap();
        assert_eq!(
            file,
            json!({
                "device_token": token,
                "pin_digest": cortexkit_fed_client::credential_pin_digest(&account, &pin),
            })
        );
        // After the service actually ends the sign-in, the kept pin still
        // prevents replacement.
        assert!(source.sign_out_removed_computer(&token, None));
        let result = login(&token, kept).await;
        assert!(
            matches!(result, HandlerOutcome::ErrorWithDetail { ref code, ref message, ref detail }
            if code == "fed_operation_failed" && message.contains("ask for help at cortexkit.io/support")
                && detail["reason"] == "account_key_mismatch"),
            "{result:?}"
        );
    }
}
