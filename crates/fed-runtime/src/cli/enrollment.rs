//! The daemon enrolls using a short-lived human sign-in token supplied by the CLI.
use std::sync::Arc;

use cortexkit_fed_client::enrollment::{
    EnrollmentClient, EnrollmentError, EnrollmentOutcome, StartEnrollment,
};
use fed_core::rdv::FED_SERVE_CAPABILITY;

use super::*;
use crate::secret_source::{PushSealVault, SecretSource};

pub fn client(secrets: Arc<SecretSource>, key_path: &Path) -> EnrollmentClient {
    let copy = secrets.device_copy();
    let push = Arc::new(PushSealVault {
        secrets: secrets.clone(),
        device_key_path: key_path.to_owned(),
    });
    EnrollmentClient::new(
        secrets.clone(),
        secrets.clone(),
        secrets.clone(),
        secrets,
        Some(push),
    )
    .with_device_copy(copy)
}

/// The account of a sign-in that another program hands over. `None` if the token isn't one: the
/// reason could repeat a part of it.
pub(crate) fn sign_in_account(token: &str) -> Option<String> {
    enrollment_auth(token, false)
        .ok()
        .map(|auth| auth.account_id)
}

pub(crate) async fn enrollment_name(
    context: &crate::secret_ops::Context,
    explicit: Option<String>,
) -> Result<String, CliError> {
    if let Some(name) = explicit {
        return Ok(name);
    }
    let path = context.store_path.clone();
    let own = context.secrets.keypair().public();
    crate::blocking::run_blocking("enrollment name", move || {
        use cortexkit_fed_client::device_name::checked_device_name;
        crate::store::kept_enrollment_name(&path, own)
            .and_then(|name| checked_device_name(&name).ok())
            .map_or_else(default_enroll_device_name, Ok)
    })
    .await
    .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?
}

pub(crate) async fn start_or_poll(
    context: &crate::secret_ops::Context,
    params: crate::secret_ops::EnrollParams,
) -> Result<Value, CliError> {
    let client = context.enrollment_client();
    let result = match client
        .poll(params.control_url.as_deref(), params.poll_errors)
        .await
        .map_err(cli_error)?
    {
        Some(outcome) => outcome,
        None if params.resume => {
            let key_id = context
                .secrets
                .boot_recovered_key_id()
                .ok_or_else(|| CliError::new(EXIT_FAILURE, "no pending enrollment to resume"))?;
            EnrollmentOutcome::Active { key_id }
        }
        None => {
            let account = params
                .account_token
                .ok_or_else(|| CliError::usage("missing required --account-file"))?;
            let device_name = enrollment_name(context, params.device_name).await?;
            let auth = enrollment_auth(&account, params.fake_verifier)?;
            context.secrets.clear_boot_recovery();
            client
                .start(StartEnrollment {
                    control_url: params
                        .control_url
                        .unwrap_or_else(|| context.control_url.clone()),
                    account_id: auth.account_id,
                    account_token: auth.bearer_token,
                    device_name,
                    platform: params.platform.unwrap_or_else(default_enroll_platform),
                    capabilities: vec![FED_SERVE_CAPABILITY.to_owned()],
                    signin_context: params.signin_context,
                    dev_operator_secret: params.dev_operator_secret,
                })
                .await
                .map_err(cli_error)?
        }
    };
    match result {
        EnrollmentOutcome::Active { key_id } => {
            let device = context.secrets.keypair().public();
            crate::blocking::run_blocking("enrollment confirmation", move || {
                println!("stored rendezvous credential");
                println!("account_signing_key_id: {key_id}");
                println!("fingerprint:            {}", device.fingerprint());
            })
            .await
            .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
            Ok(serde_json::json!({"state":"active"}))
        }
        EnrollmentOutcome::Pending {
            enrollment,
            code,
            retry_after_s,
            poll_errors,
        } => Ok(
            serde_json::json!({"state":"pending", "enrollment":enrollment, "code":code, "retry_after_s":retry_after_s, "poll_errors":poll_errors}),
        ),
    }
}

pub(super) fn cli_error(error: EnrollmentError) -> CliError {
    match error {
        EnrollmentError::AccountKeyMismatch { current, presented } => {
            CliError::account_key_mismatch(&current, &presented)
        }
        EnrollmentError::AccountKeyUnproven(_) => CliError::account_key_unproven(),
        other => CliError::new(EXIT_FAILURE, other.to_string()),
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
pub use crate::secret_source::enrollment_transition_path;

#[cfg(any(test, feature = "fault-hooks"))]
pub fn push_seal_key_path(device_key_path: &Path) -> PathBuf {
    device_key_path.with_extension("push-seal.key")
}

#[cfg(any(test, feature = "fault-hooks"))]
pub fn enrollment_key_path(device_key_path: &Path, public_hex: &str) -> PathBuf {
    device_key_path.with_extension(format!("push-seal.{public_hex}.key"))
}
