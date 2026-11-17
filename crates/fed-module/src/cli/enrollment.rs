//! The daemon enrolls using a short-lived human sign-in token supplied by the CLI.
use super::*;

pub(crate) fn start_or_poll(
    context: &crate::secret_ops::Context,
    params: crate::secret_ops::EnrollParams,
) -> Result<Value, CliError> {
    let secrets = &context.secrets;
    let credential_path = &context.credential_path;
    let device_key_path = &context.device_key_path;
    let device = secrets.keypair();
    let control_url = params.control_url;
    let account = params.account_token;
    let device_name = params.device_name;
    let platform = params.platform;
    let dev_secret = params.dev_operator_secret;
    let fake_verifier = params.fake_verifier;
    let resume = params.resume;
    recover_enrollment(secrets, credential_path, device_key_path)?;
    if let Some(pending) =
        crate::rdv_pending::load(credential_path).map_err(|e| CliError::new(EXIT_FAILURE, e))?
    {
        if control_url.as_ref().is_some_and(|url| {
            parse_control_base(url).ok() != parse_control_base(&pending.control_url).ok()
        }) {
            return Err(CliError::new(
                EXIT_FAILURE,
                "stored enrollment uses a different control URL",
            ));
        }
        return device_approval::poll(
            secrets,
            credential_path,
            device_key_path,
            &device,
            pending,
            params.poll_errors,
        );
    }
    if resume {
        return Err(CliError::new(
            EXIT_FAILURE,
            "no pending enrollment to resume",
        ));
    }
    let control_url = control_url.unwrap_or_else(|| context.control_url.clone());
    let account = account.ok_or_else(|| CliError::usage("missing required --account-file"))?;
    let device_name = match device_name {
        Some(name) => name,
        None => default_enroll_device_name()?,
    };
    let platform = platform.unwrap_or_else(default_enroll_platform);
    let auth = enrollment_auth(&account, fake_verifier)?;
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("could not build enroll client: {e}")))?;
    let control_base = parse_control_base(&control_url)?;

    let cloud_signing = device.require_cloud_signing_key().map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!(
                "device key '{}' cannot enroll: {e}",
                device_key_path.display()
            ),
        )
    })?;
    recover_enrollment(secrets, credential_path, device_key_path)?;
    let push_seal = PushSealKeypair::generate();
    // Each attempt writes a fresh key to its own public-key-named file without
    // replacing the active key. An unknown network outcome retains that file
    // because the server may have recorded it. Only confirmed enrollment makes
    // it active; fresh keys allow recovery from a leaked notification key.
    let staged_key = enrollment_key_path(device_key_path, &push_seal.public().to_hex());
    push_seal.save(&staged_key).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!(
                "could not write push notification sealing key '{}': {e}",
                staged_key.display()
            ),
        )
    })?;
    let push_seal_pubkey_hex = push_seal.public().to_hex();

    let capabilities = vec!["fed-serve".to_string()];
    let challenge_request = EnrollChallengeRequest {
        x25519_pubkey_hex: device.public().to_hex(),
        ed25519_pubkey_hex: cloud_signing.public_key_hex(),
        push_seal_pubkey_hex: Some(push_seal_pubkey_hex.clone()),
        device_name: device_name.clone(),
        platform: platform.clone(),
        capabilities: capabilities.clone(),
        signin_context: params.signin_context,
    };
    let challenge: ChallengeBody = send_rendezvous_request(
        &client,
        control_base
            .join("v1/device/enroll/challenge")
            .map_err(|e| CliError::new(EXIT_FAILURE, format!("invalid control URL: {e}")))?,
        &auth.bearer_token,
        dev_secret.as_deref(),
        &challenge_request,
        parse_challenge_body,
        "challenge",
    )?;
    let proof_context = EnrollPopContext::new(
        &device,
        auth.account_id.clone(),
        &challenge,
        &device_name,
        &platform,
        Some(push_seal_pubkey_hex),
    )
    .map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not build enrollment proof: {e}"),
        )
    })?
    // The server binds the capabilities it stored from the challenge, so the
    // proof must cover exactly the list this request sent.
    .with_capabilities(capabilities);
    let pop = prove_enroll_context(&device, &proof_context)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("could not prove enrollment: {e}")))?;
    let enroll_request = EnrollRequest {
        challenge_id: challenge.challenge_id,
        ed25519_sig_hex: pop.ed25519_sig_hex,
        x25519_proof_hex: pop.x25519_proof_hex,
        rotation_sig_hex: None,
    };
    let (enrollment, response_retry) = device_approval::enroll(
        &client,
        control_base
            .join("v1/device/enroll")
            .map_err(|e| CliError::new(EXIT_FAILURE, format!("invalid control URL: {e}")))?,
        &auth.bearer_token,
        dev_secret.as_deref(),
        &enroll_request,
    )?;

    use fed_core::rdv::approval_wire::EnrollmentSuccess;
    match enrollment {
        EnrollmentSuccess::Active(active) => {
            device_approval::install(
                secrets,
                credential_path,
                device_key_path,
                &device,
                active.into_credential_response(),
                &push_seal.public().to_hex(),
            )?;
            Ok(serde_json::json!({"state":"active"}))
        }
        EnrollmentSuccess::Pending {
            enrollment,
            enrollment_token,
            retry_after_s: _,
        } => {
            let enrollment = *enrollment;
            enrollment
                .validate()
                .map_err(|e| CliError::new(EXIT_FAILURE, e))?;
            if enrollment.account != auth.account_id
                || enrollment.roster != "rendezvous"
                || enrollment.device_id != device.public().to_hex()
                || enrollment.ed25519_pubkey_hex != cloud_signing.public_key_hex()
                || enrollment.state != "pending"
                || enrollment_token.is_empty()
            {
                return Err(CliError::new(
                    EXIT_FAILURE,
                    "pending enrollment does not match this computer's request",
                ));
            }
            let pending = crate::rdv_pending::PendingEnrollment {
                enrollment,
                enrollment_token,
                control_url,
                push_seal_pubkey_hex: push_seal.public().to_hex(),
            };
            crate::rdv_pending::save(credential_path, &pending)
                .map_err(|e| CliError::new(EXIT_FAILURE, e))?;
            device_approval::pending_card(&pending, response_retry, 0)
        }
    }
}

pub(super) fn push_seal_key_path(device_key_path: &Path) -> PathBuf {
    device_key_path.with_extension("push-seal.key")
}

pub(super) fn enrollment_key_path(device_key_path: &Path, public_hex: &str) -> PathBuf {
    device_key_path.with_extension(format!("push-seal.{public_hex}.key"))
}

pub(super) fn enrollment_transition_path(credential_path: &Path) -> PathBuf {
    credential_path.with_extension("enroll-transition.json")
}

#[derive(Deserialize)]
struct EnrollmentAccountClaims {
    account_id: String,
}

pub(super) fn enrollment_account(device_token: &str) -> Result<String, CliError> {
    crate::rdv_renew::decode_token_claims::<EnrollmentAccountClaims>(device_token)
        .map(|claims| claims.account_id)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("enrollment token account: {e}")))
}

pub(super) fn check_enrollment_pin(
    secrets: &crate::secret_source::SecretSource,
    account: &str,
    pin: &AccountSigningKeyPin,
) -> Result<(), CliError> {
    let Ok(current) = secrets.authentication_credential() else {
        return Ok(());
    };
    let Ok(claims) =
        crate::rdv_renew::decode_token_claims::<EnrollmentAccountClaims>(&current.device_token)
    else {
        return Ok(());
    };
    if claims.account_id == account && current.account_signing_key != *pin {
        return Err(CliError::account_key_mismatch(
            &current.account_signing_key.key_id,
            &pin.key_id,
        ));
    }
    Ok(())
}

pub(super) fn recover_enrollment(
    secrets: &crate::secret_source::SecretSource,
    credential_path: &Path,
    device_key_path: &Path,
) -> Result<(), CliError> {
    let journal = enrollment_transition_path(credential_path);
    let raw = match fs::read(&journal) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(CliError::new(
                EXIT_FAILURE,
                format!("read enrollment transition: {e}"),
            ))
        }
    };
    let transition: Value = serde_json::from_slice(&raw)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("parse enrollment transition: {e}")))?;
    let public = transition["push_seal_pubkey_hex"]
        .as_str()
        .ok_or_else(|| CliError::new(EXIT_FAILURE, "enrollment transition has no sealing key"))?;
    PublicKey::from_hex(public)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("enrollment transition key: {e}")))?;
    let staged = PushSealKeypair::load(&enrollment_key_path(device_key_path, public))
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("load staged enrollment key: {e}")))?;
    if staged.public().to_hex() != public {
        return Err(CliError::new(
            EXIT_FAILURE,
            "staged enrollment key does not match confirmed key",
        ));
    }
    let credential: RendezvousCredential = serde_json::from_value(transition["credential"].clone())
        .map_err(|e| {
            CliError::new(
                EXIT_FAILURE,
                format!("enrollment transition credential: {e}"),
            )
        })?;
    let account = enrollment_account(&credential.device_token)?;
    check_enrollment_pin(secrets, &account, &credential.account_signing_key)?;
    let active_path = push_seal_key_path(device_key_path);
    if active_path.exists() {
        let old = PushSealKeypair::load(&active_path).map_err(|e| {
            CliError::new(EXIT_FAILURE, format!("load previous enrollment key: {e}"))
        })?;
        let retained = enrollment_key_path(device_key_path, &old.public().to_hex());
        if !retained.exists() {
            old.save(&retained).map_err(|e| {
                CliError::new(EXIT_FAILURE, format!("retain previous enrollment key: {e}"))
            })?;
        }
    }
    // If publishing the credential file or active key is interrupted, the next
    // enroll invocation finishes the switch recorded in this journal. The
    // previously active key remains available throughout and after that switch.
    secrets
        .publish_sign_in(credential.device_token, credential.account_signing_key)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("enroll failed: {e}")))?;
    staged
        .replace(&active_path)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("publish enrollment key: {e}")))?;
    let previous = transition["previous_push_seal_pubkey_hex"].as_str();
    let prefix = format!(
        "{}.push-seal.",
        device_key_path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
    );
    let parent = device_key_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    for entry in fs::read_dir(parent)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("list attempted enrollment keys: {e}")))?
    {
        let entry = entry.map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(hex) = name
            .strip_prefix(&prefix)
            .and_then(|s| s.strip_suffix(".key"))
        else {
            continue;
        };
        if PublicKey::from_hex(hex).is_ok() && hex != public && Some(hex) != previous {
            fs::remove_file(entry.path()).map_err(|e| {
                CliError::new(EXIT_FAILURE, format!("prune attempted enrollment key: {e}"))
            })?;
        }
    }
    sync_parent_directory(&active_path)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("sync enrollment key cleanup: {e}")))?;
    fs::remove_file(&journal)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("clear enrollment transition: {e}")))?;
    sync_parent_directory(&journal)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("sync enrollment transition: {e}")))?;
    Ok(())
}
