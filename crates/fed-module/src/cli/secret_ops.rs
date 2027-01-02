//! The terminal handles ephemeral input and confirmations; the daemon owns secrets.
use super::computer_pair::{
    format_device_choices, lookup_device, say_hub_removal_warning, DaemonOps, DeviceLookup, PairOps,
};
use super::*;
use crate::secret_ops::{EnrollParams, LoginParams, RemovalParams, SelfRemovalPreview};
use serde_json::json;
use std::io::{BufRead, Write};

fn ops_error((code, message): (String, String)) -> CliError {
    if crate::trust_confirmation::speaks_to_person(&code)
        || message == crate::device_approvals::UNCONFIRMED
    {
        return CliError::new(EXIT_FAILURE, message);
    }
    CliError::new(EXIT_FAILURE, format!("{code}: {message}"))
}

fn print_reply(mut output: impl Write, reply: &Value) -> Result<(), CliError> {
    writeln!(
        output,
        "{}",
        serde_json::to_string_pretty(reply).expect("local reply")
    )
    .and_then(|_| output.flush())
    .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))
}

fn enroll_params(args: &[OsString]) -> Result<EnrollParams, CliError> {
    let mut params = EnrollParams::default();
    let mut account_file = None;
    let mut context_file = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "enroll flag")?.as_str() {
            "--resume" => {
                params.resume = true;
                i += 1;
            }
            "--account-file" => {
                account_file = Some(parse_path_flag(args, &mut i, "--account-file")?)
            }
            "--signin-context-file" => {
                context_file = Some(parse_path_flag(args, &mut i, "--signin-context-file")?)
            }
            "--control-url" => {
                params.control_url = Some(parse_string_flag(args, &mut i, "--control-url")?)
            }
            "--device-name" => {
                params.device_name = Some(parse_string_flag(args, &mut i, "--device-name")?)
            }
            "--platform" => params.platform = Some(parse_string_flag(args, &mut i, "--platform")?),
            "--dev-operator-secret" => {
                params.dev_operator_secret =
                    Some(parse_string_flag(args, &mut i, "--dev-operator-secret")?)
            }
            "--fake-verifier" => {
                params.fake_verifier = true;
                i += 1;
            }
            other => return Err(unexpected_argument(other)),
        }
    }
    if !params.resume && account_file.is_none() {
        return Err(CliError::usage("specify --account-file or use --resume"));
    }
    params.account_token = account_file.as_deref().map(read_account_file).transpose()?;
    params.signin_context = context_file
        .as_deref()
        .map(|path| read_private_secret_file(path, "--signin-context-file"))
        .transpose()?;
    params.dev_operator_secret = parse_dev_operator_secret(params.dev_operator_secret)?;
    Ok(params)
}

pub(super) fn login_params(args: &[OsString]) -> Result<LoginParams, CliError> {
    let (mut token, mut file, mut key_id, mut public) = (None, None, None, None);
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "login flag")?.as_str() {
            "--token" => token = Some(parse_string_flag(args, &mut i, "--token")?),
            "--token-file" => file = Some(parse_path_flag(args, &mut i, "--token-file")?),
            "--account-key-id" => {
                key_id = Some(parse_string_flag(args, &mut i, "--account-key-id")?)
            }
            "--account-key-pubkey" => {
                public = Some(parse_string_flag(args, &mut i, "--account-key-pubkey")?)
            }
            "--dev-operator-secret" => return Err(CliError::usage("--dev-operator-secret is not supported by login; use enroll for operator-authorized enrollment")),
            other => return Err(unexpected_argument(other)),
        }
    }
    let device_token = match (token, file) {
        (Some(token), None) if !token.trim().is_empty() => token.trim().to_owned(),
        (None, Some(file)) => read_login_token_file(&file)?,
        (Some(_), None) => return Err(CliError::usage("--token must not be empty")),
        _ => {
            return Err(CliError::usage(
                "specify exactly one of --token and --token-file",
            ))
        }
    };
    let pin = AccountSigningKeyPin {
        key_id: require_flag(key_id, "--account-key-id")?,
        ed25519_pubkey_hex: require_flag(public, "--account-key-pubkey")?,
    };
    pin.verifying_key()
        .map_err(|error| CliError::usage(error.to_string()))?;
    Ok(LoginParams {
        device_token,
        account_signing_key: pin,
    })
}

fn typed_code(
    mut input: impl BufRead,
    mut output: impl Write,
    code: &str,
) -> Result<String, CliError> {
    writeln!(output, "Code: {code}")
        .and_then(|_| write!(output, "Retype the target's 12-digit code: "))
        .and_then(|_| output.flush())
        .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
    let mut typed = String::new();
    input
        .read_line(&mut typed)
        .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
    let typed = typed.trim().replace('-', "");
    if typed.len() != 12
        || !typed.bytes().all(|byte| byte.is_ascii_digit())
        || typed != code.replace('-', "")
    {
        return Err(CliError::new(
            EXIT_UNVERIFIED,
            "device removal code does not match; nothing sent",
        ));
    }
    Ok(typed)
}

async fn execute(
    ops: &impl PairOps,
    command: &str,
    args: &[OsString],
    mut input: impl BufRead,
    mut output: impl Write,
    notices: impl Write,
) -> Result<(), CliError> {
    match command {
        "enroll" => {
            let mut params = enroll_params(args)?;
            loop {
                let reply = ops
                    .call(
                        crate::secret_ops::ENROLL,
                        serde_json::to_value(&params).expect("enroll request"),
                    )
                    .await
                    .map_err(ops_error)?;
                if reply["state"] == "active" {
                    return print_reply(output, &reply);
                }
                if reply["state"] != "pending" {
                    return Err(CliError::new(EXIT_FAILURE, "unreadable enrollment reply"));
                }
                writeln!(
                    output,
                    "Verification code: {}",
                    reply["code"].as_str().ok_or_else(|| CliError::new(
                        EXIT_FAILURE,
                        "pending enrollment has no code"
                    ))?
                )
                .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
                print_reply(&mut output, &reply["enrollment"])?;
                writeln!(output, "Waiting for approval on another device; Ctrl-C keeps the enrollment for --resume.").and_then(|_| output.flush())
                    .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
                params = EnrollParams {
                    resume: true,
                    poll_errors: reply["poll_errors"]
                        .as_u64()
                        .unwrap_or(0)
                        .min(u32::MAX as u64) as u32,
                    ..Default::default()
                };
                tokio::time::sleep(std::time::Duration::from_secs(
                    reply["retry_after_s"].as_u64().unwrap_or(1).clamp(1, 3600),
                ))
                .await;
            }
        }
        "login" => {
            let reply = ops
                .call(
                    crate::secret_ops::LOGIN,
                    serde_json::to_value(login_params(args)?).expect("login request"),
                )
                .await
                .map_err(ops_error)?;
            print_reply(output, &reply)
        }
        "withdraw" => {
            no_extra_arguments(args.first())?;
            let reply = ops
                .call(crate::secret_ops::WITHDRAW, json!({}))
                .await
                .map_err(ops_error)?;
            print_reply(output, &reply)
        }
        "remove" | "removal-cancel" => {
            removal(ops, command, args, &mut input, &mut output, notices).await
        }
        _ => Err(CliError::usage("expected remove or removal-cancel")),
    }
}

#[derive(Default)]
pub(super) struct LazyDaemonOps {
    connection: tokio::sync::OnceCell<DaemonOps>,
}

impl PairOps for LazyDaemonOps {
    async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
        let ops = self
            .connection
            .get_or_try_init(|| async {
                let consumer = subc_client_rs::SubcConsumer::connect_default(
                    subc_client_rs::ConsumerOptions::default(),
                )
                .await
                .map_err(|error| {
                    (
                        "fed_target_unavailable".into(),
                        format!("could not reach the CortexKit service: {error}"),
                    )
                })?;
                Ok::<_, (String, String)>(DaemonOps {
                    consumer: consumer.into(),
                })
            })
            .await?;
        ops.call(method, params).await
    }
    async fn watch(&self, _: i64) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
        Err((
            "fed_bad_request".into(),
            "secret operations do not open watches".into(),
        ))
    }
}

pub(super) fn run(command: &str, args: &[OsString]) -> Result<(), CliError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
    // The terminal reads the code; only the daemon can use the signing key.
    runtime.block_on(execute(
        &LazyDaemonOps::default(),
        command,
        args,
        std::io::stdin().lock(),
        std::io::stdout().lock(),
        std::io::stderr(),
    ))
}

/// Resolve `devices remove`'s device argument to a full public key. A name or
/// fingerprint is looked up only in this computer's copy of the account's signed
/// device list, never in paired-device names, and must select one device.
fn removal_target_key(store: &Path, wanted: &str, own: PublicKey) -> Result<PublicKey, CliError> {
    if wanted == "this-computer" {
        return Ok(own);
    }
    if let Ok(key) = PublicKey::from_hex(wanted) {
        return Ok(key);
    }
    let list = crate::store::rdv_cli_registry_account_devices(store).map_err(|error| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not read the account device list: {error}"),
        )
    })?;
    let devices: Vec<Value> = list
        .devices
        .iter()
        .map(|device| {
            json!({
                "name": device.name.as_deref(),
                "fingerprint": device.public_key.fingerprint(),
                "public_key": device.public_key.to_hex(),
            })
        })
        .collect();
    match lookup_device(&devices, wanted) {
        DeviceLookup::Found(device) => device["public_key"]
            .as_str()
            .and_then(|hex| PublicKey::from_hex(hex).ok())
            .ok_or_else(|| {
                CliError::new(EXIT_FAILURE, "account device list returned no valid public key")
            }),
        DeviceLookup::Ambiguous(matches) => Err(CliError::usage(format!(
            "name matches more than one device in your account: {}; pass the fingerprint",
            format_device_choices(&matches)
        ))),
        DeviceLookup::Unknown => Err(CliError::usage(format!(
            "no device in your account's device list matches {wanted:?}; run 'ck callosum devices list' to see device names and fingerprints"
        ))),
    }
}

async fn removal(
    ops: &impl PairOps,
    command: &str,
    args: &[OsString],
    mut input: impl BufRead,
    mut output: impl Write,
    notices: impl Write,
) -> Result<(), CliError> {
    let mut params = RemovalParams::default();
    let mut account_file = None;
    let mut store = None;
    let mut removes_a_computer = false;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "removal argument")?.as_str() {
            "--account-file" => {
                account_file = Some(parse_path_flag(args, &mut i, "--account-file")?)
            }
            "--store" => store = Some(parse_path_flag(args, &mut i, "--store")?),
            "--removal" => params.removal_id = Some(parse_string_flag(args, &mut i, "--removal")?),
            "--rotate-token" => {
                params.rotate_token = true;
                i += 1;
            }
            word if !word.starts_with('-') && params.target.is_none() => {
                params.target = Some(word.into());
                i += 1;
            }
            other => return Err(unexpected_argument(other)),
        }
    }
    if command == "removal-cancel" {
        if params.removal_id.is_some() {
            return Err(unexpected_argument("--removal"));
        }
        params.removal_id = params.target.take();
    }
    if let Some(id) = &params.removal_id {
        if params.target.is_some() || params.rotate_token || account_file.is_some() {
            return Err(CliError::usage(
                "--removal cannot be combined with a device key, --rotate-token, or --account-file",
            ));
        }
        id.parse::<fed_core::rdv::device_approval::Ulid>()
            .map_err(|_| CliError::usage("invalid removal reference; see devices list"))?;
        if command == "remove" {
            // The same confirmation as `devices approve`, which asks the person.
            return super::device_approval_ops::execute_in(
                ops,
                &["approve".into(), "removal".into(), id.into()],
                false,
                store,
                input,
                output,
            )
            .await;
        }
        let reply = ops
            .call(crate::device_approvals::READ, json!({}))
            .await
            .map_err(ops_error)?;
        let cards = reply["approvals"]
            .as_array()
            .ok_or_else(|| CliError::new(EXIT_FAILURE, "unreadable device approvals reply"))?;
        let matching: Vec<_> = cards
            .iter()
            .filter(|card| card["kind"] == "removal" && card["id"].as_str() == Some(id))
            .collect();
        let [card] = matching.as_slice() else {
            return Err(CliError::new(
                EXIT_FAILURE,
                "pending removal not found; refresh devices list",
            ));
        };
        print_reply(&mut output, card)?;
        params.code = typed_code(
            &mut input,
            &mut output,
            card["code"]
                .as_str()
                .ok_or_else(|| CliError::new(EXIT_FAILURE, "removal has no code"))?,
        )?;
    } else {
        if command != "remove" {
            return Err(missing_argument("removal"));
        }
        let wanted = params.target.as_deref().ok_or_else(|| {
            missing_argument("device name, fingerprint, public-key-hex, this-computer or --removal")
        })?;
        let store = daemon_store_path(store).ok_or_else(|| {
            CliError::usage(
                "set --store or FED_STORE_PATH and let Connected Devices read the list first",
            )
        })?;
        let own = crate::store::identity_cli_public_key(&store)
            .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
        let public = removal_target_key(&store, wanted, own)?;
        let target = public.to_hex();
        let is_self = public == own;
        let (ed25519, is_computer, name) = if is_self {
            if params.rotate_token {
                return Err(CliError::usage("self-revoke does not rotate tokens"));
            }
            writeln!(output, "Remove this computer — {target}")
                .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
            let ed25519 = crate::store::identity_cli_signing_key(&store)
                .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
            (ed25519, true, "This computer".to_owned())
        } else {
            if account_file.is_none() {
                return Err(CliError::new(
                    EXIT_FAILURE,
                    removal_needs_sign_in(&public.fingerprint(), params.rotate_token),
                ));
            }
            let binding = crate::store::enrollment_cli_account_binding(&store)
                .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?
                .ok_or_else(|| {
                    CliError::new(
                        EXIT_FAILURE,
                        "let Connected Devices read the account's device list first",
                    )
                })?;
            let card = crate::store::rdv_cli_registry_removal_card(&store, public, &binding)
                .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?
                .ok_or_else(|| {
                    CliError::new(EXIT_FAILURE, "target is not in the account device list")
                })?;
            writeln!(
                output,
                "Remove computer {target}\n  Name (untrusted): {:?}; platform: {:?}",
                card.name, card.platform
            )
            .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
            let is_computer = card.is_computer();
            (card.ed25519_pubkey_hex, is_computer, card.name)
        };
        // Another sign-in token leaves the device in the account.
        removes_a_computer = is_computer && !params.rotate_token;
        // This fingerprint is of the approval. The device's own is a different one.
        let (fingerprint, code) = fed_core::rdv::approval_wire::fingerprint_code(
            "rendezvous",
            &target,
            &ed25519,
            Some(&target),
        )
        .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
        let device = public.fingerprint();
        if !params.rotate_token
            && crate::store::hub_cli_chosen_fingerprint(&store)
                .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?
                .as_deref()
                == Some(device.as_str())
            && (!is_self
                || crate::store::hub_cli_has_paired_computer(&store)
                    .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?)
        {
            let safe_name = fed_core::pairing::display_safe(&name);
            let shown = if safe_name.is_empty() {
                &device
            } else {
                &safe_name
            };
            say_hub_removal_warning(notices, shown)?;
        }
        let confirmed = super::device_approval::ConfirmedTarget {
            id: target.clone(),
            ed25519,
            fingerprint,
        };
        let preview = if is_self {
            let preview = preview_self_removal(ops, &confirmed).await?;
            if preview.last_approver_warning {
                writeln!(output, "After this removal, no device in your account will be able to approve a new one.")
                    .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
            }
            Some(preview)
        } else {
            None
        };
        params.code = typed_code(&mut input, &mut output, &code)?;
        if let Some(preview) = preview {
            if preview.last_approver_warning {
                params.acknowledged_last_approver_account = Some(preview.account.clone());
            }
            params.self_removal_preview_account = Some(preview.account);
        }
        params.confirmed = Some(confirmed);
        params.target = Some(target);
        params.account_token = account_file.as_deref().map(read_account_file).transpose()?;
    }
    let operation = if command == "remove" {
        crate::secret_ops::REMOVE
    } else {
        crate::secret_ops::REMOVAL_CANCEL
    };
    let reply = ops
        .call(
            operation,
            serde_json::to_value(params).expect("removal request"),
        )
        .await
        .map_err(ops_error)?;
    print_reply(&mut output, &reply)?;
    // `retiring` means that the service has stored the removal and still has to finish it.
    let taken =
        reply["ok"] == true || matches!(reply["state"].as_str(), Some("retiring" | "removed"));
    if removes_a_computer && taken {
        say_account_key_stays(&mut output)?;
    }
    Ok(())
}

async fn preview_self_removal(
    ops: &impl PairOps,
    target: &super::device_approval::ConfirmedTarget,
) -> Result<SelfRemovalPreview, CliError> {
    let reply = ops
        .call(crate::secret_ops::SELF_REMOVAL_PREVIEW, json!(target))
        .await
        .map_err(|(code, message)| {
            let unknown_method = code == "fed_bad_request"
                && message == "unknown management method 'callosum.self_removal_preview'";
            if unknown_method {
                return CliError::new(
                    EXIT_FAILURE,
                    "Update Connected Devices before removing this computer; the running service cannot preview its removal.",
                );
            }
            if code == "fed_target_unavailable" {
                return ops_error((code, format!("{message}. If Connected Devices is out of date, update it before trying again.")));
            }
            ops_error((code, message))
        })?;
    let preview: SelfRemovalPreview = serde_json::from_value(reply)
        .map_err(|_| CliError::new(EXIT_FAILURE, "unreadable self-removal preview"))?;
    if preview.target != *target
        || preview
            .account
            .parse::<fed_core::rdv::device_approval::Ulid>()
            .is_err()
    {
        return Err(CliError::new(
            EXIT_FAILURE,
            "self-removal preview does not match this computer; no removal was sent",
        ));
    }
    Ok(preview)
}

/// Say after the removal of a computer what may be left to do about its account key. The
/// account removes the two keys of one computer together. The key stays if it was never
/// linked with this entry, or belongs to a newer entry of a computer that is in use. This
/// program can't see which: the account keeps those keys in a list of its own.
pub(super) fn say_account_key_stays(mut output: impl Write) -> Result<(), CliError> {
    writeln!(
        output,
        "A computer's account key usually leaves with it. If the computer is gone for good and \
         its key is still in `ck account devices list`, take it out with \
         `ck account devices remove <key ID>`. Keep the key of a computer that you still use: \
         without it, that computer is signed out."
    )
    .and_then(|_| output.flush())
    .map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))
}

/// Whether the pending removal with this approval fingerprint is one of a computer.
/// The removal says neither which key it takes out nor whether the device is a
/// computer or Alfonso on one. So look for the device in this computer's copy of the
/// account's device list: the fingerprint is made of the device's keys. `false` when
/// it isn't found there.
pub(super) fn removes_a_computer(store: Option<PathBuf>, approval_fingerprint: &str) -> bool {
    let Some(store) = daemon_store_path(store).filter(|path| path.exists()) else {
        return false;
    };
    let is_target = |key: PublicKey, ed25519: &str| {
        let id = key.to_hex();
        fed_core::rdv::approval_wire::fingerprint_code("rendezvous", &id, ed25519, Some(&id))
            .is_ok_and(|(fingerprint, _)| fingerprint == approval_fingerprint)
    };
    let own = crate::store::identity_cli_public_key(&store)
        .and_then(|key| Ok((key, crate::store::identity_cli_signing_key(&store)?)));
    if own.is_ok_and(|(key, ed25519)| is_target(key, &ed25519)) {
        return true;
    }
    let Ok(Some(binding)) = crate::store::enrollment_cli_account_binding(&store) else {
        return false;
    };
    let Ok(list) = crate::store::rdv_cli_registry_account_devices(&store) else {
        return false;
    };
    list.devices.iter().any(|device| {
        crate::store::rdv_cli_registry_removal_card(&store, device.public_key, &binding)
            .ok()
            .flatten()
            .is_some_and(|card| {
                card.is_computer() && is_target(card.public_key, &card.ed25519_pubkey_hex)
            })
    })
}

/// What to do when the sign-in file for another device's removal is missing.
fn removal_needs_sign_in(fingerprint: &str, rotate_token: bool) -> String {
    let rotate = if rotate_token { " --rotate-token" } else { "" };
    format!(
        "removing another device needs a fresh sign-in. Save one in a file, then name the file:

  ck account human-token --output sign-in.txt
  ck callosum devices remove {fingerprint}{rotate} --account-file sign-in.txt

The first command signs in with GitHub. For another way, add --method google, apple, passkey
or email. On a computer without a browser, add --no-browser and open the printed link on
another device. Delete the file afterwards."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, sync::Mutex};

    async fn execute(
        ops: &impl PairOps,
        command: &str,
        args: &[OsString],
        input: impl BufRead,
        output: impl Write,
    ) -> Result<(), CliError> {
        super::execute(ops, command, args, input, output, std::io::sink()).await
    }

    /// The person reads the sentence alone. Every other failure of the daemon keeps its code.
    #[test]
    fn an_unconfirmed_removal_is_shown_without_a_code() {
        let shown =
            |message: &str| ops_error(("fed_operation_failed".into(), message.into())).message;
        let unconfirmed = crate::device_approvals::UNCONFIRMED;
        assert_eq!(shown(unconfirmed), unconfirmed);
        assert_eq!(shown("failed"), "fed_operation_failed: failed");
    }

    type Reply = Result<Value, (String, String)>;

    struct Ops {
        calls: Mutex<Vec<(String, Value)>>,
        replies: Mutex<VecDeque<Reply>>,
    }
    impl Ops {
        fn new(replies: Vec<Value>) -> Self {
            Self {
                calls: Default::default(),
                replies: Mutex::new(replies.into_iter().map(Ok).collect()),
            }
        }
    }
    impl PairOps for Ops {
        async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
            self.calls.lock().unwrap().push((method.into(), params));
            self.replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected daemon request")
        }
        async fn watch(
            &self,
            _: i64,
        ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
            panic!("no watch")
        }
    }

    fn private_file(path: &Path, contents: &str) {
        fs::write(path, contents).unwrap();
        cortexkit_lease::protect_file(path).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn enroll_sends_ephemeral_human_proof_and_polls_only_through_daemon_op() {
        let fixture = fed_runtime::fixture::Fixture::new();
        let token = fixture.dir.join("human.jwt");
        let context = fixture.dir.join("human.context");
        private_file(&token, "human.signin.token");
        private_file(&context, "human-signin-context");
        let dev_secret = fixture.dir.join("operator.secret");
        private_file(&dev_secret, "topsecret");
        let ops = Ops::new(vec![
            json!({"state":"pending","code":"123456789012","enrollment":{"state":"pending"},"retry_after_s":1}),
            json!({"state":"active"}),
        ]);
        let args = vec![
            "--account-file".into(),
            token.into_os_string(),
            "--signin-context-file".into(),
            context.into_os_string(),
            "--dev-operator-secret".into(),
            format!("@{}", dev_secret.display()).into(),
        ];
        let mut output = Vec::new();
        execute(&ops, "enroll", &args, &b""[..], &mut output)
            .await
            .unwrap();
        let calls = ops.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, crate::secret_ops::ENROLL);
        assert_eq!(calls[0].1["account_token"], "human.signin.token");
        assert_eq!(calls[0].1["signin_context"], "human-signin-context");
        assert_eq!(calls[0].1["dev_operator_secret"], "topsecret");
        assert_eq!(calls[1].0, crate::secret_ops::ENROLL);
        assert_eq!(calls[1].1["resume"], true);
        assert!(calls[1].1["account_token"].is_null());
        assert!(calls[1].1["signin_context"].is_null());
        assert!(String::from_utf8(output)
            .unwrap()
            .contains("Verification code: 123456789012"));
    }

    #[tokio::test]
    async fn login_imports_token_and_pin_only_through_daemon_op() {
        let fixture = fed_runtime::fixture::Fixture::new();
        let path = fixture.dir.join("import.token");
        private_file(&path, "issued-device-token\n");
        let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("account", [7; 32]).pin();
        let args = vec![
            "--token-file".into(),
            path.into_os_string(),
            "--account-key-id".into(),
            pin.key_id.clone().into(),
            "--account-key-pubkey".into(),
            pin.ed25519_pubkey_hex.clone().into(),
        ];
        let ops = Ops::new(vec![json!({"state":"active"})]);
        execute(&ops, "login", &args, &b""[..], Vec::new())
            .await
            .unwrap();
        assert_eq!(
            *ops.calls.lock().unwrap(),
            vec![(
                crate::secret_ops::LOGIN.into(),
                json!({"device_token":"issued-device-token","account_signing_key":pin})
            )]
        );
    }

    #[tokio::test]
    async fn withdraw_uses_daemon_op_without_key_or_credential_flags() {
        let ops = Ops::new(vec![json!({"state":"withdrawn"})]);
        execute(&ops, "withdraw", &[], &b""[..], Vec::new())
            .await
            .unwrap();
        assert_eq!(
            *ops.calls.lock().unwrap(),
            vec![(crate::secret_ops::WITHDRAW.into(), json!({}))]
        );
    }

    #[tokio::test]
    async fn self_removal_previews_before_retype_and_only_acknowledges_a_warning() {
        const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        const WARNING: &str =
            "After this removal, no device in your account will be able to approve a new one.";
        let fixture = fed_runtime::fixture::Fixture::new();
        let device = DeviceKeypair::generate().unwrap();
        fixture
            .store
            .record_public_key(device.public(), device.cloud_signing_public_hex())
            .unwrap();
        let own = device.public().to_hex();
        let fingerprint = device.public().fingerprint();
        fixture
            .store
            .hub_set(Some(&fingerprint), &fingerprint, None)
            .unwrap();
        let ed = device.cloud_signing_public_hex().unwrap();
        let (approval, code) =
            fed_core::rdv::approval_wire::fingerprint_code("rendezvous", &own, &ed, Some(&own))
                .unwrap();
        fs::remove_file(fixture.dir.join("key.json")).unwrap();
        fs::remove_file(&fixture.credential).unwrap();
        let args = vec![
            own.clone().into(),
            "--store".into(),
            fixture.path.clone().into_os_string(),
        ];
        let target = json!({"id":own,"ed25519":ed,"fingerprint":approval});
        let preview =
            |warns| json!({"account":ACCOUNT,"target":target,"last_approver_warning":warns});
        for (warns, who) in [
            (true, own.clone()),
            (false, own.to_ascii_uppercase()),
            (false, "this-computer".into()),
        ] {
            let mut args = args.clone();
            args[0] = who.into();
            let ops = Ops::new(vec![preview(warns), json!({"ok":true})]);
            let mut output = Vec::new();
            execute(
                &ops,
                "remove",
                &args,
                format!("{code}\n").as_bytes(),
                &mut output,
            )
            .await
            .unwrap();
            let calls = ops.calls.lock().unwrap();
            assert_eq!(calls.len(), 2);
            assert_eq!(
                calls[0],
                (
                    crate::secret_ops::SELF_REMOVAL_PREVIEW.into(),
                    target.clone()
                )
            );
            let (operation, params) = &calls[1];
            assert_eq!(operation, crate::secret_ops::REMOVE);
            assert_eq!(params["target"], own);
            assert_eq!(params["confirmed"], target);
            assert_eq!(params["code"], code.replace('-', ""));
            assert_eq!(params["self_removal_preview_account"], ACCOUNT);
            let output = String::from_utf8(output).unwrap();
            assert_eq!(
                output.matches("Retype the target's 12-digit code:").count(),
                1
            );
            if warns {
                assert_eq!(params["acknowledged_last_approver_account"], ACCOUNT);
                assert!(output.find(WARNING).unwrap() < output.find("Retype").unwrap());
            } else {
                assert!(params.get("acknowledged_last_approver_account").is_none());
                assert!(!output.contains(WARNING));
            }
        }

        // Only a computer that stays and used this one as its main computer misses it.
        for (pairs_one, expected) in [
            (false, ""),
            (true, "This computer is your main computer. Without it your computers share no rooms, Fonso moves or memories. Run `ck hub move <a computer that stays>` first.\n"),
        ] {
            if pairs_one {
                let laptop = DeviceKeypair::generate().unwrap().public();
                fixture
                    .store
                    .roster_upsert(laptop, crate::roster::RosterEntry::local(crate::roster::LocalTrust::Verified, 1))
                    .unwrap();
                let store = rusqlite::Connection::open(&fixture.path).unwrap();
                let changed = store
                    .execute(
                        "UPDATE roster SET device_class = 'computer' WHERE peer_pubkey_hex = ?1",
                        [laptop.to_hex()],
                    )
                    .unwrap();
                assert_eq!(changed, 1);
                // It's in the same account and uses this computer's hub.
                store
                    .execute(
                        "INSERT INTO qr_account_devices (peer_pubkey_hex) VALUES (?1)",
                        [laptop.to_hex()],
                    )
                    .unwrap();
                store
                    .execute(
                        "INSERT INTO hub_joined (peer_key_hex) VALUES (?1)",
                        [laptop.to_hex()],
                    )
                    .unwrap();
            }
            let refused = Ops::new(vec![preview(true)]);
            let mut notices = Vec::new();
            let error = super::execute(
                &refused,
                "remove",
                &args,
                &b"wrong\n"[..],
                Vec::new(),
                &mut notices,
            )
            .await
            .unwrap_err();
            assert_eq!(error.exit_code, EXIT_UNVERIFIED);
            assert_eq!(String::from_utf8(notices).unwrap(), expected);
            assert_eq!(
                *refused.calls.lock().unwrap(),
                vec![(
                    crate::secret_ops::SELF_REMOVAL_PREVIEW.into(),
                    target.clone()
                )]
            );
        }

        let mut wrong_target = preview(true);
        wrong_target["target"]["id"] = json!("different computer");
        let refused = Ops::new(vec![wrong_target]);
        let mut output = Vec::new();
        let error = execute(
            &refused,
            "remove",
            &args,
            format!("{code}\n").as_bytes(),
            &mut output,
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("does not match this computer"));
        assert!(!String::from_utf8(output).unwrap().contains("Retype"));
        assert_eq!(refused.calls.lock().unwrap().len(), 1);

        for (error_code, message, guidance) in [
            (
                "fed_bad_request",
                "unknown management method 'callosum.self_removal_preview'",
                "Update Connected Devices before removing this computer",
            ),
            (
                "fed_target_unavailable",
                "service busy",
                "service busy. If Connected Devices is out of date",
            ),
        ] {
            let old = Ops::new(vec![]);
            old.replies
                .lock()
                .unwrap()
                .push_back(Err((error_code.into(), message.into())));
            let mut output = Vec::new();
            let error = execute(&old, "remove", &args, &b""[..], &mut output)
                .await
                .unwrap_err();
            assert!(error.message.contains(guidance), "{error}");
            assert!(!String::from_utf8(output).unwrap().contains("Retype"));
            assert_eq!(
                *old.calls.lock().unwrap(),
                vec![(
                    crate::secret_ops::SELF_REMOVAL_PREVIEW.into(),
                    target.clone()
                )]
            );
        }
    }

    #[tokio::test]
    async fn pending_remove_and_removal_cancel_use_separate_daemon_mutations_after_retype() {
        const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        for (command, args, operation, id_member) in [
            (
                "remove",
                vec!["--removal".into(), ID.into()],
                crate::device_approvals::ANSWER,
                "id",
            ),
            (
                "removal-cancel",
                vec![ID.into()],
                crate::secret_ops::REMOVAL_CANCEL,
                "removal_id",
            ),
        ] {
            let card = json!({"approvals":[
                {"kind":"removal","id":ID,"revision":"5","code":"123456789012"}
            ]});
            let ops = Ops::new(vec![card.clone(), json!({"ok":true})]);
            execute(&ops, command, &args, &b"123456789012\n"[..], Vec::new())
                .await
                .unwrap();
            {
                let calls = ops.calls.lock().unwrap();
                assert_eq!(calls.len(), 2);
                assert_eq!(calls[0], (crate::device_approvals::READ.into(), json!({})));
                assert_eq!(calls[1].0, operation);
                assert_eq!(calls[1].1[id_member], ID);
                assert_eq!(calls[1].1["code"], "123456789012");
            }

            let refused = Ops::new(vec![card]);
            assert!(
                execute(&refused, command, &args, &b"wrong\n"[..], Vec::new())
                    .await
                    .is_err()
            );
            assert_eq!(
                refused.calls.lock().unwrap().len(),
                1,
                "only the read-only lookup may precede confirmation"
            );
        }
    }

    #[tokio::test]
    async fn secret_commands_refuse_identity_key_flags_without_a_daemon_request() {
        for command in ["enroll", "login", "remove", "removal-cancel", "withdraw"] {
            let ops = Ops::new(vec![]);
            assert!(
                execute(
                    &ops,
                    command,
                    &["--key".into(), "private-key".into()],
                    &b""[..],
                    Vec::new()
                )
                .await
                .is_err(),
                "{command}"
            );
            assert!(ops.calls.lock().unwrap().is_empty());
        }
    }

    fn seed_removal_registry(
        f: &fed_runtime::fixture::Fixture,
        entries: &[(PublicKey, &str, &str, &str)],
    ) {
        let rows: Vec<_> = entries
            .iter()
            .map(|(key, ..)| (*key, &[][..], None, None, false))
            .collect();
        let platforms: Vec<_> = entries
            .iter()
            .map(|(key, _, platform, _)| (*key, *platform))
            .collect();
        let names: Vec<_> = entries
            .iter()
            .map(|(key, name, ..)| (*key, *name))
            .collect();
        let ed_keys: Vec<_> = entries.iter().map(|(key, _, _, ed)| (*key, *ed)).collect();
        let binding = f.store.qr_account_binding().unwrap().unwrap();
        f.store
            .rdv_apply_authoritative_registry_snapshot_bound(
                &rows,
                11,
                &platforms,
                &names,
                Some(&binding),
                &ed_keys,
            )
            .unwrap();
    }

    fn removal_args(target: &str, f: &fed_runtime::fixture::Fixture) -> Vec<OsString> {
        let token = f.dir.join("removal-human.jwt");
        private_file(&token, "human.signin.token");
        vec![
            target.into(),
            "--account-file".into(),
            token.into_os_string(),
            "--store".into(),
            f.path.clone().into_os_string(),
        ]
    }

    #[tokio::test]
    async fn removal_by_name_or_fingerprint_sends_what_full_key_sends() {
        let f = fed_runtime::fixture::Fixture::new();
        let own_device = DeviceKeypair::generate().unwrap();
        f.store
            .record_public_key(own_device.public(), own_device.cloud_signing_public_hex())
            .unwrap();
        let own = own_device.public();
        let own_ed = own_device.cloud_signing_public_hex().unwrap();
        let other = DeviceKeypair::generate().unwrap();
        let other_hex = other.public().to_hex();
        let other_ed = other.cloud_signing_public_hex().unwrap();
        seed_removal_registry(
            &f,
            &[
                (own, "This computer", "linux", own_ed.as_str()),
                (other.public(), "Old laptop", "linux", other_ed.as_str()),
            ],
        );
        let (_, code) = fed_core::rdv::approval_wire::fingerprint_code(
            "rendezvous",
            &other_hex,
            &other_ed,
            Some(&other_hex),
        )
        .unwrap();
        let mut baseline_payload = None;
        for selector in [
            other_hex.clone(),
            other.public().fingerprint(),
            "Old laptop".into(),
        ] {
            let ops = Ops::new(vec![json!({"ok":true})]);
            let mut output = Vec::new();
            execute(
                &ops,
                "remove",
                &removal_args(&selector, &f),
                format!("{code}\n").as_bytes(),
                &mut output,
            )
            .await
            .unwrap();
            let calls = ops.calls.lock().unwrap();
            assert_eq!(calls.len(), 1, "selector {selector:?}: {calls:?}");
            assert_eq!(calls[0].0, crate::secret_ops::REMOVE);
            assert_eq!(calls[0].1["target"], json!(other_hex));
            assert_eq!(calls[0].1["confirmed"]["id"], json!(other_hex));
            assert_eq!(calls[0].1["confirmed"]["ed25519"], json!(other_ed));
            assert_eq!(calls[0].1["code"], json!(code.replace('-', "")));
            if let Some(expected) = &baseline_payload {
                assert_eq!(
                    &calls[0].1, expected,
                    "selector {selector:?} changes nothing sent"
                );
            } else {
                baseline_payload = Some(calls[0].1.clone());
            }
            let shown = String::from_utf8(output).unwrap();
            assert!(
                shown.contains("Old laptop") && shown.contains("linux"),
                "{shown}"
            );
            assert!(shown.contains(&other_hex), "{shown}");
        }
    }

    /// The account key of a lost computer keeps working until it's taken out itself, so
    /// the person has to hear about it. A phone and Alfonso, also on a computer, have none.
    #[tokio::test]
    async fn only_the_removal_of_a_computer_names_the_way_to_its_account_key() {
        const HINT: &str = "\nA computer's account key usually leaves with it. If the computer is gone for good and its key is still in `ck account devices list`, take it out with `ck account devices remove <key ID>`. Keep the key of a computer that you still use: without it, that computer is signed out.\n";
        const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        struct Refuses;
        impl PairOps for Refuses {
            async fn call(&self, _: &str, _: Value) -> Result<Value, (String, String)> {
                Err(("fed_operation_failed".into(), "refused".into()))
            }
            async fn watch(
                &self,
                _: i64,
            ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
                panic!("no watch")
            }
        }
        let f = fed_runtime::fixture::Fixture::new();
        let [own, laptop, app, phone, unlisted] =
            std::array::from_fn(|_| DeviceKeypair::generate().unwrap());
        let ed = |device: &DeviceKeypair| device.cloud_signing_public_hex().unwrap();
        let approval = |device: &DeviceKeypair| {
            let id = device.public().to_hex();
            let (fingerprint, code) = fed_core::rdv::approval_wire::fingerprint_code(
                "rendezvous",
                &id,
                &ed(device),
                Some(&id),
            )
            .unwrap();
            (fingerprint, code.replace('-', ""))
        };
        f.store
            .record_public_key(own.public(), own.cloud_signing_public_hex())
            .unwrap();
        seed_removal_registry(
            &f,
            &[
                (own.public(), "This computer", "linux", ed(&own).as_str()),
                (laptop.public(), "Old laptop", "macos", ed(&laptop).as_str()),
                (app.public(), "Alfonso", "macos", ed(&app).as_str()),
                (phone.public(), "Old phone", "ios", ed(&phone).as_str()),
            ],
        );
        let changed = rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute(
                "UPDATE rdv_registry_platform SET capabilities = '[]' WHERE peer_pubkey_hex = ?1",
                [app.public().to_hex()],
            )
            .unwrap();
        assert_eq!(changed, 1);

        let own_fp = own.public().fingerprint();
        let chosen = laptop.public().fingerprint();
        f.store.hub_set(Some(&chosen), &own_fp, None).unwrap();

        let ok = json!({"ok":true});
        let state = |state: &str| json!({"state": state});
        for (device, name, rotate, reply, expected) in [
            (&laptop, "Old laptop", false, ok.clone(), true),
            (&laptop, "Old laptop", false, state("removed"), true),
            (&laptop, "Old laptop", false, state("retiring"), true),
            (&laptop, "Old laptop", false, state("pending"), false),
            (&laptop, "Old laptop", true, ok.clone(), false),
            (&own, "this-computer", false, state("retiring"), true),
            (&app, "Alfonso", false, ok.clone(), false),
            (&phone, "Old phone", false, ok, false),
        ] {
            let mut args = removal_args(name, &f);
            args.extend(rotate.then(|| OsString::from("--rotate-token")));
            let typed = format!("{}\n", approval(device).1);
            let mut output = Vec::new();
            let mut notices = Vec::new();
            let mut replies = Vec::new();
            if name == "this-computer" {
                replies.push(json!({"account":ID,"last_approver_warning":false,"target":{
                    "id":own.public().to_hex(), "ed25519":ed(&own), "fingerprint":approval(&own).0,
                }}));
            }
            replies.push(reply.clone());
            let ops = Ops::new(replies);
            super::execute(
                &ops,
                "remove",
                &args,
                typed.as_bytes(),
                &mut output,
                &mut notices,
            )
            .await
            .unwrap();
            if name != "this-computer" {
                let calls = ops.calls.lock().unwrap();
                assert_eq!(calls.len(), 1);
                assert!(calls[0].1.get("self_removal_preview_account").is_none());
                assert!(calls[0]
                    .1
                    .get("acknowledged_last_approver_account")
                    .is_none());
            }
            let shown = String::from_utf8(output).unwrap();
            let expected_warning = if name == "Old laptop" && !rotate {
                "Old laptop is your main computer. Without it your computers share no rooms, Fonso moves or memories. Run `ck hub move <a computer that stays>` first.\n"
            } else {
                ""
            };
            assert_eq!(String::from_utf8(notices).unwrap(), expected_warning);
            assert!(!shown.contains("your main computer"), "{shown}");
            assert_eq!(
                shown.ends_with(HINT),
                expected,
                "{name}, {rotate}, {reply}: {shown}"
            );
            assert_eq!(shown.contains("ck account"), expected, "{shown}");

            let mut output = Vec::new();
            execute(&Refuses, "remove", &args, typed.as_bytes(), &mut output)
                .await
                .unwrap_err();
            let shown = String::from_utf8(output).unwrap();
            assert!(!shown.contains("ck account"), "{shown}");
        }

        // A removal that waited for its confirmation comes with the platform only.
        for (device, expected) in [
            (&own, true),
            (&laptop, true),
            (&app, false),
            (&phone, false),
            (&unlisted, false),
        ] {
            let (fingerprint, code) = approval(device);
            let card = json!({"approvals":[{
                "kind":"removal", "id":ID, "revision":"5", "code":code,
                "fingerprint":fingerprint, "device_name":"Old device", "platform":"macos",
            }]});
            let ops = Ops::new(vec![card, json!({"approval":{"id":ID}})]);
            let args: Vec<OsString> = vec![
                "--removal".into(),
                ID.into(),
                "--store".into(),
                f.path.clone().into_os_string(),
            ];
            let mut output = Vec::new();
            execute(
                &ops,
                "remove",
                &args,
                format!("{code}\n").as_bytes(),
                &mut output,
            )
            .await
            .unwrap();
            let shown = String::from_utf8(output).unwrap();
            assert_eq!(shown.ends_with(HINT), expected, "{shown}");
        }
    }

    #[tokio::test]
    async fn removing_another_device_without_a_sign_in_says_how_to_get_one() {
        let f = fed_runtime::fixture::Fixture::new();
        let own_device = DeviceKeypair::generate().unwrap();
        f.store
            .record_public_key(own_device.public(), own_device.cloud_signing_public_hex())
            .unwrap();
        let own_ed = own_device.cloud_signing_public_hex().unwrap();
        let other = DeviceKeypair::generate().unwrap();
        let other_ed = other.cloud_signing_public_hex().unwrap();
        seed_removal_registry(
            &f,
            &[
                (
                    own_device.public(),
                    "This computer",
                    "linux",
                    own_ed.as_str(),
                ),
                (other.public(), "Old laptop", "linux", other_ed.as_str()),
            ],
        );
        for rotate in ["", " --rotate-token"] {
            let mut args: Vec<OsString> = vec!["Old laptop".into(), "--store".into()];
            args.push(f.path.clone().into_os_string());
            args.extend(rotate.split_whitespace().map(OsString::from));
            let ops = Ops::new(Vec::new());
            let error = execute(&ops, "remove", &args, &b""[..], Vec::new())
                .await
                .unwrap_err()
                .to_string();
            assert!(ops.calls.lock().unwrap().is_empty());
            let again = format!(
                "\n  ck account human-token --output sign-in.txt\n  \
                 ck callosum devices remove {}{rotate} --account-file sign-in.txt\n",
                other.public().fingerprint()
            );
            assert!(error.contains(&again), "{error}");
        }
    }

    #[tokio::test]
    async fn removal_by_this_computer_fingerprint_removes_this_computer() {
        let f = fed_runtime::fixture::Fixture::new();
        let own_device = DeviceKeypair::generate().unwrap();
        f.store
            .record_public_key(own_device.public(), own_device.cloud_signing_public_hex())
            .unwrap();
        let own = own_device.public();
        let own_ed = own_device.cloud_signing_public_hex().unwrap();
        let own_hex = own.to_hex();
        seed_removal_registry(&f, &[(own, "Here computer", "linux", own_ed.as_str())]);
        let (fingerprint, code) = fed_core::rdv::approval_wire::fingerprint_code(
            "rendezvous",
            &own_hex,
            &own_ed,
            Some(&own_hex),
        )
        .unwrap();
        let ops = Ops::new(vec![
            json!({"account":"01ARZ3NDEKTSV4RRFFQ69G5FAV","last_approver_warning":false,"target":{
                "id":own_hex, "ed25519":own_ed, "fingerprint":fingerprint,
            }}),
            json!({"ok":true}),
        ]);
        let args = vec![
            own.fingerprint().into(),
            "--store".into(),
            f.path.clone().into_os_string(),
        ];
        execute(
            &ops,
            "remove",
            &args,
            format!("{code}\n").as_bytes(),
            Vec::new(),
        )
        .await
        .unwrap();
        let calls = ops.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, crate::secret_ops::SELF_REMOVAL_PREVIEW);
        assert_eq!(calls[1].0, crate::secret_ops::REMOVE);
        assert_eq!(calls[1].1["target"], json!(own_hex));
    }

    #[tokio::test]
    async fn removal_refuses_ambiguous_unknown_and_paired_only_names_without_sending() {
        let f = fed_runtime::fixture::Fixture::new();
        let first = DeviceKeypair::generate().unwrap();
        let second = DeviceKeypair::generate().unwrap();
        let paired_only = DeviceKeypair::generate().unwrap().public();
        let first_ed = first.cloud_signing_public_hex().unwrap();
        let second_ed = second.cloud_signing_public_hex().unwrap();
        seed_removal_registry(
            &f,
            &[
                (first.public(), "Twin computer", "linux", first_ed.as_str()),
                (
                    second.public(),
                    "Twin computer",
                    "linux",
                    second_ed.as_str(),
                ),
            ],
        );
        // A paired device whose name is not in the account's signed list.
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute_batch(&format!(
                "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class)
                 VALUES ('{}', 'local_verified', 1, '0', 'computer');
                 INSERT INTO paired_devices (public_key_hex, name, address, bind_session, permission_group)
                 VALUES ('{}', 'Paired only name', NULL, 'session-1', NULL);",
                paired_only.to_hex(),
                paired_only.to_hex()
            ))
            .unwrap();

        let ambiguous_ops = Ops::new(vec![]);
        let error = execute(
            &ambiguous_ops,
            "remove",
            &removal_args("Twin computer", &f),
            &b""[..],
            Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(
            error.message.contains(&first.public().fingerprint()),
            "{error}"
        );
        assert!(
            error.message.contains(&second.public().fingerprint()),
            "{error}"
        );
        assert!(
            ambiguous_ops.calls.lock().unwrap().is_empty(),
            "ambiguous name sends nothing"
        );

        let unknown_fp = format!("{:032x}", 0xdead_beef_u64);
        for selector in [
            "Missing computer",
            "Paired only name",
            unknown_fp.as_str(),
            "this-computer-x",
        ] {
            let ops = Ops::new(vec![]);
            let error = execute(
                &ops,
                "remove",
                &removal_args(selector, &f),
                &b""[..],
                Vec::new(),
            )
            .await
            .unwrap_err();
            assert!(
                error.message.contains("devices list"),
                "{selector:?}: {error}"
            );
            assert!(
                ops.calls.lock().unwrap().is_empty(),
                "{selector:?} sent {:#?}",
                ops.calls.lock().unwrap()
            );
        }
    }

    #[tokio::test]
    async fn removal_control_character_names_never_reach_terminal_raw() {
        let f = fed_runtime::fixture::Fixture::new();
        let hostile = "Twin\n\u{1b}[2J\u{200b}Box\t\u{7f}";
        let first = DeviceKeypair::generate().unwrap();
        let second = DeviceKeypair::generate().unwrap();
        let solo = DeviceKeypair::generate().unwrap();
        let first_ed = first.cloud_signing_public_hex().unwrap();
        let second_ed = second.cloud_signing_public_hex().unwrap();
        let solo_ed = solo.cloud_signing_public_hex().unwrap();
        seed_removal_registry(
            &f,
            &[
                (first.public(), hostile, "linux", first_ed.as_str()),
                (second.public(), hostile, "linux", second_ed.as_str()),
                (
                    solo.public(),
                    "Solo\n\u{1b}[31m\u{200b}Box",
                    "linux",
                    solo_ed.as_str(),
                ),
            ],
        );

        let ambiguous_ops = Ops::new(vec![]);
        let error = execute(
            &ambiguous_ops,
            "remove",
            &removal_args(hostile, &f),
            &b""[..],
            Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(
            !error.message.contains('\u{1b}') && !error.message.contains('\u{200b}'),
            "{error:?}"
        );
        assert!(
            error.message.contains(&first.public().fingerprint())
                && error.message.contains(&second.public().fingerprint()),
            "{error}"
        );
        assert!(ambiguous_ops.calls.lock().unwrap().is_empty());

        let solo_id = solo.public().to_hex();
        let (_, code) = fed_core::rdv::approval_wire::fingerprint_code(
            "rendezvous",
            &solo_id,
            &solo_ed,
            Some(&solo_id),
        )
        .unwrap();
        let ops = Ops::new(vec![json!({"ok":true})]);
        let mut output = Vec::new();
        execute(
            &ops,
            "remove",
            &removal_args(&solo.public().fingerprint(), &f),
            format!("{code}\n").as_bytes(),
            &mut output,
        )
        .await
        .unwrap();
        let shown = String::from_utf8(output).unwrap();
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\u{200b}'),
            "{shown:?}"
        );
        assert!(shown.contains(&solo_id), "{shown}");
        assert_eq!(ops.calls.lock().unwrap().len(), 1);
    }
}
