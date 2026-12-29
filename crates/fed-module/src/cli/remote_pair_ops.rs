//! Terminal controls for the daemon's remote pairing ceremony.
use super::computer_pair::{call_error, resolve_device, DaemonOps};
use super::unpair_device::shown_name;
use super::*;
use crate::{
    DEVICES_READ_OPERATION, REMOTE_PAIRING_CANCEL_OPERATION,
    REMOTE_PAIRING_CANDIDATES_READ_OPERATION, REMOTE_PAIRING_CONFIRM_OPERATION,
    REMOTE_PAIRING_OPEN_OPERATION, REMOTE_PAIRING_PERMISSION_SET_OPERATION,
    REMOTE_PAIRING_WATCH_OPERATION, VAULT_HOLD_CLEAR_OPERATION,
};
use fed_core::{pairing::display_safe, remote_pair::Class};
use serde_json::json;
use std::io;
use std::time::Duration;
use subc_protocol::ErrorBody;
use tokio::{sync::mpsc, time};

const CANCEL_WAIT: Duration = Duration::from_secs(10);
const CANCEL_UNKNOWN: &str =
    "Cancellation requested; the result isn't known yet. Check the target computer's devices.";

#[derive(Debug, PartialEq, Eq)]
enum Command<'a> {
    Allow {
        computer: &'a str,
        allowed: Allowed,
        /// Whether what the computer may do already stays.
        adds: bool,
    },
    Add {
        target: &'a str,
        device: &'a str,
        class: Option<Class>,
    },
    AddAll {
        device: &'a str,
    },
    Devices,
    Clear {
        device: &'a str,
    },
}

/// What a computer may add to this one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Allowed {
    phone: bool,
    app: bool,
    computer: bool,
}

impl Allowed {
    const ALL: Self = Self {
        phone: true,
        app: true,
        computer: true,
    };

    fn and(self, other: Self) -> Self {
        Self {
            phone: self.phone || other.phone,
            app: self.app || other.app,
            computer: self.computer || other.computer,
        }
    }

    fn without(self, other: Self) -> Self {
        Self {
            phone: self.phone && !other.phone,
            app: self.app && !other.app,
            computer: self.computer && !other.computer,
        }
    }

    /// What it may do, as the end of a sentence. `or` joins it for a sentence
    /// that says what it may not do. `None` if there is nothing.
    fn describe(self, or: bool) -> Option<String> {
        let join = if or { "or" } else { "and" };
        let devices = match (self.phone, self.app) {
            (true, true) => Some(format!("phones {join} desktops")),
            (true, false) => Some("phones".to_owned()),
            (false, true) => Some("desktops".to_owned()),
            (false, false) => None,
        }
        .map(|classes| format!("confirm new {classes} for this computer"));
        match (devices, self.computer) {
            (Some(devices), true) => Some(format!("{devices} {join} add other computers here")),
            (None, true) => Some("add other computers here".to_owned()),
            (devices, false) => devices,
        }
    }
}

fn parse_class(text: &str) -> Option<Class> {
    match text {
        "phone" => Some(Class::Phone),
        "app" => Some(Class::App),
        _ => None,
    }
}

fn parse_remote<'a>(words: &[&'a str]) -> Result<Command<'a>, CliError> {
    let word = |i| words.get(i).copied();
    match required_argument(word(0), "action")? {
        "allow" => {
            let computer = required_argument(word(1), "computer")?;
            let classes = match word(2) {
                Some("--off") => {
                    no_extra_arguments(word(3))?;
                    return Ok(Command::Allow {
                        computer,
                        allowed: Allowed::default(),
                        adds: false,
                    });
                }
                Some(flag @ ("--class" | "--classes" | "--add-classes")) => {
                    let classes = required_argument(word(3), "class")?;
                    no_extra_arguments(word(4))?;
                    (flag, classes)
                }
                Some(other) => return Err(unexpected_argument(other)),
                None => {
                    return Ok(Command::Allow {
                        computer,
                        allowed: Allowed::ALL,
                        adds: false,
                    })
                }
            };
            let (option, classes) = classes;
            let mut allowed = Allowed::default();
            for class in classes.split(',') {
                let flag = match class {
                    "phone" => &mut allowed.phone,
                    "app" => &mut allowed.app,
                    "computer" => &mut allowed.computer,
                    _ => {
                        return Err(CliError::usage(format!(
                            "invalid class {class:?} in {option}; use phone, app or computer"
                        )))
                    }
                };
                if *flag {
                    return Err(CliError::usage(format!(
                        "duplicate class {class:?} in {option}"
                    )));
                }
                *flag = true;
            }
            Ok(Command::Allow {
                computer,
                allowed,
                adds: option == "--add-classes",
            })
        }
        "add" => {
            let target = required_argument(word(1), "target-computer")?;
            let device = required_argument(word(2), "device")?;
            let class = match word(3) {
                None => None,
                Some("--class") => {
                    let value = required_argument(word(4), "class for --class")?;
                    no_extra_arguments(word(5))?;
                    Some(class_flag(value)?)
                }
                Some(other) => return Err(unexpected_argument(other)),
            };
            Ok(Command::Add {
                target,
                device,
                class,
            })
        }
        "devices" => {
            no_extra_arguments(word(1))?;
            Ok(Command::Devices)
        }
        "add-all" => {
            let device = required_argument(word(1), "device")?;
            no_extra_arguments(word(2))?;
            Ok(Command::AddAll { device })
        }
        other => Err(unexpected_argument(other)),
    }
}

fn class_flag(value: &str) -> Result<Class, CliError> {
    parse_class(value)
        .ok_or_else(|| CliError::usage(format!("--class must be phone or app, got {value:?}")))
}

fn parse_vault_hold<'a>(words: &[&'a str]) -> Result<Command<'a>, CliError> {
    let action = required_argument(words.first().copied(), "action")?;
    if action != "clear" {
        return Err(unexpected_argument(action));
    }
    let device = required_argument(words.get(1).copied(), "device")?;
    no_extra_arguments(words.get(2).copied())?;
    Ok(Command::Clear { device })
}

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    if args.first().is_some_and(|action| action == "set-profile") {
        return set_profile(&args[1..], &mut std::io::stdout().lock());
    }
    run_command(args, parse_remote)
}

fn set_profile(args: &[OsString], output: &mut impl std::io::Write) -> Result<(), CliError> {
    set_profile_with(args, trust_ops, output)
}

fn set_profile_with(
    args: &[OsString],
    edit: impl FnOnce(&str, Value) -> Result<Value, CliError>,
    output: &mut impl std::io::Write,
) -> Result<(), CliError> {
    reject_edit_store(args)?;
    let mut class = None;
    let mut profile = None;
    let mut clear = false;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--class" if class.is_none() => {
                class = Some(parse_string_flag(args, &mut i, "--class")?)
            }
            "--profile" if profile.is_none() => {
                profile = Some(parse_string_flag(args, &mut i, "--profile")?)
            }
            "--clear" if !clear => {
                clear = true;
                i += 1;
            }
            other => return Err(unexpected_argument(other)),
        }
    }
    let class = class_flag(&require_flag(class, "--class")?)?;
    if clear == profile.is_some() {
        return Err(CliError::usage(
            "specify exactly one of --profile and --clear",
        ));
    }
    let class = class.as_str();
    let reply = edit(
        crate::trust_management::SET_FUTURE_PROFILE,
        json!({"class": class, "group": profile}),
    )?;
    let changed = reply["changed"].as_bool().ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            "invalid remote pairing profile reply from Connected Devices",
        )
    })?;
    let group = display_safe(profile.as_deref().unwrap_or("not set"));
    if changed {
        writeln!(output, "{class} permission group is now {group}.")
    } else {
        writeln!(
            output,
            "Nothing changed: {class} permission group is already {group}."
        )
    }
    .and_then(|_| output.flush())
    .map_err(output_error)
}

pub(super) fn run_vault_hold(args: &[OsString]) -> Result<(), CliError> {
    run_command(args, parse_vault_hold)
}

fn run_command(
    args: &[OsString],
    parse: for<'a> fn(&[&'a str]) -> Result<Command<'a>, CliError>,
) -> Result<(), CliError> {
    let words = args
        .iter()
        .map(|arg| string_arg(arg, "command argument"))
        .collect::<Result<Vec<_>, _>>()?;
    let words = words.iter().map(String::as_str).collect::<Vec<_>>();
    let command = parse(&words)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("could not start: {error}")))?;
    runtime.block_on(async {
        let consumer = subc_client_rs::SubcConsumer::connect_default(
            subc_client_rs::ConsumerOptions::default(),
        )
        .await
        .map_err(|error| {
            CliError::new(
                EXIT_FAILURE,
                format!("could not reach the CortexKit service: {error}"),
            )
        })?;
        let ops = DaemonOps {
            consumer: consumer.into(),
        };
        let mut output = io::stdout().lock();
        match command {
            Command::Devices => {
                let mut output = cortexkit_cli_output::Report::new(output);
                execute(&ops, command, &mut output).await?;
                let store = require_device_store(None)?;
                let configuration = crate::store::device_configuration_cli_read(&store)
                    .map_err(device_store_error)?;
                for class in ["phone", "app"] {
                    let group = configuration
                        .remote_pair_groups
                        .get(class)
                        .map_or("not set", String::as_str);
                    writeln!(output, "{class} permission group: {group}").map_err(output_error)?;
                }
                return output.flush().map_err(output_error);
            }
            Command::AddAll { device } => {
                add_all(&ops, device, &mut Input::interrupts_only(), &mut output).await?;
            }
            Command::Add {
                target,
                device,
                class,
            } => {
                verify_you::before_a_code(&ops, EXIT_UNVERIFIED, &mut output).await?;
                add(
                    &ops,
                    target,
                    device,
                    class,
                    &mut Input::terminal(),
                    &mut output,
                )
                .await?;
            }
            _ => execute(&ops, command, &mut output).await?,
        }
        output.flush().map_err(output_error)
    })
}

fn ops_error(body: ErrorBody) -> CliError {
    CliError::new(EXIT_FAILURE, refusal_text(&body.code, &body.message))
}

fn output_error(error: io::Error) -> CliError {
    CliError::new(EXIT_FAILURE, format!("output failed: {error}"))
}

fn unreadable(field: &str) -> CliError {
    CliError::new(
        EXIT_FAILURE,
        format!("Connected Devices returned no valid {field}"),
    )
}

fn device_list(reply: &Value) -> Result<&[Value], CliError> {
    reply["devices"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| unreadable("device list"))
}

fn hex_id(value: &Value) -> Option<&str> {
    value.as_str().filter(|id| {
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn fingerprint(device: &Value) -> Result<&str, CliError> {
    hex_id(&device["fingerprint"]).ok_or_else(|| unreadable("fingerprint"))
}

fn paired<'a>(inventory: &'a Value, wanted: &str, class: &str) -> Result<&'a Value, CliError> {
    let row = resolve_device(device_list(inventory)?, wanted, "paired device")?;
    if row["device_class"] != class || row["trust"] != "verified" {
        return Err(CliError::usage(format!(
            "the selected device is not a paired {class}"
        )));
    }
    Ok(row)
}

fn confirm_classes(device: &Value) -> Allowed {
    let classes = device
        .get("remote_pairing")
        .and_then(|remote| remote.get("confirm_classes"))
        .and_then(Value::as_array);
    let Some(classes) = classes else {
        return Allowed::default();
    };
    let has = |wanted: &str| classes.iter().any(|class| class.as_str() == Some(wanted));
    Allowed {
        phone: has("phone"),
        app: has("app"),
        computer: has("computer"),
    }
}

fn label(device: &Value) -> String {
    display_safe(
        device["name"]
            .as_str()
            .or(device["fingerprint"].as_str())
            .unwrap_or_default(),
    )
}

async fn execute(
    ops: &DaemonOps,
    command: Command<'_>,
    output: &mut impl Write,
) -> Result<(), CliError> {
    match command {
        Command::Devices => {
            let reply = ops
                .call_management(REMOTE_PAIRING_CANDIDATES_READ_OPERATION, json!({}))
                .await
                .map_err(ops_error)?;
            let devices = device_list(&reply)?;
            if devices.is_empty() {
                writeln!(
                    output,
                    "No phones or apps are available for remote pairing."
                )
                .map_err(output_error)?;
            }
            for device in devices {
                writeln!(
                    output,
                    "{}\t{}\t{}\t{}",
                    label(device),
                    display_safe(device["platform"].as_str().unwrap_or_default()),
                    display_safe(device["class"].as_str().unwrap_or_default()),
                    &fingerprint(device)?[..8],
                )
                .map_err(output_error)?;
            }
        }
        Command::Allow {
            computer,
            allowed,
            adds,
        } => {
            let inventory = ops
                .call_management(DEVICES_READ_OPERATION, json!({}))
                .await
                .map_err(ops_error)?;
            let computer = paired(&inventory, computer, "computer")?;
            let before = confirm_classes(computer);
            let allowed = if adds { before.and(allowed) } else { allowed };
            let name = label(computer);
            let full = fingerprint(computer)?.to_owned();
            let short = full[..8].to_owned();
            if before == allowed {
                let state = match allowed.describe(false) {
                    Some(things) => format!("may already {things}"),
                    None => format!(
                        "already may not {}",
                        Allowed::ALL.describe(true).expect("not empty")
                    ),
                };
                writeln!(output, "Nothing changed: {name} ({short}) {state}.")
                    .map_err(output_error)?;
                return Ok(());
            }
            ops.call_management(
                REMOTE_PAIRING_PERMISSION_SET_OPERATION,
                json!({"fingerprint": full, "phone": allowed.phone, "app": allowed.app,
                    "computer": allowed.computer}),
            )
            .await
            .map_err(ops_error)?;
            let state = match allowed.describe(false) {
                Some(things) => match before.without(allowed).describe(true) {
                    Some(lost) => format!("may now {things}. It may no longer {lost}"),
                    None => format!("may now {things}"),
                },
                None => format!(
                    "may no longer {}",
                    before.describe(true).expect("something was allowed")
                ),
            };
            writeln!(output, "{name} ({short}) {state}.").map_err(output_error)?;
        }
        Command::Clear { device } => {
            let inventory = ops
                .call_management(DEVICES_READ_OPERATION, json!({}))
                .await
                .map_err(ops_error)?;
            let device = resolve_device(device_list(&inventory)?, device, "paired device")?;
            if device["trust"] != "verified"
                || !device["device_class"]
                    .as_str()
                    .is_some_and(crate::roster::DeviceClass::is_vault_approver_class)
            {
                return Err(CliError::usage(
                    "the selected device is not a paired phone or app",
                ));
            }
            let name = label(device);
            let full = fingerprint(device)?.to_owned();
            let short = full[..8].to_owned();
            let held = device
                .get("vault_held")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !held {
                writeln!(
                    output,
                    "Nothing changed: {name} ({short}) has no vault hold on this computer."
                )
                .map_err(output_error)?;
                return Ok(());
            }
            ops.call_management(
                VAULT_HOLD_CLEAR_OPERATION,
                json!({"fingerprint": full, "clear": true}),
            )
            .await
            .map_err(ops_error)?;
            writeln!(
                output,
                "{name} ({short}) no longer has a vault hold on this computer."
            )
            .map_err(output_error)?;
        }
        Command::Add { .. } | Command::AddAll { .. } => {
            unreachable!("add and add-all handle Ctrl-C themselves")
        }
    }
    Ok(())
}

struct Input {
    answers: TypedLines,
    interrupts: mpsc::Receiver<io::Result<()>>,
    cancel_wait: Duration,
}

impl Input {
    fn terminal() -> Self {
        Self {
            answers: TypedLines::terminal(),
            ..Self::interrupts_only()
        }
    }

    /// Ctrl-C only, for a command whose typed confirmation reads stdin itself.
    fn interrupts_only() -> Self {
        let (sender, interrupts) = mpsc::channel(2);
        tokio::spawn(async move {
            loop {
                let result = tokio::signal::ctrl_c().await;
                let failed = result.is_err();
                if sender.send(result).await.is_err() || failed {
                    break;
                }
            }
        });
        Self {
            answers: TypedLines::none(),
            interrupts,
            cancel_wait: CANCEL_WAIT,
        }
    }
}

async fn interrupt(signals: &mut mpsc::Receiver<io::Result<()>>) -> Result<(), CliError> {
    match signals.recv().await {
        Some(Ok(())) => Ok(()),
        Some(Err(error)) => Err(CliError::new(
            EXIT_FAILURE,
            format!("could not listen for Ctrl-C: {error}"),
        )),
        None => std::future::pending().await,
    }
}

struct Selection {
    target: String,
    target_name: String,
    device: String,
    device_name: String,
    confirmer: String,
    class: Class,
}

/// The computers that a pairing with all of them leaves out now. The person reads
/// it before the question, because the question names only those that take part.
/// A computer that has to be paired again first can't take a device at all, so it
/// isn't named.
fn not_now(devices: &[Value]) -> Option<String> {
    let mut named = Vec::new();
    let (mut off, mut older, mut too_many) = (0, 0, 0);
    for device in devices {
        if device["device_class"] != "computer" || device["trust"] != "verified" {
            continue;
        }
        let tunnel = device["tunnel"].as_str().unwrap_or("established");
        let (count, why) = match device["batch_left_out"].as_str() {
            _ if tunnel == "closed:restore_unconfirmed" => continue,
            _ if tunnel != "established" => (&mut off, "off"),
            Some("older_version") => (&mut older, "needs an update"),
            Some("too_many") => (&mut too_many, "too many at once"),
            _ => continue,
        };
        *count += 1;
        let fingerprint = device["fingerprint"].as_str().unwrap_or_default();
        named.push(format!("{} ({why})", shown_name(device, fingerprint)));
    }
    if named.is_empty() {
        return None;
    }
    let mut line = format!("Not now: {}.", named.join(", "));
    line.push_str(match (off, older) {
        (0, 0) => "",
        (0, 1) => " Run this again when it's updated.",
        (0, _) => " Run this again when they're updated.",
        (1, 0) => " Run this again when it's on.",
        _ => " Run this again when they're on.",
    });
    if too_many > 0 {
        line.push_str(&format!(
            " One question names at most {} computers. Use `ck callosum remote-pair add <computer> <device>` for the others.",
            fed_core::remote_pair_batch::MAX_TARGETS
        ));
    }
    Some(line)
}

async fn add_all(
    ops: &DaemonOps,
    device: &str,
    input: &mut Input,
    output: &mut impl Write,
) -> Result<(), CliError> {
    use crate::remote_pairing_batch::{BATCH_CANCEL, BATCH_OPEN, BATCH_WATCH};
    use fed_core::remote_pair_batch::{BatchState, BatchWatchReply, PairedDeviceOpenReply};
    let inventory = ops
        .call_management(DEVICES_READ_OPERATION, json!({}))
        .await
        .map_err(ops_error)?;
    let devices = device_list(&inventory)?
        .iter()
        .filter(|row| matches!(row["device_class"].as_str(), Some("phone" | "app")))
        .cloned()
        .collect::<Vec<_>>();
    let selected = resolve_device(&devices, device, "paired phone or app")?;
    if let Some(line) = not_now(device_list(&inventory)?) {
        writeln!(output, "{line}")
            .and_then(|()| output.flush())
            .map_err(output_error)?;
    }
    let open = confirm_trust_op(ops, BATCH_OPEN, json!({"device": fingerprint(selected)?}));
    tokio::pin!(open);
    let (opened, mut interrupted) = tokio::select! {
        result = &mut open => (result, false),
        signal = interrupt(&mut input.interrupts) => {
            signal?;
            // The daemon may already have started the batch. Its reply
            // supplies the only batch id this command is allowed to cancel.
            (open.await, true)
        }
    };
    let opened: PairedDeviceOpenReply =
        serde_json::from_value(opened?).map_err(|_| unreadable("batch open reply"))?;
    let batch_id = serde_json::to_value(opened.batch_id).map_err(|_| unreadable("batch id"))?;
    let shown_id = batch_id.as_str().unwrap_or_default().to_owned();
    let read = |body: Vec<u8>| -> Result<BatchWatchReply, CliError> {
        let state: BatchWatchReply =
            serde_json::from_slice(&body).map_err(|_| unreadable("batch state"))?;
        if state.batch_id != opened.batch_id {
            return Err(unreadable("batch id in watch"));
        }
        Ok(state)
    };
    if interrupted {
        // Cancel before anything else can fail: the batch is running.
        request_batch_cancel(ops, BATCH_CANCEL, &batch_id, &shown_id, output).await?;
    }
    let mut watch = ops
        .subscribe_management(BATCH_WATCH, json!({"batch_id": batch_id}))
        .await
        .map_err(ops_error)?;
    let mut latest: Option<BatchWatchReply> = None;
    if !interrupted {
        loop {
            tokio::select! {
                biased;
                signal = interrupt(&mut input.interrupts) => { signal?; break; }
                body = watch.events().recv() => {
                    let Some(body) = body else {
                        watch.closed().await.map_err(call_error).map_err(ops_error)?;
                        return Err(unreadable("final batch result"));
                    };
                    let state = read(body)?;
                    if state.state == BatchState::Ended {
                        return report_batch(&state, output);
                    }
                    latest = Some(state);
                }
            }
        }
        interrupted = true;
        request_batch_cancel(ops, BATCH_CANCEL, &batch_id, &shown_id, output).await?;
    }
    debug_assert!(interrupted);
    // Report what the batch did once it settles; a second Ctrl-C stops waiting.
    let deadline = time::sleep(input.cancel_wait);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            biased;
            signal = interrupt(&mut input.interrupts) => { signal?; break; }
            body = watch.events().recv() => {
                let Some(body) = body else { break };
                let state = read(body)?;
                if state.state == BatchState::Ended {
                    report_batch(&state, output)?;
                    writeln!(output, "{BATCH_CANCEL_KEEPS_GRANTS}").map_err(output_error)?;
                    return Ok(());
                }
                latest = Some(state);
            }
            () = &mut deadline => break,
        }
    }
    if let Some(state) = &latest {
        writeln!(output, "Last reported:").map_err(output_error)?;
        report_targets(state, output)?;
    }
    writeln!(
        output,
        "Batch {shown_id}: cancellation requested; the final result isn't known yet. {BATCH_CANCEL_KEEPS_GRANTS}"
    )
    .and_then(|_| output.flush())
    .map_err(output_error)?;
    Err(CliError::new(EXIT_UNVERIFIED, ""))
}

/// What a batch cancel never does, said after any interrupted batch.
const BATCH_CANCEL_KEEPS_GRANTS: &str = "Cancelling stops pairings that had not finished; it doesn't undo a grant a computer already reported.";

async fn request_batch_cancel(
    ops: &DaemonOps,
    method: &str,
    batch_id: &Value,
    shown_id: &str,
    output: &mut impl Write,
) -> Result<(), CliError> {
    writeln!(output, "\nCancelling batch {shown_id}…")
        .and_then(|_| output.flush())
        .map_err(output_error)?;
    if let Err(body) = ops
        .call_management(method, json!({"batch_id": batch_id}))
        .await
    {
        writeln!(
            output,
            "Connected Devices did not accept cancellation: {}",
            ops_error(body)
        )
        .map_err(output_error)?;
    }
    Ok(())
}

fn report_batch(
    state: &fed_core::remote_pair_batch::BatchWatchReply,
    output: &mut impl Write,
) -> Result<(), CliError> {
    report_targets(state, output)?;
    writeln!(
        output,
        "Batch {}.",
        state.outcome.expect("ended batch has an outcome").as_str()
    )
    .map_err(output_error)
}

fn report_targets(
    state: &fed_core::remote_pair_batch::BatchWatchReply,
    output: &mut impl Write,
) -> Result<(), CliError> {
    use fed_core::remote_pair_batch::TargetState;
    for computer in &state.targets {
        let fingerprint = hex::encode(computer.fingerprint.0);
        let result = match computer.state {
            TargetState::Granted => "grant reported by computer",
            TargetState::ResultUnknown => "result not observed",
            state => state.as_str(),
        };
        let name = display_safe(&computer.name);
        if let Some(code) = computer.code {
            writeln!(
                output,
                "{name} ({}): {result} ({})",
                &fingerprint[..8],
                code.as_str()
            )
            .map_err(output_error)?;
        } else {
            writeln!(output, "{name} ({}): {result}", &fingerprint[..8]).map_err(output_error)?;
        }
    }
    Ok(())
}

impl Selection {
    fn explain(&self, code: &str, retry_after: Option<u64>, fallback: &str) -> String {
        let text = match code {
            "fed_not_allowed" => format!(
                "The target computer must allow this computer to confirm new devices of this class. Run on the target computer:\n  ck callosum remote-pair allow {} --add-classes {}\nIf it doesn't know --add-classes, update CortexKit there first.",
                self.confirmer, self.class.as_str(),
            ),
            "fed_pairing_busy" => match retry_after {
                Some(seconds) => format!("Remote pairing is busy. Try again in {seconds} seconds."),
                None => "Remote pairing is busy. Try again after the current attempt ends.".into(),
            },
            _ => fallback.into(),
        };
        if crate::trust_confirmation::speaks_to_person(code) {
            text
        } else {
            format!("({code}) {text}")
        }
    }
}

async fn select_devices(
    ops: &DaemonOps,
    target: &str,
    device: &str,
    class: Option<Class>,
) -> Result<Selection, CliError> {
    let inventory = ops
        .call_management(DEVICES_READ_OPERATION, json!({}))
        .await
        .map_err(ops_error)?;
    let target = paired(&inventory, target, "computer")?;
    let candidates = ops
        .call_management(REMOTE_PAIRING_CANDIDATES_READ_OPERATION, json!({}))
        .await
        .map_err(ops_error)?;
    let device = resolve_device(device_list(&candidates)?, device, "phone or app")?;
    let class = class
        .or_else(|| device["class"].as_str().and_then(parse_class))
        .ok_or_else(|| unreadable("device class"))?;
    Ok(Selection {
        target: fingerprint(target)?.into(),
        target_name: label(target),
        device: fingerprint(device)?.into(),
        device_name: label(device),
        confirmer: fingerprint(&inventory["self"])?.into(),
        class,
    })
}

async fn add(
    ops: &DaemonOps,
    target: &str,
    device: &str,
    class: Option<Class>,
    input: &mut Input,
    output: &mut impl Write,
) -> Result<(), CliError> {
    let not_paired = || CliError::new(EXIT_UNVERIFIED, "");
    let selected = tokio::select! {
        signal = interrupt(&mut input.interrupts) => {
            signal?;
            return Err(CliError::new(EXIT_UNVERIFIED, "Stopped before opening a pairing attempt."));
        }
        result = select_devices(ops, target, device, class) => result?,
    };
    writeln!(
        output,
        "Pairing {} with {}",
        selected.device_name, selected.target_name
    )
    .map_err(output_error)?;
    output.flush().map_err(output_error)?;
    let open = ops.call_management(
        REMOTE_PAIRING_OPEN_OPERATION,
        json!({
            "target": selected.target, "device": selected.device, "class": selected.class.as_str(),
        }),
    );
    tokio::pin!(open);
    let (opened, interrupted) = tokio::select! {
        result = &mut open => (result, false),
        signal = interrupt(&mut input.interrupts) => {
            signal?;
            // The daemon may already have opened a window. Its reply supplies
            // the only attempt id that this command is allowed to cancel.
            (open.await, true)
        }
    };
    let opened = opened.map_err(|body| {
        CliError::new(
            EXIT_FAILURE,
            format!(
                "Pairing failed: {}",
                selected.explain(
                    &body.code,
                    body.detail
                        .as_ref()
                        .and_then(|detail| detail["retry_after_s"].as_u64()),
                    &body.message,
                )
            ),
        )
    })?;
    let attempt_id =
        hex_id(&opened["attempt_id"]).ok_or_else(|| unreadable("pairing attempt id"))?;
    let mut events = watch(ops, attempt_id);
    let outcome = if interrupted {
        None
    } else {
        tokio::select! {
            signal = interrupt(&mut input.interrupts) => { signal?; None }
            result = follow(ops, attempt_id, &selected, &mut events, &mut input.answers, output) => result?,
        }
    };
    let granted = match outcome {
        Some(granted) => granted,
        None => cancel_and_follow(ops, attempt_id, &selected, &mut events, input, output).await?,
    };
    if granted {
        Ok(())
    } else {
        Err(not_paired())
    }
}

type Watch = mpsc::Receiver<Result<Value, ErrorBody>>;

/// Follow one attempt. Naming it keeps its result even when a newer attempt
/// replaces it on the daemon before this watch reads it.
fn watch(ops: &DaemonOps, attempt_id: &str) -> Watch {
    let ops = ops.clone();
    let (sender, events) = mpsc::channel(16);
    let params = json!({"attempt_id": attempt_id});
    tokio::spawn(async move {
        let mut subscription = match ops
            .subscribe_management(REMOTE_PAIRING_WATCH_OPERATION, params)
            .await
        {
            Ok(subscription) => subscription,
            Err(error) => {
                let _ = sender.send(Err(error)).await;
                return;
            }
        };
        while let Some(event) = subscription.events().recv().await {
            let Ok(value) = serde_json::from_slice(&event) else {
                continue;
            };
            if sender.send(Ok(value)).await.is_err() {
                return;
            }
        }
        if let Err(error) = subscription.closed().await {
            let _ = sender.send(Err(call_error(error))).await;
        }
    });
    events
}

fn state_for<'a>(event: &'a Value, attempt_id: &str) -> Option<&'a str> {
    if event["attempt_id"] == attempt_id {
        event["state"].as_str()
    } else {
        None
    }
}

fn finish(
    state: &str,
    event: &Value,
    selected: &Selection,
    output: &mut impl Write,
) -> Result<Option<bool>, CliError> {
    let (heading, fallback) = match state {
        "granted" => {
            // The target's done proves only that the target committed the
            // grant; the device may still have lost its own result.
            writeln!(
                output,
                "Grant reported by {}: it paired {}. If {} doesn't show the pairing, use Check status on it.",
                selected.target_name, selected.device_name, selected.device_name
            )
            .map_err(output_error)?;
            writeln!(output, "The device gets the actions its modules declare, plus any permission group configured for its class on the target.").map_err(output_error)?;
            return Ok(Some(true));
        }
        "result_unknown" => {
            writeln!(
                output,
                "Pairing result unknown: {} did not report how the cancelled attempt ended, so {} may or may not be paired there. To check, use Check status on {}, or look for it in the paired devices on {}.",
                selected.target_name, selected.device_name, selected.device_name, selected.target_name
            )
            .map_err(output_error)?;
            return Ok(Some(false));
        }
        "declined" => ("Pairing declined", "The pairing was declined."),
        "expired" => (
            "Pairing expired",
            "Start a new attempt to pair this device.",
        ),
        "cancelled" => ("Pairing cancelled", "The pairing was cancelled."),
        "failed" => (
            "Pairing failed",
            "Connected Devices did not report a reason.",
        ),
        _ => return Ok(None),
    };
    let message = match event["reason"].as_str() {
        None => fallback.to_owned(),
        Some(code) => selected.explain(
            code,
            event["retry_after_s"].as_u64(),
            match code {
                "fed_target_unavailable" => "The connection to the target computer is unavailable.",
                "fed_not_paired" => "The computers are no longer paired.",
                "fed_not_account_device" => {
                    "The device is no longer eligible in the account registry."
                }
                "fed_class_not_allowed" => {
                    "The account device did not match this class, or the target's permission group changed. Start a new attempt if the group changed."
                }
                "fed_pairing_failed" => "Connected Devices could not complete pairing.",
                "fed_operator_app_only" => "This computer's safety level allows this change only from the Alfonso app.",
                _ if state == "failed" => "Connected Devices refused the pairing.",
                _ => fallback,
            },
        ),
    };
    writeln!(output, "{heading}: {message}").map_err(output_error)?;
    Ok(Some(false))
}

async fn follow(
    ops: &DaemonOps,
    attempt_id: &str,
    selected: &Selection,
    events: &mut Watch,
    answers: &mut TypedLines,
    output: &mut impl Write,
) -> Result<Option<bool>, CliError> {
    let mut last = String::new();
    let mut awaiting_answer = false;
    let mut asked = false;
    loop {
        let event = tokio::select! {
            // A terminal notice already in the queue takes precedence over
            // a typed answer. A stale answer cannot affect another attempt.
            biased;
            event = events.recv() => event,
            line = answers.next(), if awaiting_answer => {
                let Some(line) = line else {
                    writeln!(output, "Input closed before the codes were compared.").map_err(output_error)?;
                    return Ok(None);
                };
                let decision = match line.trim().to_ascii_lowercase().as_str() {
                    "y" | "yes" => "confirm",
                    "n" | "no" => "decline",
                    _ => {
                        write!(output, "Type yes or no: ").and_then(|_| output.flush()).map_err(output_error)?;
                        continue;
                    }
                };
                awaiting_answer = false;
                writeln!(output).map_err(output_error)?;
                if decision == "confirm" {
                    writeln!(output, "Verify it's you when this computer asks.").map_err(output_error)?;
                }
                if let Err(body) = ops.call_management(REMOTE_PAIRING_CONFIRM_OPERATION, json!({
                    "attempt_id": attempt_id, "decision": decision,
                })).await {
                    writeln!(output, "Connected Devices did not accept the answer: {}", ops_error(body)).map_err(output_error)?;
                }
                continue;
            }
        };
        let event = event
            .ok_or_else(|| {
                CliError::new(
                    EXIT_FAILURE,
                    "Connected Devices stopped reporting this pairing before a final result.",
                )
            })?
            .map_err(ops_error)?;
        let Some(state) = state_for(&event, attempt_id) else {
            continue;
        };
        if let Some(granted) = finish(state, &event, selected, output)? {
            return Ok(Some(granted));
        }
        if state == last {
            continue;
        }
        state.clone_into(&mut last);
        match state {
            "open" => writeln!(output, "Waiting for the target computer to open pairing.")
                .map_err(output_error)?,
            "connecting" => writeln!(
                output,
                "Ready. On {}, start pairing with {} now.",
                selected.device_name, selected.target_name
            )
            .and_then(|_| output.flush())
            .map_err(output_error)?,
            "code" if !asked => {
                let code = event["code"]
                    .as_str()
                    .filter(|code| {
                        let digits = code.replace(' ', "");
                        digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit())
                    })
                    .ok_or_else(|| unreadable("six-digit pairing code"))?;
                writeln!(
                    output,
                    "Code: {code}\nCompare it with the code shown on {}.",
                    selected.device_name
                )
                .map_err(output_error)?;
                write!(output, "Do the codes match? [yes/no]: ")
                    .and_then(|_| output.flush())
                    .map_err(output_error)?;
                asked = true;
                awaiting_answer = true;
            }
            "cancelling" => {
                awaiting_answer = false;
                writeln!(output, "Cancelling…").map_err(output_error)?;
            }
            _ => {}
        }
    }
}

async fn cancel_and_follow(
    ops: &DaemonOps,
    attempt_id: &str,
    selected: &Selection,
    events: &mut Watch,
    input: &mut Input,
    output: &mut impl Write,
) -> Result<bool, CliError> {
    writeln!(output, "\nCancelling…")
        .and_then(|_| output.flush())
        .map_err(output_error)?;
    let deadline = time::sleep(input.cancel_wait);
    let cancel = ops.call_management(
        REMOTE_PAIRING_CANCEL_OPERATION,
        json!({"attempt_id": attempt_id}),
    );
    tokio::pin!(deadline, cancel);
    let mut cancel_replied = false;
    let mut watching = true;
    let mut final_event = None;
    loop {
        tokio::select! {
            biased;
            signal = interrupt(&mut input.interrupts) => { signal?; break; }
            result = &mut cancel, if !cancel_replied => {
                cancel_replied = true;
                if let Err(body) = result {
                    writeln!(output, "Connected Devices did not accept cancellation: {}", ops_error(body)).map_err(output_error)?;
                }
            }
            event = events.recv(), if watching && final_event.is_none() => {
                match event {
                    Some(Ok(event)) if matches!(state_for(&event, attempt_id), Some("granted" | "declined" | "expired" | "cancelled" | "failed" | "result_unknown")) => final_event = Some(event),
                    Some(Ok(_)) => {}
                    Some(Err(body)) => {
                        writeln!(output, "Connected Devices stopped reporting this pairing: {}", ops_error(body)).map_err(output_error)?;
                        watching = false;
                    }
                    None => watching = false,
                }
            }
            () = &mut deadline => {
                // A final notice can arrive before the cancel reply.
                if let Some(event) = final_event {
                    return Ok(finish(event["state"].as_str().unwrap_or_default(), &event, selected, output)?.unwrap_or(false));
                }
                break;
            }
        }
        if cancel_replied {
            if let Some(event) = final_event {
                return Ok(finish(
                    event["state"].as_str().unwrap_or_default(),
                    &event,
                    selected,
                    output,
                )?
                .unwrap_or(false));
            }
            if !watching {
                break;
            }
        }
    }
    writeln!(output, "{CANCEL_UNKNOWN}").map_err(output_error)?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    include!("remote_pair_ops_tests.rs");
}
