//! Computer pairing from the terminal (`ck callosum pair --computer`), and
//! the profile entry a computer pairing grant writes.
//!
//! The ceremony itself runs inside the daemon (fed-wire §3.8): this command
//! drives it through callosum's local management operations as the daemon's
//! direct caller, exactly as the desktop app does. It opens a window for the
//! named computer, prints the code, takes a typed `y` or `n`, and prints how
//! the pairing ended.

use super::*;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

/// Marks the profile entry a computer pairing grant owns while its store
/// grant is in flight, so a refused grant removes exactly that entry.
const PENDING: &str = "computer_pairing";

/// Add a pending profile entry for `key` named after `name`, with no
/// `expose_profile`: a newly paired computer is granted nothing. Refuses a
/// key the profile already names. The caller holds the in-process profile
/// writer lock; this takes the cross-process one for the edit.
pub(crate) fn add_pending_peer(
    profile: &Path,
    store: &Path,
    key: PublicKey,
    name: &str,
) -> Result<(), CliError> {
    let _edit = ProfileEditLock::acquire(profile)?;
    let mut loaded = load_profile_at_store(profile, Some(store.to_path_buf()))?;
    if loaded
        .profile
        .peers
        .iter()
        .any(|peer| peer.public_key == key)
    {
        return Err(CliError::usage("that computer is already in the profile"));
    }
    let base = if name.trim().is_empty() {
        format!("computer-{}", &key.fingerprint()[..8])
    } else {
        name.to_string()
    };
    let mut unique = base.clone();
    let mut suffix = 2;
    while loaded.profile.peers.iter().any(|peer| peer.name == unique) {
        unique = format!("{base}-{suffix}");
        suffix += 1;
    }
    let mut peer = new_peer_value(&unique, key, None)?;
    peer[PENDING] = serde_json::json!({"class": "computer"});
    peers_array_mut(&mut loaded.document)?.push(peer);
    write_loaded_profile(profile, &loaded)
}

/// After the store grant: keep the entry and drop only its marker when the
/// grant committed, or remove the entry this pairing added when it didn't.
pub(crate) fn settle_pending_peer(
    profile: &Path,
    store: &Path,
    key: PublicKey,
    granted: bool,
) -> Result<(), CliError> {
    let _edit = ProfileEditLock::acquire(profile)?;
    let mut loaded = load_profile_at_store(profile, Some(store.to_path_buf()))?;
    let peers = peers_array_mut(&mut loaded.document)?;
    let ours = |peer: &Value| {
        peer["public_key_hex"].as_str() == Some(&key.to_hex()) && peer.get(PENDING).is_some()
    };
    if granted {
        for peer in peers.iter_mut().filter(|peer| ours(peer)) {
            peer.as_object_mut()
                .expect("validated peer")
                .remove(PENDING);
        }
    } else {
        peers.retain(|peer| !ours(peer));
    }
    write_loaded_profile(profile, &loaded)
}

/// The management operations this command drives. Production sends them to
/// the daemon as its direct caller; tests answer them in memory.
pub(crate) trait PairOps {
    /// One call: the reply, or the refusal's `(code, message)`.
    fn call(
        &self,
        method: &str,
        params: Value,
    ) -> impl Future<Output = Result<Value, (String, String)>> + Send;
    /// Open `callosum.pairing_computer_watch` and return its events.
    fn watch(
        &self,
        window_id: i64,
    ) -> impl Future<Output = Result<tokio::sync::mpsc::Receiver<Value>, (String, String)>> + Send;
}

fn ops_error((code, message): (String, String)) -> CliError {
    CliError::new(EXIT_FAILURE, format!("{message} ({code})"))
}

/// Pick the computer the operator named: an exact fingerprint, or a
/// registry name naming exactly one available computer.
fn choose(devices: &Value, wanted: &str) -> Result<String, CliError> {
    let devices = devices["devices"].as_array().cloned().unwrap_or_default();
    let matches: Vec<&Value> = devices
        .iter()
        .filter(|device| {
            device["fingerprint"].as_str() == Some(wanted)
                || device["name"].as_str() == Some(wanted)
        })
        .collect();
    match matches.as_slice() {
        [] => Err(CliError::usage(format!(
            "no computer named {wanted:?} is in the account's device list"
        ))),
        [device] if device["state"] == "available" => Ok(device["fingerprint"]
            .as_str()
            .unwrap_or_default()
            .to_string()),
        [device] => Err(CliError::usage(format!(
            "{} is {}; only an available computer can be paired",
            device["name"].as_str().unwrap_or(wanted),
            device["state"].as_str().unwrap_or("unavailable")
        ))),
        several => Err(CliError::usage(format!(
            "{} computers are named {wanted:?}; name one by fingerprint: {}",
            several.len(),
            several
                .iter()
                .map(|device| format!(
                    "{} ({})",
                    device["fingerprint"].as_str().unwrap_or_default(),
                    device["platform"].as_str().unwrap_or_default()
                ))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// Run the ceremony for the computer named `wanted`. `answers` yields the
/// operator's typed lines. Returns whether the computers were paired.
pub(crate) async fn pair_computer(
    ops: &impl PairOps,
    wanted: &str,
    answers: &mut tokio::sync::mpsc::Receiver<String>,
    output: &mut impl Write,
) -> Result<bool, CliError> {
    let io = |error: io::Error| CliError::new(EXIT_FAILURE, format!("output failed: {error}"));
    let candidates = ops
        .call("callosum.pairing_candidates_read", serde_json::json!({}))
        .await
        .map_err(ops_error)?;
    if candidates["registry"] == "waiting" {
        return Err(CliError::usage(
            "waiting for your account's device list; enroll and let the daemon sync first",
        ));
    }
    let fingerprint = choose(&candidates, wanted)?;
    // What pairing turns on by itself, by label; the same for every candidate.
    let automatic_shares = candidates["automatic_shares"]
        .as_array()
        .map(|shares| {
            shares
                .iter()
                .filter_map(|share| share["label"].as_str())
                .map(fed_core::pairing::display_safe)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let opened = ops
        .call(
            "callosum.pairing_computer_open",
            serde_json::json!({"fingerprint": fingerprint}),
        )
        .await
        .map_err(ops_error)?;
    let window_id = opened["window_id"]
        .as_i64()
        .ok_or_else(|| CliError::new(EXIT_FAILURE, "the daemon returned no window id"))?;
    let mut events = ops.watch(window_id).await.map_err(ops_error)?;
    let mut asked = false;
    let mut last = String::new();
    let mut answer = None;
    // Closed input (Ctrl-D, or stdin read from nothing) yields no more lines;
    // reading it again would return at once, so stop asking and wait for the
    // ceremony's own outcome.
    let mut input_open = true;
    loop {
        let event = tokio::select! {
            event = events.recv() => event,
            typed = answers.recv(), if asked && answer.is_none() && input_open => {
                let Some(typed) = typed else {
                    input_open = false;
                    writeln!(output, "\nNo answer can be read; waiting for the pairing to end.")
                        .map_err(io)?;
                    continue;
                };
                let matched = match typed.trim() {
                    "y" | "Y" | "yes" => true,
                    "n" | "N" | "no" => false,
                    _ => {
                        write!(output, "Type y or n: ").map_err(io)?;
                        output.flush().map_err(io)?;
                        continue;
                    }
                };
                answer = Some(matched);
                if let Err(refusal) = ops
                    .call(
                        "callosum.pairing_computer_confirm",
                        serde_json::json!({"window_id": window_id, "match": matched}),
                    )
                    .await
                {
                    writeln!(output, "Your answer wasn't taken: {}", refusal.1).map_err(io)?;
                }
                continue;
            }
        };
        let Some(event) = event else {
            writeln!(output, "The daemon stopped reporting this pairing.").map_err(io)?;
            return Ok(false);
        };
        let state = event["state"].as_str().unwrap_or_default().to_string();
        if state == last {
            continue;
        }
        last = state.clone();
        match state.as_str() {
            "waiting_for_device" => {
                writeln!(output, "Waiting for the other computer…").map_err(io)?
            }
            "connecting" => writeln!(output, "Connecting…").map_err(io)?,
            "code" if !asked => {
                asked = true;
                writeln!(
                    output,
                    "Code: {}\nCheck that the other computer shows the same code.",
                    event["code"].as_str().unwrap_or_default()
                )
                .map_err(io)?;
                write!(output, "Do they match? [y/n]: ").map_err(io)?;
                output.flush().map_err(io)?;
            }
            "peer_confirmed" => {
                writeln!(output, "\nThe other computer says they match.").map_err(io)?;
                if !asked {
                    asked = true;
                    write!(
                        output,
                        "Code: {}\nDo they match? [y/n]: ",
                        event["code"].as_str().unwrap_or_default()
                    )
                    .map_err(io)?;
                    output.flush().map_err(io)?;
                }
            }
            "paired" => {
                // Each computer commits its own grant, and this watch ends at
                // this computer's. Say only that, and how to recover if the
                // other computer's grant failed: it can't start again while
                // this one lists it as paired.
                let name = event["name"].as_str().unwrap_or("the other computer");
                let access = if automatic_shares.is_empty() {
                    "It can't use anything here until you turn sharing on.".to_owned()
                } else {
                    format!(
                        "It can use these here now: {}.",
                        automatic_shares.join(", ")
                    )
                };
                writeln!(output, "Paired with {name} on this computer. {access}").map_err(io)?;
                writeln!(
                    output,
                    "{name} hasn't confirmed that it paired too: if it reports that pairing failed, unpair {name} here first (in the desktop app: Computers, then Unpair), then start again on both computers."
                )
                .map_err(io)?;
                return Ok(true);
            }
            "declined" => {
                let by = if event["by"] == "peer" {
                    "the other computer"
                } else {
                    "you"
                };
                writeln!(output, "Not paired: {by} said the codes don't match.").map_err(io)?;
                return Ok(false);
            }
            "expired" => {
                writeln!(
                    output,
                    "Not paired: the pairing expired. Start again on both computers."
                )
                .map_err(io)?;
                return Ok(false);
            }
            "failed" => {
                writeln!(
                    output,
                    "Pairing failed ({}). If the other computer reports that it paired, unpair this computer there first; then start again on both computers.",
                    event["reason"].as_str().unwrap_or("unknown")
                )
                .map_err(io)?;
                return Ok(false);
            }
            _ => {}
        }
    }
}

/// The daemon's management surface, reached as its direct caller.
#[derive(Clone)]
pub(super) struct DaemonOps {
    pub(super) consumer: Arc<subc_client_rs::SubcConsumer>,
}

impl DaemonOps {
    fn target() -> subc_protocol::RouteTarget {
        subc_protocol::RouteTarget::ManagementSurface {
            module_id: "callosum".into(),
        }
    }

    fn identity() -> subc_protocol::BindIdentity {
        subc_protocol::BindIdentity::new(
            "ck-callosum",
            format!("pair-computer-{}", std::process::id()),
        )
    }

    pub(super) async fn call_management(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, subc_protocol::ErrorBody> {
        let body = serde_json::to_vec(&serde_json::json!({"method": method, "params": params}))
            .expect("request body");
        let options = subc_client_rs::CallOptions {
            // A confirmation may wait on the operator prompt.
            timeout: Duration::from_secs(300),
            ..subc_client_rs::CallOptions::default()
        };
        let reply = self
            .consumer
            .call(Self::target(), Self::identity(), body, options)
            .await
            .map_err(call_error)?;
        serde_json::from_slice(&reply).map_err(|error| {
            subc_protocol::ErrorBody::new(
                "fed_target_unavailable",
                format!("unreadable reply: {error}"),
            )
        })
    }

    pub(super) async fn subscribe_management(
        &self,
        method: &str,
        params: Value,
    ) -> Result<subc_client_rs::Subscription, subc_protocol::ErrorBody> {
        let body = serde_json::to_vec(&serde_json::json!({"method": method, "params": params}))
            .expect("request body");
        self.consumer
            .subscribe(
                Self::target(),
                Self::identity(),
                body,
                subc_client_rs::SubscribeOptions::default(),
            )
            .await
            .map_err(call_error)
    }
}

pub(super) fn call_error(error: subc_client_rs::CallError) -> subc_protocol::ErrorBody {
    match error {
        subc_client_rs::CallError::Module(body) => body,
        other => subc_protocol::ErrorBody::new("fed_target_unavailable", other.to_string()),
    }
}

impl PairOps for DaemonOps {
    async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
        self.call_management(method, params)
            .await
            .map_err(|body| (body.code, body.message))
    }

    async fn watch(
        &self,
        window_id: i64,
    ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
        let mut subscription = self
            .subscribe_management(
                "callosum.pairing_computer_watch",
                serde_json::json!({"window_id": window_id}),
            )
            .await
            .map_err(|body| (body.code, body.message))?;
        let (sender, receiver) = tokio::sync::mpsc::channel(16);
        tokio::spawn(async move {
            while let Some(event) = subscription.events().recv().await {
                let Ok(value) = serde_json::from_slice::<Value>(&event) else {
                    continue;
                };
                if sender.send(value).await.is_err() {
                    return;
                }
            }
        });
        Ok(receiver)
    }
}

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    if let Some(flag) = args.first().filter(|flag| *flag != "--computer") {
        return Err(unexpected_argument(flag));
    }
    let wanted = required_argument(args.get(1), "computer for --computer")?;
    no_extra_arguments(args.get(2))?;
    let wanted = string_arg(wanted, "--computer")?;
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
                format!("could not reach the subc daemon: {error}"),
            )
        })?;
        let ops = DaemonOps {
            consumer: consumer.into(),
        };
        let (sender, mut answers) = tokio::sync::mpsc::channel(4);
        std::thread::spawn(move || loop {
            let mut line = String::new();
            if io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            if sender.blocking_send(line).is_err() {
                return;
            }
        });
        let paired = pair_computer(&ops, &wanted, &mut answers, &mut io::stdout().lock()).await?;
        if paired {
            Ok(())
        } else {
            Err(CliError::new(EXIT_UNVERIFIED, ""))
        }
    })
}

pub(crate) async fn set_share(
    ops: &impl PairOps,
    wanted: &str,
    share: &str,
    enabled: bool,
    output: &mut impl Write,
) -> Result<(), CliError> {
    let (module, share) = share
        .split_once('/')
        .filter(|(module, share)| !module.is_empty() && !share.is_empty() && !share.contains('/'))
        .ok_or_else(|| CliError::usage("share must be <module>/<share>"))?;
    let inventory = ops
        .call("callosum.devices_read", serde_json::json!({}))
        .await
        .map_err(ops_error)?;
    let devices = inventory["devices"].as_array().cloned().unwrap_or_default();
    let device = resolve_paired_device(&devices, wanted)?;
    let fingerprint = device["fingerprint"]
        .as_str()
        .ok_or_else(|| CliError::new(EXIT_FAILURE, "the daemon returned no valid fingerprint"))?;
    let short = fingerprint.get(..8).unwrap_or(fingerprint);
    let name = fed_core::pairing::display_safe(device["name"].as_str().unwrap_or(fingerprint));
    let state = if enabled { "on" } else { "off" };
    let switch = device
        .get("shares")
        .and_then(Value::as_array)
        .and_then(|shares| {
            shares.iter().find(|entry| {
                entry["module"].as_str() == Some(module) && entry["share"].as_str() == Some(share)
            })
        });
    let before = switch.and_then(|entry| entry["enabled"].as_bool());
    let needs_review = switch.is_some_and(|entry| entry["needs_review"] == true);
    if before == Some(enabled) && !(enabled && needs_review) {
        writeln!(
            output,
            "Nothing changed: {name} ({short}) sharing {module}/{share} is already {state}."
        )
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("output failed: {error}")))?;
        return Ok(());
    }
    ops.call("callosum.sharing_set", serde_json::json!({
        "fingerprint": device["fingerprint"], "module": module, "share": share, "enabled": enabled
    })).await.map_err(ops_error)?;
    writeln!(
        output,
        "{name} ({short}) sharing {module}/{share} is now {state}."
    )
    .map_err(|error| CliError::new(EXIT_FAILURE, format!("output failed: {error}")))?;
    Ok(())
}

fn resolve_paired_device<'a>(devices: &'a [Value], wanted: &str) -> Result<&'a Value, CliError> {
    resolve_device(devices, wanted, "paired device")
}

pub(super) fn resolve_device<'a>(
    devices: &'a [Value],
    wanted: &str,
    kind: &str,
) -> Result<&'a Value, CliError> {
    // A name can itself look like another peer's fingerprint. Resolve the
    // stable identifier first so a mutable name cannot shadow it.
    let fingerprint_match = devices
        .iter()
        .find(|device| device["fingerprint"].as_str() == Some(wanted));
    let device = if let Some(device) = fingerprint_match {
        device
    } else {
        let matches: Vec<_> = devices
            .iter()
            .filter(|device| device["name"].as_str() == Some(wanted))
            .collect();
        match matches.as_slice() {
            [device] => *device,
            [] => {
                return Err(CliError::usage(format!(
                    "no {kind} matches; pass its fingerprint"
                )))
            }
            _ => {
                let choices = matches
                    .iter()
                    .map(|device| {
                        format!(
                            "{} ({})",
                            fed_core::pairing::display_safe(
                                device["name"].as_str().unwrap_or_default()
                            ),
                            device["fingerprint"].as_str().unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(CliError::usage(format!(
                    "name matches more than one {kind}: {choices}; pass the fingerprint"
                )));
            }
        }
    };
    Ok(device)
}

#[derive(Debug)]
struct HubReply {
    value: Value,
    state: Option<String>,
}

async fn hub_command(
    ops: &impl PairOps,
    action: &str,
    wanted: Option<&str>,
) -> Result<HubReply, CliError> {
    let (params, state) = match (action, wanted) {
        ("show", None) => {
            let value = ops
                .call("callosum.devices_read", serde_json::json!({}))
                .await
                .map_err(ops_error)?;
            return Ok(HubReply { value, state: None });
        }
        ("clear", None) => (
            serde_json::json!({"clear": true}),
            "No hub is chosen now.".to_owned(),
        ),
        ("set", Some("self")) => (
            serde_json::json!({"self": true}),
            "The hub is now this computer.".to_owned(),
        ),
        ("set", Some(wanted)) => {
            let inventory = ops
                .call("callosum.devices_read", serde_json::json!({}))
                .await
                .map_err(ops_error)?;
            let devices = hub_choices(&inventory);
            if inventory["devices"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|row| row["fingerprint"].as_str() == Some(wanted) && !eligible_hub(row))
            {
                return Err(CliError::usage("hub must be a paired computer"));
            }
            let device = resolve_device(&devices, wanted, "paired computer")?;
            let name = fed_core::pairing::display_safe(device["name"].as_str().unwrap_or(wanted));
            let label = if name.is_empty() { wanted } else { &name };
            (
                serde_json::json!({"fingerprint": device["fingerprint"]}),
                format!("The hub is now {label}."),
            )
        }
        _ => {
            return Err(CliError::usage(
                "usage: ck callosum hub show|set <name or fingerprint|self>|clear",
            ))
        }
    };
    let value = ops
        .call("callosum.hub_set", params)
        .await
        .map_err(ops_error)?;
    Ok(HubReply {
        value,
        state: Some(state),
    })
}

fn eligible_hub(device: &Value) -> bool {
    device["device_class"] == "computer" && device["trust"] == "verified"
}

fn hub_choices(inventory: &Value) -> Vec<Value> {
    let mut devices: Vec<_> = inventory["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|device| eligible_hub(device))
        .cloned()
        .collect();
    if inventory["self"]["fingerprint"].as_str().is_some() {
        devices.push(serde_json::json!({
            "fingerprint": inventory["self"]["fingerprint"], "name": inventory["self"]["account_name"],
        }));
    }
    devices
}

fn hub_show(inventory: &Value) -> (Value, Vec<String>) {
    let mut lines = Vec::new();
    if let Some(name) = inventory["unpaired_hub"]["name"].as_str() {
        lines.push(format!(
            "pair with {} to reach the hub",
            fed_core::pairing::display_safe(name)
        ));
    }
    let devices = hub_choices(inventory);
    let ours = inventory["hub"]["fingerprint"]
        .as_str()
        .or_else(|| inventory["unpaired_hub"]["fingerprint"].as_str())
        .unwrap_or("<your hub fingerprint>");
    for device in &devices {
        let conflict = &device["hub_conflict"];
        let Some(theirs) = conflict["their_hub_fingerprint"].as_str() else {
            continue;
        };
        let computer = device["name"].as_str().unwrap_or_else(|| {
            device["fingerprint"]
                .as_str()
                .unwrap_or("the paired computer")
        });
        let computer = fed_core::pairing::display_safe(computer);
        let paired_hub = devices
            .iter()
            .find(|hub| hub["fingerprint"].as_str() == Some(theirs));
        let name = match paired_hub {
            Some(hub) => hub["name"].as_str(),
            None => conflict["their_hub_name"].as_str(),
        }
        .unwrap_or(theirs);
        let safe_name = fed_core::pairing::display_safe(name);
        lines.push(format!(
            "Hub conflict: {computer} chose {safe_name} ({theirs})."
        ));
        if paired_hub.is_some() {
            let argument = if name == safe_name
                && name != "self"
                && !name.starts_with('-')
                && resolve_paired_device(&devices, name)
                    .is_ok_and(|hub| hub["fingerprint"].as_str() == Some(theirs))
            {
                name
            } else {
                theirs
            };
            let argument = format!("'{}'", argument.replace('\'', "'\\''"));
            lines.push(format!(
                "To switch this computer, run: ck callosum hub set {argument}"
            ));
        } else {
            lines.push(format!(
                "To switch this computer, pair with {safe_name} first."
            ));
        }
        // The other computer's display names may differ, but fingerprints do not.
        lines.push(format!(
            "To keep this computer's hub, run on {computer}: ck callosum hub set {ours}"
        ));
    }
    (serde_json::json!({"hub": inventory["hub"]}), lines)
}

pub(super) fn run_hub(args: &[OsString], json: bool) -> Result<(), CliError> {
    let action = string_arg(required_argument(args.first(), "action")?, "hub action")?;
    let wanted = match action.as_str() {
        "show" | "clear" => {
            no_extra_arguments(args.get(1))?;
            None
        }
        "set" => {
            let wanted = string_arg(required_argument(args.get(1), "computer")?, "computer")?;
            no_extra_arguments(args.get(2))?;
            Some(wanted)
        }
        _ => return Err(unexpected_argument(&action)),
    };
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
                format!("could not reach the subc daemon: {error}"),
            )
        })?;
        run_hub_with_ops(
            &DaemonOps {
                consumer: consumer.into(),
            },
            &action,
            wanted.as_deref(),
            json,
            io::stdout().lock(),
        )
        .await
    })
}

async fn run_hub_with_ops(
    ops: &impl PairOps,
    action: &str,
    wanted: Option<&str>,
    json: bool,
    mut output: impl Write,
) -> Result<(), CliError> {
    let reply = hub_command(ops, action, wanted).await?;
    let shown = if let Some(state) = reply.state {
        if json {
            serde_json::to_string_pretty(&reply.value).expect("hub edit reply")
        } else {
            state
        }
    } else {
        let (reply, lines) = hub_show(&reply.value);
        for line in lines {
            eprintln!("{line}");
        }
        serde_json::to_string_pretty(&reply).expect("hub inventory reply")
    };
    writeln!(output, "{shown}")
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("output failed: {error}")))
}

pub(super) fn run_share(args: &[OsString]) -> Result<(), CliError> {
    let wanted = string_arg(required_argument(args.first(), "fingerprint")?, "device")?;
    let share = string_arg(required_argument(args.get(1), "module/share")?, "share")?;
    let enabled = match string_arg(required_argument(args.get(2), "on|off")?, "on|off")?.as_str() {
        "on" => true,
        "off" => false,
        other => {
            return Err(CliError::usage(format!(
                "expected on or off, got {other:?}"
            )))
        }
    };
    no_extra_arguments(args.get(3))?;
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
                format!("could not reach the subc daemon: {error}"),
            )
        })?;
        set_share(
            &DaemonOps {
                consumer: consumer.into(),
            },
            &wanted,
            &share,
            enabled,
            &mut io::stdout().lock(),
        )
        .await
    })
}

#[cfg(test)]
#[path = "computer_pair_tests.rs"]
mod tests;
