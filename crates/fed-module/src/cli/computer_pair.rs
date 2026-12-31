//! Computer pairing from the terminal (`ck callosum pair --computer`), and
//! the profile entry a computer pairing grant writes.
//!
//! The ceremony itself runs inside the daemon (fed-wire §3.8): this command
//! drives it through callosum's local management operations as the daemon's
//! direct caller, exactly as the desktop app does. It opens a window for the
//! named computer, prints the code, asks whether both computers show it and
//! what the other computer may do here, and prints how the pairing ended.

use super::*;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    /// Start the service's join with a paired computer and return the lines it
    /// reports, or `None` if this computer has no service program that can do it.
    fn join(
        &self,
        _fingerprint: &str,
    ) -> impl Future<Output = Option<tokio::sync::mpsc::Receiver<Value>>> + Send {
        async { None }
    }
}

pub(super) fn ops_error((code, message): (String, String)) -> CliError {
    CliError::new(EXIT_FAILURE, refusal_text(&code, &message))
}

/// The devices of the list that `wanted` names, by fingerprint or by name.
fn named<'a>(devices: &'a Value, wanted: &str) -> Vec<&'a Value> {
    devices["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|device| {
            device["fingerprint"].as_str() == Some(wanted)
                || device["name"].as_str() == Some(wanted)
        })
        .collect()
}

/// The fingerprint of the device that this computer keeps under the name
/// `wanted`, if the account's list has it, too. That name can differ from the
/// one in the account: of several computers with the same name, all but the
/// first get a number behind it here, and other commands show it like that.
async fn named_here(ops: &impl PairOps, candidates: &Value, wanted: &str) -> Option<String> {
    let devices = ops
        .call("callosum.devices_read", serde_json::json!({}))
        .await
        .ok()?;
    let [device] = named(&devices, wanted)[..] else {
        return None;
    };
    let fingerprint = device["fingerprint"].as_str()?;
    (!named(candidates, fingerprint).is_empty()).then(|| fingerprint.to_owned())
}

/// Pick the computer the operator named: an exact fingerprint, or a
/// registry name naming exactly one available computer. Returns its
/// fingerprint and the name to show.
fn choose(devices: &Value, wanted: &str) -> Result<(String, String), CliError> {
    let matches = named(devices, wanted);
    match matches.as_slice() {
        [] => Err(CliError::usage(format!(
            "no computer named {wanted:?} is in the account's device list"
        ))),
        [device] if device["state"] == "available" => Ok((
            device["fingerprint"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            fed_core::pairing::display_safe(device["name"].as_str().unwrap_or(wanted)),
        )),
        [device] => {
            let name = fed_core::pairing::display_safe(device["name"].as_str().unwrap_or(wanted));
            let state = device["state"].as_str().unwrap_or("unavailable");
            let mut message =
                format!("{name} is {state}; only an available computer can be paired.");
            if state == "paired" {
                // The fingerprint, because a name with spaces would need quotes.
                message.push_str(&format!(
                    " To pair it again, first run ck callosum unpair {}.",
                    device["fingerprint"].as_str().unwrap_or_default()
                ));
            }
            Err(CliError::usage(message))
        }
        several => {
            let mut several = several.to_vec();
            // A stable sort, so each group keeps the order of the list.
            several.sort_by_key(|device| device["online"] != true);
            Err(CliError::usage(format!(
                "{} computers are named {wanted:?}; name one by fingerprint: {}",
                several.len(),
                several
                    .iter()
                    .map(|device| format!(
                        "{} ({}{})",
                        device["fingerprint"].as_str().unwrap_or_default(),
                        device["platform"].as_str().unwrap_or_default(),
                        // Without the member it isn't known, so nothing is said.
                        if device["online"] == false {
                            ", not connected now"
                        } else {
                            ""
                        }
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            )))
        }
    }
}

/// The question that the person at the terminal answers next.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Question {
    /// Whether both computers show the same code.
    Match,
    /// Whether the other computer may add the person's phones, Alfonso and
    /// other computers.
    AddDevices,
}

fn yes_or_no(typed: &str) -> Option<bool> {
    match typed.trim() {
        "y" | "Y" | "yes" => Some(true),
        "n" | "N" | "no" => Some(false),
        _ => None,
    }
}

/// Run the ceremony for the computer named `wanted`. `allow` answers whether
/// that computer may add phones, Alfonso and other computers here; `None` asks. `answers` yields
/// the operator's typed lines. Returns whether the computers were paired.
pub(crate) async fn pair_computer(
    ops: &impl PairOps,
    wanted: &str,
    allow: Option<bool>,
    answers: &mut TypedLines,
    output: &mut impl Write,
) -> Result<bool, CliError> {
    let io = |error: io::Error| CliError::new(EXIT_FAILURE, format!("output failed: {error}"));
    let candidates = ops
        .call("callosum.pairing_candidates_read", serde_json::json!({}))
        .await
        .map_err(ops_error)?;
    if candidates["registry"] == "waiting" {
        return Err(CliError::usage(
            "Connected Devices doesn't have your account's device list yet. If this computer isn't in \
             your CortexKit account, add it first: ck account login --pair. Otherwise check the \
             internet connection and try again in a moment.",
        ));
    }
    let here = if named(&candidates, wanted).is_empty() {
        named_here(ops, &candidates, wanted).await
    } else {
        None
    };
    let (fingerprint, name) = choose(&candidates, here.as_deref().unwrap_or(wanted))?;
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
    // The system's question has no room for these, so they stand above the
    // questions here.
    let shares_after = if automatic_shares.is_empty() {
        String::new()
    } else {
        format!(
            "\nOnce paired, \"{name}\" can use these here: {}.",
            automatic_shares.join(", ")
        )
    };
    let opened = ops
        .call(
            "callosum.pairing_computer_open",
            serde_json::json!({"fingerprint": fingerprint}),
        )
        .await
        .map_err(ops_error)?;
    let window_id = opened["window_id"]
        .as_i64()
        .ok_or_else(|| CliError::new(EXIT_FAILURE, "Connected Devices returned no window id"))?;
    let mut events = ops.watch(window_id).await.map_err(ops_error)?;
    let mut asked = false;
    let mut showed_paired_hint = false;
    let mut last = String::new();
    let waiting = "Waiting for the other computer…";
    // This computer's other computers. It introduces the new one to them.
    let mut others = Vec::new();
    let mut replacement: Option<(String, String)> = None;
    let mut question = Some(Question::Match);
    // Closed input (Ctrl-D, or stdin read from nothing) yields no more lines;
    // reading it again would return at once, so stop asking and wait for the
    // ceremony's own outcome.
    let mut input_open = true;
    loop {
        let event = tokio::select! {
            event = events.recv() => event,
            typed = answers.next(), if asked && question.is_some() && input_open => {
                let answer = match &typed {
                    Some(typed) => yes_or_no(typed),
                    None => {
                        input_open = false;
                        if question == Some(Question::Match) {
                            writeln!(output, "\nNo answer can be read; waiting for the pairing to end.")
                                .map_err(io)?;
                            continue;
                        }
                        // The person has already said that the codes match, so
                        // the pairing goes on without this permission.
                        writeln!(output, "\nNo answer can be read, so {name} can't add devices here.")
                            .map_err(io)?;
                        Some(false)
                    }
                };
                let Some(yes) = answer else {
                    write!(output, "Type y or n: ").map_err(io)?;
                    output.flush().map_err(io)?;
                    continue;
                };
                // Both answers go in one request: the person confirms it once,
                // and that question names everything they allow.
                let mut params = match (question, allow) {
                    (Some(Question::Match), _) if !yes => {
                        serde_json::json!({"window_id": window_id, "match": false})
                    }
                    (Some(Question::Match), None) => {
                        question = Some(Question::AddDevices);
                        write!(
                            output,
                            "Let \"{name}\" also add your phones, Alfonso and your other computers to this computer?{}\nYou need this to use this computer from Alfonso there, and to confirm things for it. [y/n]: ",
                            comes_with_it(&name, &others, true),
                        )
                        .map_err(io)?;
                        output.flush().map_err(io)?;
                        continue;
                    }
                    (Some(Question::Match), Some(allow)) => serde_json::json!({
                        "window_id": window_id, "match": true, "allow_remote_pairing": allow,
                        "allow_introductions": allow
                    }),
                    (Some(Question::AddDevices) | None, _) => serde_json::json!({
                        "window_id": window_id, "match": true, "allow_remote_pairing": yes,
                        "allow_introductions": yes
                    }),
                };
                if params["match"] == true {
                    if let Some((_, fingerprint)) = &replacement {
                        params["take_place_of"] = serde_json::json!(fingerprint);
                    }
                }
                let replaces = params.get("take_place_of").is_some();
                question = None;
                if let Err(refusal) = ops
                    .call("callosum.pairing_computer_confirm", params)
                    .await
                {
                    writeln!(output, "Your answer wasn't taken: {}", refusal.1).map_err(io)?;
                    if replaces && refusal.0 == "fed_pairing_not_pending" {
                        question = Some(Question::Match);
                    }
                }
                continue;
            }
        };
        let Some(event) = event else {
            writeln!(output, "Connected Devices stopped reporting this pairing.").map_err(io)?;
            return Ok(false);
        };
        let state = event["state"].as_str().unwrap_or_default().to_string();
        // A hint can arrive without a change of state, including on the first notice.
        if !showed_paired_hint
            && event["peer_still_paired"] == true
            && matches!(state.as_str(), "waiting_for_device" | "connecting")
        {
            if last != "waiting_for_device" {
                writeln!(output, "{waiting}").map_err(io)?;
            }
            let devices = ops
                .call("callosum.devices_read", serde_json::json!({}))
                .await;
            if let Some(own) = devices.as_ref().ok().and_then(|devices| {
                devices["self"]["fingerprint"]
                    .as_str()
                    .filter(|s| !s.is_empty())
            }) {
                writeln!(output, "{name} still has this computer as paired. Run this there, then pair again there: ck callosum unpair {own}").map_err(io)?;
            } else {
                writeln!(output, "{name} still has this computer as paired. Unpair this computer there, then pair again there.").map_err(io)?;
            }
            output.flush().map_err(io)?;
            showed_paired_hint = true;
            if state == "waiting_for_device" {
                last = state;
                continue;
            }
        }
        let mut replacement_changed = false;
        if matches!(state.as_str(), "code" | "peer_confirmed") && question.is_some() {
            let shown = event["takes_place_of"]["name"]
                .as_str()
                .zip(event["takes_place_of"]["fingerprint"].as_str())
                .map(|(name, key)| (fed_core::pairing::display_safe(name), key.to_owned()));
            replacement_changed = replacement != shown;
            if replacement_changed {
                if asked && shown.is_none() {
                    writeln!(
                        output,
                        "\nThe earlier pairing is no longer available to replace."
                    )
                    .map_err(io)?;
                }
                if let Some((old, old_key)) = &shown {
                    // Two entries of one computer usually have one name, too.
                    if *old == name {
                        let short = |key: &str| {
                            let key: Vec<char> = key.chars().take(8).collect();
                            key.chunks(4)
                                .map(String::from_iter)
                                .collect::<Vec<_>>()
                                .join(" ")
                        };
                        writeln!(output, "Both entries are called \"{old}\". The new one has the key {}, the earlier one {}.", short(&fingerprint), short(old_key)).map_err(io)?;
                    }
                    writeln!(output, "\"{old}\" is already paired here and has the same computer ID. If you set that computer up again, this pairing takes its place. If it's a copy of a computer that you still use, answer that the codes don't match.").map_err(io)?;
                }
                replacement = shown;
                question = Some(Question::Match);
                asked = false;
            }
        }
        if state == last && !replacement_changed {
            continue;
        }
        last = state.clone();
        if matches!(state.as_str(), "code" | "peer_confirmed") {
            others = event["also_pairs"].as_array().cloned().unwrap_or_default();
        }
        match state.as_str() {
            "waiting_for_device" => writeln!(output, "{waiting}").map_err(io)?,
            "connecting" => writeln!(output, "Connecting…").map_err(io)?,
            "code" if !asked => {
                asked = true;
                writeln!(
                    output,
                    "Code: {}\nCheck that the other computer shows the same code.{shares_after}{}{}",
                    event["code"].as_str().unwrap_or_default(),
                    also_pairs(&name, &others),
                    comes_with_it(&name, &others, allow == Some(true)),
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
                        "Code: {}{shares_after}{}{}\nDo they match? [y/n]: ",
                        event["code"].as_str().unwrap_or_default(),
                        also_pairs(&name, &others),
                        comes_with_it(&name, &others, allow == Some(true)),
                    )
                    .map_err(io)?;
                    output.flush().map_err(io)?;
                } else if question == Some(Question::AddDevices) && input_open {
                    // The line above came between the question and its answer.
                    write!(
                        output,
                        "Let \"{name}\" also add your phones, Alfonso and your other computers to this computer? [y/n]: "
                    )
                    .map_err(io)?;
                    output.flush().map_err(io)?;
                }
            }
            "paired" => {
                // Each computer commits its own grant, and this watch ends at
                // this computer's. A connection between them shows that the
                // other's is there too. Without one, say how to recover if it
                // failed: the other computer can't start again while this one
                // lists it as paired.
                let name = event["name"].as_str().unwrap_or("the other computer");
                if let Some(old) = event["took_place_of"]["name"].as_str() {
                    let old = fed_core::pairing::display_safe(old);
                    writeln!(output, "The earlier pairing with \"{old}\" has ended.")
                        .map_err(io)?;
                }
                let access = if automatic_shares.is_empty() {
                    "It can't use anything here until you turn sharing on.".to_owned()
                } else {
                    format!(
                        "It can use these here now: {}.",
                        automatic_shares.join(", ")
                    )
                };
                writeln!(
                    output,
                    "Paired with {name} on this computer. {access}\nWaiting for {name} to connect…"
                )
                .map_err(io)?;
                output.flush().map_err(io)?;
                if let Some(inventory) = connects_soon(ops, &fingerprint).await {
                    writeln!(output, "{name} paired too, and it's connected.").map_err(io)?;
                    if let Some(lines) = introduced_lines(name, &others, &inventory) {
                        writeln!(output, "{lines}").map_err(io)?;
                    }
                    let interrupted = async {
                        // If Ctrl-C can't be watched for, the join runs to its end.
                        if tokio::signal::ctrl_c().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    };
                    hub_join::settle(ops, name, &fingerprint, &inventory, interrupted, output)
                        .await
                        .map_err(io)?;
                    return Ok(true);
                }
                writeln!(
                    output,
                    "{name} hasn't confirmed that it paired too: if it reports that pairing failed, unpair {name} here first (in the desktop app: Computers, then Unpair) and do what {name} says. Then start again on both computers."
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
            "failed"
                if event["reason"] == crate::store::MACHINE_ALREADY_PAIRED
                    && event["this_computer"] == true =>
            {
                writeln!(
                    output,
                    "Not paired: {name} has this computer's ID, so one of the two is a copy of the other. CortexKit can't use the copy as a computer of its own: install it on a system that never had CortexKit. If {name} reports that it paired, unpair this computer there.",
                )
                .map_err(io)?;
                return Ok(false);
            }
            "failed" if event["reason"] == crate::store::MACHINE_ALREADY_PAIRED => {
                let why = match event["old_device"].as_object() {
                    Some(old) => {
                        let old_name = fed_core::pairing::display_safe(
                            old["name"].as_str().unwrap_or_default(),
                        );
                        let fingerprint = old["fingerprint"].as_str().unwrap_or_default();
                        format!("{name} has the same computer ID as \"{old_name}\", which is paired here. If you set {name} up again, unpair the old entry first: ck callosum unpair {fingerprint}. If {name} is a copy of \"{old_name}\", CortexKit can't use the copy as a computer of its own: install it on a system that never had CortexKit.")
                    }
                    None => {
                        format!("{name} had the same computer ID as a device that was paired here.")
                    }
                };
                writeln!(
                    output,
                    "Not paired: {why} If {name} reports that it paired, unpair this computer there too. Then start again on both computers.",
                )
                .map_err(io)?;
                return Ok(false);
            }
            // The other computer gave up, or the connection to it was lost.
            // Only it knows more.
            "failed" if event["reason"] == "peer_failed" => {
                writeln!(
                    output,
                    "Not paired: {name} couldn't finish the pairing, or the connection to it was lost. See there for the reason. If {name} reports that it paired, unpair this computer there first. Then start again on both computers.",
                )
                .map_err(io)?;
                return Ok(false);
            }
            "failed" => {
                // Without a confirmation the attempt ends right after the
                // refusal, whose sentence was shown above.
                let why = match event["reason"].as_str() {
                    Some("confirm_failed") => String::new(),
                    reason => format!(" ({})", reason.unwrap_or("unknown")),
                };
                writeln!(
                    output,
                    "Pairing failed{why}. If the other computer reports that it paired, unpair this computer there first; then start again on both computers.",
                )
                .map_err(io)?;
                return Ok(false);
            }
            _ => {}
        }
    }
}

/// The names of these computers, safe to print.
fn names<'a>(computers: impl IntoIterator<Item = &'a Value>) -> String {
    computers
        .into_iter()
        .filter_map(|computer| computer["name"].as_str())
        .map(fed_core::pairing::display_safe)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What stands above the question whether the codes match, if this computer
/// has other computers.
fn also_pairs(name: &str, others: &[Value]) -> String {
    if others.is_empty() {
        return String::new();
    }
    format!(
        "\n\"{name}\" is then also paired with your other computers: {}.",
        names(others)
    )
}

/// What the permission to add computers means right after this pairing, if this
/// computer has no other computers yet: `name` then introduces its own ones to it.
/// Only `name` knows whether it has any.
fn comes_with_it(name: &str, others: &[Value], may_add_computers: bool) -> String {
    if may_add_computers && others.is_empty() {
        format!("\nThis computer is then also paired with the other computers of \"{name}\", if it has any.")
    } else {
        String::new()
    }
}

/// Which of this computer's other computers get the new one now, and which are
/// off.
fn introduced_lines(name: &str, others: &[Value], inventory: &Value) -> Option<String> {
    let connected = |other: &&Value| {
        inventory["devices"].as_array().is_some_and(|devices| {
            devices.iter().any(|device| {
                device["fingerprint"] == other["fingerprint"] && device["tunnel"] == "established"
            })
        })
    };
    let (now, off): (Vec<_>, Vec<_>) = others.iter().partition(connected);
    let mut lines = Vec::new();
    if !now.is_empty() {
        lines.push(format!(
            "Pairing {name} with your other computers now: {}. If one of them asks you first, answer there or on your phone.",
            names(now)
        ));
    }
    if !off.is_empty() {
        lines.push(format!(
            "Not connected now: {}. {name} is paired with it when it connects again, within 30 days.",
            names(off)
        ));
    }
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// How long a finished pairing waits for the other computer to connect. The
/// first connection usually stands within a few seconds, also over the relay.
const FIRST_CONNECTION_WAIT: Duration = Duration::from_secs(15);

/// Wait up to [`FIRST_CONNECTION_WAIT`] until the computer that was just paired
/// connects, and return the inventory that shows it. Each computer accepts a
/// session only from a device that it has paired itself, so a connection proves
/// that both did.
async fn connects_soon(ops: &impl PairOps, fingerprint: &str) -> Option<Value> {
    let connected = async {
        loop {
            // A failed read says nothing about the other computer; ask again.
            let inventory = ops
                .call("callosum.devices_read", serde_json::json!({}))
                .await
                .unwrap_or_default();
            let established = inventory["devices"].as_array().is_some_and(|devices| {
                devices.iter().any(|device| {
                    device["fingerprint"] == fingerprint && device["tunnel"] == "established"
                })
            });
            if established {
                return inventory;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    tokio::time::timeout(FIRST_CONNECTION_WAIT, connected)
        .await
        .ok()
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
        let waiting = verify_you::until_answered(method);
        let reply = self
            .consumer
            .call(Self::target(), Self::identity(), body, options)
            .await
            .map_err(call_error);
        drop(waiting);
        let reply = reply?;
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

/// The code and the message to print. An unproven account key has a code of its
/// own in `detail.reason`, which says more than the operation's general one.
pub(crate) fn coded_refusal(body: subc_protocol::ErrorBody) -> (String, String) {
    let unproven = crate::signing_keys::UNPROVEN;
    let reason = body.detail.as_ref().map(|detail| &detail["reason"]);
    let code = if reason.is_some_and(|reason| reason == unproven) {
        unproven.into()
    } else {
        body.code
    };
    (code, body.message)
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
            .map_err(coded_refusal)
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

    async fn join(&self, fingerprint: &str) -> Option<tokio::sync::mpsc::Receiver<Value>> {
        hub_join::start(fingerprint)
    }
}

/// The computer to pair with, and the answer that `--allow` or `--no-allow`
/// gives to whether it may add phones, Alfonso and other computers here.
fn parse(args: &[OsString]) -> Result<(String, Option<bool>), CliError> {
    let mut wanted = None;
    let mut allow = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let answer = match arg.to_str() {
            Some("--computer") if wanted.is_none() => {
                let name = required_argument(args.next(), "computer for --computer")?;
                wanted = Some(string_arg(name, "--computer")?);
                continue;
            }
            Some("--allow") => true,
            Some("--no-allow") => false,
            _ => return Err(unexpected_argument(arg)),
        };
        if allow.replace(answer).is_some_and(|before| before != answer) {
            return Err(CliError::usage("--allow and --no-allow can't be combined"));
        }
    }
    Ok((require_flag(wanted, "--computer")?, allow))
}

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    let (wanted, allow) = parse(args)?;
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
        verify_you::before_a_code(&ops, EXIT_UNVERIFIED, &mut output).await?;
        let mut answers = TypedLines::terminal();
        let paired = pair_computer(&ops, &wanted, allow, &mut answers, &mut output).await?;
        output.flush().map_err(output_error)?;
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
    let fingerprint = device["fingerprint"].as_str().ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            "Connected Devices returned no valid fingerprint",
        )
    })?;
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
        .and_then(|_| output.flush())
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
    .and_then(|_| output.flush())
    .map_err(|error| CliError::new(EXIT_FAILURE, format!("output failed: {error}")))?;
    Ok(())
}

pub(super) fn resolve_paired_device<'a>(
    devices: &'a [Value],
    wanted: &str,
) -> Result<&'a Value, CliError> {
    resolve_device(devices, wanted, "paired device")
}

/// Typed outcome of looking up a device row by exact fingerprint or unique name,
/// so a caller can word its own message without matching error text.
pub(super) enum DeviceLookup<'a> {
    Found(&'a Value),
    Unknown,
    Ambiguous(Vec<&'a Value>),
}

pub(super) fn lookup_device<'a>(devices: &'a [Value], wanted: &str) -> DeviceLookup<'a> {
    // A name can itself look like another peer's fingerprint. Resolve the
    // stable identifier first so a mutable name cannot shadow it.
    if let Some(device) = devices
        .iter()
        .find(|device| device["fingerprint"].as_str() == Some(wanted))
    {
        return DeviceLookup::Found(device);
    }
    let matches: Vec<_> = devices
        .iter()
        .filter(|device| device["name"].as_str() == Some(wanted))
        .collect();
    match matches.len() {
        0 => DeviceLookup::Unknown,
        1 => DeviceLookup::Found(matches[0]),
        _ => DeviceLookup::Ambiguous(matches),
    }
}

pub(super) fn format_device_choices(matches: &[&Value]) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_device_choices_at(matches, now)
}

fn format_device_choices_at(matches: &[&Value], now: Duration) -> String {
    matches
        .iter()
        .map(|device| {
            let seen = match device.get("last_seen_unix_ms") {
                Some(_) if device["tunnel"] == "established" => ", connected now".to_owned(),
                Some(Value::Null) => ", not seen since Connected Devices started".to_owned(),
                Some(seen) => seen
                    .as_u64()
                    .map(|ms| last_seen_ago(now.saturating_sub(Duration::from_millis(ms))))
                    .unwrap_or_default(),
                None => String::new(),
            };
            format!(
                "{} ({}{seen})",
                fed_core::pairing::display_safe(device["name"].as_str().unwrap_or_default()),
                device["fingerprint"].as_str().unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn last_seen_ago(age: Duration) -> String {
    let minutes = age.as_secs() / 60;
    let (amount, unit) = match minutes {
        0 => return ", last seen just now".to_owned(),
        1..=59 => (minutes, "minute"),
        60..=1439 => (minutes / 60, "hour"),
        _ => (minutes / 1440, "day"),
    };
    let plural = if amount == 1 { "" } else { "s" };
    format!(", last seen {amount} {unit}{plural} ago")
}

pub(super) fn resolve_device<'a>(
    devices: &'a [Value],
    wanted: &str,
    kind: &str,
) -> Result<&'a Value, CliError> {
    match lookup_device(devices, wanted) {
        DeviceLookup::Found(device) => Ok(device),
        DeviceLookup::Unknown => Err(CliError::usage(format!(
            "no {kind} matches; pass its fingerprint"
        ))),
        DeviceLookup::Ambiguous(matches) => Err(CliError::usage(format!(
            "name matches more than one {kind}: {}; pass the fingerprint",
            format_device_choices(&matches)
        ))),
    }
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

pub(super) fn hub_choices(inventory: &Value) -> Vec<Value> {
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

pub(super) fn chosen_hub_fingerprint(inventory: &Value) -> Option<&str> {
    inventory["hub"]["fingerprint"]
        .as_str()
        .or_else(|| inventory["unpaired_hub"]["fingerprint"].as_str())
}

pub(super) fn say_hub_removal_warning(mut notices: impl Write, name: &str) -> Result<(), CliError> {
    writeln!(
        notices,
        "{name} is your main computer. Without it your computers share no rooms, Fonso moves or memories. \
         Run `ck hub move <a computer that stays>` first."
    )
    .map_err(|error| CliError::new(EXIT_FAILURE, format!("output failed: {error}")))
}

fn hub_show(inventory: &Value) -> (Value, Vec<String>) {
    let mut lines = Vec::new();
    let unpaired = &inventory["unpaired_hub"];
    if let Some(name) = unpaired["name"].as_str() {
        let name = fed_core::pairing::display_safe(name);
        lines.push(match unpaired["reason"].as_str() {
            Some("removed") => format!("Your main computer {name} was removed from your account. Run `ck hub move <this computer>`."),
            Some("unpaired") => format!("Pair with {name} again, or run `ck hub move <this computer>`."),
            // Both ways out are right for a computer that was never paired, too. One that was
            // unpaired before the record of unpairings began counts as never paired as well.
            _ => format!("Pair with {name}, or run `ck hub move <this computer>`."),
        });
    }
    for device in hub_choices(inventory) {
        let fingerprint = device["fingerprint"].as_str().unwrap_or_default();
        lines.extend(
            hub_conflict_lines(inventory, fingerprint)
                .into_iter()
                .flatten(),
        );
    }
    (serde_json::json!({"hub": inventory["hub"]}), lines)
}

/// Three lines if the paired computer chose another hub than this one: which hub
/// it chose, how to switch this computer to it, and how to keep this one's hub.
/// The service's `ck hub join` shows what the switch means for the shared data
/// first; `ck callosum hub set` only changes the choice.
pub(super) fn hub_conflict_lines(inventory: &Value, fingerprint: &str) -> Option<[String; 3]> {
    let devices = hub_choices(inventory);
    let device = devices
        .iter()
        .find(|device| device["fingerprint"].as_str() == Some(fingerprint))?;
    let conflict = &device["hub_conflict"];
    let theirs = conflict["their_hub_fingerprint"].as_str()?;
    let ours = chosen_hub_fingerprint(inventory).unwrap_or("<your hub fingerprint>");
    let computer = fed_core::pairing::display_safe(device["name"].as_str().unwrap_or(fingerprint));
    let paired_hub = devices
        .iter()
        .find(|hub| hub["fingerprint"].as_str() == Some(theirs));
    let name = match paired_hub {
        Some(hub) => hub["name"].as_str(),
        None => conflict["their_hub_name"].as_str(),
    }
    .unwrap_or(theirs);
    let safe_name = fed_core::pairing::display_safe(name);
    // The commands take fingerprints, because each shell quotes a name in its own way.
    let switch = if paired_hub.is_some() {
        format!("To switch this computer, run: ck hub join {theirs}")
    } else {
        format!("To switch this computer, pair with {safe_name} first.")
    };
    Some([
        format!("Hub conflict: {computer} chose {safe_name} ({theirs})."),
        switch,
        format!("To keep this computer's choice, run on {computer}: ck hub join {ours}"),
    ])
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
                format!("could not reach the CortexKit service: {error}"),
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
            errln!("{line}");
        }
        serde_json::to_string_pretty(&reply).expect("hub inventory reply")
    };
    writeln!(output, "{shown}")
        .and_then(|_| output.flush())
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
                format!("could not reach the CortexKit service: {error}"),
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
