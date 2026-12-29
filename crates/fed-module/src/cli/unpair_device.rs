//! `ck callosum unpair <device>`: end this computer's pairing with one device
//! through the daemon's `callosum.unpair` operation, as the desktop app's
//! second-press Unpair button does. Unpairing only takes access away, so it
//! asks the operator to type `yes` rather than "Verify it's you", and `--yes`
//! skips that question for non-interactive runs.

use super::computer_pair::{
    chosen_hub_fingerprint, ops_error, resolve_paired_device, say_hub_removal_warning, PairOps,
};
use super::*;
use std::io::{self, BufRead, IsTerminal, Write};

fn no_terminal_error() -> CliError {
    CliError::usage(
        "unpair asks for confirmation on a terminal; pass --yes to unpair without a terminal",
    )
}

fn parse_args(args: &[OsString]) -> Result<(String, bool), CliError> {
    let mut wanted = None;
    let mut yes = false;
    for arg in args {
        match string_arg(arg, "unpair argument")?.as_str() {
            "--yes" if !yes => yes = true,
            word if !word.starts_with('-') && wanted.is_none() => {
                wanted = Some(word.to_owned());
            }
            other => return Err(unexpected_argument(other)),
        }
    }
    Ok((wanted.ok_or_else(|| missing_argument("device"))?, yes))
}

pub(super) fn run(args: &[OsString], json: bool) -> Result<(), CliError> {
    let (wanted, yes) = parse_args(args)?;
    let input_is_terminal = io::stdin().is_terminal();
    // Refuse before connecting to the daemon: without --yes there is no way
    // to answer the question when standard input is not a terminal.
    if !yes && !input_is_terminal {
        return Err(no_terminal_error());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("could not start: {error}")))?;
    runtime.block_on(async {
        let ops = super::connect_daemon().await?;
        let mut input = io::stdin().lock();
        let mut output = io::stdout().lock();
        let mut notices = io::stderr().lock();
        let options = UnpairOptions {
            yes,
            json,
            input_is_terminal,
        };
        unpair_with_ops(
            &ops,
            &wanted,
            options,
            &mut input,
            &mut output,
            &mut notices,
        )
        .await
    })
}

#[derive(Clone, Copy)]
struct UnpairOptions {
    yes: bool,
    json: bool,
    input_is_terminal: bool,
}

/// The devices that `computer` added here and that are still paired, as
/// `--json` lists them. Unpairing the computer doesn't unpair them. One that is
/// blocked just now is still paired, and can become trusted again by itself.
fn added_devices(computer: &Value, devices: &[Value]) -> Vec<Value> {
    let added = computer["remote_pairing"]["confirmed_devices"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let introduced = |device: &Value| {
        device["introduced_by"]["fingerprint"].is_string()
            && device["introduced_by"]["fingerprint"] == computer["fingerprint"]
    };
    devices
        .iter()
        .filter(|device| {
            (added.contains(&device["fingerprint"]) || introduced(device))
                && device["trust"]
                    .as_str()
                    .is_none_or(|trust| trust != "tombstoned")
        })
        .map(|device| {
            let fingerprint = device["fingerprint"].as_str().unwrap_or_default();
            serde_json::json!({
                "name": shown_name(device, fingerprint),
                "kind": device["device_class"].as_str().unwrap_or("unknown"),
                "fingerprint": fingerprint,
            })
        })
        .collect()
}

/// What the person has to know about `added` before the computer that added
/// these devices is unpaired. `None` if there are none.
fn added_devices_notice(added: &[Value]) -> Option<String> {
    let names: Vec<&str> = added
        .iter()
        .filter_map(|device| device["name"].as_str())
        .collect();
    let (last, others) = names.split_last()?;
    Some(if others.is_empty() {
        format!("It added {last} here. That device stays paired. If you no longer trust it, unpair it too: ck callosum unpair <name>")
    } else {
        format!(
            "It added {} and {last} here. They stay paired. If you no longer trust them, unpair them too: ck callosum unpair <name>",
            others.join(", ")
        )
    })
}

/// The device's name, safe to print, or its fingerprint if it has none.
pub(super) fn shown_name(device: &Value, fingerprint: &str) -> String {
    let name = fed_core::pairing::display_safe(device["name"].as_str().unwrap_or_default());
    if name.is_empty() {
        fingerprint.to_owned()
    } else {
        name
    }
}

/// Look up `wanted` among paired devices and unpair it after confirmation.
/// `notices` receives the device summary, explanation and prompt (stderr in
/// production) so `--json` keeps standard output (`output`) as pure JSON.
async fn unpair_with_ops(
    ops: &impl PairOps,
    wanted: &str,
    options: UnpairOptions,
    input: &mut impl BufRead,
    output: &mut impl Write,
    notices: &mut impl Write,
) -> Result<(), CliError> {
    let write_error =
        |error: io::Error| CliError::new(EXIT_FAILURE, format!("output failed: {error}"));
    if !options.yes && !options.input_is_terminal {
        return Err(no_terminal_error());
    }
    let inventory = ops
        .call(crate::DEVICES_READ_OPERATION, serde_json::json!({}))
        .await
        .map_err(ops_error)?;
    let devices = inventory["devices"].as_array().cloned().unwrap_or_default();
    let device = resolve_paired_device(&devices, wanted)?;
    let fingerprint = device["fingerprint"]
        .as_str()
        .ok_or_else(|| {
            CliError::new(
                EXIT_FAILURE,
                "Connected Devices returned no valid fingerprint",
            )
        })?
        .to_owned();
    let name = shown_name(device, &fingerprint);
    let added = added_devices(device, &devices);
    let kind = device["device_class"].as_str().unwrap_or("unknown");

    if !options.yes {
        writeln!(
            notices,
            "Device: {name} (kind: {kind}, fingerprint: {fingerprint})"
        )
        .and_then(|_| {
            writeln!(
                notices,
                "This computer and {name} will no longer trust each other from this side. What {name} may do here is forgotten; pairing again starts afresh. It stays in your account."
            )
        })
        .map_err(write_error)?;
    }
    if chosen_hub_fingerprint(&inventory) == Some(fingerprint.as_str()) {
        say_hub_removal_warning(&mut *notices, &name)?;
    }
    // Also with --yes, because nothing else says that these devices stay.
    if let Some(notice) = added_devices_notice(&added) {
        writeln!(notices, "{notice}").map_err(write_error)?;
    }
    if options.yes {
        notices.flush().map_err(write_error)?;
    }
    if !options.yes {
        write!(notices, "Type yes to unpair: ")
            .and_then(|_| notices.flush())
            .map_err(write_error)?;
        let mut line = String::new();
        input.read_line(&mut line).map_err(|error| {
            CliError::new(EXIT_FAILURE, format!("could not read your answer: {error}"))
        })?;
        if !line.ends_with('\n') {
            writeln!(notices).map_err(write_error)?;
        }
        if line.trim() != "yes" {
            return Err(CliError::new(EXIT_FAILURE, "nothing was unpaired"));
        }
    }

    let not_paired_any_more = match ops
        .call(
            crate::UNPAIR_OPERATION,
            serde_json::json!({"fingerprint": fingerprint}),
        )
        .await
    {
        Ok(_) => false,
        // `fed_not_paired` means the device is already absent from both the
        // profile and the roster, which is the state the operator asked for.
        Err((code, _)) if code == "fed_not_paired" => true,
        Err(refusal) => return Err(ops_error(refusal)),
    };

    if options.json {
        if not_paired_any_more {
            writeln!(notices, "That device isn't paired (any more).").map_err(write_error)?;
        }
        let reply = serde_json::json!({
            "fingerprint": fingerprint,
            "name": name,
            "added_devices": added,
        });
        writeln!(
            output,
            "{}",
            serde_json::to_string(&reply).expect("unpair reply serializes")
        )
        .map_err(write_error)?;
    } else if not_paired_any_more {
        writeln!(output, "That device isn't paired (any more).").map_err(write_error)?;
    } else {
        match kind {
            "computer" => writeln!(
                output,
                "Unpaired {name}. On that computer, unpair this one too, or pair them again."
            ),
            "phone" | "sim" | "app" => {
                let enter = if kind == "phone" {
                    "scan it on the phone"
                } else {
                    "paste it in the app"
                };
                writeln!(
                    output,
                    "Unpaired {name}. To use it here again, show a new code with \
                     `ck callosum pair --qr --class {kind}` and {enter}."
                )
            }
            _ => writeln!(
                output,
                "Unpaired {name}. To use it here again, pair it again."
            ),
        }
        .map_err(write_error)?;
    }
    output.flush().map_err(write_error)
}

#[cfg(test)]
#[path = "unpair_device_tests.rs"]
mod tests;
