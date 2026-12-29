//! `ck callosum introduce <computer> <computer>`: pair two computers that are
//! both paired with this one, without codes (fed-wire §3.12).

use super::computer_pair::{ops_error, resolve_paired_device, PairOps};
use super::*;
use std::io::Write;

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    let left = required_argument(args.first(), "computer")?;
    let right = required_argument(args.get(1), "second computer")?;
    no_extra_arguments(args.get(2))?;
    let (left, right) = (
        string_arg(left, "computer")?,
        string_arg(right, "computer")?,
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("could not start: {error}")))?;
    runtime.block_on(async {
        let ops = super::connect_daemon().await?;
        introduce(&ops, [&left, &right], &mut std::io::stdout().lock()).await
    })
}

async fn introduce(
    ops: &impl PairOps,
    wanted: [&str; 2],
    output: &mut impl Write,
) -> Result<(), CliError> {
    let inventory = ops
        .call(crate::DEVICES_READ_OPERATION, serde_json::json!({}))
        .await
        .map_err(ops_error)?;
    let devices = inventory["devices"].as_array().cloned().unwrap_or_default();
    let mut computers = Vec::new();
    for wanted in wanted {
        let device = resolve_paired_device(&devices, wanted)?;
        if device["device_class"] != "computer" || device["trust"] != "verified" {
            return Err(CliError::usage(format!(
                "{} isn't a computer that is paired here",
                shown(device)
            )));
        }
        computers.push(device);
    }
    if computers[0]["fingerprint"] == computers[1]["fingerprint"] {
        return Err(CliError::usage("name two different computers"));
    }
    ops.call(
        crate::INTRODUCE_OPERATION,
        serde_json::json!({
            "left": computers[0]["fingerprint"],
            "right": computers[1]["fingerprint"],
        }),
    )
    .await
    .map_err(ops_error)?;
    let away: Vec<_> = computers
        .iter()
        .filter(|computer| computer["tunnel"] != "established")
        .map(|computer| shown(computer))
        .collect();
    let when = if away.is_empty() {
        "One of them may ask first whether that's right: answer there, or on your phone.".to_owned()
    } else {
        format!(
            "That happens when {} {} connected again, within 30 days.",
            away.join(" and "),
            if away.len() == 1 { "is" } else { "are" }
        )
    };
    writeln!(
        output,
        "Introduced {} and {} to each other. {when}",
        shown(computers[0]),
        shown(computers[1]),
    )
    .and_then(|_| output.flush())
    .map_err(|error| CliError::new(EXIT_FAILURE, format!("output failed: {error}")))
}

/// The device's name, safe to print, or its fingerprint if it has none.
fn shown(device: &Value) -> String {
    let name = fed_core::pairing::display_safe(device["name"].as_str().unwrap_or_default());
    if name.is_empty() {
        device["fingerprint"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    } else {
        name
    }
}

#[cfg(test)]
#[path = "introduce_tests.rs"]
mod tests;
