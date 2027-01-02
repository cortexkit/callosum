use super::{account_device_name, PairOps};
use crate::cli::computer_pair::{lookup_device, DeviceLookup};
use crate::store::RegistryAccountDeviceList;
use fed_core::pairing::display_safe;
use serde_json::{json, Value};
use std::{collections::HashMap, io, path::Path};

pub(super) async fn live_inventory(ops: &impl PairOps, path: Option<&Path>) -> Value {
    let Some(own) = path
        .filter(|path| path.exists())
        .and_then(|path| crate::store::identity_cli_public_key(path).ok())
    else {
        return Value::Null;
    };
    // The local service knows which pairings are up and what the other
    // computers reported. Don't substitute its view for a different store's.
    ops.call(crate::DEVICES_READ_OPERATION, json!({}))
        .await
        .ok()
        .filter(|reply| reply["self"]["fingerprint"] == own.fingerprint())
        .unwrap_or(Value::Null)
}

fn usable_name(name: &str) -> bool {
    !name.trim().is_empty() && !name.starts_with('-') && display_safe(name) == name
}

fn allow_command(selector: &str) -> String {
    let quoted = selector.replace('\'', "'\\''");
    format!("ck callosum remote-pair allow '{quoted}' --add-classes computer")
}

pub(super) fn write(
    mut output: impl io::Write,
    path: Option<&Path>,
    account: &RegistryAccountDeviceList,
    inventory: &Value,
) -> io::Result<()> {
    let devices = inventory["devices"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let mut names: HashMap<_, _> = devices
        .iter()
        .filter_map(|row| {
            let key = row["fingerprint"].as_str()?.to_owned();
            let name = display_safe(row["name"].as_str()?);
            (!name.is_empty()).then_some((key, name))
        })
        .collect();
    for row in &account.devices {
        names.insert(
            row.public_key.fingerprint(),
            account_device_name(row.name.as_deref()),
        );
    }
    let shown = |fingerprint: &str, fallback: &str| {
        let name = names.get(fingerprint).map_or(fallback, String::as_str);
        if names
            .iter()
            .any(|(key, other)| key != fingerprint && other == name)
        {
            let short: String = fingerprint.chars().take(8).collect();
            format!("\"{name}\" ({short})")
        } else {
            format!("\"{name}\"")
        }
    };

    let own = inventory["self"]["fingerprint"]
        .as_str()
        .unwrap_or_default();
    let own_selector = account
        .devices
        .iter()
        .find(|row| row.this_computer)
        .and_then(|row| row.name.as_deref())
        .filter(|name| usable_name(name))
        .filter(|name| {
            !names.iter().any(|(key, other)| {
                key != own && (other.as_str() == *name || key.as_str() == *name)
            })
        })
        .filter(|name| matches!(lookup_device(devices, name), DeviceLookup::Unknown))
        .unwrap_or(own);
    let mut heading = false;
    for link in inventory["missing_links"].as_array().into_iter().flatten() {
        let (Some(left), Some(right)) = (link["left"].as_str(), link["right"].as_str()) else {
            continue;
        };
        let on = link["on"].as_str().map(|key| shown(key, key));
        let guidance = match (link["state"].as_str(), link["waiting_for"].as_str(), on) {
            (Some("waiting"), Some("person"), Some(on)) => format!(
                "{on} has to allow it. Answer its question there, or run this on it: {}",
                allow_command(own_selector)
            ),
            (Some("waiting"), Some("update"), Some(on)) => {
                format!("update Connected Devices on {on}.")
            }
            (Some("waiting"), Some("connection"), Some(on)) => {
                format!("{on} is off or can't be reached. It goes on by itself once it's back.")
            }
            (Some("waiting"), Some("account"), _) => {
                "it goes on by itself within a few minutes.".to_owned()
            }
            (Some("not_paired" | "refused"), _, _) => {
                "pair them by hand. On each, run ck callosum pair --computer with the other computer's name or fingerprint.".to_owned()
            }
            _ => continue,
        };
        if !heading {
            writeln!(output, "\nNot connected with each other yet:")?;
            heading = true;
        }
        writeln!(
            output,
            "  {} and {}: {guidance}",
            shown(left, left),
            shown(right, right)
        )?;
    }

    let Some(path) = path.filter(|path| account.signed_in && path.exists()) else {
        return Ok(());
    };
    let questions = crate::store::introduction_cli_questions(path, fed_core::time::now_ms())
        .map_err(io::Error::other)?;
    if !questions.is_empty() {
        writeln!(output)?;
    }
    for question in questions {
        let fingerprint = question.introducer.fingerprint();
        let selector = devices.iter()
            .find(|row| row["fingerprint"] == fingerprint)
            .and_then(|row| row["name"].as_str())
            .filter(|name| usable_name(name))
            .filter(|name| matches!(lookup_device(devices, name), DeviceLookup::Found(row) if row["fingerprint"] == fingerprint && row["device_class"] == "computer" && row["trust"] == "verified"))
            .unwrap_or(&fingerprint);
        let introducer = shown(&fingerprint, &display_safe(&question.introducer_name));
        let computer = shown(
            &question.device.fingerprint(),
            &display_safe(&question.device_name),
        );
        writeln!(output, "{introducer} wants to connect {computer} with this computer. To allow it, run {}. This also lets {introducer} add other computers here later.", allow_command(selector))?;
    }
    Ok(())
}
