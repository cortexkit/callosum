use super::*;
use std::io::{self, IsTerminal};

const CONSUMED: &str = "A device used this code but wasn't added. If your phone couldn't connect, someone may have photographed the code.";

/// What the window is for: pairing a new phone, simulator or app under a class
/// and optional group, or recording a release-build proof for a paired phone.
enum Purpose {
    Pair {
        class: String,
        group: Option<String>,
    },
    Attest {
        fingerprint: String,
    },
}

const USAGE: &str =
    "use pair --qr --class <phone|sim|app> [--group <group>], or pair --qr --attest <fingerprint>";

fn parse(args: &[OsString]) -> Result<Purpose, CliError> {
    reject_edit_store(args)?;
    let (mut qr, mut class, mut group) = (false, None, None);
    let mut attest = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--qr" if !qr => {
                qr = true;
                i += 1;
            }
            "--class" => class = Some(parse_string_flag(args, &mut i, "--class")?),
            "--group" | "--expose-profile" => {
                group = Some(parse_string_flag(args, &mut i, "--group")?)
            }
            "--attest" => attest = Some(parse_string_flag(args, &mut i, "--attest")?),
            other => {
                return Err(CliError::usage(format!(
                    "unexpected QR pairing argument {other:?}; {USAGE}"
                )))
            }
        }
    }
    if !qr {
        return Err(CliError::usage(USAGE));
    }
    if let Some(fingerprint) = attest {
        // An attest-only window keeps the phone's class and group as they
        // are, so neither may be chosen here.
        if class.is_some() || group.is_some() {
            return Err(CliError::usage(
                "--attest records a proof for a paired phone and can't be combined with --class or a permission group",
            ));
        }
        let fingerprint = fingerprint.to_ascii_lowercase();
        if fingerprint.len() != 32 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CliError::usage(
                "--attest takes a device fingerprint of 32 hex digits",
            ));
        }
        return Ok(Purpose::Attest { fingerprint });
    }
    let class = require_flag(class, "--class")?;
    if !matches!(class.as_str(), "phone" | "sim" | "app") {
        return Err(CliError::usage(USAGE));
    }
    Ok(Purpose::Pair { class, group })
}

fn failure(error: impl std::fmt::Display) -> CliError {
    CliError::new(EXIT_FAILURE, format!("QR pairing: {error}"))
}

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    let purpose = parse(args)?;
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(CliError::usage("QR pairing requires a terminal"));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failure)?;
    runtime.block_on(run_daemon(purpose))
}

async fn run_daemon(purpose: Purpose) -> Result<(), CliError> {
    let ops = connect_daemon().await?;
    let (params, success) = match purpose {
        Purpose::Pair {
            class,
            group: Some(group),
        } => (
            serde_json::json!({"class": class, "expose_profile": group}),
            "Confirmed.",
        ),
        Purpose::Pair { class, group: None } => {
            let success = if class == "sim" {
                "Confirmed. No actions are shared with the simulator."
            } else {
                "Confirmed. The device gets the actions its modules declare."
            };
            (serde_json::json!({"class": class}), success)
        }
        Purpose::Attest { fingerprint } => {
            (serde_json::json!({"attest": fingerprint}), "Confirmed.")
        }
    };
    let opened = ops
        .call_management(crate::PAIRING_QR_OPEN_OPERATION, params)
        .await
        .map_err(|error| failure(error.message))?;
    let opened: OpenedWindow = serde_json::from_value(opened).map_err(failure)?;
    let id = opened.window_id;
    let text = opened.qr_payload;
    let qr = qrcode::QrCode::new(text.as_bytes()).map_err(failure)?;
    println!("Scan on your phone, or paste the text below on that device. This code expires in five minutes.\n{}\n{text}",
        qr.render::<qrcode::render::unicode::Dense1x2>().quiet_zone(true).build());
    let mut watch = ops
        .subscribe_management(
            crate::PAIRING_QR_WATCH_OPERATION,
            serde_json::json!({"window_id": id}),
        )
        .await
        .map_err(|error| failure(error.message))?;
    // A device can claim the window just before the QR expires and still has
    // its two-minute confirmation window. Watch notices carry the actual end.
    let remaining = std::time::Duration::from_millis(
        opened
            .expires_at_ms
            .saturating_sub(unix_now_ms())
            .saturating_add(crate::store::QR_PENDING_MS),
    );
    tokio::time::timeout(remaining, async {
        while let Some(event) = watch.events().recv().await {
            let notice: Value = serde_json::from_slice(&event).map_err(failure)?;
            match notice["state"].as_str() {
                Some("open") => {}
                Some("foreign_attempt") => eprintln!("{}", CONSUMED),
                Some("claimed") => {
                    println!(
                        "Device: {} at {}",
                        notice["device_name"]
                            .as_str()
                            .unwrap_or("(no name from the registry)"),
                        notice["source_addr"].as_str().unwrap_or("unknown address")
                    );
                    print!("Type the four words shown on the device (blank to decline): ");
                    io::stdout().flush().map_err(failure)?;
                    let words = read_operator_line();
                    tokio::pin!(words);
                    let words = loop {
                        tokio::select! {
                            answer = &mut words => break answer.map_err(failure)?,
                            event = watch.events().recv() => {
                                let event = event.ok_or_else(|| failure("pairing watch ended"))?;
                                let notice: Value = serde_json::from_slice(&event).map_err(failure)?;
                                match notice["state"].as_str() {
                                    Some("foreign_attempt") => eprintln!("{CONSUMED}"),
                                    Some("granted") => return Ok(()),
                                    Some("expired" | "declined") => return Err(failure("window ended; no change made")),
                                    _ => return Err(failure("unexpected watch response")),
                                }
                            }
                        }
                    };
                    let reply = confirm_trust_op(
                        &ops,
                        crate::PAIRING_QR_CONFIRM_OPERATION,
                        serde_json::json!({"window_id": id, "words": words.trim()}),
                    )
                    .await?;
                    return match reply["result"].as_str() {
                        Some("granted") => Ok(()),
                        Some("mismatch") => Err(failure(
                            "words did not match or pairing was declined; no change made",
                        )),
                        _ => Err(failure("unexpected confirmation response")),
                    };
                }
                Some("granted") => return Ok(()),
                Some("expired" | "declined") => {
                    return Err(failure("window ended; no change made"))
                }
                _ => return Err(failure("unexpected watch response")),
            }
        }
        Err(failure("pairing watch ended"))
    })
    .await
    .map_err(|_| failure("window expired"))??;
    println!("{success}");
    Ok(())
}

#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct OpenedWindow {
    pub window_id: i64,
    pub qr_payload: String,
    pub expires_at_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn qr_options_cannot_mix_ceremonies_or_choose_computer_class() {
        for args in [
            vec!["--qr", "--class", "computer", "--expose-profile", "mobile"],
            vec!["--qr", "--device", "phone", "--confirm-code", "code"],
            vec!["--qr"],
        ] {
            assert!(parse(&args.into_iter().map(OsString::from).collect::<Vec<_>>()).is_err());
        }
        assert!(parse(
            &["--qr", "--class", "phone", "--expose-profile", "mobile"].map(OsString::from)
        )
        .is_ok());
        assert!(matches!(
            parse(&["--qr", "--class", "phone"].map(OsString::from)).unwrap(),
            Purpose::Pair { class, group: None } if class == "phone"
        ));
        assert!(matches!(
            parse(&["--qr", "--class", "phone", "--group", "mobile"].map(OsString::from)).unwrap(),
            Purpose::Pair { group: Some(group), .. } if group == "mobile"
        ));
    }

    #[test]
    fn qr_attest_option_takes_a_fingerprint_and_no_class_or_group() {
        let fingerprint = "0123456789abcdefABCDEF0123456789";
        for args in [
            vec!["--qr", "--attest", fingerprint, "--class", "phone"],
            vec![
                "--qr",
                "--attest",
                fingerprint,
                "--expose-profile",
                "mobile",
            ],
            vec!["--qr", "--class", "phone", "--attest", fingerprint],
            vec!["--qr", "--attest", "0123"],
            vec!["--qr", "--attest", "zz23456789abcdef0123456789abcdef"],
            vec!["--attest", fingerprint],
        ] {
            let refused = parse(&args.into_iter().map(OsString::from).collect::<Vec<_>>());
            assert!(refused.is_err());
        }
        let error =
            parse(&["--qr", "--attest", fingerprint, "--class", "phone"].map(OsString::from))
                .err()
                .unwrap();
        assert!(error.to_string().contains("can't be combined with --class"));
        let options = parse(&["--qr", "--attest", fingerprint].map(OsString::from)).unwrap();
        assert!(matches!(
            options,
            Purpose::Attest { fingerprint } if fingerprint == "0123456789abcdefabcdef0123456789"
        ));
    }
}
