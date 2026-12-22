//! Device-approval CLI: the daemon owns credentials, signatures and operator consent.
use super::computer_pair::PairOps;
use super::secret_ops::LazyDaemonOps;
use super::*;
use serde_json::json;
use std::io::{BufRead, Write};

fn ops_error((code, message): (String, String)) -> CliError {
    CliError::new(EXIT_FAILURE, format!("{code}: {message}"))
}

fn read_account_devices(
    store: Option<PathBuf>,
) -> Result<crate::store::RegistryAccountDeviceList, CliError> {
    let path = daemon_store_path(store);
    // No store file yet means the daemon never wrote one here, so there is no
    // synced account list to show; the plain-line fallback covers that state.
    let Some(path) = path.filter(|path| path.exists()) else {
        return Ok(crate::store::RegistryAccountDeviceList {
            signed_in: false,
            synced: false,
            devices: Vec::new(),
        });
    };
    crate::store::rdv_cli_registry_account_devices(&path).map_err(|error| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not read the account device list: {error}"),
        )
    })
}

fn account_devices_json(list: &crate::store::RegistryAccountDeviceList) -> Value {
    Value::Array(
        list.devices
            .iter()
            .map(|device| {
                json!({
                    "name": device.name.as_deref().map(fed_core::pairing::display_safe),
                    "platform": device.platform.as_str(),
                    "fingerprint": device.public_key.fingerprint(),
                    "public_key": device.public_key.to_hex(),
                    "this_computer": device.this_computer,
                })
            })
            .collect(),
    )
}

fn write_account_devices_text(
    mut output: impl Write,
    list: &crate::store::RegistryAccountDeviceList,
) -> Result<(), CliError> {
    let note = if !list.signed_in {
        Some("Not signed in to an account on this computer.")
    } else if !list.synced {
        Some("No account device list has synced to this computer yet; let the daemon sync first.")
    } else if list.devices.is_empty() {
        Some("The synced account device list has no devices.")
    } else {
        None
    };
    if let Some(note) = note {
        return writeln!(output, "{note}").map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()));
    }
    writeln!(output, "Devices in your account")
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    for device in &list.devices {
        let name = device
            .name
            .as_deref()
            .map(fed_core::pairing::display_safe)
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "(unnamed)".to_owned());
        let platform = if device.platform.is_empty() {
            "unknown"
        } else {
            device.platform.as_str()
        };
        let here = if device.this_computer {
            " (this computer)"
        } else {
            ""
        };
        writeln!(
            output,
            "  {name} ({platform}) {}{here}",
            device.public_key.fingerprint()
        )
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    }
    Ok(())
}

async fn execute(
    ops: &impl PairOps,
    args: &[OsString],
    json: bool,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<(), CliError> {
    let words = args
        .iter()
        .map(|v| string_arg(v, "device approval argument"))
        .collect::<Result<Vec<_>, _>>()?;
    let action = required_argument(words.first(), "action")?;
    let mut store = None;
    let (decision, kind, id) = match action.as_str() {
        "list" => {
            let mut i = 1;
            while i < args.len() {
                match string_arg(&args[i], "devices list argument")?.as_str() {
                    "--store" => store = Some(parse_path_flag(args, &mut i, "--store")?),
                    other => return Err(unexpected_argument(other)),
                }
            }
            (None, None, None)
        }
        "approve" | "cancel" => {
            let first = required_argument(words.get(1), "approval")?;
            let (kind, id, consumed) = match first.as_str() {
                "join" | "removal" => {
                    (Some(first), required_argument(words.get(2), "approval")?, 3)
                }
                _ => (None, first, 2),
            };
            no_extra_arguments(words.get(consumed))?;
            id.parse::<fed_core::rdv::device_approval::Ulid>()
                .map_err(|_| CliError::usage("invalid approval reference; see devices list"))?;
            (Some(action), kind, Some(id))
        }
        _ => return Err(unexpected_argument(action)),
    };
    let reply = ops
        .call(crate::device_approvals::READ, json!({}))
        .await
        .map_err(ops_error)?;
    let approvals = reply["approvals"]
        .as_array()
        .ok_or_else(|| CliError::new(EXIT_FAILURE, "unreadable device approvals reply"))?;
    let Some(decision) = decision else {
        let account = read_account_devices(store)?;
        if json {
            let mut reply = reply.clone();
            reply["devices"] = account_devices_json(&account);
            writeln!(
                output,
                "{}",
                serde_json::to_string_pretty(&reply).expect("approval JSON")
            )
            .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
        } else {
            writeln!(
                output,
                "{}",
                serde_json::to_string_pretty(&reply).expect("approval JSON")
            )
            .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
            writeln!(output).map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
            write_account_devices_text(&mut output, &account)?;
        }
        return Ok(());
    };
    let matching = approvals
        .iter()
        .filter(|v| {
            v["id"].as_str() == id.map(String::as_str)
                && kind.is_none_or(|kind| v["kind"].as_str() == Some(kind))
        })
        .collect::<Vec<_>>();
    let [card] = matching.as_slice() else {
        return Err(CliError::new(
            EXIT_FAILURE,
            "pending approval not found or ambiguous; refresh devices list and specify its kind",
        ));
    };
    let revision = card["revision"].as_str().ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            "approval card has no revision; refresh device approvals",
        )
    })?;
    writeln!(
        output,
        "{}",
        serde_json::to_string_pretty(card).expect("approval card")
    )
    .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    let kind = card["kind"].as_str().unwrap_or("");
    let is_join_cancel = kind == "join" && decision.as_str() == "cancel";
    if is_join_cancel {
        // The joins worth cancelling are the ones the person did not start,
        // whose screen they cannot see. Cancel only refuses entry, so no
        // code is asked for; a yes/no confirms the choice.
        let name = card["device_name"].as_str().unwrap_or("");
        let platform = card["platform"].as_str().unwrap_or("");
        write!(
            output,
            "Cancel the join request from \"{name}\" ({platform})? [y/N] "
        )
        .and_then(|_| output.flush())
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
        let mut answer = String::new();
        input
            .read_line(&mut answer)
            .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Err(CliError::new(EXIT_FAILURE, "cancel declined; nothing sent"));
        }
        let reply = ops
            .call(
                crate::device_approvals::ANSWER,
                json!({"kind":card["kind"], "id":card["id"], "decision":decision, "revision":revision}),
            )
            .await
            .map_err(ops_error)?;
        writeln!(
            output,
            "{}",
            serde_json::to_string_pretty(&reply).expect("approval result")
        )
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
        return Ok(());
    }
    if kind == "join" {
        // The joining device shows the code on its own screen; this computer
        // must never display it, or the retype would prove nothing.
        let joining = if card["computer_pair"] == true {
            "computer"
        } else {
            "device"
        };
        write!(
            output,
            "Type the 12-digit code shown on the joining {joining}: "
        )
        .and_then(|_| output.flush())
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    } else {
        // A lost device has no screen, so the card keeps its code and the
        // retype confirms the deliberate choice of that device.
        let name = card["device_name"].as_str().unwrap_or("");
        write!(output, "Retype the 12-digit code to remove \"{name}\": ")
            .and_then(|_| output.flush())
            .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    }
    let mut typed = String::new();
    input
        .read_line(&mut typed)
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    let typed = typed.trim().replace('-', "");
    let removal_code = if kind == "join" {
        None
    } else {
        card["code"].as_str()
    };
    if typed.len() != 12
        || !typed.bytes().all(|b| b.is_ascii_digit())
        || removal_code.is_some_and(|code| code != typed.as_str())
    {
        return Err(CliError::new(
            EXIT_FAILURE,
            "device approval code does not match; nothing sent",
        ));
    }
    let reply = ops
        .call(
            crate::device_approvals::ANSWER,
            json!({"kind":card["kind"], "id":card["id"], "decision":decision, "code":typed, "revision":revision}),
        )
        .await
        .map_err(ops_error)?;
    writeln!(
        output,
        "{}",
        serde_json::to_string_pretty(&reply).expect("approval result")
    )
    .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))
}

pub(super) fn run(args: &[OsString], json: bool) -> Result<(), CliError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    runtime.block_on(execute(
        &LazyDaemonOps::default(),
        args,
        json,
        std::io::stdin().lock(),
        std::io::stdout().lock(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    struct Ops {
        calls: Mutex<Vec<(String, Value)>>,
    }
    const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const JOIN_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
    impl PairOps for Ops {
        async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
            self.calls.lock().unwrap().push((method.into(), params));
            Ok(
                json!({"approvals":[{"id":ID,"kind":"removal","code":"123456789012","device_name":"Old computer","platform":"linux","revision":"7"}]}),
            )
        }
        async fn watch(
            &self,
            _: i64,
        ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
            panic!("no watch")
        }
    }
    #[tokio::test]
    async fn list_approve_cancel_use_daemon_operations() {
        for action in ["list", "approve", "cancel"] {
            let ops = Ops {
                calls: Mutex::new(vec![]),
            };
            let mut args = vec![OsString::from(action)];
            if action != "list" {
                args.push(ID.into());
            }
            execute(&ops, &args, false, &b"123456789012\n"[..], Vec::new())
                .await
                .unwrap();
            let calls = ops.calls.lock().unwrap();
            assert_eq!(calls[0], (crate::device_approvals::READ.into(), json!({})));
            if action != "list" {
                assert_eq!(
                    calls[1],
                    (
                        crate::device_approvals::ANSWER.into(),
                        json!({"kind":"removal","id":ID,"decision":action,"code":"123456789012","revision":"7"})
                    )
                );
            }
            assert_eq!(calls.len(), if action == "list" { 1 } else { 2 });
        }
    }
    #[tokio::test]
    async fn bad_code_does_not_call_answer() {
        let ops = Ops {
            calls: Mutex::new(vec![]),
        };
        assert!(execute(
            &ops,
            &["approve".into(), ID.into()],
            false,
            &b"000000000000\n"[..],
            Vec::new()
        )
        .await
        .is_err());
        assert_eq!(ops.calls.lock().unwrap().len(), 1);
    }
    #[tokio::test]
    async fn join_prompt_hides_code_and_sends_typed_digits() {
        struct JoinOps {
            calls: Mutex<Vec<(String, Value)>>,
        }
        impl PairOps for JoinOps {
            async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
                self.calls.lock().unwrap().push((method.into(), params));
                Ok(
                    json!({"approvals":[{"id":JOIN_ID,"kind":"join","device_name":"Office computer","platform":"macos","revision":"5"}]}),
                )
            }
            async fn watch(
                &self,
                _: i64,
            ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
                panic!("no watch")
            }
        }
        // The joining device shows `123456789012` on its own screen; the card
        // carries no code, so the prompt must not repeat it.
        let ops = JoinOps {
            calls: Mutex::new(vec![]),
        };
        let mut output = Vec::new();
        execute(
            &ops,
            &["approve".into(), "join".into(), JOIN_ID.into()],
            false,
            &b"123456789012\n"[..],
            &mut output,
        )
        .await
        .unwrap();
        let shown = String::from_utf8(output).unwrap();
        assert!(
            !shown.contains("123456789012"),
            "join prompt must not print the code: {shown}"
        );
        assert!(
            shown.contains("Type the 12-digit code shown on the joining device: "),
            "join prompt text: {shown}"
        );
        let calls = ops.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[1],
            (
                crate::device_approvals::ANSWER.into(),
                json!({"kind":"join","id":JOIN_ID,"decision":"approve","code":"123456789012","revision":"5"})
            )
        );
    }
    #[tokio::test]
    async fn join_cancel_asks_yes_no_and_sends_no_code() {
        struct JoinOps {
            calls: Mutex<Vec<(String, Value)>>,
        }
        impl PairOps for JoinOps {
            async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
                self.calls.lock().unwrap().push((method.into(), params));
                Ok(
                    json!({"approvals":[{"id":JOIN_ID,"kind":"join","device_name":"Office computer","platform":"macos","revision":"3"}]}),
                )
            }
            async fn watch(
                &self,
                _: i64,
            ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
                panic!("no watch")
            }
        }
        // A yes sends the cancel with no code field.
        let ops = JoinOps {
            calls: Mutex::new(vec![]),
        };
        let mut output = Vec::new();
        execute(
            &ops,
            &["cancel".into(), "join".into(), JOIN_ID.into()],
            false,
            &b"y\n"[..],
            &mut output,
        )
        .await
        .unwrap();
        let shown = String::from_utf8(output).unwrap();
        assert!(
            shown.contains("Cancel the join request from \"Office computer\" (macos)? [y/N] "),
            "join cancel prompt text: {shown}"
        );
        {
            let calls = ops.calls.lock().unwrap();
            assert_eq!(calls.len(), 2);
            assert_eq!(
                calls[1],
                (
                    crate::device_approvals::ANSWER.into(),
                    json!({"kind":"join","id":JOIN_ID,"decision":"cancel","revision":"3"})
                )
            );
        }
        // Anything other than yes sends nothing.
        let ops = JoinOps {
            calls: Mutex::new(vec![]),
        };
        assert!(execute(
            &ops,
            &["cancel".into(), "join".into(), JOIN_ID.into()],
            false,
            &b"n\n"[..],
            Vec::new()
        )
        .await
        .is_err());
        assert_eq!(ops.calls.lock().unwrap().len(), 1);
    }
    #[tokio::test]
    async fn removal_prompt_names_device_and_keeps_local_check() {
        let ops = Ops {
            calls: Mutex::new(vec![]),
        };
        let mut output = Vec::new();
        execute(
            &ops,
            &["approve".into(), "removal".into(), ID.into()],
            false,
            &b"123456789012\n"[..],
            &mut output,
        )
        .await
        .unwrap();
        let shown = String::from_utf8(output).unwrap();
        assert!(
            shown.contains("Retype the 12-digit code to remove \"Old computer\": "),
            "removal prompt names the device: {shown}"
        );
        assert!(
            shown.contains("123456789012"),
            "removal card keeps its code: {shown}"
        );
    }

    fn apply_list(
        f: &crate::runtime::qr_pairing_tests::Fixture,
        entries: &[(PublicKey, &str, &str, Option<&str>)],
    ) {
        let rows: Vec<_> = entries
            .iter()
            .map(|(key, ..)| (*key, &[][..], None, None, false))
            .collect();
        let platforms: Vec<_> = entries
            .iter()
            .filter(|(_, _, platform, _)| !platform.is_empty())
            .map(|(key, _, platform, _)| (*key, *platform))
            .collect();
        let names: Vec<_> = entries
            .iter()
            .map(|(key, name, ..)| (*key, *name))
            .collect();
        let ed_keys: Vec<_> = entries
            .iter()
            .filter_map(|(key, _, _, ed)| ed.map(|ed| (*key, ed)))
            .collect();
        let binding = f.store.qr_account_binding().unwrap().unwrap();
        f.store
            .rdv_apply_authoritative_registry_snapshot_bound(
                &rows,
                10,
                &platforms,
                &names,
                Some(&binding),
                &ed_keys,
            )
            .unwrap();
    }

    async fn run_list(store: &Path, json: bool) -> (String, Vec<(String, Value)>) {
        let ops = Ops {
            calls: Mutex::new(vec![]),
        };
        let args = vec![
            OsString::from("list"),
            OsString::from("--store"),
            store.as_os_str().to_owned(),
        ];
        let mut output = Vec::new();
        execute(&ops, &args, json, &b""[..], &mut output)
            .await
            .unwrap();
        (
            String::from_utf8(output).unwrap(),
            ops.calls.into_inner().unwrap(),
        )
    }

    fn section_after_approvals(text: &str) -> &str {
        let marker = "\n\nDevices in your account\n";
        let start = text.find(marker).expect("account devices section") + marker.len();
        &text[start..]
    }

    #[tokio::test]
    async fn list_shows_this_computer_and_another_device_and_json_keeps_approvals() {
        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let own = f.local.public();
        let other = DeviceKeypair::generate().unwrap();
        apply_list(
            &f,
            &[
                (own, "Work computer", "linux", None),
                (other.public(), "Old laptop", "macos", None),
            ],
        );

        let (text, calls) = run_list(&f.path, false).await;
        assert_eq!(calls.len(), 1, "no extra daemon or cloud calls: {calls:?}");
        assert_eq!(calls[0].0, crate::device_approvals::READ);
        let section = section_after_approvals(&text);
        let lines: Vec<&str> = section.lines().collect();
        assert_eq!(lines.len(), 2, "one line per account device: {section}");
        let own_line = lines
            .iter()
            .find(|line| line.contains(&own.fingerprint()))
            .unwrap();
        let other_line = lines
            .iter()
            .find(|line| line.contains(&other.public().fingerprint()))
            .unwrap();
        assert!(
            own_line.contains("Work computer") && own_line.contains("linux"),
            "{own_line}"
        );
        assert!(own_line.contains("(this computer)"), "{own_line}");
        assert!(
            other_line.contains("Old laptop") && other_line.contains("macos"),
            "{other_line}"
        );
        assert!(!other_line.contains("this computer"), "{other_line}");
        // What it printed today (the approvals JSON) still comes first.
        let expected_json = serde_json::to_string_pretty(&json!(
            {"approvals":[{"id":ID,"kind":"removal","code":"123456789012","device_name":"Old computer","platform":"linux","revision":"7"}]}
        ))
        .unwrap();
        assert!(
            text.starts_with(&expected_json),
            "approvals output kept: {text}"
        );

        let (json_text, json_calls) = run_list(&f.path, true).await;
        assert_eq!(json_calls.len(), 1);
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["approvals"].as_array().unwrap().len(), 1);
        assert_eq!(value["approvals"][0]["id"], json!(ID));
        let devices = value["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2);
        for row in devices {
            assert_eq!(
                row.as_object().unwrap().len(),
                5,
                "exact JSON members: {row}"
            );
        }
        let own_row = devices
            .iter()
            .find(|row| row["this_computer"] == json!(true))
            .unwrap();
        assert_eq!(own_row["name"], json!("Work computer"));
        assert_eq!(own_row["platform"], json!("linux"));
        assert_eq!(own_row["fingerprint"], json!(own.fingerprint()));
        assert_eq!(own_row["public_key"], json!(own.to_hex()));
        let other_row = devices
            .iter()
            .find(|row| row["public_key"] == json!(other.public().to_hex()))
            .unwrap();
        assert_eq!(other_row["name"], json!("Old laptop"));
        assert_eq!(other_row["platform"], json!("macos"));
        assert_eq!(
            other_row["fingerprint"],
            json!(other.public().fingerprint())
        );
        assert_eq!(other_row["this_computer"], json!(false));
    }

    #[tokio::test]
    async fn list_with_only_this_computer_marks_only_it() {
        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let own = f.local.public();
        apply_list(&f, &[(own, "Solo computer", "linux", None)]);
        let (text, _) = run_list(&f.path, false).await;
        let section = section_after_approvals(&text);
        assert_eq!(section.lines().count(), 1, "{section}");
        assert!(
            section.contains("Solo computer") && section.contains("(this computer)"),
            "{section}"
        );
        let (json_text, _) = run_list(&f.path, true).await;
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["devices"].as_array().unwrap().len(), 1);
        assert_eq!(value["devices"][0]["this_computer"], json!(true));
    }

    #[tokio::test]
    async fn list_with_another_device_but_not_this_computer_marks_none_as_here() {
        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let other = DeviceKeypair::generate().unwrap().public();
        apply_list(&f, &[(other, "Other computer", "linux", None)]);
        let (text, _) = run_list(&f.path, false).await;
        let section = section_after_approvals(&text);
        assert_eq!(section.lines().count(), 1, "{section}");
        assert!(section.contains("Other computer"), "{section}");
        assert!(!section.contains("(this computer)"), "{section}");
        let (json_text, _) = run_list(&f.path, true).await;
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["devices"][0]["this_computer"], json!(false));
    }

    #[tokio::test]
    async fn list_with_empty_synced_list_prints_one_plain_line() {
        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let binding = f.store.qr_account_binding().unwrap().unwrap();
        f.store
            .rdv_apply_authoritative_registry_snapshot_bound(&[], 12, &[], &[], Some(&binding), &[])
            .unwrap();
        let (text, _) = run_list(&f.path, false).await;
        assert!(
            !text.contains("Devices in your account\n"),
            "no empty section: {text}"
        );
        let tail = text.trim_end().rsplit('\n').next().unwrap();
        assert_eq!(
            tail, "The synced account device list has no devices.",
            "{text}"
        );
        let (json_text, _) = run_list(&f.path, true).await;
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["devices"], json!([]));
        assert!(value.get("approvals").is_some());
    }

    #[tokio::test]
    async fn list_without_synced_list_prints_one_plain_line_and_hides_stale_rows() {
        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let other = DeviceKeypair::generate().unwrap().public();
        apply_list(&f, &[(other, "Stale computer", "linux", None)]);
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute("DELETE FROM qr_account_snapshot", [])
            .unwrap();
        let (text, _) = run_list(&f.path, false).await;
        assert!(!text.contains("Devices in your account\n"), "{text}");
        assert!(
            !text.contains("Stale computer"),
            "unbound rows never listed: {text}"
        );
        let tail = text.trim_end().rsplit('\n').next().unwrap();
        assert!(tail.contains("sync") && tail.contains("yet"), "{tail}");
        let (json_text, _) = run_list(&f.path, true).await;
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["devices"], json!([]));
    }

    #[tokio::test]
    async fn list_when_not_signed_in_prints_one_plain_line_and_hides_stale_rows() {
        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let other = DeviceKeypair::generate().unwrap().public();
        apply_list(&f, &[(other, "Previous account computer", "linux", None)]);
        f.clear_account_binding();
        let (text, _) = run_list(&f.path, false).await;
        assert!(!text.contains("Devices in your account\n"), "{text}");
        assert!(
            !text.contains("Previous account computer"),
            "signed-out rows never listed: {text}"
        );
        let tail = text.trim_end().rsplit('\n').next().unwrap();
        assert_eq!(
            tail, "Not signed in to an account on this computer.",
            "{text}"
        );
        let (json_text, _) = run_list(&f.path, true).await;
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["devices"], json!([]));
    }

    #[tokio::test]
    async fn list_strips_control_characters_from_foreign_names() {
        let f = crate::runtime::qr_pairing_tests::Fixture::new();
        let other = DeviceKeypair::generate().unwrap().public();
        let hostile = "Lost\n\u{1b}[2J\u{200b}laptop\t\u{7f}";
        apply_list(&f, &[(other, hostile, "linux", None)]);

        let (text, _) = run_list(&f.path, false).await;
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{200b}') && !text.contains('\u{7f}'),
            "{text:?}"
        );
        assert!(!text.contains("Lost\n"), "no injected line break: {text:?}");
        let section = section_after_approvals(&text);
        assert_eq!(
            section.lines().count(),
            1,
            "one line for one device: {section:?}"
        );
        assert!(section.contains("Lost[2Jlaptop"), "{section}");

        let (json_text, _) = run_list(&f.path, true).await;
        assert!(
            !json_text.contains('\u{1b}') && !json_text.contains('\u{200b}'),
            "{json_text:?}"
        );
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["devices"][0]["name"], json!("Lost[2Jlaptop"));
    }
}
