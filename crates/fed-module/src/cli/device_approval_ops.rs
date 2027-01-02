//! Device-approval CLI: the daemon owns credentials, signatures and operator consent.
use super::computer_pair::PairOps;
use super::secret_ops::LazyDaemonOps;
use super::*;
use serde_json::json;
use std::io::{BufRead, Write};

#[path = "device_link_notes.rs"]
mod device_link_notes;
#[cfg(test)]
#[path = "device_link_notes_tests.rs"]
mod device_link_notes_tests;

fn ops_error((code, message): (String, String)) -> CliError {
    if crate::trust_confirmation::speaks_to_person(&code)
        || code == "fed_device_approval_refused"
        || message == crate::device_approvals::UNCONFIRMED
    {
        return CliError::new(EXIT_FAILURE, message);
    }
    CliError::new(EXIT_FAILURE, format!("{code}: {message}"))
}

fn read_account_devices(
    path: Option<&Path>,
) -> Result<crate::store::RegistryAccountDeviceList, CliError> {
    // No store file yet means the daemon never wrote one here, so there is no
    // synced account list to show; the plain-line fallback covers that state.
    let Some(path) = path.filter(|path| path.exists()) else {
        return Ok(crate::store::RegistryAccountDeviceList {
            signed_in: false,
            synced: false,
            binding: None,
            account_id: None,
            devices: Vec::new(),
        });
    };
    crate::store::rdv_cli_registry_account_devices(path).map_err(|error| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not read the account device list: {error}"),
        )
    })
}

fn account_device_name(name: Option<&str>) -> String {
    name.map(fed_core::pairing::display_safe)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "(unnamed)".to_owned())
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

fn code_in_groups(code: &str) -> Option<String> {
    let digits = code.replace('-', "");
    if digits.len() != 12 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(format!(
        "{}-{}-{}",
        &digits[..4],
        &digits[4..8],
        &digits[8..]
    ))
}

/// How many requests wait that the running Connected Devices can't read.
fn unreadable_count(reply: &Value) -> u64 {
    reply["unreadable"].as_u64().unwrap_or(0)
}

fn unreadable_text(count: u64, listed: usize) -> String {
    let more = if listed > 0 { " more" } else { "" };
    let (requests, answer) = if count == 1 {
        ("request is", "it")
    } else {
        ("requests are", "them")
    };
    format!("{count}{more} {requests} waiting that this computer can't read. Update CortexKit here, or answer {answer} on your phone.")
}

fn write_approvals_text(
    mut output: impl Write,
    approvals: &[Value],
    unreadable: u64,
) -> Result<(), CliError> {
    if approvals.is_empty() && unreadable == 0 {
        return writeln!(output, "Nothing is waiting for approval.")
            .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()));
    }
    for card in approvals {
        let kind = card["kind"].as_str().unwrap_or("");
        let label = match kind {
            "join" => "Join request",
            "removal" => "Removal request",
            _ => "Request",
        };
        let safe_name = fed_core::pairing::display_safe(card["device_name"].as_str().unwrap_or(""));
        let name = if safe_name.is_empty() {
            "(unnamed)"
        } else {
            safe_name.as_str()
        };
        let safe_platform =
            fed_core::pairing::display_safe(card["platform"].as_str().unwrap_or(""));
        let platform = if safe_platform.is_empty() {
            "unknown"
        } else {
            safe_platform.as_str()
        };
        let id = card["id"].as_str().unwrap_or("");
        let code_text = if kind == "removal" {
            card["code"].as_str().and_then(code_in_groups).map_or_else(
                || "code unavailable".to_owned(),
                |code| format!("code {code}"),
            )
        } else {
            // Join cards carry no code on purpose: the person must compare against
            // the joining device's own screen, and showing it here would defeat that.
            "code shown on the joining device".to_owned()
        };
        let kind_arg = match kind {
            "join" | "removal" => format!(" {kind}"),
            _ => String::new(),
        };
        writeln!(output, "{label} {id}: \"{name}\" ({platform}), {code_text}")
            .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
        writeln!(
            output,
            "  Approve: ck callosum devices approve{kind_arg} {id}"
        )
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
        writeln!(
            output,
            "  Refuse: ck callosum devices cancel{kind_arg} {id}"
        )
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    }
    if unreadable > 0 {
        writeln!(output, "{}", unreadable_text(unreadable, approvals.len()))
            .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    }
    Ok(())
}

/// `ck account login` alone signs in the person, not this computer's device connections, so the
/// line names the command that does both.
pub(super) const NOT_SIGNED_IN: &str =
    "This computer isn't signed in to an account for its device connections. Run ck account login --pair.";

fn write_account_devices_text(
    mut output: impl Write,
    list: &crate::store::RegistryAccountDeviceList,
) -> Result<(), CliError> {
    let note = if !list.signed_in {
        Some(NOT_SIGNED_IN)
    } else if !list.synced {
        Some("This computer hasn't received the account's device list yet. Try again in a minute.")
    } else if list.devices.is_empty() {
        Some("The account's device list has no devices.")
    } else {
        None
    };
    if let Some(note) = note {
        return writeln!(output, "{note}").map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()));
    }
    writeln!(output, "Devices in your account")
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    for device in &list.devices {
        let name = account_device_name(device.name.as_deref());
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

pub(super) async fn execute(
    ops: &impl PairOps,
    args: &[OsString],
    json: bool,
    input: impl BufRead,
    output: impl Write,
) -> Result<(), CliError> {
    execute_in(ops, args, json, None, input, output).await
}

/// `store` is the store to read the account's device list from instead of the default.
pub(super) async fn execute_in(
    ops: &impl PairOps,
    args: &[OsString],
    json: bool,
    mut store: Option<PathBuf>,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<(), CliError> {
    let words = args
        .iter()
        .map(|v| string_arg(v, "device approval argument"))
        .collect::<Result<Vec<_>, _>>()?;
    let action = required_argument(words.first(), "action")?;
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
        let path = daemon_store_path(store);
        let account = read_account_devices(path.as_deref())?;
        let inventory = device_link_notes::live_inventory(ops, path.as_deref()).await;
        if json {
            let mut reply = reply.clone();
            reply["devices"] = account_devices_json(&account);
            if let Some(links) = inventory
                .get("missing_links")
                .filter(|links| links.as_array().is_some_and(|links| !links.is_empty()))
            {
                reply["missing_links"] = links.clone();
            }
            writeln!(
                output,
                "{}",
                serde_json::to_string_pretty(&reply).expect("approval JSON")
            )
            .and_then(|_| output.flush())
            .map_err(output_error)?;
        } else {
            let mut output = Report::new(output);
            write_approvals_text(&mut output, approvals, unreadable_count(&reply))?;
            writeln!(output).map_err(output_error)?;
            write_account_devices_text(&mut output, &account)?;
            device_link_notes::write(&mut output, path.as_deref(), &account, &inventory)
                .map_err(output_error)?;
            output.flush().map_err(output_error)?;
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
        let mut message =
            "pending approval not found or ambiguous; refresh devices list and specify its kind"
                .to_owned();
        if unreadable_count(&reply) > 0 {
            message.push_str(". ");
            message.push_str(&unreadable_text(unreadable_count(&reply), approvals.len()));
        }
        return Err(CliError::new(EXIT_FAILURE, message));
    };
    let revision = card["revision"].as_str().ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            "approval card has no revision; refresh device approvals",
        )
    })?;
    let kind = card["kind"].as_str().unwrap_or("");
    let is_join_cancel = kind == "join" && decision.as_str() == "cancel";
    if json || !is_join_cancel {
        writeln!(
            output,
            "{}",
            serde_json::to_string_pretty(card).expect("approval card")
        )
        .and_then(|_| output.flush())
        .map_err(output_error)?;
    }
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
        if json {
            writeln!(
                output,
                "{}",
                serde_json::to_string_pretty(&reply).expect("approval result")
            )
        } else {
            writeln!(output, "Declined. This device can ask again in 24 hours.")
        }
        .and_then(|_| output.flush())
        .map_err(output_error)?;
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
        let verb = if decision == "cancel" {
            "keep"
        } else {
            "remove"
        };
        write!(output, "Retype the 12-digit code to {verb} \"{name}\": ")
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
    // The device leaves the list with its removal, so look before that.
    let removes_a_computer = kind == "removal"
        && decision.as_str() == "approve"
        && card["fingerprint"]
            .as_str()
            .is_some_and(|fingerprint| super::secret_ops::removes_a_computer(store, fingerprint));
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
    .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    if removes_a_computer {
        super::secret_ops::say_account_key_stays(&mut output)?;
    }
    output.flush().map_err(output_error)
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
        let f = fed_runtime::fixture::Fixture::new();
        for action in ["list", "approve", "cancel"] {
            let ops = Ops {
                calls: Mutex::new(vec![]),
            };
            let mut args = vec![OsString::from(action)];
            if action != "list" {
                args.push(ID.into());
            }
            execute_in(
                &ops,
                &args,
                false,
                Some(f.path.clone()),
                &b"123456789012\n"[..],
                Vec::new(),
            )
            .await
            .unwrap();
            let calls = ops.calls.lock().unwrap();
            assert_eq!(calls[0], (crate::device_approvals::READ.into(), json!({})));
            if action == "list" {
                assert_eq!(calls[1], (crate::DEVICES_READ_OPERATION.into(), json!({})));
            } else {
                assert_eq!(
                    calls[1],
                    (
                        crate::device_approvals::ANSWER.into(),
                        json!({"kind":"removal","id":ID,"decision":action,"code":"123456789012","revision":"7"})
                    )
                );
            }
            assert_eq!(calls.len(), 2);
        }
    }
    /// The person reads the sentence alone. Every other failure of the daemon keeps its code.
    #[test]
    fn an_unconfirmed_decision_is_shown_without_a_code() {
        let shown =
            |message: &str| ops_error(("fed_target_unavailable".into(), message.into())).message;
        let unconfirmed = crate::device_approvals::UNCONFIRMED;
        assert_eq!(shown(unconfirmed), unconfirmed);
        assert_eq!(shown("failed"), "fed_target_unavailable: failed");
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
        assert!(shown.ends_with("Declined. This device can ask again in 24 hours.\n"));
        assert!(!shown.contains('{'));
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
        let mut machine = Vec::new();
        execute(
            &ops,
            &["cancel".into(), "join".into(), JOIN_ID.into()],
            true,
            &b"y\n"[..],
            &mut machine,
        )
        .await
        .unwrap();
        let machine = String::from_utf8(machine).unwrap();
        assert!(machine.contains("\"revision\": \"3\""));
        assert!(!machine.contains("Declined."));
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
        for (action, verb) in [("approve", "remove"), ("cancel", "keep")] {
            let ops = Ops {
                calls: Mutex::new(vec![]),
            };
            let mut output = Vec::new();
            execute(
                &ops,
                &[action.into(), "removal".into(), ID.into()],
                false,
                &b"123456789012\n"[..],
                &mut output,
            )
            .await
            .unwrap();
            let shown = String::from_utf8(output).unwrap();
            assert!(
                shown.contains(&format!(
                    "Retype the 12-digit code to {verb} \"Old computer\": "
                )),
                "removal prompt names the device: {shown}"
            );
            assert!(
                shown.contains("123456789012"),
                "removal card keeps its code: {shown}"
            );
        }
    }

    pub(super) fn apply_list(
        f: &fed_runtime::fixture::Fixture,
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

    /// The output of a command whose reader has gone.
    struct ClosedOutput;

    impl std::io::Write for ClosedOutput {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn list_shows_this_computer_and_another_device_and_json_keeps_approvals() {
        let f = fed_runtime::fixture::Fixture::new();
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
        assert_eq!(
            calls,
            [
                (crate::device_approvals::READ.into(), json!({})),
                (crate::DEVICES_READ_OPERATION.into(), json!({})),
            ]
        );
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
        // Default output is words only: waiting requests first with their code
        // and exact commands, then the account devices section.
        assert!(
            !text.trim_start().starts_with('{'),
            "words only, no leading JSON: {text}"
        );
        let approvals_part = text.split("\n\nDevices in your account\n").next().unwrap();
        assert!(
            approvals_part.starts_with("Removal request "),
            "{approvals_part}"
        );
        assert!(
            approvals_part.contains("Old computer") && approvals_part.contains("linux"),
            "{approvals_part}"
        );
        assert!(
            approvals_part.contains("code 1234-5678-9012"),
            "{approvals_part}"
        );
        assert!(
            !approvals_part.contains("123456789012"),
            "code shown in groups of four, not 12 bare digits: {approvals_part}"
        );
        assert!(
            approvals_part.contains(&format!("ck callosum devices approve removal {ID}")),
            "{approvals_part}"
        );
        assert!(
            approvals_part.contains(&format!("ck callosum devices cancel removal {ID}")),
            "{approvals_part}"
        );
        assert!(
            text.starts_with(&format!("{approvals_part}\n\nDevices in your account\n")),
            "account devices come after waiting entries: {text}"
        );

        let (json_text, json_calls) = run_list(&f.path, true).await;
        assert_eq!(json_calls, calls);
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert!(value.get("missing_links").is_none());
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

        for json in [false, true] {
            let ops = Ops {
                calls: Mutex::new(vec![]),
            };
            let args = ["list".into(), "--store".into(), f.path.as_os_str().into()];
            let result = execute(&ops, &args, json, &b""[..], ClosedOutput).await;
            assert_eq!(
                ops.calls.into_inner().unwrap()[0].0,
                crate::device_approvals::READ
            );
            if json {
                let error = result.unwrap_err();
                assert_eq!(error.exit_code, EXIT_FAILURE);
                assert!(error.message.contains("output failed"), "{error:?}");
            } else {
                result.expect("the human list succeeds even if the reader closed before output");
            }
        }
    }

    #[tokio::test]
    async fn list_with_only_this_computer_marks_only_it() {
        let f = fed_runtime::fixture::Fixture::new();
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
        let f = fed_runtime::fixture::Fixture::new();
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
        let f = fed_runtime::fixture::Fixture::new();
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
        assert_eq!(tail, "The account's device list has no devices.", "{text}");
        let (json_text, _) = run_list(&f.path, true).await;
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["devices"], json!([]));
        assert!(value.get("approvals").is_some());
    }

    #[tokio::test]
    async fn list_without_synced_list_prints_one_plain_line_and_hides_stale_rows() {
        let f = fed_runtime::fixture::Fixture::new();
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
        assert_eq!(
            tail,
            "This computer hasn't received the account's device list yet. Try again in a minute.",
            "{text}"
        );
        let (json_text, _) = run_list(&f.path, true).await;
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["devices"], json!([]));
    }

    #[tokio::test]
    async fn list_when_not_signed_in_prints_one_plain_line_and_hides_stale_rows() {
        let f = fed_runtime::fixture::Fixture::new();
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
        assert_eq!(tail, NOT_SIGNED_IN, "{text}");
        let (json_text, _) = run_list(&f.path, true).await;
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["devices"], json!([]));
    }

    #[tokio::test]
    async fn list_strips_control_characters_from_foreign_names() {
        let f = fed_runtime::fixture::Fixture::new();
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

    struct ScriptedApprovalsOps {
        reply: Value,
        inventory: Option<Value>,
        calls: Mutex<Vec<(String, Value)>>,
    }
    impl PairOps for ScriptedApprovalsOps {
        async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
            self.calls.lock().unwrap().push((method.into(), params));
            match method {
                crate::device_approvals::READ => Ok(self.reply.clone()),
                crate::DEVICES_READ_OPERATION => self.inventory.clone().ok_or_else(|| {
                    (
                        "fed_not_ready".to_owned(),
                        "the inventory is not ready".to_owned(),
                    )
                }),
                other => panic!("unexpected call {other}"),
            }
        }
        async fn watch(
            &self,
            _: i64,
        ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
            panic!("no watch")
        }
    }

    async fn run_list_with_approvals(store: &Path, approvals: Value, json: bool) -> String {
        run_list_with_inventory(store, approvals, None, json).await
    }

    pub(super) async fn run_list_with_inventory(
        store: &Path,
        approvals: Value,
        inventory: Option<Value>,
        json: bool,
    ) -> String {
        let ops = ScriptedApprovalsOps {
            reply: json!({"approvals": approvals}),
            inventory,
            calls: Mutex::new(Vec::new()),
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
        assert_eq!(
            *ops.calls.lock().unwrap(),
            [
                (crate::device_approvals::READ.into(), json!({})),
                (crate::DEVICES_READ_OPERATION.into(), json!({})),
            ]
        );
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn list_text_counts_requests_that_can_not_be_read() {
        let text = |approvals: &[Value], unreadable| {
            let mut output = Vec::new();
            write_approvals_text(&mut output, approvals, unreadable).unwrap();
            String::from_utf8(output).unwrap()
        };
        assert_eq!(text(&[], 0), "Nothing is waiting for approval.\n");
        assert_eq!(
            text(&[], 1),
            "1 request is waiting that this computer can't read. Update CortexKit here, or answer it on your phone.\n"
        );
        let card = json!({"id": ID, "kind": "join", "device_name": "Laptop", "platform": "linux"});
        assert!(text(&[card], 2).ends_with(
            "\n2 more requests are waiting that this computer can't read. Update CortexKit here, or answer them on your phone.\n"
        ));
    }

    #[tokio::test]
    async fn list_text_says_nothing_waiting_then_account_devices() {
        let f = fed_runtime::fixture::Fixture::new();
        let own = f.local.public();
        apply_list(&f, &[(own, "Only computer", "linux", None)]);

        let text = run_list_with_approvals(&f.path, json!([]), false).await;
        assert!(
            text.starts_with("Nothing is waiting for approval.\n\nDevices in your account\n"),
            "{text}"
        );
        assert!(!text.contains("ck callosum devices approve"), "{text}");
        assert!(!text.contains("ck callosum devices cancel"), "{text}");

        let json_text = run_list_with_approvals(&f.path, json!([]), true).await;
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["approvals"], json!([]));
        assert_eq!(value["devices"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn list_text_shows_waiting_entries_safely_with_commands_and_codes() {
        let f = fed_runtime::fixture::Fixture::new();
        let other = DeviceKeypair::generate().unwrap().public();
        apply_list(&f, &[(other, "Account computer", "linux", None)]);
        let removal_card = json!({
            "id": ID, "kind": "removal", "device_name": "Lost computer",
            "platform": "linux", "code": "123456789012", "revision": "7"
        });
        // A real join card has no `code` member: the joining device shows it.
        let join_card = json!({
            "id": JOIN_ID, "kind": "join",
            "device_name": "New\n\u{1b}[2J\u{200b}computer", "platform": "macos", "revision": "5"
        });
        let cards = json!([removal_card.clone(), join_card.clone()]);

        let text = run_list_with_approvals(&f.path, cards.clone(), false).await;
        assert!(!text.trim_start().starts_with('{'), "words only: {text}");
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{200b}'),
            "{text:?}"
        );
        assert!(
            !text.contains("New\n"),
            "no line break injected by name: {text:?}"
        );

        let removal_start = text.find("Removal request ").expect("removal entry");
        let join_start = text.find("Join request ").expect("join entry");
        let account_start = text.find("\n\nDevices in your account\n").unwrap();
        assert!(removal_start < join_start && join_start < account_start);
        let removal_block = &text[removal_start..join_start];
        assert!(
            removal_block.contains("\"Lost computer\" (linux)"),
            "{removal_block}"
        );
        assert!(
            removal_block.contains("code 1234-5678-9012"),
            "{removal_block}"
        );
        assert!(
            removal_block.contains(&format!("ck callosum devices approve removal {ID}"))
                && removal_block.contains(&format!("ck callosum devices cancel removal {ID}")),
            "{removal_block}"
        );

        let join_block = &text[join_start..account_start];
        assert!(
            join_block.contains("New[2Jcomputer") && join_block.contains("(macos)"),
            "{join_block}"
        );
        assert!(
            join_block.contains("code shown on the joining device"),
            "{join_block}"
        );
        assert!(
            join_block.contains(&format!("ck callosum devices approve join {JOIN_ID}"))
                && join_block.contains(&format!("ck callosum devices cancel join {JOIN_ID}")),
            "{join_block}"
        );
        assert!(
            !join_block.contains("1234-5678-9012")
                && !join_block.split_whitespace().any(|word| {
                    word.len() >= 12 && word.chars().all(|c| c.is_ascii_digit() || c == '-')
                }),
            "join entry never shows a 12-digit code: {join_block}"
        );

        let json_text = run_list_with_approvals(&f.path, cards.clone(), true).await;
        let value: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(
            value["approvals"], cards,
            "JSON keeps the full daemon reply"
        );
        assert_eq!(value["devices"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn removal_without_account_file_or_synced_full_keys_refuses_before_network() {
        let f = fed_runtime::fixture::Fixture::new();
        let target = DeviceKeypair::generate().unwrap();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let args: Vec<OsString> = vec![
            "remove".into(),
            target.public().to_hex().into(),
            "--store".into(),
            f.path.clone().into_os_string(),
        ];
        let error = cmd_device_action(&args, false).unwrap_err();
        assert!(error
            .to_string()
            .contains("ck account human-token --output sign-in.txt"));
        let error = match device_approval::confirm_registry_target(
            &f.path,
            &f.credential,
            &f.phone.to_hex(),
            std::io::Cursor::new("000000000000"),
        ) {
            Err(e) => e,
            Ok(_) => panic!("legacy keyless mirror cannot supply a card"),
        };
        assert!(error
            .to_string()
            .contains("let Connected Devices read the list first"));
        assert_eq!(
            server.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
