//! Device-approval CLI: the daemon owns credentials, signatures and operator consent.
use super::computer_pair::PairOps;
use super::secret_ops::LazyDaemonOps;
use super::*;
use serde_json::json;
use std::io::{BufRead, Write};

fn ops_error((code, message): (String, String)) -> CliError {
    CliError::new(EXIT_FAILURE, format!("{code}: {message}"))
}

async fn execute(
    ops: &impl PairOps,
    args: &[OsString],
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
            no_extra_arguments(words.get(1))?;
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
        writeln!(
            output,
            "{}",
            serde_json::to_string_pretty(&reply).expect("approval JSON")
        )
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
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

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
    runtime.block_on(execute(
        &LazyDaemonOps::default(),
        args,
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
            execute(&ops, &args, &b"123456789012\n"[..], Vec::new())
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
}
