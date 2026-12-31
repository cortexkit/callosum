use super::*;
use std::cell::Cell;

struct Fake {
    request: Option<serde_json::Value>,
    calls: Cell<usize>,
    probes: Cell<usize>,
    running_on_probe: usize,
    answer_on_probe: Option<usize>,
    approver_reply: Result<StartAnewResult, &'static str>,
    approver_called_at: Cell<Option<Instant>>,
}

impl StartOps for Fake {
    async fn request(&self) -> Result<serde_json::Value, ErrorBody> {
        self.calls.set(self.calls.get() + 1);
        self.request
            .clone()
            .ok_or_else(|| ErrorBody::new("approval_declined", "You didn't approve starting over."))
    }

    async fn restart_status(&self) -> RestartStatus {
        let probes = self.probes.get() + 1;
        self.probes.set(probes);
        if probes < self.running_on_probe {
            RestartStatus::Starting
        } else {
            RestartStatus::Running {
                take_over_answered: self.answer_on_probe.map(|answer| probes >= answer),
            }
        }
    }

    async fn start_approver_list_anew(&self) -> Result<StartAnewResult, CallError> {
        assert!(self
            .approver_called_at
            .replace(Some(Instant::now()))
            .is_none());
        self.approver_reply
            .map_err(|code| CallError::Module(ErrorBody::new(code, "fixture refusal")))
    }

    fn terminal_ck(&self) -> Option<PathBuf> {
        None
    }
}

#[tokio::test(start_paused = true)]
async fn start_anew_prints_nothing_during_the_question_and_waits_only_for_an_automatic_restart() {
    for manual in [None, Some(true), Some(false)] {
        let ops = Fake {
            request: manual.map(|manual| serde_json::json!({"state":"starting_anew", "kept_in":"before-2026-12-30", "restart_needed":manual})),
            calls: Cell::new(0), probes: Cell::new(0),
            running_on_probe: 3,
            answer_on_probe: Some(3),
            approver_reply: Ok(StartAnewResult::NothingToDo),
            approver_called_at: Cell::new(None),
        };
        let mut output = Vec::new();
        let result = run_command(&ops, |line| {
            assert_eq!(ops.calls.get(), usize::from(line != WARNING));
            output.push(line.to_owned());
            Ok(())
        })
        .await;
        assert_eq!(ops.calls.get(), 1);
        assert_eq!(
            ops.approver_called_at.get().is_some(),
            manual == Some(false)
        );
        let output = output.join("\n");
        match manual {
            None => {
                assert_eq!(
                    result.unwrap_err().message,
                    "You didn't approve starting over."
                );
                assert_eq!(output, WARNING);
                assert_eq!(ops.probes.get(), 0);
            }
            Some(true) => {
                result.unwrap();
                assert!(output.contains("ck module restart callosum"));
                assert!(output.contains("before-2026-12-30"));
                assert!(!output.contains("ck account login --pair"));
                assert_eq!(ops.probes.get(), 0);
            }
            Some(false) => {
                result.unwrap();
                for command in [
                    "ck account login --pair",
                    "ck callosum pair --computer",
                    "ck callosum pair --qr",
                    "Leave it there: removing it",
                    "ck auth module-secret put-back",
                ] {
                    assert!(output.contains(command), "omitted {command}");
                }
                assert_eq!(ops.probes.get(), 3);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn start_anew_waits_for_the_take_over_and_keeps_the_identity_on_approver_errors() {
    use StartAnewResult::{NothingToDo, StartedAnew};
    // The restart's health probe says running after two seconds; the take-over
    // normally answers one second after that.
    for (running, answered, reply, call_at, warn) in [
        (3, Some(4), Ok(StartedAnew), Some(3), false),
        (3, Some(4), Ok(NothingToDo), Some(3), false),
        (3, Some(4), Err("operator_declined"), Some(3), true),
        (
            3,
            Some(4),
            Err("operator_presence_unavailable"),
            Some(3),
            true,
        ),
        (3, Some(4), Err("approver_store_unavailable"), Some(3), true),
        (3, Some(4), Err("unknown_control_op"), Some(3), false),
        (3, None, Err("unknown_control_op"), Some(2), false),
        (3, None, Ok(NothingToDo), Some(2), true),
        (3, Some(usize::MAX), Ok(NothingToDo), Some(17), true),
        (658, Some(usize::MAX), Ok(NothingToDo), Some(660), true),
        (usize::MAX, Some(usize::MAX), Ok(NothingToDo), None, false),
    ] {
        let ops = Fake {
            request: Some(
                serde_json::json!({"state":"starting_anew", "kept_in":"before-2026-12-30"}),
            ),
            calls: Cell::new(0),
            probes: Cell::new(0),
            running_on_probe: running,
            answer_on_probe: answered,
            approver_reply: reply,
            approver_called_at: Cell::new(None),
        };
        let start = Instant::now();
        let mut lines = Vec::new();
        let result = run_command(&ops, |line| {
            if line.contains("ck account login --pair") {
                assert!(ops.approver_called_at.get().is_some());
            }
            lines.push(line.to_owned());
            Ok(())
        })
        .await;
        assert_eq!(
            ops.approver_called_at
                .get()
                .map(|time| (time - start).as_secs()),
            call_at,
            "{reply:?}, first answer on probe {answered:?}"
        );
        let notice =
            "No device can approve on this computer yet; run ck config approvers start-anew.";
        if call_at.is_some() {
            result.unwrap();
            let sign_in = lines
                .iter()
                .position(|line| line.contains("ck account login --pair"))
                .unwrap();
            assert_eq!(
                lines.iter().position(|line| line == notice),
                warn.then_some(sign_in - 1),
                "{reply:?}"
            );
        } else {
            assert!(result
                .unwrap_err()
                .message
                .contains("hasn't finished starting"));
            assert!(!lines.iter().any(|line| line == notice));
        }
        assert_eq!(ops.calls.get(), 1);
        // Said once, and only if the restart itself takes long.
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.contains("is still restarting"))
                .count(),
            usize::from(running > 15),
            "running on probe {running}"
        );
    }
}

// The fake executable uses a Unix shell script, like the installed-program fixtures.
#[cfg(unix)]
#[tokio::test]
async fn start_anew_uses_the_terminal_vault_once_only_for_a_versioned_refusal() {
    use std::{fs, os::unix::fs::PermissionsExt};

    const UNAVAILABLE: &str = "Couldn't verify it's you. Try again.";
    struct FakeTerminal {
        calls: Cell<usize>,
        approver_calls: Cell<usize>,
        ck: Option<PathBuf>,
        version: Option<u64>,
        retry_refused: bool,
    }
    impl StartOps for FakeTerminal {
        async fn request(&self) -> Result<Value, ErrorBody> {
            let calls = self.calls.get() + 1;
            self.calls.set(calls);
            if calls == 2 && !self.retry_refused {
                return Ok(
                    serde_json::json!({"state":"starting_anew", "kept_in":"before-2026-12-30"}),
                );
            }
            let error = ErrorBody::new("approval_unavailable", UNAVAILABLE);
            Err(match self.version {
                Some(version) => {
                    error.with_detail(serde_json::json!({"expected_version": version}))
                }
                None => error,
            })
        }

        async fn restart_status(&self) -> RestartStatus {
            RestartStatus::Running {
                take_over_answered: Some(true),
            }
        }

        async fn start_approver_list_anew(&self) -> Result<StartAnewResult, CallError> {
            self.approver_calls.set(self.approver_calls.get() + 1);
            Ok(StartAnewResult::NothingToDo)
        }

        fn terminal_ck(&self) -> Option<PathBuf> {
            self.ck.clone()
        }
    }

    let dir = crate::store::TestDir::new("start-anew-ck");
    let ck = dir.join("ck");
    let invoked = dir.join("invoked");
    let yes = r#"{"set_aside":"identity.before-1"}"#;
    for (terminal, version, status, stdout, retry_refused, expected_error) in [
        (true, Some(21), 0, yes, false, None),
        (true, Some(21), 0, yes, true, Some(UNAVAILABLE)),
        (false, Some(21), 0, yes, false, Some(UNAVAILABLE)),
        (true, None, 0, yes, false, Some(UNAVAILABLE)),
        (
            true,
            Some(21),
            7,
            r#"{"error":{"code":"approval_declined","class":"permanent"}}"#,
            false,
            Some("You didn't approve starting over."),
        ),
        (
            true,
            Some(21),
            8,
            r#"{"error":{"code":"approval_unavailable","class":"transient"}}"#,
            false,
            Some(UNAVAILABLE),
        ),
        (
            true,
            Some(21),
            1,
            r#"{"error":{"code":"module_secret_version_conflict","class":"permanent"}}"#,
            false,
            Some("This computer's identity changed. Try again."),
        ),
        (
            true,
            Some(21),
            1,
            r#"{"error":{"code":"module_secret_protected","class":"permanent"}}"#,
            false,
            Some("The Credential Vault couldn't set this computer's identity aside."),
        ),
        (
            true,
            Some(21),
            2,
            "",
            false,
            Some(
                "Couldn't verify it's you. Try again. Update the Credential Vault, then try again.",
            ),
        ),
        (
            true,
            Some(21),
            0,
            r#"{"set_aside":"identity"}"#,
            false,
            Some(UNAVAILABLE),
        ),
    ] {
        let _ = fs::remove_file(&invoked);
        fs::write(&ck, format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$(dirname \"$0\")/invoked\"\nprintf '%s\\n' '{stdout}'\nexit {status}\n"
        )).unwrap();
        fs::set_permissions(&ck, fs::Permissions::from_mode(0o700)).unwrap();
        let ops = FakeTerminal {
            calls: Cell::new(0),
            approver_calls: Cell::new(0),
            ck: terminal.then(|| ck.clone()),
            version,
            retry_refused,
        };
        let mut lines = Vec::new();
        let result = run_command(&ops, |line| {
            if lines.len() < 2 {
                assert_eq!(ops.calls.get(), lines.len(), "announce before asking");
            }
            lines.push(line.to_owned());
            Ok(())
        })
        .await;
        assert_eq!(
            result.err().as_ref().map(|error| error.message.as_str()),
            expected_error,
            "{status}: {stdout}"
        );
        let used_child = terminal && version.is_some();
        if used_child {
            assert_eq!(fs::read_to_string(&invoked).unwrap(), "auth\nmodule-secret\nset-aside\n--module\ncallosum\n--name\nidentity\n--expected-version\n21\n--json\n");
        } else {
            assert!(!invoked.exists());
        }
        let retried = used_child && status == 0 && stdout == yes;
        assert_eq!(ops.calls.get(), if retried { 2 } else { 1 });
        assert_eq!(
            ops.approver_calls.get(),
            usize::from(retried && !retry_refused)
        );
        assert_eq!(lines[0], WARNING);
        if retried {
            assert_eq!(
                lines[1],
                "The identity was put aside. One more confirmation follows."
            );
        } else {
            assert_eq!(lines.len(), 1);
        }
    }
}
