use super::*;
use std::cell::Cell;

struct Fake {
    request: Option<serde_json::Value>,
    calls: Cell<usize>,
    probes: Cell<usize>,
}

impl StartOps for Fake {
    async fn request(&self) -> Result<serde_json::Value, CliError> {
        self.calls.set(self.calls.get() + 1);
        self.request
            .clone()
            .ok_or_else(|| CliError::new(EXIT_FAILURE, "You didn't approve starting over."))
    }

    async fn healthy(&self) -> bool {
        self.probes.set(self.probes.get() + 1);
        self.probes.get() == 3
    }
}

#[tokio::test(start_paused = true)]
async fn start_anew_prints_before_call_and_waits_only_for_an_automatic_restart() {
    for manual in [None, Some(true), Some(false)] {
        let ops = Fake {
            request: manual.map(|manual| serde_json::json!({"state":"starting_anew", "kept_in":"before-2026-12-30", "restart_needed":manual})),
            calls: Cell::new(0), probes: Cell::new(0),
        };
        let mut output = Vec::new();
        let result = run_command(&ops, |line| {
            if output.is_empty() {
                assert_eq!(ops.calls.get(), 0);
                assert_eq!(line, WARNING);
            }
            output.push(line.to_owned());
            Ok(())
        })
        .await;
        assert_eq!(ops.calls.get(), 1);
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
                    "Remove it with ck callosum devices remove",
                    "only once, leave that entry there",
                    "ck auth module-secret put-back",
                ] {
                    assert!(output.contains(command), "omitted {command}");
                }
                assert_eq!(ops.probes.get(), 3);
            }
        }
    }
}
