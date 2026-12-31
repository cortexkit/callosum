use std::io::Read;

use crate::runtime::computer_add as operation;
use fed_runtime::cli::EXIT_REFUSED;
use subc_protocol::ErrorBody;

use super::*;

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    run_with(
        args,
        std::io::stdin().lock(),
        &mut std::io::stdout().lock(),
        join::request_management,
    )
}

fn run_with(
    args: &[OsString],
    stdin: impl Read,
    output: &mut impl Write,
    request: impl FnOnce(&str, Value) -> Result<Value, ErrorBody>,
) -> Result<(), CliError> {
    let (verb, rest) = args
        .split_first()
        .ok_or_else(|| missing_argument("computer-add step"))?;
    // Neither an unexpected step nor an extra argument may echo a pasted code.
    let method = match verb.to_str() {
        Some("open") => operation::OPEN,
        Some("confirm") => operation::CONFIRM,
        Some("decline") => operation::DECLINE,
        Some("read") => operation::READ,
        Some("take-back") => operation::TAKE_BACK,
        _ => return Err(CliError::usage("unknown computer-add step")),
    };
    if !rest.is_empty() {
        return Err(CliError::usage(
            "computer-add takes JSON on standard input, not arguments",
        ));
    }
    let reply = join::read_input(stdin)
        .map_err(|_| {
            ErrorBody::new(
                "fed_bad_request",
                "computer-add needs one JSON object on standard input",
            )
        })
        .and_then(|params| request(method, params));
    join::finish_with(reply, output, |body| match body.code.as_str() {
        "fed_computer_add_refused" => match body
            .detail
            .as_ref()
            .and_then(|detail| detail["reason"].as_str())
        {
            Some("not_connected") => EXIT_UNAVAILABLE,
            _ => EXIT_REFUSED,
        },
        code => match join_step_exit_for(code) {
            EXIT_REFUSED => EXIT_REFUSED,
            _ => EXIT_UNAVAILABLE,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computer_add_sample_lines_match_the_commands() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/computer-add-ops-v1-pretag/cases.json");
        let samples: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        for sample in samples["operations"].as_array().unwrap() {
            let Some(verb) = sample["cli"]["step"].as_str() else {
                continue;
            };
            let input = sample["params"].to_string();
            let mut out = Vec::new();
            run_with(
                &[OsString::from(verb)],
                input.as_bytes(),
                &mut out,
                |method, params| {
                    assert_eq!(method, sample["method"]);
                    assert_eq!(params, sample["params"]);
                    Ok(sample["response"].clone())
                },
            )
            .unwrap();
            assert_eq!(
                out.as_slice(),
                sample["cli"]["stdout"].as_str().unwrap().as_bytes()
            );
        }
        for sample in samples["refusals"].as_array().unwrap() {
            let mut out = Vec::new();
            let error = run_with(&[OsString::from("open")], &b"{}"[..], &mut out, |_, _| {
                let expected = &sample["response"]["error"];
                let mut error = ErrorBody::new(
                    expected["code"].as_str().unwrap(),
                    expected["message"].as_str().unwrap(),
                );
                error.detail = Some(expected["detail"].clone());
                Err(error)
            })
            .unwrap_err();
            assert_eq!(u64::from(error.exit_code), sample["exit"].as_u64().unwrap());
            assert_eq!(
                out.as_slice(),
                sample["stdout"].as_str().unwrap().as_bytes()
            );
        }
    }

    #[test]
    fn computer_add_steps_send_only_json_and_keep_refusals_machine_readable() {
        use serde_json::json;
        for (verb, method) in [
            ("open", operation::OPEN),
            ("confirm", operation::CONFIRM),
            ("decline", operation::DECLINE),
            ("read", operation::READ),
            ("take-back", operation::TAKE_BACK),
        ] {
            let mut out = Vec::new();
            let args = [OsString::from(verb)];
            let input = br#"{"code":"9081 7203 6504"}"#;
            run_with(&args, &input[..], &mut out, |found, params| {
                assert_eq!(found, method);
                assert_eq!(params, json!({"code":"9081 7203 6504"}));
                Ok(json!({"step":"asking"}))
            })
            .unwrap();
            assert_eq!(out, b"{\"step\":\"asking\"}\n");
        }
        for (reason, exit) in [
            ("wrong_code", EXIT_REFUSED),
            ("not_connected", EXIT_UNAVAILABLE),
        ] {
            let mut out = Vec::new();
            let detail = json!({"reason":reason,"retry_after_s":60,"causes":[{"code":"computer_add_unfinished"}]});
            let error = run_with(&[OsString::from("open")], &b"{}"[..], &mut out, |_, _| {
                let mut error = ErrorBody::new("fed_computer_add_refused", "Not now.");
                error.detail = Some(detail.clone());
                Err(error)
            })
            .unwrap_err();
            assert_eq!(error.exit_code, exit);
            let printed: Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(printed["error"]["detail"], detail);
        }
        let mut out = Vec::new();
        let result = run_with(
            &[OsString::from("open"), OsString::from("908172036504")],
            &b"{}"[..],
            &mut out,
            |_, _| panic!("a code in the command line must not reach the daemon"),
        );
        assert!(result.is_err());
        assert!(out.is_empty());
    }
}
