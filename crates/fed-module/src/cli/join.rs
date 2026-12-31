//! `ck callosum join material|proofs|adopt|enroll|status|copy|cancel`: the joining computer's half when
//! `ck account` adds it to an account in one step (`crate::pair_join` holds the operations).
//! `ck callosum join accept-new-key` is the one step that a person runs.
//!
//! `ck account` runs these as subprocesses, so the contract is the process interface: JSON
//! in on stdin (`material`, `proofs`, `adopt`, `enroll`) and one JSON object out on stdout. Exit 0 is
//! success; [`EXIT_REFUSED`] means the join step is refused and the same input would be
//! refused again; [`EXIT_UNAVAILABLE`] means the daemon, the vault or the cloud did not
//! answer, so a retry may succeed. On both, stdout carries
//! `{"error": {"code", "message", "detail"?}}`, also when the input itself is refused.
//! Only a command line naming no known step is a usage error on stderr.

use std::io::Read;

use serde_json::json;

use super::*;
use crate::pair_join::{
    refusal_detail, RefusalReason, ACCEPT_NEW_KEY, ADOPT, CANCEL, COPY, ENROLL, MATERIAL, PROOFS,
    REFUSED, STATUS,
};

/// The largest request accepted on stdin; a join view is a few kilobytes.
const MAX_INPUT_BYTES: u64 = 64 * 1024;

const OLD_STATUS_PARAMETER_REFUSAL: &str =
    "invalid join parameters: unknown field `with_waiting_date`, there are no fields";

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    let (verb, rest) = args
        .split_first()
        .ok_or_else(|| missing_argument("join step"))?;
    if verb == "accept-new-key" {
        no_extra_arguments(rest.first())?;
        return finish(accept_new_key(), &mut std::io::stdout().lock());
    }
    let (method, reads_input) = match string_arg(verb, "join step")?.as_str() {
        "material" => (MATERIAL, true),
        "proofs" => (PROOFS, true),
        "adopt" => (ADOPT, true),
        "enroll" => (ENROLL, true),
        "new-start" => (crate::new_computer_join::START, true),
        "new-code" => (crate::new_computer_join::CODE, true),
        "new-message" => (crate::new_computer_join::MESSAGE, true),
        "new-approval" => (crate::new_computer_join::APPROVAL, true),
        "new-accept" => (crate::new_computer_join::ACCEPT, true),
        "new-stop" => (crate::new_computer_join::STOP, true),
        "leave" => (crate::pair_join::join_leave::LEAVE, true),
        "status" => {
            return status_with(rest, request_management, &mut std::io::stdout().lock());
        }
        "copy" => (COPY, false),
        "cancel" => {
            let reply = request_management(CANCEL, cancel_params(rest)?);
            return finish(reply, &mut std::io::stdout().lock());
        }
        other => return Err(CliError::usage(format!("unknown join step '{other}'"))),
    };
    no_extra_arguments(rest.first())?;
    let reply = request(method, reads_input).map_err(|mut body| {
        use crate::pair_join::join_leave::{LEAVE, RETRY};
        if method == LEAVE
            && join_step_exit_for(&body.code) == EXIT_UNAVAILABLE
            && !body.message.ends_with(RETRY)
        {
            body.message.push(' ');
            body.message.push_str(RETRY);
        }
        body
    });
    finish(reply, &mut std::io::stdout().lock())
}

fn status_with(
    args: &[OsString],
    mut request: impl FnMut(&str, Value) -> Result<Value, subc_protocol::ErrorBody>,
    output: &mut impl Write,
) -> Result<(), CliError> {
    let reply = match args.split_first() {
        None => request(STATUS, json!({})),
        Some((flag, rest)) if flag == "--with-new" => {
            no_extra_arguments(rest.first())?;
            request(STATUS, json!({"with_new": true}))
        }
        Some((flag, rest)) if flag == "--with-waiting-date" => {
            no_extra_arguments(rest.first())?;
            match request(STATUS, json!({"with_waiting_date": true})) {
                // The old service decodes an empty, deny-unknown-fields struct before
                // polling. No other error proves that status hasn't tried to collect.
                Err(body)
                    if body.code == REFUSED
                        && body.message == OLD_STATUS_PARAMETER_REFUSAL
                        && body.detail
                            == Some(refusal_detail(RefusalReason::InvalidRequest, None)) =>
                {
                    request(STATUS, json!({}))
                }
                reply => reply,
            }
        }
        Some((flag, _)) => return Err(unexpected_argument(flag)),
    };
    finish(reply, output)
}

/// `[--enrollment <id>]`. The daemon checks the id, so that a malformed one gets the same error
/// object as every other refusal.
fn cancel_params(args: &[OsString]) -> Result<Value, CliError> {
    let Some((flag, rest)) = args.split_first() else {
        return Ok(json!({}));
    };
    if flag != "--enrollment" {
        return Err(unexpected_argument(flag));
    }
    let (id, rest) = rest
        .split_first()
        .ok_or_else(|| missing_argument("enrollment id"))?;
    no_extra_arguments(rest.first())?;
    Ok(json!({"enrollment_id": string_arg(id, "enrollment id")?}))
}

pub(super) fn run_rename(args: &[OsString]) -> Result<(), CliError> {
    rename_with(args, request_management, &mut std::io::stdout().lock())
}

fn rename_with(
    args: &[OsString],
    request: impl FnOnce(&str, Value) -> Result<Value, subc_protocol::ErrorBody>,
    output: &mut impl Write,
) -> Result<(), CliError> {
    let args = if args.first().is_some_and(|arg| arg == "--") {
        &args[1..]
    } else {
        args
    };
    let (name, rest) = args.split_first().ok_or_else(|| missing_argument("name"))?;
    no_extra_arguments(rest.first())?;
    let reply = match name.to_str() {
        Some(name) => crate::device_name::checked_name(name)
            .and_then(|name| request(crate::RENAME_OPERATION, json!({"name": name}))),
        None => Err(subc_protocol::ErrorBody::new(
            "fed_bad_request",
            "device name must be valid UTF-8",
        )),
    };
    finish(reply, output)
}

/// Reads the input and calls the daemon. Every failure from here on is an error object,
/// so the caller always gets one JSON reply to decide on.
fn request(method: &str, reads_input: bool) -> Result<Value, subc_protocol::ErrorBody> {
    let params = if reads_input {
        read_input(std::io::stdin().lock()).map_err(refused_input)?
    } else {
        json!({})
    };
    request_management(method, params)
}

fn refused_input(reason: String) -> subc_protocol::ErrorBody {
    let mut body = subc_protocol::ErrorBody::new(REFUSED, reason);
    body.detail = Some(refusal_detail(RefusalReason::InvalidRequest, None));
    body
}

/// Asks the daemon to confirm with the person. Where the computer has no prompt for that,
/// the person types the answer here and the call is repeated with it.
fn accept_new_key() -> Result<Value, subc_protocol::ErrorBody> {
    let mut params = json!({});
    loop {
        let body = match request_management(ACCEPT_NEW_KEY, params.clone()) {
            Ok(reply) => return Ok(reply),
            Err(body) => body,
        };
        let retried = params.get("confirm").is_some();
        params = json!({});
        if retried && body.code == crate::trust_confirmation::STALE {
            errln!("The requested change no longer matches the confirmation; starting over.");
            continue;
        }
        if retried || body.code != crate::trust_confirmation::TYPED_REQUIRED {
            return Err(body);
        }
        let token = runtime()?
            .block_on(typed_confirmation(body.detail.as_ref()))
            .map_err(|error| subc_protocol::ErrorBody::new(CONFIRMATION_REFUSED, error))?;
        params["confirm"] = json!(token);
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, subc_protocol::ErrorBody> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| subc_protocol::ErrorBody::new("fed_target_unavailable", error.to_string()))
}

pub(super) fn request_management(
    method: &str,
    params: Value,
) -> Result<Value, subc_protocol::ErrorBody> {
    runtime()?.block_on(async {
        let consumer = subc_client_rs::SubcConsumer::connect_default(
            subc_client_rs::ConsumerOptions::default(),
        )
        .await
        .map_err(|error| {
            subc_protocol::ErrorBody::new(
                "fed_target_unavailable",
                format!("could not reach the CortexKit service: {error}"),
            )
        })?;
        computer_pair::DaemonOps {
            consumer: consumer.into(),
        }
        .call_management(method, params)
        .await
    })
}

pub(super) fn read_input(input: impl Read) -> Result<Value, String> {
    let mut bytes = Vec::new();
    input
        .take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("could not read standard input: {error}"))?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err("standard input is larger than 64 KiB".into());
    }
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("standard input is not JSON: {error}"))?;
    if !value.is_object() {
        return Err("standard input must be one JSON object".into());
    }
    Ok(value)
}

/// Prints the reply or the error object, and picks the exit status from the error code.
fn finish(
    reply: Result<Value, subc_protocol::ErrorBody>,
    output: &mut impl Write,
) -> Result<(), CliError> {
    finish_with(reply, output, |body| join_step_exit_for(&body.code))
}

pub(super) fn finish_with(
    reply: Result<Value, subc_protocol::ErrorBody>,
    output: &mut impl Write,
    exit_for: impl FnOnce(&subc_protocol::ErrorBody) -> u8,
) -> Result<(), CliError> {
    let write_failed = |error: std::io::Error| CliError::new(EXIT_UNAVAILABLE, error.to_string());
    match reply {
        Ok(value) => writeln!(output, "{value}")
            .and_then(|_| output.flush())
            .map_err(write_failed),
        Err(body) => {
            let exit = exit_for(&body);
            let mut error = json!({"code": body.code, "message": body.message});
            if let Some(detail) = &body.detail {
                error["detail"] = detail.clone();
            }
            writeln!(output, "{}", json!({ "error": error }))
                .and_then(|_| output.flush())
                .map_err(write_failed)?;
            Err(CliError::new(exit, body.message))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_error_prints_its_object_and_picks_its_exit_status() {
        for (code, exit) in [
            (REFUSED, EXIT_REFUSED),
            ("fed_bad_request", EXIT_REFUSED),
            ("fed_target_unavailable", EXIT_UNAVAILABLE),
            ("fed_not_ready", EXIT_UNAVAILABLE),
            ("something_else", EXIT_FAILURE),
        ] {
            let mut body = subc_protocol::ErrorBody::new(code, "why");
            body.detail = Some(json!({"enrollment_id": "01ARZ3NDEKTSV4RRFFQ69G5FAW"}));
            let mut output = Vec::new();
            let error = finish(Err(body), &mut output).unwrap_err();
            assert_eq!(error.exit_code, exit, "{code}");
            let printed: Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(
                printed,
                json!({"error": {"code": code, "message": "why", "detail": {"enrollment_id": "01ARZ3NDEKTSV4RRFFQ69G5FAW"}}})
            );
        }
        let mut output = Vec::new();
        finish(Ok(json!({"state": "none"})), &mut output).unwrap();
        assert_eq!(output, b"{\"state\":\"none\"}\n");
    }

    #[test]
    fn join_copy_samples_match_stdout() {
        let samples: Vec<Value> = serde_json::from_str(include_str!(
            "../../../../test-vectors/join-copy-v1/cases.json"
        ))
        .unwrap();
        for sample in samples.iter().filter(|sample| sample["exit"] == 0) {
            let stdout = sample["stdout"].as_str().unwrap();
            let mut output = Vec::new();
            finish(Ok(serde_json::from_str(stdout).unwrap()), &mut output).unwrap();
            assert_eq!(output, stdout.as_bytes());
            assert_eq!(sample["stderr"], "");
        }
    }

    #[test]
    fn status_sends_the_flag_only_when_requested_and_falls_back_once() {
        let flag = OsString::from("--with-waiting-date");
        let with_date = json!({"with_waiting_date": true});
        for (args, old_service, expected) in [
            (&[][..], false, vec![json!({})]),
            (std::slice::from_ref(&flag), false, vec![with_date.clone()]),
            (
                std::slice::from_ref(&flag),
                true,
                vec![with_date, json!({})],
            ),
        ] {
            let mut requests = Vec::new();
            let mut output = Vec::new();
            status_with(args, |method, params| {
                assert_eq!(method, STATUS);
                requests.push(params);
                if old_service && requests.len() == 1 {
                    let mut body = subc_protocol::ErrorBody::new(
                        "fed_join_refused",
                        "invalid join parameters: unknown field `with_waiting_date`, there are no fields",
                    );
                    body.detail = Some(json!({"reason": "invalid_request"}));
                    return Err(body);
                }
                // A successful reply without a date is printed, never queried again.
                Ok(json!({"state": "pending", "enrollment_id": "01ARZ3NDEKTSV4RRFFQ69G5FAW"}))
            }, &mut output).unwrap();
            assert_eq!(requests, expected);
            assert_eq!(
                output,
                b"{\"enrollment_id\":\"01ARZ3NDEKTSV4RRFFQ69G5FAW\",\"state\":\"pending\"}\n"
            );
        }

        for args in [
            vec![flag.clone(), flag],
            vec![OsString::from("--waiting-date")],
        ] {
            let mut output = Vec::new();
            assert!(status_with(
                &args,
                |_, _| panic!("invalid arguments reached the daemon"),
                &mut output
            )
            .is_err());
            assert!(output.is_empty());
        }
    }

    #[test]
    fn status_never_retries_a_reply_that_may_have_polled() {
        let args = [OsString::from("--with-waiting-date")];
        let reason = json!({"reason": "invalid_request"});
        for (args, code, message, detail) in [
            (&args[..], "fed_target_unavailable", "lost reply", None),
            (
                &args[..],
                "fed_bad_request",
                OLD_STATUS_PARAMETER_REFUSAL,
                Some(reason.clone()),
            ),
            (
                &args[..],
                REFUSED,
                "invalid join parameters: some other refusal",
                Some(reason.clone()),
            ),
            (&args[..], REFUSED, OLD_STATUS_PARAMETER_REFUSAL, None),
            (
                &args[..],
                REFUSED,
                OLD_STATUS_PARAMETER_REFUSAL,
                Some(json!({"reason": "invalid_request", "extra": true})),
            ),
            (&[][..], REFUSED, OLD_STATUS_PARAMETER_REFUSAL, Some(reason)),
        ] {
            let mut calls = 0;
            let mut output = Vec::new();
            let error = status_with(
                args,
                |_, _| {
                    calls += 1;
                    let mut body = subc_protocol::ErrorBody::new(code, message);
                    body.detail = detail.clone();
                    Err(body)
                },
                &mut output,
            )
            .unwrap_err();
            assert_eq!(calls, 1, "{code}: {message}");
            assert_eq!(error.exit_code, join_step_exit_for(code));
            let printed: Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(printed["error"]["code"], code);
            assert_eq!(printed["error"]["message"], message);
            assert_eq!(printed["error"].get("detail"), detail.as_ref());
        }
    }

    #[test]
    fn status_samples_keep_the_legacy_shape_for_strict_readers() {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct LegacyPending {
            state: String,
            enrollment_id: String,
        }

        let vectors: Value = serde_json::from_str(include_str!(
            "../../../../test-vectors/join-waiting-date-v1/cases.json"
        ))
        .unwrap();
        for sample in vectors["cases"].as_array().unwrap() {
            let Some(reply) = sample.get("reply") else {
                continue;
            };
            let mut stdout = Vec::new();
            finish(Ok(reply.clone()), &mut stdout).unwrap();
            let legacy = serde_json::from_slice::<LegacyPending>(&stdout);
            let params = &sample["request"]["params"];
            if params == &json!({}) {
                let legacy = legacy.unwrap();
                assert_eq!(legacy.state, "pending");
                assert_eq!(legacy.enrollment_id, "01ARZ3NDEKTSV4RRFFQ69G5FAW");
            } else {
                assert_eq!(*params, json!({"with_waiting_date": true}));
                assert!(
                    matches!(legacy, Err(error) if error.to_string().contains("unknown field `activate_after_ms`"))
                );
            }
        }
    }

    #[test]
    fn cancel_names_the_join_only_if_an_id_is_given() {
        let params =
            |args: &[&str]| cancel_params(&args.iter().map(OsString::from).collect::<Vec<_>>());
        assert_eq!(params(&[]).unwrap(), json!({}));
        let id = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
        assert_eq!(
            params(&["--enrollment", id]).unwrap(),
            json!({"enrollment_id": id})
        );
        // None of these may turn into a cancel of whatever waits.
        for bad in [
            &["--enrollment"][..],
            &["--enrollment", id, "more"],
            &["--enrolment", id],
            &[id],
        ] {
            assert!(params(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rename_prints_json_and_returns_the_join_step_exit_codes() {
        let args = [OsString::from("--"), OsString::from("--help")];
        let requested = |method: &str, params| {
            assert_eq!(method, "callosum.rename");
            assert_eq!(params, json!({"name": "--help"}));
        };
        let mut output = Vec::new();
        rename_with(
            &args,
            |method, params| {
                requested(method, params);
                Ok(json!({"name":"--help"}))
            },
            &mut output,
        )
        .unwrap();
        assert_eq!(output, b"{\"name\":\"--help\"}\n");

        for (code, exit) in [
            ("fed_rename_refused", 3),
            ("fed_rename_not_signed_in", 3),
            ("fed_target_unavailable", 4),
            ("fed_rename_failed", 1),
        ] {
            output.clear();
            let error = rename_with(
                &args,
                |method, params| {
                    requested(method, params);
                    let mut body = subc_protocol::ErrorBody::new(code, "why");
                    body.detail = Some(json!({"cloud_error":"refused"}));
                    Err(body)
                },
                &mut output,
            )
            .unwrap_err();
            assert_eq!(error.exit_code, exit);
            let printed: Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(
                printed,
                json!({"error":{"code":code,"message":"why","detail":{"cloud_error":"refused"}}})
            );
        }
    }

    #[test]
    fn rename_passes_a_dash_prefixed_name_after_the_option_terminator() {
        for name in ["-dash-name", "--help", "--json"] {
            let mut dispatched = false;
            crate::cli::run_with_dispatch(
                ["rename", "--", name].map(OsString::from).to_vec(),
                |args, json| {
                    dispatched = true;
                    assert!(!json);
                    assert_eq!(args[0], "rename");
                    let mut output = Vec::new();
                    rename_with(
                        &args[1..],
                        |method, params| {
                            assert_eq!(method, "callosum.rename");
                            assert_eq!(params, json!({"name":name}));
                            Ok(params)
                        },
                        &mut output,
                    )
                },
            )
            .unwrap();
            assert!(dispatched, "{name} was interpreted as an option");
        }
    }

    #[test]
    fn input_must_be_one_small_json_object() {
        assert!(read_input(&b"{\"a\":1}"[..]).is_ok());
        let large = vec![b' '; MAX_INPUT_BYTES as usize + 1];
        for bad in [&b"[1]"[..], b"not json", b"", &large[..]] {
            assert!(read_input(bad).is_err());
        }
    }

    /// A refused input still prints the error object the caller decides on.
    #[test]
    fn refused_input_prints_an_error_object() {
        let reason = read_input(&b"not json"[..]).unwrap_err();
        let mut output = Vec::new();
        let error = finish(Err(refused_input(reason)), &mut output).unwrap_err();
        assert_eq!(error.exit_code, EXIT_REFUSED);
        let printed: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(printed["error"]["code"], REFUSED);
        assert_eq!(
            printed["error"]["detail"],
            json!({"reason": "invalid_request"})
        );
    }
}
