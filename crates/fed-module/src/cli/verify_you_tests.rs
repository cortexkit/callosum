use super::*;
use std::cell::RefCell;
use subc_control::operator_prompt::ServerDescribeReply;

const EXIT: u8 = 7;

/// What a real service answers in each case, recorded there.
macro_rules! recorded {
    ($name:literal) => {
        recorded_prompt(include_str!(concat!(
            "../../tests/fixtures/server-describe-operator-prompt-v1/",
            $name
        )))
    };
}

fn recorded_prompt(reply: &str) -> Option<OperatorPrompt> {
    serde_json::from_str::<ServerDescribeReply>(reply)
        .unwrap()
        .operator_prompt
}

fn known_failures() -> [OperatorPrompt; 5] {
    [
        recorded!("setup-required.json"),
        recorded!("setup-required-old-rule.json"),
        recorded!("password-missing.json"),
        recorded!("not-possible-no-polkit.json"),
        recorded!("not-possible-root.json"),
    ]
    .map(|prompt| prompt.expect("the recorded answer has the member"))
}

async fn checked(
    prompt: Option<OperatorPrompt>,
    another_device: impl FnOnce() -> Option<bool>,
) -> (Result<(), CliError>, String) {
    let mut output = Vec::new();
    let result = check(
        std::future::ready(prompt),
        another_device,
        EXIT,
        &mut output,
    )
    .await;
    (result, String::from_utf8(output).unwrap())
}

fn not_needed() -> Option<bool> {
    panic!("paired devices don't matter here")
}

#[tokio::test]
async fn a_service_that_can_ask_or_does_not_say_changes_nothing() {
    for prompt in [recorded!("ready.json"), recorded!("legacy.json")] {
        let (result, output) = checked(prompt, not_needed).await;
        result.unwrap();
        assert_eq!(output, "");
    }
    assert!(recorded!("ready.json").is_some());
    assert!(recorded!("legacy.json").is_none());
}

#[tokio::test]
async fn a_command_ends_with_the_services_reason_if_nobody_could_approve() {
    for prompt in known_failures() {
        let (result, output) = checked(Some(prompt.clone()), || Some(false)).await;
        let error = result.unwrap_err();
        assert_eq!(error.exit_code, EXIT);
        assert_eq!(error.message, "", "the reason is printed once");
        assert_eq!(output, format!("{}\n", prompt.message));
    }
}

#[tokio::test]
async fn a_command_goes_on_if_a_paired_device_could_approve_or_nobody_knows() {
    for prompt in known_failures() {
        let (result, output) = checked(Some(prompt.clone()), || Some(true)).await;
        result.unwrap();
        assert_eq!(
            output,
            format!(
                "{}\nYou can also approve on a paired phone or in Alfonso.\n",
                prompt.message
            )
        );
        let (result, output) = checked(Some(prompt.clone()), || None).await;
        result.unwrap();
        assert_eq!(output, format!("{}\n", prompt.message));
    }
}

#[tokio::test]
async fn an_unknown_state_is_shown_and_does_not_stop_a_command() {
    let prompt: OperatorPrompt = serde_json::from_value(serde_json::json!({
        "state": "from_a_later_version", "reason": "new", "message": "A later version says this."
    }))
    .unwrap();
    let (result, output) = checked(Some(prompt), not_needed).await;
    result.unwrap();
    assert_eq!(output, "A later version says this.\n");
}

#[tokio::test(start_paused = true)]
async fn a_service_that_never_answers_does_not_stop_a_command() {
    let mut output = Vec::new();
    check(std::future::pending(), not_needed, EXIT, &mut output)
        .await
        .unwrap();
    assert!(output.is_empty());
}

fn args(line: &str) -> Vec<OsString> {
    line.split_whitespace().map(OsString::from).collect()
}

/// Each command with the operation that asks. A new entry in [`ASKING`] needs a
/// command here, so that its terminal is ready for the question.
const CONFIRMING: &[(&str, &str)] = &[
    (
        "pair --qr --class phone",
        crate::PAIRING_QR_CONFIRM_OPERATION,
    ),
    ("pair --qr --attest 00", crate::PAIRING_QR_CONFIRM_OPERATION),
    (
        "pair --computer studio",
        crate::PAIRING_COMPUTER_CONFIRM_OPERATION,
    ),
    (
        "devices remove --removal 01ARZ3NDEKTSV4RRFFQ69G5FAV",
        crate::device_approvals::ANSWER,
    ),
    (
        "remote-pair add studio phone",
        crate::REMOTE_PAIRING_CONFIRM_OPERATION,
    ),
    (
        "remote-pair add-all phone",
        crate::remote_pairing_batch::BATCH_OPEN,
    ),
    (
        "remote-pair allow studio --classes phone",
        crate::REMOTE_PAIRING_PERMISSION_SET_OPERATION,
    ),
    ("introduce studio laptop", crate::INTRODUCE_OPERATION),
    (
        "remote-pair set-profile --class phone --profile mobile",
        crate::trust_management::SET_FUTURE_PROFILE,
    ),
    ("vault-hold clear phone", crate::VAULT_HOLD_CLEAR_OPERATION),
    (
        "use-shared-permissions",
        crate::SHARED_PERMISSIONS_USE_OPERATION,
    ),
    (
        "use-shared-permissions --account a",
        crate::SHARED_PERMISSIONS_USE_OPERATION,
    ),
    ("keep-as-new", crate::REPLACEMENT_KEEP_OPERATION),
    (
        "computer-add confirm",
        crate::runtime::computer_add::CONFIRM,
    ),
    ("join new-start", crate::new_computer_join::START),
    ("join leave", crate::pair_join::join_leave::LEAVE),
    ("start-anew", crate::START_ANEW_OPERATION),
    ("start-anew", subc_control::approver::START_ANEW),
    ("share studio aft/tools on", crate::SHARING_SET_OPERATION),
    ("hub set studio", crate::HUB_SET_OPERATION),
    ("hub clear", crate::HUB_SET_OPERATION),
    (
        "peer set-profile --peer a --profile b",
        crate::trust_management::SET_PROFILE,
    ),
    (
        "expose add --profile a --module b --tool c",
        crate::trust_management::EXPOSE_EDIT,
    ),
    (
        "roster set-class a phone",
        crate::trust_management::SET_CLASS,
    ),
    ("devices approve join 01", crate::device_approvals::ANSWER),
    ("devices cancel removal 01", crate::device_approvals::ANSWER),
    ("devices cancel 01", crate::device_approvals::ANSWER),
    (
        "devices removal-cancel 01",
        crate::secret_ops::REMOVAL_CANCEL,
    ),
    ("join accept-new-key", crate::pair_join::ACCEPT_NEW_KEY),
];

#[test]
fn a_command_that_can_ask_gets_its_terminal_ready_before_it_runs() {
    for (line, _) in CONFIRMING {
        let steps = RefCell::new(Vec::new());
        with_terminal_from(
            &args(line),
            || steps.borrow_mut().push("terminal ready"),
            || steps.borrow_mut().push("command connects"),
        );
        assert_eq!(
            steps.into_inner(),
            ["terminal ready", "command connects"],
            "{line}"
        );
    }
    // The top-level ck CLI owns `hub join --cancel`, not a ck-callosum subcommand.
    let used: BTreeSet<_> = CONFIRMING
        .iter()
        .map(|(_, operation)| operation)
        .chain([&crate::runtime::hub_leave::LEAVE])
        .collect();
    assert_eq!(used, ASKING.iter().collect());
}

#[test]
fn missing_account_id_stops_before_preparing_the_terminal() {
    let args = args("use-shared-permissions --account");
    let error = with_terminal_from(
        &args,
        || panic!("the terminal was prepared for an invalid command"),
        || dispatch(&args, false),
    )
    .unwrap_err();
    assert_eq!(error.exit_code, 1);
    assert_eq!(error.message, "--account needs an account id");
}

#[test]
fn a_command_that_only_reads_or_takes_access_away_starts_nothing() {
    for line in [
        "",
        "--version",
        "audit",
        "devices",
        "devices list",
        "devices cancel join 01",
        "devices remove studio",
        "enroll --resume",
        "expose show",
        "expose remove --profile a --module b --tool c",
        "fingerprint",
        "hub show",
        "join status",
        "join material",
        "login --token a",
        "peer access studio",
        "devices remove this-computer",
        "remote-pair devices",
        "remote-pair allow studio --off",
        "remote-pair set-profile --class phone --clear",
        "rename studio",
        "roster list",
        "share studio aft/tools off",
        "trust export a.json",
        "unpair studio",
        "withdraw",
    ] {
        let ran = with_terminal_from(&args(line), || panic!("{line}"), || true);
        assert!(ran, "{line}");
    }
}
