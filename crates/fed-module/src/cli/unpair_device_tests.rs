use super::*;
use std::sync::Mutex;

/// Stand-in for the daemon's management surface: answers `devices_read` and
/// `unpair` from memory and records every call so tests can assert that a
/// refused confirmation never reaches `callosum.unpair`.
struct FakeOps {
    calls: Mutex<Vec<(String, Value)>>,
    devices: Value,
    hub: Value,
    unpair_reply: Result<Value, (String, String)>,
}

impl FakeOps {
    fn new(devices: Value) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            devices,
            hub: Value::Null,
            unpair_reply: Ok(serde_json::json!({})),
        }
    }

    fn with_unpair_reply(mut self, reply: Result<Value, (String, String)>) -> Self {
        self.unpair_reply = reply;
        self
    }

    fn calls(&self) -> Vec<(String, Value)> {
        self.calls.lock().unwrap().clone()
    }
}

impl PairOps for FakeOps {
    async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
        self.calls
            .lock()
            .unwrap()
            .push((method.to_string(), params));
        match method {
            "callosum.devices_read" => {
                Ok(serde_json::json!({"devices": self.devices, "hub": self.hub}))
            }
            "callosum.unpair" => self.unpair_reply.clone(),
            other => Err(("fed_bad_request".into(), format!("unexpected call {other}"))),
        }
    }

    async fn watch(
        &self,
        _window_id: i64,
    ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
        Err(("fed_bad_request".into(), "unpair opens no watches".into()))
    }
}

const MAC_FP: &str = "9f72ea0cf49536e3c66c787f705186df";
const PHONE_FP: &str = "02d449a31fbb267c8f352e9968a79e3e";
const SIM_FP: &str = "33333333333333333333333333333333";
const APP_FP: &str = "44444444444444444444444444444444";

fn standard_devices() -> Value {
    serde_json::json!([
        {"fingerprint": MAC_FP, "name": "Office Mac", "device_class": "computer", "trust": "verified"},
        {"fingerprint": PHONE_FP, "name": "Pocket", "device_class": "phone", "trust": "verified"},
    ])
}

async fn run_case(
    ops: &FakeOps,
    wanted: &str,
    yes: bool,
    json: bool,
    terminal: bool,
    input_text: &str,
) -> (Result<(), CliError>, String, String) {
    let mut input = input_text.as_bytes();
    let mut output = Vec::new();
    let mut notices = Vec::new();
    let options = UnpairOptions {
        yes,
        json,
        input_is_terminal: terminal,
    };
    let result = unpair_with_ops(ops, wanted, options, &mut input, &mut output, &mut notices).await;
    (
        result,
        String::from_utf8(output).unwrap(),
        String::from_utf8(notices).unwrap(),
    )
}

fn explanation(name: &str) -> String {
    format!(
        "This computer and {name} will no longer trust each other from this side. What {name} may do here is forgotten; pairing again starts afresh. It stays in your account."
    )
}

#[tokio::test]
async fn unpair_by_name_or_fingerprint_covers_computers_phones_sims_and_apps() {
    let devices = serde_json::json!([
        {"fingerprint": MAC_FP, "name": "Office Mac", "device_class": "computer"},
        {"fingerprint": PHONE_FP, "name": "Pocket", "device_class": "phone"},
        {"fingerprint": SIM_FP, "name": "Sim Phone", "device_class": "sim"},
        {"fingerprint": APP_FP, "name": "Desk App", "device_class": "app"},
        {"fingerprint": "55555555555555555555555555555555", "name": "Other"},
    ]);
    for (selector, fingerprint, name, kind) in [
        ("Office Mac", MAC_FP, "Office Mac", "computer"),
        (MAC_FP, MAC_FP, "Office Mac", "computer"),
        ("Pocket", PHONE_FP, "Pocket", "phone"),
        (PHONE_FP, PHONE_FP, "Pocket", "phone"),
        ("Sim Phone", SIM_FP, "Sim Phone", "sim"),
        ("Desk App", APP_FP, "Desk App", "app"),
        (
            "Other",
            "55555555555555555555555555555555",
            "Other",
            "unknown",
        ),
    ] {
        let ops = FakeOps::new(devices.clone());
        let (result, output, notices) = run_case(&ops, selector, false, false, true, "yes\n").await;
        result.unwrap();

        assert_eq!(
            ops.calls(),
            vec![
                ("callosum.devices_read".into(), serde_json::json!({})),
                (
                    "callosum.unpair".into(),
                    serde_json::json!({"fingerprint": fingerprint})
                ),
            ],
            "selector {selector}"
        );
        assert!(notices.contains(name), "{notices}");
        assert!(notices.contains(kind), "{notices}");
        assert!(notices.contains(fingerprint), "{notices}");
        assert!(notices.contains(&explanation(name)), "{notices}");
        assert!(notices.ends_with("Type yes to unpair: "), "{notices}");
        // Unpairing only takes access away: it never asks to verify identity.
        assert!(!notices.contains("Verify it's you"), "{notices}");

        assert!(output.starts_with(&format!("Unpaired {name}.")), "{output}");
        if kind == "computer" {
            assert!(
                output.contains("On that computer, unpair this one too, or pair them again."),
                "{output}"
            );
        } else if kind == "unknown" {
            assert_eq!(
                output,
                "Unpaired Other. To use it here again, pair it again.\n"
            );
        } else {
            let enter = if kind == "phone" {
                "scan it on the phone"
            } else {
                "paste it in the app"
            };
            assert_eq!(output, format!("Unpaired {name}. To use it here again, show a new code with `ck callosum pair --qr --class {kind}` and {enter}.\n"));
        }
    }
}

#[tokio::test]
async fn unpair_fingerprint_wins_over_a_device_named_like_it() {
    let ops = FakeOps::new(serde_json::json!([
        {"fingerprint": PHONE_FP, "name": MAC_FP, "device_class": "phone"},
        {"fingerprint": MAC_FP, "name": "Office Mac", "device_class": "computer"},
    ]));
    let (result, output, _) = run_case(&ops, MAC_FP, true, false, false, "").await;
    result.unwrap();
    assert_eq!(
        output,
        "Unpaired Office Mac. On that computer, unpair this one too, or pair them again.\n"
    );
    assert_eq!(
        ops.calls().last().unwrap(),
        &(
            "callosum.unpair".into(),
            serde_json::json!({"fingerprint": MAC_FP})
        )
    );
}

#[tokio::test]
async fn unpair_ambiguous_name_lists_choices_and_never_unpairs() {
    let ops = FakeOps::new(serde_json::json!([
        {"fingerprint": MAC_FP, "name": "Twin", "device_class": "computer", "last_seen_unix_ms": null},
        {"fingerprint": PHONE_FP, "name": "Twin", "device_class": "phone", "tunnel": "established", "last_seen_unix_ms": 1},
    ]));
    let (result, output, _) = run_case(&ops, "Twin", false, false, true, "yes\n").await;
    let error = result.unwrap_err();
    assert_eq!(error.kind, CliErrorKind::Usage);
    for choice in [
        format!("Twin ({MAC_FP}, not seen since Connected Devices started)"),
        format!("Twin ({PHONE_FP}, connected now)"),
    ] {
        assert!(error.message.contains(&choice), "{}", error.message);
    }
    assert!(
        error.message.contains("pass the fingerprint"),
        "{}",
        error.message
    );
    assert!(output.is_empty(), "{output}");
    assert_eq!(
        ops.calls(),
        vec![("callosum.devices_read".into(), serde_json::json!({}))],
        "an ambiguous name must stop before callosum.unpair"
    );
    let (result, _, _) = run_case(&ops, PHONE_FP, false, false, true, "yes\n").await;
    result.unwrap();
    assert_eq!(ops.calls().last().unwrap().1["fingerprint"], PHONE_FP);
}

#[tokio::test]
async fn unpair_unknown_device_never_unpairs() {
    let ops = FakeOps::new(standard_devices());
    let (result, output, _) = run_case(&ops, "No such device", false, false, true, "yes\n").await;
    let error = result.unwrap_err();
    assert!(
        error.message.contains("no paired device matches"),
        "{}",
        error.message
    );
    assert!(output.is_empty(), "{output}");
    assert_eq!(
        ops.calls(),
        vec![("callosum.devices_read".into(), serde_json::json!({}))]
    );
}

#[tokio::test]
async fn unpair_requires_exactly_yes_and_stops_on_anything_else_or_eof() {
    for answer in ["yes\n", "  yes \n"] {
        let ops = FakeOps::new(standard_devices());
        let (result, _, _) = run_case(&ops, "Pocket", false, false, true, answer).await;
        result.unwrap();
        assert_eq!(ops.calls().len(), 2, "answer {answer:?} should unpair");
    }
    for answer in ["y\n", "YES\n", "no\n", "something else\n", ""] {
        let ops = FakeOps::new(standard_devices());
        let (result, output, notices) = run_case(&ops, "Pocket", false, false, true, answer).await;
        let error = result.unwrap_err();
        assert!(
            error.message.contains("declined") || error.message.contains("nothing was unpaired"),
            "answer {answer:?}: {}",
            error.message
        );
        assert!(output.is_empty(), "answer {answer:?}: {output}");
        assert!(notices.contains("Type yes to unpair: "), "{notices}");
        assert_eq!(
            ops.calls(),
            vec![("callosum.devices_read".into(), serde_json::json!({}))],
            "answer {answer:?} must not reach callosum.unpair"
        );
    }
}

#[tokio::test]
async fn unpair_yes_skips_the_question_and_works_without_a_terminal() {
    let ops = FakeOps::new(standard_devices());
    let (result, output, notices) = run_case(&ops, "Office Mac", true, false, false, "").await;
    result.unwrap();
    assert!(!notices.contains("Type yes"), "{notices}");
    assert!(!output.contains("Type yes"), "{output}");
    assert!(output.contains("Unpaired Office Mac."), "{output}");
    assert_eq!(
        ops.calls().last().unwrap().1,
        serde_json::json!({"fingerprint": MAC_FP})
    );
}

#[tokio::test]
async fn unpair_without_terminal_and_without_yes_refuses_naming_yes() {
    // Even piped "yes" is not accepted when there is no terminal and no --yes.
    let ops = FakeOps::new(standard_devices());
    let (result, output, _) = run_case(&ops, "Office Mac", false, false, false, "yes\n").await;
    let error = result.unwrap_err();
    assert!(error.message.contains("--yes"), "{}", error.message);
    assert!(output.is_empty(), "{output}");
    assert!(ops.calls().is_empty(), "{:?}", ops.calls());
}

#[tokio::test]
async fn unpair_json_prints_object_and_does_not_replace_yes() {
    // With a terminal, --json still asks, and keeps stdout as pure JSON.
    let ops = FakeOps::new(standard_devices());
    let (result, output, notices) = run_case(&ops, "Office Mac", false, true, true, "yes\n").await;
    result.unwrap();
    assert!(notices.contains("Type yes to unpair: "), "{notices}");
    let parsed: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(
        parsed,
        serde_json::json!({"fingerprint": MAC_FP, "name": "Office Mac", "added_devices": []})
    );
    assert_eq!(parsed.as_object().unwrap().len(), 3);

    // Without a terminal, --json alone still refuses and names --yes.
    let ops = FakeOps::new(standard_devices());
    let (result, output, _) = run_case(&ops, "Office Mac", false, true, false, "yes\n").await;
    let error = result.unwrap_err();
    assert!(error.message.contains("--yes"), "{}", error.message);
    assert!(output.is_empty(), "{output}");
    assert!(ops.calls().is_empty());

    // With --yes and --json, stdout is only the JSON object.
    let ops = FakeOps::new(standard_devices());
    let (result, output, _) = run_case(&ops, "Pocket", true, true, false, "").await;
    result.unwrap();
    let parsed: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(
        parsed,
        serde_json::json!({"fingerprint": PHONE_FP, "name": "Pocket", "added_devices": []})
    );
}

#[tokio::test]
async fn unpair_fed_not_paired_ends_well_and_other_refusals_fail() {
    let not_paired = Err((
        "fed_not_paired".into(),
        "no device with that fingerprint is paired or on the roster".into(),
    ));

    let ops = FakeOps::new(standard_devices()).with_unpair_reply(not_paired.clone());
    let (result, output, _) = run_case(&ops, "Office Mac", true, false, false, "").await;
    result.unwrap();
    assert_eq!(output, "That device isn't paired (any more).\n");

    // Interactive confirmation followed by a concurrent unpair also ends well.
    let ops = FakeOps::new(standard_devices()).with_unpair_reply(not_paired.clone());
    let (result, output, _) = run_case(&ops, "Pocket", false, false, true, "yes\n").await;
    result.unwrap();
    assert_eq!(output, "That device isn't paired (any more).\n");

    let ops = FakeOps::new(standard_devices()).with_unpair_reply(not_paired);
    let (result, output, notices) = run_case(&ops, "Office Mac", true, true, false, "").await;
    result.unwrap();
    assert!(
        notices.contains("That device isn't paired (any more)."),
        "{notices}"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&output).unwrap(),
        serde_json::json!({"fingerprint": MAC_FP, "name": "Office Mac", "added_devices": []})
    );

    let ops = FakeOps::new(standard_devices())
        .with_unpair_reply(Err(("fed_target_unavailable".into(), "disk full".into())));
    let (result, _, _) = run_case(&ops, "Office Mac", true, false, false, "").await;
    let error = result.unwrap_err();
    assert!(error.message.contains("disk full"), "{}", error.message);
    assert!(
        error.message.contains("fed_target_unavailable"),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn unpair_filters_control_and_disguising_characters_from_names_everywhere() {
    // ESC, newline, bidi override and zero-width space are all removed.
    let raw_name = "Pho\x1b[31mne\u{202e}\u{200b}\nAdmin";
    let expected_name = fed_core::pairing::display_safe(raw_name);
    assert_eq!(expected_name, "Pho[31mneAdmin");
    let devices = serde_json::json!([
        {"fingerprint": PHONE_FP, "name": raw_name, "device_class": "phone"},
    ]);
    let ops = FakeOps::new(devices.clone());
    let (result, output, notices) = run_case(&ops, raw_name, false, false, true, "yes\n").await;
    result.unwrap();
    assert!(!notices.contains('\x1b'), "{notices:?}");
    assert!(!notices.contains('\u{202e}'), "{notices:?}");
    assert!(!notices.contains('\u{200b}'), "{notices:?}");
    assert!(!notices.contains('\r'), "{notices:?}");
    assert_eq!(
        notices.lines().count(),
        3,
        "name must not add lines: {notices:?}"
    );
    assert!(notices.contains(&expected_name), "{notices}");
    assert_eq!(output, format!("Unpaired {expected_name}. To use it here again, show a new code with `ck callosum pair --qr --class phone` and scan it on the phone.\n"));

    let ops = FakeOps::new(devices);
    let (result, output, _) = run_case(&ops, PHONE_FP, true, true, false, "").await;
    result.unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&output).unwrap(),
        serde_json::json!({"fingerprint": PHONE_FP, "name": expected_name, "added_devices": []})
    );

    // Ambiguous-choice errors also pass device names through display_safe.
    let ops = FakeOps::new(serde_json::json!([
        {"fingerprint": PHONE_FP, "name": raw_name, "device_class": "phone"},
        {"fingerprint": MAC_FP, "name": raw_name, "device_class": "phone"},
    ]));
    let (result, _, _) = run_case(&ops, raw_name, true, false, false, "").await;
    let message = result.unwrap_err().message;
    assert!(
        !message.contains('\x1b') && !message.contains('\u{202e}'),
        "{message}"
    );
    assert!(message.contains("Pho[31mneAdmin"), "{message}");
}

#[test]
fn unpair_argument_parsing_accepts_yes_in_either_position_and_refuses_extras() {
    let args = |words: &[&str]| -> Vec<OsString> { words.iter().map(OsString::from).collect() };
    assert_eq!(
        parse_args(&args(&["Office Mac"])).unwrap(),
        ("Office Mac".to_owned(), false)
    );
    assert_eq!(
        parse_args(&args(&["Office Mac", "--yes"])).unwrap(),
        ("Office Mac".to_owned(), true)
    );
    assert_eq!(
        parse_args(&args(&["--yes", "Office Mac"])).unwrap(),
        ("Office Mac".to_owned(), true)
    );
    assert!(parse_args(&args(&[]))
        .unwrap_err()
        .message
        .contains("<device>"));
    assert!(parse_args(&args(&["--yes"]))
        .unwrap_err()
        .message
        .contains("<device>"));
    for bad in [
        args(&["a", "b"]),
        args(&["Box", "--bogus"]),
        args(&["--bogus"]),
        args(&["Box", "--yes", "--yes"]),
    ] {
        assert!(parse_args(&bad).is_err(), "{bad:?}");
    }
}

const ADDED_PHONE_FP: &str = "55555555555555555555555555555555";

/// A lost laptop, the Alfonso on it and a phone that it added, and devices that
/// it has nothing to do with.
fn devices_with_added_ones() -> Value {
    serde_json::json!([
        {"fingerprint": MAC_FP, "name": "Lost laptop", "device_class": "computer", "trust": "verified",
         "remote_pairing": {"confirm_classes": ["phone", "app"],
                            "confirmed_devices": [APP_FP, ADDED_PHONE_FP, SIM_FP]}},
        {"fingerprint": APP_FP, "name": "Alfonso on laptop", "device_class": "app", "trust": "verified"},
        {"fingerprint": PHONE_FP, "name": "Pocket", "device_class": "phone", "trust": "verified"},
        {"fingerprint": ADDED_PHONE_FP, "name": "Phone", "device_class": "phone", "trust": "verified"},
        // Removed from the account since, so it doesn't stay paired.
        {"fingerprint": SIM_FP, "name": "Old phone", "device_class": "phone", "trust": "tombstoned"},
    ])
}

const ADDED_NOTICE: &str = "It added Alfonso on laptop and Phone here. They stay paired. If you no longer trust them, unpair them too: ck callosum unpair <name>\n";

#[tokio::test]
async fn unpair_warns_about_the_chosen_hub_before_confirmation_and_with_yes() {
    let mut ops = FakeOps::new(devices_with_added_ones());
    ops.hub = serde_json::json!({"fingerprint": MAC_FP});
    let warning = "Lost laptop is your main computer. Without it your computers share no rooms, Fonso moves or memories. Run `ck hub move <a computer that stays>` first.\n";

    let (result, _, notices) = run_case(&ops, MAC_FP, false, false, true, "yes\n").await;
    result.unwrap();
    assert!(notices.ends_with(&format!("{warning}{ADDED_NOTICE}Type yes to unpair: ")));

    let (result, output, notices) = run_case(&ops, MAC_FP, true, true, false, "").await;
    result.unwrap();
    assert_eq!(notices, format!("{warning}{ADDED_NOTICE}"));
    let reply: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(reply["fingerprint"], MAC_FP);

    let (result, _, notices) = run_case(&ops, PHONE_FP, true, false, false, "").await;
    result.unwrap();
    assert!(notices.is_empty());
}

/// The devices that a computer added stay paired when it is unpaired, so the
/// person reads their names before answering.
#[tokio::test]
async fn unpairing_a_computer_names_the_devices_that_it_added() {
    let ops = FakeOps::new(devices_with_added_ones());
    let (result, output, notices) =
        run_case(&ops, "Lost laptop", false, false, true, "yes\n").await;
    result.unwrap();
    assert!(
        notices.ends_with(&format!("{ADDED_NOTICE}Type yes to unpair: ")),
        "{notices}"
    );
    assert!(output.starts_with("Unpaired Lost laptop."), "{output}");
    assert_eq!(
        ops.calls().len(),
        2,
        "only the named device is unpaired: {:?}",
        ops.calls()
    );

    // One device reads as one, also while it's blocked.
    let mut devices = devices_with_added_ones();
    devices[0]["remote_pairing"]["confirmed_devices"] = serde_json::json!([APP_FP]);
    devices[1]["trust"] = serde_json::json!("suspended");
    let ops = FakeOps::new(devices);
    let (result, _, notices) = run_case(&ops, "Lost laptop", false, false, true, "yes\n").await;
    result.unwrap();
    assert!(
        notices.contains("It added Alfonso on laptop here. That device stays paired. If you no longer trust it, unpair it too: ck callosum unpair <name>\n"),
        "{notices}"
    );

    // Nothing is said where nothing stays.
    let ops = FakeOps::new(devices_with_added_ones());
    let (result, _, notices) = run_case(&ops, "Pocket", false, false, true, "yes\n").await;
    result.unwrap();
    assert!(!notices.contains("It added"), "{notices}");
}

/// Without a question the names still reach the person, on standard error, and
/// a program finds them in the reply.
#[tokio::test]
async fn unpairing_without_a_question_still_names_the_added_devices() {
    let ops = FakeOps::new(devices_with_added_ones());
    let (result, output, notices) = run_case(&ops, "Lost laptop", true, false, false, "").await;
    result.unwrap();
    assert_eq!(notices, ADDED_NOTICE);
    assert!(!output.contains("It added"), "{output}");

    let ops = FakeOps::new(devices_with_added_ones());
    let (result, output, notices) = run_case(&ops, "Lost laptop", true, true, false, "").await;
    result.unwrap();
    assert_eq!(notices, ADDED_NOTICE);
    assert_eq!(
        serde_json::from_str::<Value>(&output).unwrap(),
        serde_json::json!({
            "fingerprint": MAC_FP, "name": "Lost laptop",
            "added_devices": [
                {"name": "Alfonso on laptop", "kind": "app", "fingerprint": APP_FP},
                {"name": "Phone", "kind": "phone", "fingerprint": ADDED_PHONE_FP},
            ],
        })
    );
}

/// Unpairing a computer names the computers that came through it as well.
#[tokio::test]
async fn unpair_names_the_computers_that_this_one_introduced() {
    let laptop = "55555555555555555555555555555555";
    let mut devices = standard_devices();
    devices.as_array_mut().unwrap().extend([
        serde_json::json!({"fingerprint": laptop, "name": "Laptop", "device_class": "computer",
            "trust": "verified", "introduced_by": {"fingerprint": MAC_FP, "name": "Office Mac"}}),
        serde_json::json!({"fingerprint": APP_FP, "name": "Mini", "device_class": "computer",
            "trust": "verified", "introduced_by": {"fingerprint": SIM_FP}}),
    ]);
    let ops = FakeOps::new(devices);
    let (result, output, notices) = run_case(&ops, "Office Mac", true, true, false, "").await;
    result.unwrap();
    assert!(notices.contains("It added Laptop here."), "{notices}");
    let reply: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(
        reply["added_devices"],
        serde_json::json!([{"name": "Laptop", "kind": "computer", "fingerprint": laptop}])
    );
}
