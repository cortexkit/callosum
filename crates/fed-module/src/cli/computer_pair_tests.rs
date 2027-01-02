use super::*;
use std::sync::Mutex;

#[test]
fn device_choices_show_whole_units_since_the_last_session() {
    let now = Duration::from_secs(500_000);
    for (seconds_ago, label) in [
        (59, "last seen just now"),
        (119, "last seen 1 minute ago"),
        (359, "last seen 5 minutes ago"),
        (7199, "last seen 1 hour ago"),
        (10_800, "last seen 3 hours ago"),
        (172_799, "last seen 1 day ago"),
        (172_800, "last seen 2 days ago"),
    ] {
        let earlier = (now.as_secs() - seconds_ago) * 1000;
        let choice =
            serde_json::json!({"name":"Twin", "fingerprint":"1", "last_seen_unix_ms":earlier});
        assert_eq!(
            format_device_choices_at(&[&choice], now),
            format!("Twin (1, {label})")
        );
    }
    let account_only = serde_json::json!({"name":"Twin", "fingerprint":"2"});
    assert_eq!(format_device_choices_at(&[&account_only], now), "Twin (2)");
}

/// Answers the three calls from memory and records each request.
struct FakeOps {
    calls: Mutex<Vec<(String, Value)>>,
    events: Mutex<Option<Vec<Value>>>,
    devices: Value,
    automatic_shares: Value,
}

impl FakeOps {
    fn new(events: Vec<Value>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            events: Mutex::new(Some(events)),
            devices: serde_json::json!([
                {"fingerprint": "02d449a31fbb267c8f352e9968a79e3e", "name": "Build box",
                 "platform": "linux", "state": "available"},
                {"fingerprint": "9f72ea0cf49536e3c66c787f705186df", "name": "Office Mac",
                 "platform": "macos", "state": "paired"},
            ]),
            automatic_shares: serde_json::json!([]),
        }
    }

    fn with_devices(mut self, devices: Value) -> Self {
        self.devices = devices;
        self
    }
}

impl PairOps for FakeOps {
    async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
        self.calls
            .lock()
            .unwrap()
            .push((method.to_string(), params.clone()));
        Ok(match method {
            "callosum.pairing_candidates_read" | "callosum.devices_read" => serde_json::json!({
                "registry": "synced",
                "devices": self.devices,
                "automatic_shares": self.automatic_shares,
                "self": {"fingerprint": "33".repeat(16), "account_name": "This computer"},
            }),
            "callosum.pairing_computer_open" => {
                serde_json::json!({"window_id": 4294967297_i64, "expires_at_ms": 1})
            }
            _ => serde_json::json!({}),
        })
    }

    async fn watch(
        &self,
        _window_id: i64,
    ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
        let events = self.events.lock().unwrap().take().unwrap();
        let (sender, receiver) = tokio::sync::mpsc::channel(16);
        tokio::spawn(async move {
            for event in events {
                // Each later state waits until the answer could have been
                // typed, as a real ceremony would.
                tokio::time::sleep(Duration::from_millis(20)).await;
                if sender.send(event).await.is_err() {
                    return;
                }
            }
        });
        Ok(receiver)
    }
}

/// Refuses `method` as a computer that isn't set up to ask the person does,
/// and answers everything else like [`FakeOps`].
struct NotSetUp {
    ops: FakeOps,
    method: &'static str,
}

const NOT_SET_UP: &str = "This computer can't ask whether it's you. No change was made.";

impl PairOps for NotSetUp {
    async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
        if method == self.method {
            return Err((
                "fed_operator_confirmation_refused".into(),
                NOT_SET_UP.into(),
            ));
        }
        self.ops.call(method, params).await
    }

    async fn watch(
        &self,
        window_id: i64,
    ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
        self.ops.watch(window_id).await
    }
}

/// A person reads the daemon's sentence, not its code.
#[tokio::test]
async fn a_failed_confirmation_is_shown_without_a_code() {
    let device = serde_json::json!([{
        "name": "build", "fingerprint": "11".repeat(16), "device_class": "computer",
        "trust": "verified", "platform": "linux", "state": "available",
        "shares": [{"module": "claustrum", "share": "vault", "enabled": false}],
    }]);
    let ops = |method, events| NotSetUp {
        ops: FakeOps::new(events).with_devices(device.clone()),
        method,
    };
    let shared = set_share(
        &ops("callosum.sharing_set", vec![]),
        "build",
        "claustrum/vault",
        true,
        &mut Vec::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(shared.message, NOT_SET_UP);
    let hub = hub_command(&ops("callosum.hub_set", vec![]), "clear", None)
        .await
        .unwrap_err();
    assert_eq!(hub.message, NOT_SET_UP);

    let (typed, answers) = tokio::sync::mpsc::channel(2);
    typed.send("n\n".into()).await.unwrap();
    typed.send("y\n".into()).await.unwrap();
    let mut output = Vec::new();
    let paired = pair_computer(
        &ops(
            "callosum.pairing_computer_confirm",
            vec![
                serde_json::json!({"state": "code", "code": "082 917"}),
                serde_json::json!({"state": "failed", "reason": "confirm_failed"}),
            ],
        ),
        "build",
        None,
        &mut TypedLines::Channel(answers),
        &mut output,
    )
    .await
    .unwrap();
    assert!(!paired);
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains(NOT_SET_UP), "{output}");
    assert!(output.contains("Pairing failed. If the other"), "{output}");
    assert!(!output.contains("(confirm_failed)"), "{output}");
}

#[tokio::test]
async fn hub_cli_uses_direct_inventory_and_resolves_fingerprints_before_names() {
    let ops = FakeOps::new(vec![]).with_devices(serde_json::json!([
        {"name": "build", "fingerprint": "11".repeat(16), "device_class": "computer", "trust": "verified"},
        {"name": "11".repeat(16), "fingerprint": "22".repeat(16), "device_class": "computer", "trust": "verified"}
    ]));
    hub_command(&ops, "set", Some(&"11".repeat(16)))
        .await
        .unwrap();
    assert_eq!(
        ops.calls.lock().unwrap().last().unwrap(),
        &(
            "callosum.hub_set".into(),
            serde_json::json!({"fingerprint": "11".repeat(16)})
        )
    );
    hub_command(&ops, "set", Some("self")).await.unwrap();
    assert_eq!(
        ops.calls.lock().unwrap().last().unwrap().1,
        serde_json::json!({"self": true})
    );
    hub_command(&ops, "set", Some(&"33".repeat(16)))
        .await
        .unwrap();
    assert_eq!(
        ops.calls.lock().unwrap().last().unwrap().1,
        serde_json::json!({"fingerprint": "33".repeat(16)})
    );
    hub_command(&ops, "clear", None).await.unwrap();
    assert_eq!(
        ops.calls.lock().unwrap().last().unwrap().1,
        serde_json::json!({"clear": true})
    );
    assert_eq!(
        hub_show(&hub_command(&ops, "show", None).await.unwrap().value),
        (serde_json::json!({"hub": null}), vec![])
    );
    let ambiguous = FakeOps::new(vec![]).with_devices(serde_json::json!([
        {"name": "build", "fingerprint": "11".repeat(16), "device_class": "computer", "trust": "verified"},
        {"name": "build", "fingerprint": "22".repeat(16), "device_class": "computer", "trust": "verified"}
    ]));
    let error = hub_command(&ambiguous, "set", Some("build"))
        .await
        .unwrap_err();
    assert!(error.message.contains(&"11".repeat(16)) && error.message.contains(&"22".repeat(16)));
    assert_eq!(ambiguous.calls.lock().unwrap().len(), 1);
}

#[test]
fn hub_cli_shows_conflicts_and_how_to_reach_an_unpaired_hub() {
    let inventory = serde_json::json!({
        "hub": null,
        "unpaired_hub": {"fingerprint": "11".repeat(16), "name": "Workshop"},
        "devices": [{
            "name": "Other's computer", "fingerprint": "22".repeat(16),
            "device_class": "computer", "trust": "verified",
            "hub_conflict": {"their_hub_fingerprint": "22".repeat(16)},
        }],
    });
    let (json, lines) = hub_show(&inventory);
    assert_eq!(json, serde_json::json!({"hub": null}));
    assert_eq!(
        lines[0],
        "Pair with Workshop, or run `ck hub move <this computer>`."
    );
    assert!(lines[1].starts_with("Two main computers: Other's computer uses"));
    assert!(lines[2].ends_with(&format!("ck hub join {}", "22".repeat(16))));
    assert!(lines[3].ends_with(&format!("ck hub join {}", "11".repeat(16))));

    let mut inventory = inventory;
    for (reason, advice) in [
        ("never_paired", "Pair with Workshop, or run `ck hub move <this computer>`."),
        ("unpaired", "Pair with Workshop again, or run `ck hub move <this computer>`."),
        ("removed", "Your main computer Workshop was removed from your account. Run `ck hub move <this computer>`."),
        ("future_reason", "Pair with Workshop, or run `ck hub move <this computer>`."),
    ] {
        inventory["unpaired_hub"]["reason"] = reason.into();
        let (body, shown) = hub_show(&inventory);
        assert_eq!(body, json, "{reason} must not change the command's JSON");
        assert_eq!(shown[0], advice);
        assert_eq!(shown[1..], lines[1..]);
    }
}

#[test]
fn hub_show_names_the_main_computer_and_says_whether_it_is_connected() {
    let (own, studio) = ("11".repeat(16), "22".repeat(16));
    for (chosen, tunnel, expected) in [
        (&own, "away", "This computer is its own main computer."),
        (&studio, "established", "Your main computer is Studio."),
        (
            &studio,
            "away",
            "Your main computer is Studio. It isn't connected at the moment.",
        ),
    ] {
        let inventory = serde_json::json!({
            "hub": {"fingerprint": chosen}, "self": {"fingerprint": own},
            "devices": [{"name": "Studio", "fingerprint": studio, "device_class": "computer",
                "trust": "verified", "tunnel": tunnel}],
        });
        let (json, lines) = hub_show(&inventory);
        assert_eq!(json, serde_json::json!({"hub": inventory["hub"]}));
        assert_eq!(lines, [expected]);
    }
}

#[test]
fn hub_conflict_does_not_suggest_setting_an_ineligible_hub() {
    let theirs = "33".repeat(16);
    let inventory = serde_json::json!({"hub": {"fingerprint": "11".repeat(16)}, "devices": [
        {"name": "Teammate", "fingerprint": "22".repeat(16), "trust": "verified", "device_class": "computer",
         "hub_conflict": {"their_hub_fingerprint": theirs, "their_hub_name": "Workshop"}},
        {"name": "Workshop", "fingerprint": theirs, "trust": "suspended", "device_class": "computer"},
    ]});
    let (_, lines) = hub_show(&inventory);
    assert_eq!(
        lines[1],
        "To switch this computer, pair with Workshop first."
    );
}

#[tokio::test]
async fn hub_edits_report_the_resulting_state_instead_of_an_empty_ack() {
    let fingerprint = "11".repeat(16);
    let ops = FakeOps::new(vec![]).with_devices(serde_json::json!([
        {"name": "build", "fingerprint": fingerprint, "trust": "verified", "device_class": "computer"},
    ]));
    for (action, wanted, expected) in [
        (
            "set",
            Some(fingerprint.as_str()),
            "The main computer is now build.",
        ),
        (
            "set",
            Some("self"),
            "This computer is now its own main computer.",
        ),
        ("clear", None, "No main computer is chosen now."),
    ] {
        let mut output = Vec::new();
        run_hub_with_ops(&ops, action, wanted, false, &mut output)
            .await
            .unwrap();
        assert_eq!(String::from_utf8(output).unwrap().trim_end(), expected);
        let mut output = Vec::new();
        run_hub_with_ops(&ops, action, wanted, true, &mut output)
            .await
            .unwrap();
        assert_eq!(String::from_utf8(output).unwrap().trim_end(), "{}");
    }
}

#[tokio::test]
async fn hub_set_name_ignores_a_phone_with_the_same_name() {
    let ops = FakeOps::new(vec![]).with_devices(serde_json::json!([
        {"name": "build", "fingerprint": "11".repeat(16), "trust": "verified", "device_class": "computer"},
        {"name": "build", "fingerprint": "22".repeat(16), "trust": "verified", "device_class": "phone"},
    ]));
    hub_command(&ops, "set", Some("build")).await.unwrap();
    assert_eq!(
        ops.calls.lock().unwrap()[1].1["fingerprint"],
        "11".repeat(16)
    );
}

#[test]
fn hub_cli_does_not_offer_to_switch_to_an_unpaired_other_hub() {
    let ours = "11".repeat(16);
    let theirs = "33".repeat(16);
    for (name, label) in [(Some("Workshop"), "Workshop"), (None, theirs.as_str())] {
        let mut conflict = serde_json::json!({"their_hub_fingerprint": theirs});
        if let Some(name) = name {
            conflict["their_hub_name"] = serde_json::json!(name);
        }
        let inventory = serde_json::json!({
            "hub": {"fingerprint": ours, "source": "self"},
            "devices": [
                {"name": "Teammate", "fingerprint": "22".repeat(16), "device_class": "computer", "trust": "verified", "hub_conflict": conflict},
                {"name": theirs, "fingerprint": "44".repeat(16), "device_class": "computer", "trust": "verified"},
            ],
        });
        let (json, lines) = hub_show(&inventory);
        assert_eq!(json, serde_json::json!({"hub": inventory["hub"]}));
        assert_eq!(
            lines[1],
            format!("To switch this computer, pair with {label} first.")
        );
        assert_eq!(
            lines[0],
            format!("Two main computers: Teammate uses {label} ({theirs}).")
        );
        assert_eq!(
            lines[2],
            format!("To keep this computer's choice, run on Teammate: ck hub join {ours}")
        );
    }
}

#[tokio::test(start_paused = true)]
async fn pair_computer_prints_the_code_takes_a_typed_answer_and_reports_the_outcome() {
    let ops = FakeOps::new(vec![
        serde_json::json!({"state": "waiting_for_device"}),
        serde_json::json!({"state": "waiting_for_device", "peer_still_paired": true}),
        serde_json::json!({"state": "connecting", "peer_still_paired": true}),
        serde_json::json!({"state": "connecting"}),
        serde_json::json!({"state": "code", "code": "082 917", "confirm_by_ms": 1}),
        serde_json::json!({"state": "paired", "name": "Build box", "confirmed_with": "prompt"}),
    ]);
    let (sender, answers) = tokio::sync::mpsc::channel(4);
    sender.send("y\n".to_string()).await.unwrap();
    sender.send("y\n".to_string()).await.unwrap();
    let mut output = Vec::new();
    let paired = pair_computer(
        &ops,
        "Build box",
        None,
        &mut TypedLines::Channel(answers),
        &mut output,
    )
    .await
    .unwrap();
    assert!(paired);
    let output = String::from_utf8(output).unwrap();
    let hint = "Build box still has this computer as paired. Run this there, then pair again there: ck callosum unpair 33333333333333333333333333333333";
    assert!(
        output.starts_with(&format!(
            "{ADD_DEVICES}Waiting for the other computer…\n{hint}\n"
        )),
        "{output}"
    );
    assert_eq!(output.matches(hint).count(), 1, "{output}");
    assert!(output.contains("Connecting…"), "{output}");
    assert!(output.contains("Code: 082 917"), "{output}");
    assert!(
        output.contains("Paired with Build box on this computer."),
        "{output}"
    );
    let calls = ops.calls.lock().unwrap();
    assert_eq!(
        calls[1],
        (
            "callosum.pairing_computer_open".to_string(),
            serde_json::json!({"fingerprint": "02d449a31fbb267c8f352e9968a79e3e"})
        )
    );
    assert_eq!(
        calls[2],
        ("callosum.devices_read".to_string(), serde_json::json!({}))
    );
    assert_eq!(
        calls[3],
        (
            "callosum.pairing_computer_confirm".to_string(),
            serde_json::json!({"window_id": 4294967297_i64, "match": true, "allow_remote_pairing": true, "allow_introductions": true})
        )
    );
}

#[tokio::test]
async fn pair_computer_refuses_a_paired_computer_before_opening_a_window() {
    let ops = FakeOps::new(vec![]);
    let (_sender, answers) = tokio::sync::mpsc::channel(1);
    let error = pair_computer(
        &ops,
        "Office Mac",
        None,
        &mut TypedLines::Channel(answers),
        &mut Vec::new(),
    )
    .await
    .unwrap_err();
    assert!(error.message.contains("only an available computer"));
    assert_eq!(ops.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn pair_computer_names_unpair_only_for_a_paired_computer() {
    let fingerprint = "9f72ea0cf49536e3c66c787f705186df";
    for (state, hint) in [
        (
            "paired",
            " To pair it again, first run ck callosum unpair 9f72ea0cf49536e3c66c787f705186df.",
        ),
        ("unavailable", ""),
    ] {
        let ops = FakeOps::new(vec![]).with_devices(serde_json::json!([
            {"fingerprint": fingerprint, "name": "Off\u{200b}ice", "state": state},
        ]));
        let (_sender, answers) = tokio::sync::mpsc::channel(1);
        let error = pair_computer(
            &ops,
            "Off\u{200b}ice",
            None,
            &mut TypedLines::Channel(answers),
            &mut Vec::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.message,
            format!("Office is {state}; only an available computer can be paired.{hint}")
        );
    }
}

#[tokio::test]
async fn pair_computer_lists_connected_computers_of_one_name_first() {
    let row = |fingerprint: &str, more: Value| {
        let mut row = serde_json::json!({"fingerprint": fingerprint, "name": "Office",
            "platform": "macos", "state": "available"});
        row.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        row
    };
    let ops = FakeOps::new(vec![]).with_devices(serde_json::json!([
        row(
            "aa",
            serde_json::json!({"online": false, "last_seen_ms": 5})
        ),
        row("bb", serde_json::json!({})),
        row("cc", serde_json::json!({"online": true})),
    ]));
    let (_sender, answers) = tokio::sync::mpsc::channel(1);
    let error = pair_computer(
        &ops,
        "Office",
        None,
        &mut TypedLines::Channel(answers),
        &mut Vec::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.message,
        "3 computers are named \"Office\"; name one by fingerprint: \
         cc (macos), aa (macos, not connected now), bb (macos)"
    );
}

#[tokio::test]
async fn share_resolves_inventory_and_calls_the_daemon_for_on_and_off() {
    for enabled in [true, false] {
        let ops = FakeOps::new(vec![]);
        let mut output = Vec::new();
        set_share(&ops, "Office Mac", "claustrum/vault", enabled, &mut output)
            .await
            .unwrap();
        assert_eq!(
            *ops.calls.lock().unwrap(),
            vec![
                ("callosum.devices_read".into(), serde_json::json!({})),
                (
                    "callosum.sharing_set".into(),
                    serde_json::json!({"fingerprint":"9f72ea0cf49536e3c66c787f705186df","module":"claustrum","share":"vault","enabled":enabled})
                ),
            ]
        );
    }
}

#[tokio::test]
async fn share_reports_changed_and_nothing_changed_lines() {
    for enabled in [true, false] {
        let state = if enabled { "on" } else { "off" };
        let ops = FakeOps::new(vec![]);
        let mut output = Vec::new();
        set_share(&ops, "Office Mac", "claustrum/vault", enabled, &mut output)
            .await
            .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(
            text.contains(&format!(
                "Office Mac (9f72ea0c) sharing claustrum/vault is now {state}."
            )),
            "{text}"
        );
        assert_eq!(ops.calls.lock().unwrap().len(), 2);
        let ops = FakeOps::new(vec![]).with_devices(serde_json::json!([
            {"fingerprint": "9f72ea0cf49536e3c66c787f705186df", "name": "Office Mac",
             "shares": [{"module": "claustrum", "share": "vault", "enabled": enabled}]},
        ]));
        let mut output = Vec::new();
        set_share(&ops, "Office Mac", "claustrum/vault", enabled, &mut output)
            .await
            .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(
            text.contains(&format!(
                "Nothing changed: Office Mac (9f72ea0c) sharing claustrum/vault is already {state}."
            )),
            "{text}"
        );
        assert_eq!(
            *ops.calls.lock().unwrap(),
            vec![("callosum.devices_read".into(), serde_json::json!({}))]
        );
    }
}

#[tokio::test]
async fn share_on_reapproves_an_enabled_switch_that_needs_review() {
    let ops = FakeOps::new(vec![]).with_devices(serde_json::json!([
        {"fingerprint": "9f72ea0cf49536e3c66c787f705186df", "name": "Office Mac",
         "shares": [{"module": "ckbus", "share": "hub", "enabled": true, "needs_review": true}]}
    ]));
    let mut output = Vec::new();
    set_share(&ops, "Office Mac", "ckbus/hub", true, &mut output)
        .await
        .unwrap();
    assert_eq!(ops.calls.lock().unwrap()[1].0, "callosum.sharing_set");
    assert!(!String::from_utf8(output)
        .unwrap()
        .contains("Nothing changed"));
}

#[tokio::test]
async fn share_rejects_unknown_device_and_invalid_switch_paths() {
    let ops = FakeOps::new(vec![]);
    assert!(
        set_share(&ops, "unknown", "claustrum/vault", true, &mut Vec::new())
            .await
            .is_err()
    );
    assert_eq!(ops.calls.lock().unwrap().len(), 1);
    for path in ["vault", "/vault", "claustrum/", "claustrum/vault/other"] {
        assert!(set_share(&ops, "Office Mac", path, true, &mut Vec::new())
            .await
            .is_err());
    }
    assert_eq!(ops.calls.lock().unwrap().len(), 1);
    assert!(run_share(&["Office Mac".into(), "claustrum/vault".into(), "yes".into()]).is_err());
}

#[tokio::test]
async fn share_ambiguous_name_lists_fingerprints_without_writing() {
    for enabled in [true, false] {
        let ops = FakeOps::new(vec![]).with_devices(serde_json::json!([
            {"fingerprint": "02d449a31fbb267c8f352e9968a79e3e", "name": "Office Mac", "state": "paired"},
            {"fingerprint": "9f72ea0cf49536e3c66c787f705186df", "name": "Office Mac", "state": "paired"},
        ]));
        let error = set_share(
            &ops,
            "Office Mac",
            "claustrum/vault",
            enabled,
            &mut Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(
            error
                .message
                .contains("Office Mac (02d449a31fbb267c8f352e9968a79e3e)"),
            "{}",
            error.message
        );
        assert!(
            error
                .message
                .contains("Office Mac (9f72ea0cf49536e3c66c787f705186df)"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("pass the fingerprint"),
            "{}",
            error.message
        );
        assert_eq!(
            *ops.calls.lock().unwrap(),
            vec![("callosum.devices_read".into(), serde_json::json!({}))]
        );
    }
}

#[tokio::test]
async fn share_fingerprint_selects_one_of_same_named_peers_and_wins_over_names() {
    let fingerprint = "9f72ea0cf49536e3c66c787f705186df";
    for other_name in ["Office Mac", fingerprint] {
        for enabled in [true, false] {
            let ops = FakeOps::new(vec![]).with_devices(serde_json::json!([
                {"fingerprint": "02d449a31fbb267c8f352e9968a79e3e", "name": other_name, "state": "paired"},
                {"fingerprint": fingerprint, "name": "Office Mac", "state": "paired"},
            ]));
            set_share(
                &ops,
                fingerprint,
                "claustrum/vault",
                enabled,
                &mut Vec::new(),
            )
            .await
            .unwrap();
            assert_eq!(
                *ops.calls.lock().unwrap(),
                vec![
                    ("callosum.devices_read".into(), serde_json::json!({})),
                    (
                        "callosum.sharing_set".into(),
                        serde_json::json!({"fingerprint":fingerprint,"module":"claustrum","share":"vault","enabled":enabled})
                    ),
                ]
            );
        }
    }
}

#[test]
fn share_without_arguments_names_the_missing_fingerprint() {
    let error = run_share(&[]).unwrap_err();
    assert!(error
        .message
        .contains("missing required argument <fingerprint>"));
}

/// Closed input (Ctrl-D, or stdin redirected from nothing) is not a bad
/// answer: reading it again returns at once, so re-prompting would spin and
/// flood the output. The ceremony keeps waiting for its outcome instead, and
/// no answer is sent.
#[tokio::test]
async fn pair_computer_with_closed_input_waits_for_the_outcome_without_reprompting() {
    let ops = FakeOps::new(vec![
        serde_json::json!({"state": "code", "code": "082 917", "confirm_by_ms": 1}),
        serde_json::json!({"state": "expired"}),
    ]);
    let (sender, answers) = tokio::sync::mpsc::channel::<String>(1);
    drop(sender);
    let mut output = Vec::new();
    let paired = pair_computer(
        &ops,
        "Build box",
        None,
        &mut TypedLines::Channel(answers),
        &mut output,
    )
    .await
    .unwrap();
    assert!(!paired);
    let output = String::from_utf8(output).unwrap();
    assert_eq!(output.matches("Type y or n").count(), 0, "{output}");
    assert!(output.contains("the pairing expired"), "{output}");
    assert!(
        ops.calls
            .lock()
            .unwrap()
            .iter()
            .all(|(method, _)| method != "callosum.pairing_computer_confirm"),
        "no answer was typed, so none is sent"
    );
}

/// Each computer commits its own grant. The one that committed reports only
/// that, says the other hasn't confirmed, and gives the recovery that works
/// when the other side failed: unpair here first. The side that failed says
/// the same from its end.
#[tokio::test(start_paused = true)]
async fn pair_computer_reports_only_the_local_grant_and_the_working_recovery() {
    for (last, expected, refused) in [
        (
            serde_json::json!({"state": "paired", "name": "Build box", "confirmed_with": "prompt"}),
            [
                "Paired with Build box on this computer.",
                "Build box hasn't confirmed that it paired too",
                "unpair Build box here first",
            ],
            "Start again on both computers.",
        ),
        (
            serde_json::json!({"state": "failed", "reason": "device_changed"}),
            [
                "Pairing failed (device_changed).",
                "If the other computer reports that it paired",
                "unpair this computer there first",
            ],
            "Pairing failed (device_changed). Start again on both computers.",
        ),
    ] {
        let ops = FakeOps::new(vec![
            serde_json::json!({"state": "code", "code": "082 917", "confirm_by_ms": 1}),
            last,
        ]);
        let (sender, answers) = tokio::sync::mpsc::channel(4);
        sender.send("y\n".to_string()).await.unwrap();
        sender.send("y\n".to_string()).await.unwrap();
        let mut output = Vec::new();
        pair_computer(
            &ops,
            "Build box",
            None,
            &mut TypedLines::Channel(answers),
            &mut output,
        )
        .await
        .unwrap();
        let output = String::from_utf8(output).unwrap();
        for line in expected {
            assert!(output.contains(line), "{output}");
        }
        assert!(!output.contains(refused), "{output}");
    }
}

/// Answers `callosum.devices_read` with one reply after the other, the last one
/// again and again, and everything else like [`FakeOps`].
struct Inventories {
    ops: FakeOps,
    replies: Mutex<Vec<Result<Value, (String, String)>>>,
}

impl PairOps for Inventories {
    async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
        if method != "callosum.devices_read" {
            return self.ops.call(method, params).await;
        }
        let mut replies = self.replies.lock().unwrap();
        if replies.len() > 1 {
            replies.remove(0)
        } else {
            replies[0].clone()
        }
    }

    async fn watch(
        &self,
        window_id: i64,
    ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
        self.ops.watch(window_id).await
    }
}

/// A connection proves that the other computer paired too, so the person reads
/// the recovery only when none came.
#[tokio::test(start_paused = true)]
async fn pair_computer_leaves_out_the_recovery_once_the_other_computer_connects() {
    let tunnel = |fingerprint: &str, tunnel: &str| {
        Ok(serde_json::json!({"devices": [{"fingerprint": fingerprint, "tunnel": tunnel}]}))
    };
    let build_box = "02d449a31fbb267c8f352e9968a79e3e";
    let other = "9f72ea0cf49536e3c66c787f705186df";
    for (replies, connected) in [
        (
            vec![
                tunnel(build_box, "dialing"),
                Err(("fed_target_unavailable".into(), "busy".into())),
                tunnel(build_box, "established"),
            ],
            true,
        ),
        (vec![tunnel(build_box, "dialing")], false),
        (vec![tunnel(other, "established")], false),
    ] {
        let ops = Inventories {
            ops: FakeOps::new(vec![
                serde_json::json!({"state": "code", "code": "082 917"}),
                serde_json::json!({"state": "paired", "name": "Build box"}),
            ]),
            replies: Mutex::new(replies),
        };
        let (sender, answers) = tokio::sync::mpsc::channel(1);
        sender.send("y\n".to_string()).await.unwrap();
        let mut output = Vec::new();
        assert!(pair_computer(
            &ops,
            "Build box",
            Some(true),
            &mut TypedLines::Channel(answers),
            &mut output,
        )
        .await
        .unwrap());
        let output = String::from_utf8(output).unwrap();
        assert_eq!(
            output.ends_with(
                "Waiting for Build box to connect…\nBuild box paired too, and it's connected.\n"
            ),
            connected,
            "{output}"
        );
        assert_eq!(output.contains("hasn't confirmed"), !connected, "{output}");
    }
}

/// Other commands show a computer by the name that it has here. Typed into this
/// one, it finds the same computer, unless the account doesn't have it any more.
#[tokio::test(start_paused = true)]
async fn pair_computer_accepts_the_name_that_a_computer_has_here() {
    let first = "9f72ea0cf49536e3c66c787f705186df";
    let second = "02d449a31fbb267c8f352e9968a79e3e";
    let in_account = |fingerprint: &str| {
        serde_json::json!({"fingerprint": fingerprint, "name": "server", "platform": "linux",
            "state": "available"})
    };
    for (account, found) in [
        (vec![in_account(first), in_account(second)], true),
        (vec![in_account(first)], false),
    ] {
        let ops = Inventories {
            ops: FakeOps::new(vec![
                serde_json::json!({"state": "code", "code": "082 917"}),
                serde_json::json!({"state": "paired", "name": "server"}),
            ])
            .with_devices(Value::Array(account)),
            replies: Mutex::new(vec![Ok(serde_json::json!({"devices": [
                {"fingerprint": first, "name": "server"},
                {"fingerprint": second, "name": "server-2", "tunnel": "established"},
            ]}))]),
        };
        let (sender, answers) = tokio::sync::mpsc::channel(1);
        sender.send("y\n".to_string()).await.unwrap();
        let result = pair_computer(
            &ops,
            "server-2",
            Some(true),
            &mut TypedLines::Channel(answers),
            &mut Vec::new(),
        )
        .await;
        let calls = ops.ops.calls.lock().unwrap().clone();
        let opened = calls
            .iter()
            .find(|(method, _)| method == "callosum.pairing_computer_open");
        if found {
            assert!(result.unwrap());
            assert_eq!(opened.unwrap().1["fingerprint"], second);
        } else {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("no computer named \"server-2\""), "{error}");
            assert!(opened.is_none());
        }
    }
}

/// Each computer picks itself as the hub while it's alone, so the first pairing
/// is where a person meets the question which one to keep.
#[tokio::test(start_paused = true)]
async fn pair_computer_says_that_both_computers_have_a_hub() {
    let build_box = "02d449a31fbb267c8f352e9968a79e3e";
    let own = "33".repeat(16);
    let ops = Inventories {
        ops: FakeOps::new(vec![
            serde_json::json!({"state": "code", "code": "082 917"}),
            serde_json::json!({"state": "paired", "name": "Build box"}),
        ]),
        replies: Mutex::new(vec![Ok(serde_json::json!({
            "hub": {"fingerprint": own},
            "self": {"fingerprint": own, "account_name": "Laptop"},
            "devices": [{
                "fingerprint": build_box, "name": "Build box", "tunnel": "established",
                "device_class": "computer", "trust": "verified",
                "hub_conflict": {"their_hub_fingerprint": build_box},
            }],
        }))]),
    };
    let (sender, answers) = tokio::sync::mpsc::channel(1);
    sender.send("y\n".to_string()).await.unwrap();
    let mut output = Vec::new();
    pair_computer(
        &ops,
        "Build box",
        Some(true),
        &mut TypedLines::Channel(answers),
        &mut output,
    )
    .await
    .unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(
        output.ends_with(&format!(
            "it's connected.\n\nEach of the two computers is a main computer of its own. Keep one of them, so that what your computers share reaches both.\nTo switch this computer, run: ck hub join {build_box}\nTo keep this computer's choice, run on Build box: ck hub join {own}\n"
        )),
        "{output}"
    );
}

/// Another device paired here has the computer's ID: the person reads what to do
/// if it's the computer's old entry, and what if the computer is a copy. The
/// other computer says where to look.
#[tokio::test(start_paused = true)]
async fn pair_computer_names_the_old_device_and_the_other_computer_points_here() {
    const OLD: &str = "9f72ea0cf49536e3c66c787f705186df";
    for (last, expected) in [
        (
            serde_json::json!({"state": "failed", "reason": "machine_already_paired",
                "old_device": {"name": "Old box", "fingerprint": OLD}}),
            format!("Not paired: Build box has the same computer ID as \"Old box\", which is paired here. If you set Build box up again, unpair the old entry first: ck callosum unpair {OLD}. If Build box is a copy of \"Old box\", CortexKit can't use the copy as a computer of its own: install it on a system that never had CortexKit. If Build box reports that it paired, unpair this computer there too. Then start again on both computers.\n"),
        ),
        (
            serde_json::json!({"state": "failed", "reason": "machine_already_paired"}),
            "Not paired: Build box had the same computer ID as a device that was paired here. If Build box reports that it paired, unpair this computer there too. Then start again on both computers.\n".to_owned(),
        ),
        (
            serde_json::json!({"state": "failed", "reason": "machine_already_paired", "this_computer": true}),
            "Not paired: Build box has this computer's ID, so one of the two is a copy of the other. CortexKit can't use the copy as a computer of its own: install it on a system that never had CortexKit. If Build box reports that it paired, unpair this computer there.\n".to_owned(),
        ),
        (
            serde_json::json!({"state": "failed", "reason": "peer_failed"}),
            "Not paired: Build box couldn't finish the pairing, or the connection to it was lost. See there for the reason. If Build box reports that it paired, unpair this computer there first. Then start again on both computers.\n".to_owned(),
        ),
        (
            serde_json::json!({"state": "paired", "name": "Build box", "confirmed_with": "prompt"}),
            "Build box hasn't confirmed that it paired too: if it reports that pairing failed, unpair Build box here first (in the desktop app: Computers, then Unpair) and do what Build box says. Then start again on both computers.\n".to_owned(),
        ),
    ] {
        let ops = FakeOps::new(vec![
            serde_json::json!({"state": "code", "code": "082 917", "confirm_by_ms": 1}),
            last,
        ]);
        let (sender, answers) = tokio::sync::mpsc::channel(4);
        sender.send("y\n".to_string()).await.unwrap();
        sender.send("y\n".to_string()).await.unwrap();
        let mut output = Vec::new();
        pair_computer(
            &ops,
            "Build box",
            None,
            &mut TypedLines::Channel(answers),
            &mut output,
        )
        .await
        .unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.ends_with(&expected), "{output}");
    }
}

/// The success line says what the new computer can already use: the
/// automatic shares pairing turned on, by their labels. Only with none does
/// it say the computer can't use anything yet.
#[tokio::test(start_paused = true)]
async fn pair_computer_success_lists_the_automatic_shares() {
    for (shares, before, expected, refused) in [
        (
            serde_json::json!([
                {"module": "claustrum", "share": "vault", "label": "Credential Vault",
                 "description": "Read and write shared secrets"},
                {"module": "ckbus", "share": "hub", "label": "Message hub"},
            ]),
            "same code.\nOnce paired, \"Build box\" can use these here: Credential Vault, Message hub.\nDo they match?",
            "It can use these here now: Credential Vault, Message hub.",
            "can't use anything",
        ),
        (
            serde_json::json!([]),
            "same code.\nDo they match?",
            "It can't use anything here until you turn sharing on.",
            "can use these here",
        ),
    ] {
        let mut ops = FakeOps::new(vec![
            serde_json::json!({"state": "code", "code": "082 917", "confirm_by_ms": 1}),
            serde_json::json!({"state": "paired", "name": "Build box", "confirmed_with": "prompt"}),
        ]);
        ops.automatic_shares = shares;
        let (sender, answers) = tokio::sync::mpsc::channel(4);
        sender.send("y\n".to_string()).await.unwrap();
        let mut output = Vec::new();
        assert!(pair_computer(
            &ops,
            "Build box",
            Some(false),
            &mut TypedLines::Channel(answers),
            &mut output
        )
        .await
        .unwrap());
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains(before), "{output}");
        assert!(output.contains(expected), "{output}");
        assert!(!output.contains(refused), "{output}");
    }
}

#[tokio::test(start_paused = true)]
async fn pair_computer_names_the_replacement_and_confirms_its_fingerprint_only_on_yes() {
    let fingerprint = "22".repeat(16);
    let warning = "is already paired here and has the same computer ID. If you set that computer up again, this pairing takes its place. If it's a copy of a computer that you still use, answer that the codes don't match.";
    for (state, matched, replaced, old_name) in [
        ("code", true, true, "Earlier box"),
        ("peer_confirmed", true, false, "Earlier box"),
        ("code", false, false, "Build box"),
    ] {
        let old = serde_json::json!({"name": old_name, "fingerprint": fingerprint});
        let mut terminal = if matched {
            serde_json::json!({"state": "paired", "name": "Build box", "confirmed_with": "prompt"})
        } else {
            serde_json::json!({"state": "declined", "by": "here"})
        };
        if replaced {
            terminal["took_place_of"] = old.clone();
        }
        let ops = FakeOps::new(vec![
            serde_json::json!({"state": state, "code": "082 917", "confirm_by_ms": 1, "takes_place_of": old}),
            terminal,
        ]);
        let (sender, answers) = tokio::sync::mpsc::channel(1);
        sender
            .send(if matched { "y\n" } else { "n\n" }.into())
            .await
            .unwrap();
        let mut output = Vec::new();
        assert_eq!(
            pair_computer(
                &ops,
                "Build box",
                Some(false),
                &mut TypedLines::Channel(answers),
                &mut output
            )
            .await
            .unwrap(),
            matched
        );
        let output = String::from_utf8(output).unwrap();
        let warning = format!("\"{old_name}\" {warning}");
        assert!(output.find(&warning).unwrap() < output.find("Do they match?").unwrap());
        assert_eq!(
            output.contains("Both entries are called \"Build box\". The new one has the key "),
            old_name == "Build box"
        );
        assert_eq!(
            output.contains(", the earlier one 2222 2222.\n"),
            old_name == "Build box"
        );
        assert_eq!(
            output.contains("The earlier pairing with \"Earlier box\" has ended."),
            replaced
        );
        let calls = ops.calls.lock().unwrap();
        let (_, answer) = calls
            .iter()
            .find(|(method, _)| method == "callosum.pairing_computer_confirm")
            .unwrap();
        assert_eq!(answer["match"], matched);
        assert_eq!(
            answer["take_place_of"].as_str(),
            matched.then_some(fingerprint.as_str())
        );
    }
}

#[test]
fn lookup_device_returns_typed_outcomes_and_resolve_device_keeps_messages() {
    let fp2 = "22".repeat(16);
    let devices = vec![
        serde_json::json!({"name": "Same name", "fingerprint": "11".repeat(16)}),
        serde_json::json!({"name": "Same name", "fingerprint": fp2.clone()}),
        serde_json::json!({"name": "Only one", "fingerprint": "33".repeat(16)}),
        serde_json::json!({"name": fp2.clone(), "fingerprint": "44".repeat(16)}),
    ];
    match lookup_device(&devices, "Only one") {
        DeviceLookup::Found(device) => assert_eq!(device["fingerprint"], "33".repeat(16)),
        _ => panic!("unique name must be Found"),
    }
    assert!(matches!(
        lookup_device(&devices, "Missing computer"),
        DeviceLookup::Unknown
    ));
    // A name that looks like another device's fingerprint loses to the fingerprint.
    match lookup_device(&devices, &fp2) {
        DeviceLookup::Found(device) => assert_eq!(device["fingerprint"], fp2),
        _ => panic!("exact fingerprint must win over a name"),
    }
    match lookup_device(&devices, "Same name") {
        DeviceLookup::Ambiguous(matches) => {
            assert_eq!(matches.len(), 2);
            assert_eq!(matches[0]["fingerprint"], "11".repeat(16));
            assert_eq!(matches[1]["fingerprint"], fp2);
        }
        _ => panic!("shared name must be Ambiguous"),
    }
    let error = resolve_device(&devices, "Same name", "paired device").unwrap_err();
    assert!(
        error
            .message
            .contains("name matches more than one paired device"),
        "{error}"
    );
    assert!(
        error.message.contains(&"11".repeat(16)) && error.message.contains(&fp2),
        "{error}"
    );
}

/// While this computer asks for the person's password in the same terminal,
/// a read of ours would take it. So there is one read for each wait for a line,
/// and none in between.
#[tokio::test]
async fn the_terminal_is_read_only_while_a_line_is_waited_for() {
    use std::cell::RefCell;
    type Reader = tokio::sync::oneshot::Sender<std::io::Result<String>>;
    thread_local!(static READERS: RefCell<Vec<Reader>> = const { RefCell::new(Vec::new()) });
    fn start() -> std::io::Result<LineRead> {
        let (send, receive) = tokio::sync::oneshot::channel();
        READERS.with_borrow_mut(|readers| readers.push(send));
        Ok(receive)
    }
    let started = || READERS.with_borrow(Vec::len);
    let type_line = |line: &str| {
        let reader = READERS.with_borrow_mut(|readers| readers.pop().unwrap());
        reader.send(Ok(line.to_owned())).unwrap();
    };

    let mut lines = TypedLines::Terminal {
        start,
        reading: None,
    };
    assert_eq!(started(), 0);
    // Another event ends the first two waits. The third gets the line.
    for _ in 0..2 {
        let mut next = std::pin::pin!(lines.next());
        assert!(futures_util::poll!(next.as_mut()).is_pending());
        assert_eq!(started(), 1);
    }
    type_line("y\n");
    assert_eq!(lines.next().await.as_deref(), Some("y\n"));
    assert_eq!(started(), 0, "nothing is read after the answer");

    let mut next = std::pin::pin!(lines.next());
    assert!(futures_util::poll!(next.as_mut()).is_pending());
    type_line("");
    assert_eq!(next.await, None, "the input was closed");
}

const ADD_DEVICES: &str = "Let \"Build box\" also add your phones, Alfonso and your other computers to this computer?\nYou need this to use this computer from Alfonso there, and to confirm things for it. [y/n]: ";

/// Run the ceremony with these typed lines, after which the input is closed.
/// Returns the confirmations sent and the output.
async fn answer(
    allow: Option<bool>,
    typed: &[&str],
    events: Vec<Value>,
) -> (bool, Vec<Value>, String) {
    let ops = FakeOps::new(events);
    let (sender, answers) = tokio::sync::mpsc::channel(8);
    for line in typed {
        sender.send(format!("{line}\n")).await.unwrap();
    }
    drop(sender);
    let mut output = Vec::new();
    let paired = pair_computer(
        &ops,
        "Build box",
        allow,
        &mut TypedLines::Channel(answers),
        &mut output,
    )
    .await
    .unwrap();
    let calls = ops.calls.into_inner().unwrap();
    let confirmations = calls
        .into_iter()
        .filter(|(method, _)| method == "callosum.pairing_computer_confirm")
        .map(|(_, params)| params)
        .collect();
    (paired, confirmations, String::from_utf8(output).unwrap())
}

/// The question about adding devices comes before the code, and both answers go in
/// one request, so the system asks once and can name what they allow.
#[tokio::test(start_paused = true)]
async fn pair_computer_sends_both_answers_in_one_request() {
    let window = 4294967297_i64;
    let matched = |allow: bool| {
        serde_json::json!({
            "window_id": window, "match": true, "allow_remote_pairing": allow, "allow_introductions": allow
        })
    };
    let no_match = serde_json::json!({"window_id": window, "match": false});
    for (allow, typed, may_add, sent) in [
        (None, &["y", "y"][..], true, Some(matched(true))),
        (None, &["n", "y"], false, Some(matched(false))),
        (None, &["maybe", "yes", "y"], true, Some(matched(true))),
        // Input that closes after the first answer never says that the codes match.
        (None, &["y"], true, None),
        (None, &["y", "n"], true, Some(no_match.clone())),
        (Some(true), &["y"], true, Some(matched(true))),
        (Some(false), &["y"], false, Some(matched(false))),
        (Some(true), &["n"], true, Some(no_match)),
    ] {
        let case = format!("{allow:?} {typed:?}");
        let (paired, confirmations, output) = answer(
            allow,
            typed,
            vec![
                serde_json::json!({"state": "code", "code": "082 917"}),
                serde_json::json!({"state": "paired", "name": "Build box"}),
            ],
        )
        .await;
        assert!(paired, "{case}");
        assert_eq!(confirmations, Vec::from_iter(sent), "{case}");
        assert_eq!(
            output.starts_with(ADD_DEVICES),
            allow.is_none(),
            "{case}: {output}"
        );
        assert_eq!(
            output.contains(
                "same code.\nThis computer is then also paired with the other computers of \"Build box\", if it has any.\nDo they match?"
            ),
            may_add,
            "{case}: {output}"
        );
        assert_eq!(
            output.contains("Type y or n: "),
            typed.contains(&"maybe"),
            "{case}: {output}"
        );
    }
}

/// The other computer's answer can arrive while the question is open. Its
/// line would leave the terminal without a question, so it's shown again.
#[tokio::test(start_paused = true)]
async fn pair_computer_repeats_the_open_question_after_the_other_computers_answer() {
    let ops = FakeOps::new(vec![
        serde_json::json!({"state": "code", "code": "082 917"}),
        serde_json::json!({"state": "peer_confirmed", "code": "082 917"}),
        serde_json::json!({"state": "expired"}),
    ]);
    let (sender, answers) = tokio::sync::mpsc::channel(1);
    sender.send("y\n".to_string()).await.unwrap();
    let mut output = Vec::new();
    let paired = pair_computer(
        &ops,
        "Build box",
        None,
        &mut TypedLines::Channel(answers),
        &mut output,
    )
    .await
    .unwrap();
    assert!(!paired);
    let output = String::from_utf8(output).unwrap();
    assert!(
        output.contains("The other computer says they match.\nDo they match? [y/n]: "),
        "{output}"
    );
}

#[test]
fn pair_computer_flags_answer_the_question_about_devices() {
    let parse = |line: &str| parse(&line.split(' ').map(OsString::from).collect::<Vec<_>>());
    for (line, allow) in [
        ("--computer studio", None),
        ("--computer studio --allow", Some(true)),
        ("--no-allow --computer studio", Some(false)),
    ] {
        assert_eq!(parse(line).unwrap(), ("studio".to_owned(), allow), "{line}");
    }
    for (line, message) in [
        (
            "--computer studio --allow --no-allow",
            "--allow and --no-allow can't be combined",
        ),
        ("--computer --allow", "unexpected argument"),
        ("--computer studio other", "unexpected argument"),
        ("--computer studio --qr", "unexpected argument"),
    ] {
        let error = parse(line).unwrap_err();
        assert!(error.message.contains(message), "{line}: {error}");
    }
}

#[test]
fn a_finished_pairing_says_which_other_computers_follow() {
    let others = [
        serde_json::json!({"fingerprint": "aa", "name": "server"}),
        serde_json::json!({"fingerprint": "bb", "name": "mini"}),
    ];
    let inventory = serde_json::json!({"devices": [
        {"fingerprint": "aa", "tunnel": "established"},
        {"fingerprint": "bb", "tunnel": "closed:not_running"},
    ]});
    assert_eq!(
        introduced_lines("laptop", &others, &inventory).unwrap(),
        "Pairing laptop with your other computers now: server. If one of them asks you first, answer there or on your phone.\nNot connected now: mini. laptop is paired with it when it connects again, within 30 days."
    );
    assert_eq!(introduced_lines("laptop", &[], &inventory), None);
    assert_eq!(
        also_pairs("laptop", &others),
        "\n\"laptop\" is then also paired with your other computers: server, mini."
    );
    assert_eq!(also_pairs("laptop", &[]), "");
    // A computer with others isn't the new one of the two.
    assert_eq!(comes_with_it("laptop", &others, true), "");
    assert_eq!(comes_with_it("laptop", &[], false), "");
}

#[test]
fn the_terminal_names_an_unproven_key_by_its_own_code() {
    let mut body = subc_protocol::ErrorBody::new(
        "fed_operation_failed",
        crate::signing_keys::UNPROVEN_MESSAGE,
    );
    body.detail = Some(serde_json::json!({ "reason": crate::signing_keys::UNPROVEN }));
    assert_eq!(
        coded_refusal(body.clone()),
        (
            crate::signing_keys::UNPROVEN.to_owned(),
            crate::signing_keys::UNPROVEN_MESSAGE.to_owned()
        )
    );
    body.detail = None;
    assert_eq!(coded_refusal(body).0, "fed_operation_failed");
}
