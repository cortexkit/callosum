use super::*;
use crate::subc::scripted_daemon::{self, ScriptedDaemon};
use subc_protocol::{Frame, FrameType};

const TARGET: &str = "11111111111111111111111111111111";
const PHONE: &str = "22222222222222222222222222222222";
const CONFIRMER: &str = "33333333333333333333333333333333";
const APP: &str = "44444444444444444444444444444444";
const SHADOW: &str = "55555555555555555555555555555555";
const ATTEMPT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FOREIGN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[test]
fn class_options_parse_as_requested() {
    for (classes, phone, app, computer) in [
        ("phone", true, false, false),
        ("app", false, true, false),
        ("app,phone", true, true, false),
        ("computer", false, false, true),
    ] {
        assert_eq!(
            parse_remote(&["allow", "Build box", "--classes", classes]).unwrap(),
            Command::Allow {
                computer: "Build box",
                allowed: Allowed {
                    phone,
                    app,
                    computer
                },
                adds: false,
            }
        );
    }
    assert_eq!(
        parse_remote(&["add", "Build box", "Pocket"]).unwrap(),
        Command::Add {
            target: "Build box",
            device: "Pocket",
            class: None
        }
    );
    assert_eq!(
        parse_remote(&["add", "Build box", "Pocket", "--class", "phone"]).unwrap(),
        Command::Add {
            target: "Build box",
            device: "Pocket",
            class: Some(Class::Phone)
        }
    );
}

async fn daemon(label: &str) -> (DaemonOps, ScriptedDaemon) {
    let (dispatch, daemon) = scripted_daemon::start(label).await;
    (
        DaemonOps {
            consumer: dispatch.bus_consumer().unwrap(),
        },
        daemon,
    )
}

async fn request(daemon: &mut ScriptedDaemon, method: &str, params: Value) -> Frame {
    let frame = daemon.next_of(FrameType::Request).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&frame.body).unwrap(),
        json!({"method": method, "params": params})
    );
    frame
}

fn send(daemon: &ScriptedDaemon, request: &Frame, kind: FrameType, body: Value) {
    let header = request.header;
    daemon.send(scripted_daemon::reply(
        kind,
        header.channel,
        header.epoch,
        header.corr,
        serde_json::to_vec(&body).unwrap(),
    ));
}

async fn respond(daemon: &mut ScriptedDaemon, method: &str, params: Value, body: Value) {
    let request = request(daemon, method, params).await;
    send(daemon, &request, FrameType::Response, body);
}

fn paired_inventory() -> Value {
    json!({"self": {"fingerprint":CONFIRMER}, "devices": [
        {"fingerprint":TARGET,"name":"Build box","device_class":"computer","trust":"verified"},
        {"fingerprint":SHADOW,"name":TARGET,"device_class":"computer","trust":"verified"},
        {"fingerprint":PHONE,"name":"Pocket","device_class":"phone","trust":"verified"},
        {"fingerprint":APP,"name":"Desk app","device_class":"app","trust":"verified"}
    ]})
}

fn inventory_with_confirm(phone: bool, app: bool) -> Value {
    let mut classes = Vec::new();
    if phone {
        classes.push("phone");
    }
    if app {
        classes.push("app");
    }
    json!({"self": {"fingerprint":CONFIRMER}, "devices": [
        {"fingerprint":TARGET,"name":"Build box","device_class":"computer","trust":"verified","remote_pairing":{"confirm_classes":classes,"confirmed_devices":[]}},
        {"fingerprint":SHADOW,"name":TARGET,"device_class":"computer","trust":"verified"},
        {"fingerprint":PHONE,"name":"Pocket","device_class":"phone","trust":"verified"},
        {"fingerprint":APP,"name":"Desk app","device_class":"app","trust":"verified"}
    ]})
}

fn inventory_with_vault_held() -> Value {
    json!({"self": {"fingerprint":CONFIRMER}, "devices": [
        {"fingerprint":TARGET,"name":"Build box","device_class":"computer","trust":"verified"},
        {"fingerprint":SHADOW,"name":TARGET,"device_class":"computer","trust":"verified"},
        {"fingerprint":PHONE,"name":"Pocket","device_class":"phone","trust":"verified","vault_held":true},
        {"fingerprint":APP,"name":"Desk app","device_class":"app","trust":"verified"}
    ]})
}

fn candidates() -> Value {
    json!({"devices": [
        {"fingerprint":PHONE,"short_fingerprint":"22222222","name":"Pocket","platform":"android","class":"phone"},
        {"fingerprint":APP,"short_fingerprint":"44444444","name":"Desk app","platform":"linux","class":"app"},
        {"fingerprint":SHADOW,"short_fingerprint":"55555555","name":APP,"platform":"windows","class":"app"}
    ]})
}

fn channels(wait: Duration) -> (Input, mpsc::Sender<String>, mpsc::Sender<io::Result<()>>) {
    let (typed, answers) = mpsc::channel(4);
    let (signal, interrupts) = mpsc::channel(2);
    (
        Input {
            answers: TypedLines::Channel(answers),
            interrupts,
            cancel_wait: wait,
        },
        typed,
        signal,
    )
}

#[tokio::test]
async fn vault_hold_and_remote_pair_off_reject_unverified_inventory_rows() {
    let (ops, mut daemon) = daemon("remote-cli-unverified").await;
    let client = async {
        for command in [
            parse_vault_hold(&["clear", PHONE]).unwrap(),
            parse_remote(&["allow", TARGET, "--off"]).unwrap(),
        ] {
            let error = execute(&ops, command, &mut Vec::new()).await.unwrap_err();
            assert!(error.message.contains("not a paired"), "{error}");
        }
    };
    let server = async {
        let mut inventory = paired_inventory();
        for row in inventory["devices"].as_array_mut().unwrap() {
            row["trust"] = json!("suspended");
        }
        for _ in 0..2 {
            respond(
                &mut daemon,
                DEVICES_READ_OPERATION,
                json!({}),
                inventory.clone(),
            )
            .await;
        }
    };
    tokio::join!(client, server);
}

#[tokio::test]
async fn allow_off_clear_and_devices_send_daemon_requests() {
    let (ops, mut daemon) = daemon("remote-cli-one-shot").await;
    let client = async {
        let mut output = Vec::new();
        for command in [
            parse_remote(&["allow", TARGET, "--classes", "phone,app"]).unwrap(),
            parse_remote(&["allow", "Build box", "--off"]).unwrap(),
            parse_vault_hold(&["clear", "Pocket"]).unwrap(),
        ] {
            execute(&ops, command, &mut output).await.unwrap();
        }
        let text = String::from_utf8(output).unwrap();
        assert!(
            text.contains(
                "Build box (11111111) may now confirm new phones and desktops for this computer."
            ),
            "{text}"
        );
        assert!(
            text.contains("Build box (11111111) may no longer confirm new phones or desktops for this computer."),
            "{text}"
        );
        assert!(
            text.contains("Pocket (22222222) no longer has a vault hold on this computer."),
            "{text}"
        );
        let mut output = Vec::new();
        execute(&ops, Command::Devices, &mut output).await.unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(
            output.contains("Pocket\tandroid\tphone\t22222222"),
            "{output}"
        );
        assert!(
            output.contains("Desk app\tlinux\tapp\t44444444"),
            "{output}"
        );
        assert!(!output.contains(PHONE), "{output}");
    };
    let script = async {
        respond(
            &mut daemon,
            "callosum.devices_read",
            json!({}),
            paired_inventory(),
        )
        .await;
        respond(
            &mut daemon,
            "callosum.remote_pairing_permission_set",
            json!({"fingerprint":TARGET,"phone":true,"app":true,"computer":false}),
            json!({}),
        )
        .await;
        respond(
            &mut daemon,
            "callosum.devices_read",
            json!({}),
            inventory_with_confirm(true, true),
        )
        .await;
        respond(
            &mut daemon,
            "callosum.remote_pairing_permission_set",
            json!({"fingerprint":TARGET,"phone":false,"app":false,"computer":false}),
            json!({}),
        )
        .await;
        respond(
            &mut daemon,
            "callosum.devices_read",
            json!({}),
            inventory_with_vault_held(),
        )
        .await;
        respond(
            &mut daemon,
            "callosum.vault_hold_clear",
            json!({"fingerprint":PHONE,"clear":true}),
            json!({}),
        )
        .await;
        respond(
            &mut daemon,
            "callosum.remote_pairing_candidates_read",
            json!({}),
            candidates(),
        )
        .await;
    };
    tokio::join!(client, script);
}

#[tokio::test]
async fn allow_reports_changed_and_nothing_changed_lines() {
    for (before, option, saves_phone, changed) in [
        (
            inventory_with_confirm(false, false),
            "--classes",
            false,
            "Build box (11111111) may now confirm new desktops for this computer.\n",
        ),
        (
            inventory_with_confirm(false, true),
            "--classes",
            false,
            "Nothing changed: Build box (11111111) may already confirm new desktops for this computer.\n",
        ),
        (
            inventory_with_confirm(true, false),
            "--classes",
            false,
            "Build box (11111111) may now confirm new desktops for this computer. It may no longer confirm new phones for this computer.\n",
        ),
        (
            inventory_with_confirm(true, false),
            "--add-classes",
            true,
            "Build box (11111111) may now confirm new phones and desktops for this computer.\n",
        ),
        (
            inventory_with_confirm(true, true),
            "--add-classes",
            true,
            "Nothing changed: Build box (11111111) may already confirm new phones and desktops for this computer.\n",
        ),
    ] {
        let command = parse_remote(&["allow", "Build box", option, "app"]).unwrap();
        let (ops, mut daemon) = daemon("remote-cli-allow-lines").await;
        let mut output = Vec::new();
        let client = execute(&ops, command, &mut output);
        let script = async {
            respond(&mut daemon, "callosum.devices_read", json!({}), before).await;
            if !changed.starts_with("Nothing changed") {
                respond(
                    &mut daemon,
                    "callosum.remote_pairing_permission_set",
                    json!({"fingerprint":TARGET,"phone":saves_phone,"app":true,"computer":false}),
                    json!({}),
                )
                .await;
            }
        };
        let (result, ()) = tokio::join!(client, script);
        result.unwrap();
        assert_eq!(String::from_utf8(output).unwrap(), changed);
    }
}

#[tokio::test]
async fn allow_off_reports_changed_and_nothing_changed_lines() {
    for (before, changed, expect_mutation) in [
        (
            inventory_with_confirm(true, true),
            "Build box (11111111) may no longer confirm new phones or desktops for this computer.",
            true,
        ),
        (
            paired_inventory(),
            "Nothing changed: Build box (11111111) already may not confirm new phones or desktops for this computer or add other computers here.",
            false,
        ),
    ] {
        let (ops, mut daemon) = daemon("remote-cli-off-lines").await;
        let mut output = Vec::new();
        let command = parse_remote(&["allow", "Build box", "--off"]).unwrap();
        let client = execute(&ops, command, &mut output);
        let script = async {
            respond(&mut daemon, "callosum.devices_read", json!({}), before).await;
            if expect_mutation {
                respond(
                    &mut daemon,
                    "callosum.remote_pairing_permission_set",
                    json!({"fingerprint":TARGET,"phone":false,"app":false,"computer":false}),
                    json!({}),
                )
                .await;
            }
        };
        let (result, ()) = tokio::join!(client, script);
        result.unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains(changed), "{text}");
        if !expect_mutation {
            // No mutation follows the inventory read when nothing changed.
        }
    }
}

#[tokio::test]
async fn clear_reports_changed_and_nothing_changed_lines() {
    let mut held_app = inventory_with_vault_held();
    for row in held_app["devices"].as_array_mut().unwrap() {
        if row["fingerprint"] == PHONE {
            row["device_class"] = json!("app");
        }
    }
    for (before, changed, expect_mutation) in [
        (
            inventory_with_vault_held(),
            "Pocket (22222222) no longer has a vault hold on this computer.",
            true,
        ),
        (
            held_app,
            "Pocket (22222222) no longer has a vault hold on this computer.",
            true,
        ),
        (
            paired_inventory(),
            "Nothing changed: Pocket (22222222) has no vault hold on this computer.",
            false,
        ),
    ] {
        let (ops, mut daemon) = daemon("remote-cli-clear-lines").await;
        let mut output = Vec::new();
        let command = parse_vault_hold(&["clear", "Pocket"]).unwrap();
        let client = execute(&ops, command, &mut output);
        let script = async {
            respond(&mut daemon, "callosum.devices_read", json!({}), before).await;
            if expect_mutation {
                respond(
                    &mut daemon,
                    "callosum.vault_hold_clear",
                    json!({"fingerprint":PHONE,"clear":true}),
                    json!({}),
                )
                .await;
            }
        };
        let (result, ()) = tokio::join!(client, script);
        result.unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains(changed), "{text}");
    }
}

#[tokio::test]
async fn ambiguous_and_unknown_names_refuse_before_mutating() {
    let (ops, mut daemon) = daemon("remote-cli-names").await;
    let client = async {
        let ambiguous = execute(
            &ops,
            Command::Allow {
                computer: "Build box",
                allowed: Allowed {
                    phone: true,
                    ..Allowed::default()
                },
                adds: false,
            },
            &mut Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(
            ambiguous.message.contains(&format!("Build box ({TARGET})")),
            "{ambiguous}"
        );
        assert!(
            ambiguous.message.contains(&format!("Build box ({SHADOW})")),
            "{ambiguous}"
        );
        let unknown = execute(&ops, Command::Clear { device: "missing" }, &mut Vec::new())
            .await
            .unwrap_err();
        assert!(
            unknown.message.contains("no paired device matches"),
            "{unknown}"
        );
        let (mut input, _typed, _signal) = channels(CANCEL_WAIT);
        let ambiguous = add(
            &ops,
            "Build box",
            "Pocket",
            None,
            &mut input,
            &mut Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(
            ambiguous.message.contains(&format!("Pocket ({PHONE})")),
            "{ambiguous}"
        );
        assert!(
            ambiguous.message.contains(&format!("Pocket ({APP})")),
            "{ambiguous}"
        );
    };
    let script = async {
        let mut inventory = paired_inventory();
        inventory["devices"][1]["name"] = json!("Build box");
        respond(&mut daemon, "callosum.devices_read", json!({}), inventory).await;
        respond(
            &mut daemon,
            "callosum.devices_read",
            json!({}),
            paired_inventory(),
        )
        .await;
        respond(
            &mut daemon,
            "callosum.devices_read",
            json!({}),
            paired_inventory(),
        )
        .await;
        let mut candidates = candidates();
        candidates["devices"][1]["name"] = json!("Pocket");
        respond(
            &mut daemon,
            "callosum.remote_pairing_candidates_read",
            json!({}),
            candidates,
        )
        .await;
    };
    time::timeout(Duration::from_secs(30), async {
        tokio::join!(client, script)
    })
    .await
    .unwrap();
}

async fn opened(daemon: &mut ScriptedDaemon, device: &str, class: &str) -> Frame {
    respond(
        daemon,
        "callosum.devices_read",
        json!({}),
        paired_inventory(),
    )
    .await;
    respond(
        daemon,
        "callosum.remote_pairing_candidates_read",
        json!({}),
        candidates(),
    )
    .await;
    respond(
        daemon,
        "callosum.remote_pairing_open",
        json!({"target":TARGET,"device":device,"class":class}),
        json!({"attempt_id":ATTEMPT}),
    )
    .await;
    request(
        daemon,
        "callosum.remote_pairing_watch",
        json!({"attempt_id":ATTEMPT}),
    )
    .await
}

#[tokio::test]
async fn add_prompts_and_sends_yes_or_no_for_only_its_attempt() {
    for (wanted, device, class, typed, decision, outcome) in [
        ("Pocket", PHONE, "phone", "Yes\n", "confirm", "granted"),
        (APP, APP, "app", "no\n", "decline", "declined"),
    ] {
        let (ops, mut daemon) = daemon("remote-cli-answer").await;
        let (mut input, sender, _signal) = channels(CANCEL_WAIT);
        sender.try_send("maybe\n".into()).unwrap();
        sender.try_send(typed.into()).unwrap();
        let mut output = Vec::new();
        let client = add(
            &ops,
            "Build box",
            wanted,
            (class == "app").then_some(Class::App),
            &mut input,
            &mut output,
        );
        let script = async {
            let watch = opened(&mut daemon, device, class).await;
            for state in ["open", "connecting"] {
                send(
                    &daemon,
                    &watch,
                    FrameType::StreamData,
                    json!({"attempt_id":ATTEMPT,"state":state}),
                );
            }
            send(
                &daemon,
                &watch,
                FrameType::StreamData,
                json!({"attempt_id":FOREIGN,"state":"code","code":"999 999"}),
            );
            send(
                &daemon,
                &watch,
                FrameType::StreamData,
                json!({"attempt_id":FOREIGN,"state":"granted"}),
            );
            send(
                &daemon,
                &watch,
                FrameType::StreamData,
                json!({"attempt_id":ATTEMPT,"state":"code","code":"018 219"}),
            );
            respond(
                &mut daemon,
                "callosum.remote_pairing_confirm",
                json!({"attempt_id":ATTEMPT,"decision":decision}),
                json!({}),
            )
            .await;
            send(
                &daemon,
                &watch,
                FrameType::StreamData,
                json!({"attempt_id":ATTEMPT,"state":outcome}),
            );
        };
        let (result, ()) = tokio::join!(client, script);
        let output = String::from_utf8(output).unwrap();
        let device_name = if class == "app" { "Desk app" } else { "Pocket" };
        for expected in [
            format!("Pairing {device_name} with Build box"),
            "Waiting for the target computer".into(),
            format!("Ready. On {device_name}, start pairing with Build box now."),
            "Code: 018 219".into(),
            format!("code shown on {device_name}"),
            "Do the codes match? [yes/no]".into(),
            "Type yes or no".into(),
            // A grant is reported as the target computer's report.
            if outcome == "granted" {
                format!("Grant reported by Build box: it paired {device_name}.")
            } else {
                format!("Pairing {outcome}")
            },
        ] {
            assert!(output.contains(&expected), "Missing {expected:?}: {output}");
        }
        assert!(!output.contains("999 999"), "{output}");
        if decision == "confirm" {
            result.unwrap();
        } else {
            assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
            assert!(!output.contains("Grant reported by"), "{output}");
        }
    }
}

#[tokio::test]
async fn add_gives_the_allow_command_or_retry_seconds_for_daemon_refusals() {
    for (reason, fields, expected) in [
        (
            "fed_not_allowed",
            json!({}),
            format!("ck callosum remote-pair allow {CONFIRMER} --add-classes phone"),
        ),
        (
            "fed_pairing_busy",
            json!({"retry_after_s": 73}),
            "Try again in 73 seconds.".to_owned(),
        ),
    ] {
        let (ops, mut daemon) = daemon("remote-cli-refused").await;
        let (mut input, _typed, _signal) = channels(CANCEL_WAIT);
        let mut output = Vec::new();
        let script = async {
            let watch = opened(&mut daemon, PHONE, "phone").await;
            let mut event = json!({"attempt_id":ATTEMPT,"state":"failed","reason":reason});
            event
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            send(&daemon, &watch, FrameType::StreamData, event);
        };
        let (result, ()) = tokio::join!(
            add(&ops, TARGET, PHONE, None, &mut input, &mut output),
            script
        );
        assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("Pairing failed"), "{output}");
        assert!(output.contains(reason), "{output}");
        assert!(output.contains(&expected), "{output}");
        if reason == "fed_not_allowed" {
            assert!(output.contains("Run on the target computer"), "{output}");
        }
    }
}

#[tokio::test]
async fn open_refusal_reports_daemon_code_and_retry_detail() {
    let (ops, mut daemon) = daemon("remote-cli-open-failure").await;
    let (mut input, _typed, _signal) = channels(CANCEL_WAIT);
    let script = async {
        respond(
            &mut daemon,
            "callosum.devices_read",
            json!({}),
            paired_inventory(),
        )
        .await;
        respond(
            &mut daemon,
            "callosum.remote_pairing_candidates_read",
            json!({}),
            candidates(),
        )
        .await;
        let open = request(
            &mut daemon,
            "callosum.remote_pairing_open",
            json!({"target":TARGET,"device":PHONE,"class":"phone"}),
        )
        .await;
        send(
            &daemon,
            &open,
            FrameType::Error,
            json!({"code":"fed_pairing_busy","message":"busy","detail":{"retry_after_s":37}}),
        );
    };
    let mut output = Vec::new();
    let (result, ()) = tokio::join!(
        add(&ops, TARGET, PHONE, None, &mut input, &mut output),
        script
    );
    let error = result.unwrap_err();
    assert_eq!(error.exit_code, EXIT_FAILURE);
    assert!(error.message.contains("fed_pairing_busy"), "{error}");
    assert!(
        error.message.contains("Try again in 37 seconds."),
        "{error}"
    );
}

#[derive(Clone, Copy)]
enum Settlement {
    Expired,
    GrantedBeforeCancelReply,
    Silent,
    SecondInterrupt,
    ResultUnknown,
}

async fn interrupt_pairing(settlement: Settlement) -> (Result<(), CliError>, String) {
    let (ops, mut daemon) = daemon("remote-cli-interrupt").await;
    let wait = match settlement {
        Settlement::Silent => Duration::from_millis(500),
        _ => CANCEL_WAIT,
    };
    let (mut input, _typed, signal) = channels(wait);
    let script = async {
        let watch = opened(&mut daemon, PHONE, "phone").await;
        signal.send(Ok(())).await.unwrap();
        let cancel = request(
            &mut daemon,
            "callosum.remote_pairing_cancel",
            json!({"attempt_id":ATTEMPT}),
        )
        .await;
        if matches!(settlement, Settlement::GrantedBeforeCancelReply) {
            // A grant committed on the target can win even when the cancel
            // operation has already reached the local daemon.
            send(
                &daemon,
                &watch,
                FrameType::StreamData,
                json!({"attempt_id":ATTEMPT,"state":"granted"}),
            );
        }
        send(&daemon, &cancel, FrameType::Response, json!({}));
        send(
            &daemon,
            &watch,
            FrameType::StreamData,
            json!({"attempt_id":ATTEMPT,"state":"cancelling"}),
        );
        match settlement {
            Settlement::Expired => send(
                &daemon,
                &watch,
                FrameType::StreamData,
                json!({"attempt_id":ATTEMPT,"state":"expired","reason":"fed_pairing_expired"}),
            ),
            Settlement::SecondInterrupt => signal.send(Ok(())).await.unwrap(),
            Settlement::ResultUnknown => send(
                &daemon,
                &watch,
                FrameType::StreamData,
                json!({"attempt_id":ATTEMPT,"state":"result_unknown"}),
            ),
            _ => {}
        }
    };
    let mut output = Vec::new();
    let max_wait = if matches!(settlement, Settlement::SecondInterrupt) {
        // A second signal must not wait for the ten-second cancellation timer.
        Duration::from_secs(5)
    } else {
        Duration::from_secs(30)
    };
    let (result, ()) = time::timeout(max_wait, async {
        tokio::join!(
            add(&ops, TARGET, PHONE, None, &mut input, &mut output),
            script
        )
    })
    .await
    .unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("Cancelling…"), "{output}");
    assert!(!output.contains("Pairing cancelled"), "{output}");
    (result, output)
}

#[tokio::test]
async fn interrupt_reports_the_daemons_final_state_within_the_wait() {
    let (result, output) = interrupt_pairing(Settlement::Expired).await;
    assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
    assert!(output.contains("Pairing expired"), "{output}");
    assert!(!output.contains(CANCEL_UNKNOWN), "{output}");
}

#[tokio::test]
async fn interrupt_reports_success_when_grant_won_the_race() {
    let (result, output) = interrupt_pairing(Settlement::GrantedBeforeCancelReply).await;
    result.unwrap();
    // The target's done proves only that the target committed; the device
    // may still have lost its own result.
    assert!(
        output.contains("Grant reported by Build box: it paired Pocket."),
        "{output}"
    );
    assert!(output.contains("use Check status on it"), "{output}");
    assert!(!output.contains("The device was paired."), "{output}");
    assert!(!output.contains(CANCEL_UNKNOWN), "{output}");
}

#[tokio::test]
async fn interrupt_reports_an_unknown_result_at_timeout() {
    let (result, output) = interrupt_pairing(Settlement::Silent).await;
    assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
    assert!(output.contains(CANCEL_UNKNOWN), "{output}");
    assert!(!output.contains("Grant reported by"), "{output}");
}

#[tokio::test]
async fn a_second_interrupt_exits_with_an_unknown_result() {
    let (result, output) = interrupt_pairing(Settlement::SecondInterrupt).await;
    assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
    assert!(output.contains(CANCEL_UNKNOWN), "{output}");
}

/// The daemon's own bounded wait for the target ended without a result: the
/// command says so and tells the person how to check, not that it failed.
#[tokio::test]
async fn interrupt_reports_the_daemons_unknown_result_with_how_to_check() {
    let (result, output) = interrupt_pairing(Settlement::ResultUnknown).await;
    assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
    assert!(output.contains("Pairing result unknown"), "{output}");
    assert!(output.contains("Check status"), "{output}");
    assert!(!output.contains("Pairing failed"), "{output}");
    assert!(!output.contains(CANCEL_UNKNOWN), "{output}");
}

const BATCH: &str = "42424242424242424242424242424242";
const BATCH_TARGET_KEY: &str = "1010101010101010101010101010101010101010101010101010101010101010";

fn batch_opened() -> Value {
    json!({
        "batch_id": BATCH,
        "device": {"class": "phone", "fingerprint": PHONE, "name": "Pocket"},
        "targets": [{"name": "Build box", "short_fp": "11111111", "target_key": BATCH_TARGET_KEY}],
    })
}

fn batch_state(state: &str, outcome: Option<&str>, target: Value) -> Value {
    let mut target_row =
        json!({"fingerprint": TARGET, "name": "Build box", "target_key": BATCH_TARGET_KEY});
    target_row
        .as_object_mut()
        .unwrap()
        .extend(target.as_object().unwrap().clone());
    let mut value = json!({
        "batch_id": BATCH,
        "device": {"class": "phone", "fingerprint": PHONE, "name": "Pocket"},
        "state": state,
        "targets": [target_row],
    });
    if let Some(outcome) = outcome {
        value["outcome"] = json!(outcome);
    }
    value
}

/// Ctrl-C after the batch started cancels that exact batch and reports how
/// it ended. A grant a computer already reported is reported as such, and
/// cancelling never claims to undo it.
#[tokio::test]
async fn add_all_interrupt_cancels_its_batch_and_keeps_reported_grants() {
    for granted_first in [false, true] {
        let (ops, mut daemon) = daemon("remote-cli-add-all-interrupt").await;
        let (mut input, _typed, signal) = channels(CANCEL_WAIT);
        let script = async {
            respond(
                &mut daemon,
                "callosum.devices_read",
                json!({}),
                paired_inventory(),
            )
            .await;
            respond(
                &mut daemon,
                "callosum.remote_pairing_batch_open",
                json!({"device": PHONE}),
                batch_opened(),
            )
            .await;
            let watch = request(
                &mut daemon,
                "callosum.remote_pairing_batch_watch",
                json!({"batch_id": BATCH}),
            )
            .await;
            let progress = if granted_first {
                json!({"state": "granted"})
            } else {
                json!({"state": "waiting"})
            };
            send(
                &daemon,
                &watch,
                FrameType::StreamData,
                batch_state("pairing", None, progress.clone()),
            );
            signal.send(Ok(())).await.unwrap();
            respond(
                &mut daemon,
                "callosum.remote_pairing_batch_cancel",
                json!({"batch_id": BATCH}),
                json!({}),
            )
            .await;
            let ended = if granted_first {
                progress
            } else {
                json!({"state": "skipped", "code": "fed_pairing_expired"})
            };
            send(
                &daemon,
                &watch,
                FrameType::StreamData,
                batch_state("ended", Some("cancelled"), ended),
            );
        };
        let mut output = Vec::new();
        let (result, ()) = time::timeout(Duration::from_secs(30), async {
            tokio::join!(add_all(&ops, PHONE, &mut input, &mut output), script)
        })
        .await
        .expect("Ctrl-C must cancel the batch and report its end");
        result.unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(
            output.contains(&format!("Cancelling batch {BATCH}")),
            "{output}"
        );
        assert!(output.contains("Batch cancelled."), "{output}");
        assert!(output.contains(BATCH_CANCEL_KEEPS_GRANTS), "{output}");
        if granted_first {
            assert!(
                output.contains("Build box (11111111): grant reported by computer"),
                "{output}"
            );
        } else {
            assert!(
                output.contains("Build box (11111111): skipped (fed_pairing_expired)"),
                "{output}"
            );
        }
    }
}

/// What the batch leaves out is said before the question, and a computer that
/// can't take a device at all isn't mentioned.
#[test]
fn add_all_names_the_computers_that_are_left_out_now() {
    let row = |name: &str, tunnel: &str, left_out: Option<&str>| {
        let mut row = json!({"fingerprint": TARGET, "name": name, "device_class": "computer",
            "trust": "verified", "tunnel": tunnel});
        if let Some(reason) = left_out {
            row["batch_left_out"] = json!(reason);
        }
        row
    };
    let ready = row("studio", "established", None);
    let laptop = row("laptop", "away", None);
    let mini = row("mini", "established", Some("older_version"));
    let server = row("server", "established", Some("too_many"));
    let mut phone = row("Pocket", "away", None);
    phone["device_class"] = json!("phone");
    let mut suspended = row("old", "away", None);
    suspended["trust"] = json!("suspended");
    let restored = row("restored", "closed:restore_unconfirmed", None);
    // A reason of a later version isn't guessed at.
    let unknown = row("new", "established", Some("something_new"));
    let nothing = [ready.clone(), phone, suspended, restored, unknown];
    assert_eq!(not_now(&nothing), None);
    for (left_out, line) in [
        (
            vec![laptop.clone(), mini.clone()],
            "Not now: laptop (off), mini (needs an update). Run this again when they're on.",
        ),
        (
            vec![laptop],
            "Not now: laptop (off). Run this again when it's on.",
        ),
        (
            vec![mini],
            "Not now: mini (needs an update). Run this again when it's updated.",
        ),
        (
            vec![server],
            "Not now: server (too many at once). One question names at most 16 computers. Use `ck callosum remote-pair add <computer> <device>` for the others.",
        ),
    ] {
        let devices: Vec<_> = nothing.iter().cloned().chain(left_out).collect();
        assert_eq!(not_now(&devices).as_deref(), Some(line));
    }
}

/// Ctrl-C while the batch is still being opened waits for the daemon's reply,
/// then cancels the batch it names.
#[tokio::test]
async fn add_all_interrupt_during_open_cancels_the_opened_batch() {
    let (ops, mut daemon) = daemon("remote-cli-add-all-open-interrupt").await;
    let (mut input, _typed, signal) = channels(Duration::from_millis(500));
    let mut inventory = paired_inventory();
    inventory["devices"][0]["tunnel"] = json!("away");
    let script = async {
        respond(&mut daemon, "callosum.devices_read", json!({}), inventory).await;
        let open = request(
            &mut daemon,
            "callosum.remote_pairing_batch_open",
            json!({"device": PHONE}),
        )
        .await;
        signal.send(Ok(())).await.unwrap();
        send(&daemon, &open, FrameType::Response, batch_opened());
        respond(
            &mut daemon,
            "callosum.remote_pairing_batch_cancel",
            json!({"batch_id": BATCH}),
            json!({}),
        )
        .await;
        let watch = request(
            &mut daemon,
            "callosum.remote_pairing_batch_watch",
            json!({"batch_id": BATCH}),
        )
        .await;
        send(
            &daemon,
            &watch,
            FrameType::StreamData,
            batch_state("offered", None, json!({"state": "waiting"})),
        );
    };
    let mut output = Vec::new();
    let (result, ()) = time::timeout(Duration::from_secs(30), async {
        tokio::join!(add_all(&ops, PHONE, &mut input, &mut output), script)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
    let output = String::from_utf8(output).unwrap();
    assert!(
        output.starts_with("Not now: Build box (off). Run this again when it's on.\n"),
        "{output}"
    );
    assert!(
        output.contains(&format!("Cancelling batch {BATCH}")),
        "{output}"
    );
    assert!(
        output.contains(&format!(
            "Batch {BATCH}: cancellation requested; the final result isn't known yet."
        )),
        "{output}"
    );
    assert!(output.contains("Build box (11111111): waiting"), "{output}");
}

#[test]
fn set_profile_reports_changed_and_nothing_changed_lines() {
    let root = std::env::temp_dir().join(format!("remote-set-profile-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    let store = root.join("store.db");
    let identity = fed_core::identity::DeviceKeypair::generate().unwrap();
    let fed = crate::store::FedStore::open(&cortexkit_store::StorageDescriptor {
        module_id: "cli-remote-profile-tests".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: store.to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    fed.record_public_key(identity.public(), identity.cloud_signing_public_hex())
        .unwrap();
    crate::store::device_configuration_cli_write(&store, |state| {
        state
            .groups
            .insert("mobile".into(), crate::store::PermissionGroup::default());
        Ok(())
    })
    .unwrap();
    let set_args = vec![
        std::ffi::OsString::from("--class"),
        std::ffi::OsString::from("phone"),
        std::ffi::OsString::from("--profile"),
        std::ffi::OsString::from("mobile"),
        std::ffi::OsString::from("--store"),
        std::ffi::OsString::from(store.clone()),
    ];
    let mut output = Vec::new();
    set_profile(&set_args, &mut output).unwrap();
    assert!(
        String::from_utf8(output)
            .unwrap()
            .contains("phone permission group is now mobile."),
        "set"
    );
    let mut output = Vec::new();
    set_profile(&set_args, &mut output).unwrap();
    assert!(
        String::from_utf8(output)
            .unwrap()
            .contains("Nothing changed: phone permission group is already mobile."),
        "set again"
    );
    let clear_args = vec![
        std::ffi::OsString::from("--class"),
        std::ffi::OsString::from("phone"),
        std::ffi::OsString::from("--clear"),
        std::ffi::OsString::from("--store"),
        std::ffi::OsString::from(store.clone()),
    ];
    let mut output = Vec::new();
    set_profile(&clear_args, &mut output).unwrap();
    assert!(
        String::from_utf8(output)
            .unwrap()
            .contains("phone permission group is now not set."),
        "clear"
    );
    let mut output = Vec::new();
    set_profile(&clear_args, &mut output).unwrap();
    assert!(
        String::from_utf8(output)
            .unwrap()
            .contains("Nothing changed: phone permission group is already not set."),
        "clear again"
    );
    // Windows refuses to delete a store file that is still open.
    drop(fed);
    std::fs::remove_dir_all(root).unwrap();
}

/// At the Locked safety level the daemon names the app-only refusal; the
/// command prints where to approve instead of a generic decline.
#[test]
fn app_only_decline_prints_the_app_sentence() {
    let selected = Selection {
        target: TARGET.into(),
        target_name: "Build box".into(),
        device: PHONE.into(),
        device_name: "Pocket".into(),
        confirmer: CONFIRMER.into(),
        class: Class::Phone,
    };
    let mut output = Vec::new();
    let result = finish(
        "declined",
        &json!({"reason": "fed_operator_app_only"}),
        &selected,
        &mut output,
    )
    .unwrap();
    assert_eq!(result, Some(false));
    let output = String::from_utf8(output).unwrap();
    assert!(
        output
            .contains("This computer's safety level allows this change only from the Alfonso app."),
        "{output}"
    );
}

#[test]
fn allow_covers_every_class_unless_one_is_named() {
    let allowed = |words: &[&str]| match parse_remote(words).unwrap() {
        Command::Allow { allowed, .. } => (allowed.phone, allowed.app, allowed.computer),
        other => panic!("{other:?}"),
    };
    assert_eq!(allowed(&["allow", "studio"]), (true, true, true));
    assert_eq!(
        allowed(&["allow", "studio", "--class", "computer"]),
        (false, false, true)
    );
    assert_eq!(
        allowed(&["allow", "studio", "--classes", "phone,computer"]),
        (true, false, true)
    );
    assert_eq!(
        allowed(&["allow", "studio", "--off"]),
        (false, false, false)
    );
    let error = parse_remote(&["allow", "studio", "--class", "tablet"]).unwrap_err();
    assert!(
        error.message.contains("use phone, app or computer"),
        "{error}"
    );
    assert_eq!(
        Allowed::ALL.describe(false).unwrap(),
        "confirm new phones and desktops for this computer and add other computers here"
    );
}
