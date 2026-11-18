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
    for (classes, phone, app) in [
        ("phone", true, false),
        ("app", false, true),
        ("app,phone", true, true),
    ] {
        assert_eq!(
            parse_remote(&["allow", "Build box", "--classes", classes]).unwrap(),
            Command::Allow {
                computer: "Build box",
                phone,
                app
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
        {"fingerprint":TARGET,"name":"Build box","device_class":"computer"},
        {"fingerprint":SHADOW,"name":TARGET,"device_class":"computer"},
        {"fingerprint":PHONE,"name":"Pocket","device_class":"phone"},
        {"fingerprint":APP,"name":"Desk app","device_class":"app"}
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
            answers,
            interrupts,
            cancel_wait: wait,
        },
        typed,
        signal,
    )
}

#[tokio::test]
async fn allow_off_clear_and_devices_send_daemon_requests() {
    let (ops, mut daemon) = daemon("remote-cli-one-shot").await;
    let client = async {
        for command in [
            parse_remote(&["allow", TARGET, "--classes", "phone,app"]).unwrap(),
            parse_remote(&["allow", "Build box", "--off"]).unwrap(),
            parse_vault_hold(&["clear", "Pocket"]).unwrap(),
        ] {
            execute(&ops, command, &mut Vec::new()).await.unwrap();
        }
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
        for (phone, app) in [(true, true), (false, false)] {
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
                json!({"fingerprint":TARGET,"phone":phone,"app":app}),
                json!({}),
            )
            .await;
        }
        respond(
            &mut daemon,
            "callosum.devices_read",
            json!({}),
            paired_inventory(),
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
async fn ambiguous_and_unknown_names_refuse_before_mutating() {
    let (ops, mut daemon) = daemon("remote-cli-names").await;
    let client = async {
        let ambiguous = execute(
            &ops,
            Command::Allow {
                computer: "Build box",
                phone: true,
                app: false,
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
        let unknown = execute(&ops, Command::Clear { phone: "missing" }, &mut Vec::new())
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
    request(daemon, "callosum.remote_pairing_watch", json!({})).await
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
            format!("Pairing {outcome}"),
        ] {
            assert!(output.contains(&expected), "Missing {expected:?}: {output}");
        }
        assert!(!output.contains("999 999"), "{output}");
        if decision == "confirm" {
            result.unwrap();
        } else {
            assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
            assert!(!output.contains("Pairing granted"), "{output}");
        }
    }
}

#[tokio::test]
async fn add_gives_the_allow_command_or_retry_seconds_for_daemon_refusals() {
    for (reason, fields, expected) in [
        (
            "fed_not_allowed",
            json!({}),
            format!("ck callosum remote-pair allow {CONFIRMER} --classes phone"),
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
    assert!(output.contains("The device was paired."), "{output}");
    assert!(!output.contains(CANCEL_UNKNOWN), "{output}");
}

#[tokio::test]
async fn interrupt_reports_an_unknown_result_at_timeout() {
    let (result, output) = interrupt_pairing(Settlement::Silent).await;
    assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
    assert!(output.contains(CANCEL_UNKNOWN), "{output}");
    assert!(!output.contains("Pairing granted"), "{output}");
}

#[tokio::test]
async fn a_second_interrupt_exits_with_an_unknown_result() {
    let (result, output) = interrupt_pairing(Settlement::SecondInterrupt).await;
    assert_eq!(result.unwrap_err().exit_code, EXIT_UNVERIFIED);
    assert!(output.contains(CANCEL_UNKNOWN), "{output}");
}
