//! The JSON lines of the paired app, without a computer.

use std::{process::Stdio, sync::Arc, time::Duration};

use cortexkit_fed_client::ClientStore;
use fed_app_stdio::Device;
use fed_core::identity::DeviceKeypair;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};

#[path = "support/app.rs"]
mod support;

use support::{by_id, App};

/// A hang guard for things that should happen.
const WAIT: Duration = Duration::from_secs(30);

fn device() -> Arc<Device> {
    Arc::new(Device::new(DeviceKeypair::generate().unwrap()))
}

/// A device that dials a computer which accepts the connection and then stays
/// silent, so that a call waits until its time limit.
async fn device_with_silent_computer() -> (Arc<Device>, TcpListener) {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let computer = DeviceKeypair::generate().unwrap().public();
    let device = device();
    device.store().pin_peer(computer).unwrap();
    device
        .connect(computer, vec![silent.local_addr().unwrap().to_string()])
        .unwrap();
    (device, silent)
}

fn call(id: impl Into<Value>) -> Value {
    json!({"id": id.into(), "op": "call", "module": "example", "method": "read", "params": {}})
}

#[tokio::test]
async fn bad_lines_get_an_error_and_the_app_goes_on() {
    let mut app = App::start(device());
    let secret = "example-secret";
    for (line, id, code) in [
        ("{".to_owned(), Value::Null, "bad_json"),
        (secret.to_owned(), Value::Null, "bad_json"),
        (String::new(), Value::Null, "bad_json"),
        ("[1]".to_owned(), Value::Null, "bad_json"),
        (
            format!(r#"{{"id":1,"op":"catalog","{secret}":1,"{secret}":2}}"#),
            Value::Null,
            "bad_json",
        ),
        (json!({"op": "catalog"}).to_string(), Value::Null, "bad_request"),
        (
            json!({"id": [1], "op": "catalog"}).to_string(),
            Value::Null,
            "bad_request",
        ),
        (json!({"id": 1}).to_string(), json!(1), "bad_request"),
        (
            json!({"id": "a", "op": secret}).to_string(),
            json!("a"),
            "unknown_op",
        ),
        (
            json!({"id": 2, "op": "catalog", secret: secret}).to_string(),
            json!(2),
            "unknown_member",
        ),
        (
            json!({"id": 3, "op": "join", "control_url": "https://service.example",
                "account_id": "example", "account_token": 7, "device_name": "Example desk"})
            .to_string(),
            json!(3),
            "bad_request",
        ),
        (
            json!({"id": 4, "op": "call", "module": "example", "method": "read", "params": [secret]})
                .to_string(),
            json!(4),
            "bad_request",
        ),
        (
            json!({"id": 5, "op": "call", "module": "example", "method": "read", "params": {},
                "timeout_ms": 0})
            .to_string(),
            json!(5),
            "bad_request",
        ),
        // The caller can't say whether a call is a change.
        (
            json!({"id": 6, "op": "call", "module": "example", "method": "read", "params": {},
                "mutating": false})
            .to_string(),
            json!(6),
            "unknown_member",
        ),
        (
            json!({"id": 8, "op": "call", "module": "example", "method": "read", "params": {},
                "order": {"now": false}})
            .to_string(),
            json!(8),
            "bad_request",
        ),
        (
            json!({"id": 7, "op": "pair", "code": secret}).to_string(),
            json!(7),
            "not_joined",
        ),
        (
            json!({"id": 9, "op": "pair", "code": secret, "addresses": [secret, 1]}).to_string(),
            json!(9),
            "bad_request",
        ),
        (
            json!({"id": 10, "op": "pair_confirm", "pair": 7, "accepted": secret}).to_string(),
            json!(10),
            "bad_request",
        ),
        (
            json!({"id": 11, "op": "pair_confirm", "pair": 7, "accepted": true}).to_string(),
            json!(11),
            "nothing_to_confirm",
        ),
    ] {
        let answer = app.ask(&line).await;
        assert_eq!(answer["id"], id, "{line}: {answer}");
        assert_eq!(answer["error"]["code"], code, "{line}: {answer}");
        assert!(!answer.to_string().contains(secret), "{answer}");
    }
    app.input.write_all(b"\xff\xfe\n").await.unwrap();
    assert_eq!(app.next().await["error"]["code"], "bad_json");
    let answer = app.ask(json!({"id": 8, "op": "catalog"})).await;
    assert_eq!(answer["error"]["code"], "not_paired");
    assert_eq!(app.end().await, [] as [Value; 0]);
}

#[tokio::test]
async fn a_line_over_the_limit_is_skipped_and_the_next_one_works() {
    let mut app = App::start(device());
    let long = vec![b'x'; 17 * 1024 * 1024];
    app.input.write_all(&long).await.unwrap();
    app.input.write_all(b"\n").await.unwrap();
    let answer = app.next().await;
    assert_eq!(answer["id"], Value::Null);
    assert_eq!(answer["error"]["code"], "line_too_long");
    let answer = app.ask(call(1)).await;
    assert_eq!(answer["error"]["code"], "not_paired");
    assert_eq!(answer["error"]["ran"], "no");
}

#[tokio::test]
async fn a_long_call_holds_up_no_other_request_and_ends_with_the_input() {
    let (device, _silent) = device_with_silent_computer().await;
    let mut app = App::start(device);
    app.send(call("long")).await;
    app.send(
        json!({"id": "watch", "op": "watch", "module": "example", "method": "news", "params": {}}),
    )
    .await;
    // The same number as text and as a number are two ids.
    let answer = app
        .ask(json!({"id": "1", "op": "unwatch", "watch": "long"}))
        .await;
    assert_eq!(answer["id"], "1");
    assert_eq!(answer["error"]["code"], "unknown_watch");
    let answer = app.ask(call("long")).await;
    assert_eq!(answer["id"], Value::Null, "the id already has its request");
    assert_eq!(answer["error"]["code"], "id_in_use");
    let answer = app.ask(json!({"id": "long"})).await;
    assert_eq!(answer["id"], Value::Null, "a bad line can't borrow the id");
    assert_eq!(answer["error"]["code"], "bad_request");
    let answer = app.ask(json!({"id": "unused"})).await;
    assert_eq!(answer["id"], "unused");
    assert_eq!(answer["error"]["code"], "bad_request");
    let mut call = call(1);
    call["timeout_ms"] = json!(50);
    let answer = app.ask(call).await;
    assert_eq!(answer["id"], 1);
    assert_eq!(answer["error"]["code"], "computer_unreachable");
    assert_eq!(answer["error"]["ran"], "no");
    let message = answer["error"]["message"].as_str().unwrap();
    assert!(message.contains("hasn't joined an account"), "{message}");
    assert_eq!(answer["error"]["reason"], "connecting");

    let rest: [Value; 2] = app.end().await.try_into().unwrap();
    let rest = by_id(rest);
    assert_eq!(rest[0]["id"], "long");
    assert_eq!(rest[0]["error"]["code"], "stopped");
    assert_eq!(rest[0]["error"]["ran"], "no");
    assert_eq!(
        rest[1],
        json!({"id": "watch", "ok": {"ended": "unsubscribed"}})
    );
}

#[tokio::test]
async fn an_unreachable_computer_comes_with_the_reason() {
    let (device, computer) = device_with_silent_computer().await;
    // It hangs up on a device that it doesn't know.
    let closing = tokio::spawn(async move {
        loop {
            drop(computer.accept().await.unwrap());
        }
    });
    let mut app = App::start(device);
    let mut call = call(1);
    call["timeout_ms"] = json!(1000);
    let answer = app.ask(call).await;
    assert_eq!(answer["error"]["code"], "computer_unreachable");
    assert_eq!(answer["error"]["reason"], "closed_without_answer");
    closing.abort();
}

/// Read one HTTP request and answer it. Returns the request line, the
/// headers and the body.
async fn answer(listener: &TcpListener, status: u16, reply: &str) -> (String, String, String) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut socket = BufReader::new(socket);
    let mut line = String::new();
    socket.read_line(&mut line).await.unwrap();
    let (mut headers, mut length) = (String::new(), 0);
    loop {
        let mut header = String::new();
        assert_ne!(socket.read_line(&mut header).await.unwrap(), 0);
        if header == "\r\n" {
            break;
        }
        if let Some(value) = header.strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
        headers.push_str(&header);
    }
    let mut body = vec![0; length];
    socket.read_exact(&mut body).await.unwrap();
    let head = format!(
        "HTTP/1.1 {status} Example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.len()
    );
    socket.write_all(head.as_bytes()).await.unwrap();
    socket.write_all(reply.as_bytes()).await.unwrap();
    (
        line.trim_end().to_owned(),
        headers,
        String::from_utf8(body).unwrap(),
    )
}

/// The account service's own recorded replies for a device that must be
/// approved, answered in the order this app asks for them.
#[tokio::test]
async fn join_shows_the_code_and_waits_for_the_approval() {
    let recorded: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/device-approval-server/enroll-flow.json"
    ))
    .unwrap();
    let case = |name: &str| {
        let case = recorded["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name);
        case.unwrap_or_else(|| panic!("no recorded exchange `{name}`"))
            .clone()
    };
    let flow = [
        case("joining: enroll challenge"),
        case("joining: enroll"),
        case("joining: status after collect"),
        case("joining: after approval: collect challenge"),
        case("joining: collect retried after installation"),
    ];
    let asked: Value = serde_json::from_str(flow[0]["request"]["body"].as_str().unwrap()).unwrap();
    let context = asked["signin_context"].as_str().unwrap().to_owned();
    let collected: Value =
        serde_json::from_str(flow[4]["reply"]["body"].as_str().unwrap()).unwrap();
    let device_token = collected["device_token"].as_str().unwrap().to_owned();
    let enrolled: Value = serde_json::from_str(flow[1]["reply"]["body"].as_str().unwrap()).unwrap();
    let enrollment_token = enrolled["enrollment_token"].as_str().unwrap().to_owned();

    // A version byte, then the X25519 and the Ed25519 secret.
    let recorded_device = &recorded["devices"]["joining"];
    let mut secret = vec![1];
    for half in ["x25519_private_hex", "ed25519_seed_hex"] {
        secret.extend(hex::decode(recorded_device[half].as_str().unwrap()).unwrap());
    }
    let key = DeviceKeypair::from_secret_bytes(&secret).unwrap();
    let public_key = key.public();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_url = format!("http://{}", listener.local_addr().unwrap());
    let service = tokio::spawn(async move {
        for (step, exchange) in flow.iter().enumerate() {
            let (line, headers, body) =
                answer(&listener, 200, exchange["reply"]["body"].as_str().unwrap()).await;
            let request = &exchange["request"];
            assert_eq!(
                line,
                format!(
                    "{} {} HTTP/1.1",
                    request["method"].as_str().unwrap(),
                    request["path"].as_str().unwrap()
                )
            );
            let bearer = request["authorization"].as_str().unwrap();
            assert!(headers.contains(&format!("authorization: {bearer}\r\n")));
            if step == 0 {
                let mut body: Value = serde_json::from_str(&body).unwrap();
                assert_eq!(body["platform"], std::env::consts::OS);
                body["platform"] = asked["platform"].clone();
                assert_eq!(body, asked);
            }
        }
    });

    let device = Arc::new(Device::new(key).with_plain_http(true));
    let mut app = App::start(device);
    let token = "fake:01K00000000000000000000E04";
    let join = json!({"id": 1, "op": "join", "control_url": control_url,
        "account_id": "01K00000000000000000000E04", "account_token": token,
        "device_name": recorded_device["name"], "signin_context": context});
    let pending = app.ask(&join).await;
    // The twelve digits, in the groups the library shows them in.
    assert_eq!(
        pending,
        json!({"id": 1, "event": {"state": "pending", "code": "0823-1368-7430",
            "enrollment_id": enrolled["enrollment"]["enrollment_id"]}})
    );
    let joined = app.next().await;
    assert_eq!(
        joined,
        json!({"id": 1, "ok": {"fingerprint": public_key.fingerprint(),
            "public_key": recorded_device["x25519_pubkey_hex"]}})
    );
    timeout(WAIT, service).await.unwrap().unwrap();
    let mut again = join;
    again["id"] = json!(2);
    let again = app.ask(again).await;
    assert_eq!(again["error"]["code"], "already_joined");
    for line in [&pending, &joined, &again] {
        for secret in [token, &context, &device_token, &enrollment_token] {
            assert!(!line.to_string().contains(secret), "{line}");
        }
    }
    // The account connection has nobody to talk to any more; the app still
    // ends in order.
    assert_eq!(app.end().await, [] as [Value; 0]);
}

/// The whole program, so that its logs are covered too.
#[tokio::test]
async fn a_failed_join_repeats_no_secret_in_any_output() {
    let (token, context) = ("example_account_token", "example_signin_context");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo =
        json!({"error": token, "message": format!("refused {token} with {context}")}).to_string();
    let control_url = format!("http://{}", listener.local_addr().unwrap());
    let service = tokio::spawn(async move {
        // Two refusals, then a success that isn't a challenge.
        for status in [401, 400, 200] {
            let (_, headers, body) = answer(&listener, status, &echo).await;
            assert!(headers.contains(token) && body.contains(context));
        }
    });
    let mut app = tokio::process::Command::new(env!("CARGO_BIN_EXE_fed-app-stdio"))
        .env("CALLOSUM_ALLOW_INSECURE_ENROLLMENT", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = app.stdin.take().unwrap();
    let mut output = BufReader::new(app.stdout.take().unwrap()).lines();
    let mut seen = String::new();
    let join = |id: i32, url: &str| {
        json!({"id": id, "op": "join", "control_url": url, "account_id": "example",
            "account_token": token, "signin_context": context, "device_name": "Example desk"})
        .to_string()
            + "\n"
    };
    for (id, url, code) in [
        (1, control_url.as_str(), "join_refused"),
        (2, control_url.as_str(), "join_refused"),
        (3, control_url.as_str(), "join_failed"),
        (4, "ftp://service.example", "bad_request"),
        (5, "http://127.0.0.1:1", "account_service_unreachable"),
    ] {
        input.write_all(join(id, url).as_bytes()).await.unwrap();
        let line = timeout(WAIT, output.next_line())
            .await
            .expect("no answer")
            .unwrap()
            .expect("the output ended");
        let answer: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(answer["id"], id, "{answer}");
        assert_eq!(answer["error"]["code"], code, "{answer}");
        seen.push_str(&line);
    }
    timeout(WAIT, service).await.unwrap().unwrap();
    drop(input);
    while let Some(line) = timeout(WAIT, output.next_line()).await.unwrap().unwrap() {
        seen.push_str(&line);
    }
    let ended = timeout(WAIT, app.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ended.status.code(), Some(0));
    seen.push_str(&String::from_utf8(ended.stderr).unwrap());
    for secret in [token, context] {
        assert!(!seen.contains(secret), "{seen}");
    }
}
