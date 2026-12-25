//! The version that a phone or an app names in its ordinary hello (fed-wire
//! §6, `app_version`), and the published samples of it.

use serde_json::{json, Value};
use tokio::io::duplex;

use super::{
    encode_hello, encode_leaf_bridge_hello, encode_share_hello, exchange_hello,
    exchange_leaf_hello, HelloParams, NegotiatedSession, FEATURE_ECHO_V1, FEATURE_EFFECTS_V1,
    FEATURE_MGMT_V1,
};
use crate::{
    app_version::AppVersion,
    frame::{encode_frame, HelloAnnouncement},
    identity::DeviceKeypair,
    share::SessionKind,
    transport::{initiate, respond, NoiseSession},
};

fn phone(app_version: Option<AppVersion>) -> HelloParams {
    HelloParams {
        max_body_bytes: 16_777_216,
        max_in_flight: 64,
        max_subscriptions: 16,
        keepalive_interval_ms: 15_000,
        incarnation: "6f0a6e2e-33c1-4d9a-8a55-0b1f7f1c0a01".into(),
        ledger_epoch: "9b1d5c2e-0f3a-4e7b-8c6d-1a2b3c4d5e6f".into(),
        device_name: "Example phone".into(),
        features: [FEATURE_MGMT_V1, FEATURE_EFFECTS_V1, FEATURE_ECHO_V1]
            .map(str::to_owned)
            .to_vec(),
        connection_attempt_id: None,
        quantum_safe_link: true,
        app_version,
    }
}

fn named() -> AppVersion {
    AppVersion::new("1.1", "553").unwrap()
}

fn header(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn ordinary(app_version: Option<AppVersion>) -> Value {
    header(&encode_hello(
        &phone(app_version),
        &HelloAnnouncement::default(),
    ))
}

async fn handshake(
    dialer: &mut tokio::io::DuplexStream,
    acceptor: &mut tokio::io::DuplexStream,
) -> (NoiseSession, NoiseSession) {
    let (d, a) = (
        DeviceKeypair::generate().unwrap(),
        DeviceKeypair::generate().unwrap(),
    );
    let pinned = [d.public()];
    let (dialed, accepted) = tokio::join!(
        initiate(dialer, std::sync::Arc::new(d.clone()), a.public()),
        respond(acceptor, std::sync::Arc::new(a.clone()), &pinned),
    );
    (dialed.unwrap(), accepted.unwrap())
}

/// What a computer reads from this hello of a dialing device. A message goes
/// each way afterwards, so the session is alive.
async fn read_by_a_computer(hello: &Value) -> NegotiatedSession {
    let (mut d, mut a) = duplex(1 << 20);
    let (mut nd, mut na) = handshake(&mut d, &mut a).await;
    let frame = encode_frame(&serde_json::to_vec(hello).unwrap(), &[]).unwrap();
    nd.send_all(&mut d, &frame).await.unwrap();
    let negotiated = exchange_hello(&mut a, &mut na, &phone(None))
        .await
        .unwrap_or_else(|error| panic!("{hello}: {error}"));
    let mut got = Vec::new();
    nd.recv_chunk(&mut d, &mut got).await.unwrap();
    nd.send_all(&mut d, b"still here").await.unwrap();
    got.clear();
    na.recv_chunk(&mut a, &mut got).await.unwrap();
    assert_eq!(got, b"still here");
    negotiated
}

#[test]
fn only_checked_text_makes_an_app_version() {
    let longest = "9".repeat(32);
    for good in ["1", "1.1", "2.0.0-beta_3+x", "Z", longest.as_str()] {
        let named = AppVersion::new(good, good).unwrap();
        assert_eq!((named.version(), named.build()), (good, good));
    }
    let too_long = "9".repeat(33);
    for bad in [
        "",
        " ",
        "1 1",
        "1.1\n",
        "é",
        "1/1",
        "(1)",
        too_long.as_str(),
    ] {
        assert_eq!(AppVersion::new(bad, "1").unwrap_err().member, "version");
        assert_eq!(AppVersion::new("1", bad).unwrap_err().member, "build");
    }
}

/// Through the hello of a dialing app, as the library sends it, and through
/// one that accepts.
#[tokio::test]
async fn an_ordinary_hello_carries_the_app_version_in_both_directions() {
    for app_version in [Some(named()), None] {
        let (mut d, mut a) = duplex(1 << 20);
        let (mut nd, mut na) = handshake(&mut d, &mut a).await;
        let (ours, computer) = (phone(app_version.clone()), phone(None));
        let (at_phone, at_computer) = tokio::join!(
            exchange_leaf_hello(&mut d, &mut nd, &ours),
            exchange_hello(&mut a, &mut na, &computer),
        );
        assert_eq!(at_computer.unwrap().peer_app_version, app_version);
        assert_eq!(at_phone.unwrap().peer_app_version, None);
    }
    let (mut d, mut a) = duplex(1 << 20);
    let (mut nd, mut na) = handshake(&mut d, &mut a).await;
    let (ours, theirs) = (phone(None), phone(Some(named())));
    let (at_dialer, _) = tokio::join!(
        exchange_hello(&mut d, &mut nd, &ours),
        exchange_hello(&mut a, &mut na, &theirs),
    );
    assert_eq!(at_dialer.unwrap().peer_app_version, Some(named()));
}

#[tokio::test]
async fn share_sessions_and_leaf_bridges_neither_send_nor_take_an_app_version() {
    let ours = phone(Some(named()));
    let share = header(&encode_share_hello(&ours, &HelloAnnouncement::default()));
    let bridge = header(&encode_leaf_bridge_hello(&ours, None));
    for (mut hello, kind) in [
        (share, SessionKind::Share),
        (bridge, SessionKind::LeafBridge),
    ] {
        assert!(hello.get("app_version").is_none(), "{hello}");
        hello["app_version"] = json!({"version": "1.1", "build": "553"});
        let negotiated = read_by_a_computer(&hello).await;
        assert_eq!(negotiated.peer_session_kind, kind);
        assert_eq!(negotiated.peer_app_version, None);
    }
}

fn malformed() -> Vec<(&'static str, Value)> {
    vec![
        ("null", json!(null)),
        ("string", json!("1.1 (553)")),
        ("number", json!(1.1)),
        ("array", json!(["1.1", "553"])),
        ("empty_object", json!({})),
        ("version_missing", json!({"build": "553"})),
        ("build_missing", json!({"version": "1.1"})),
        (
            "unknown_member",
            json!({"version": "1.1", "build": "553", "channel": "beta"}),
        ),
        ("version_null", json!({"version": null, "build": "553"})),
        ("build_number", json!({"version": "1.1", "build": 553})),
        ("version_empty", json!({"version": "", "build": "553"})),
        ("build_empty", json!({"version": "1.1", "build": ""})),
        (
            "version_space",
            json!({"version": "1.1 beta", "build": "553"}),
        ),
        ("build_newline", json!({"version": "1.1", "build": "553\n"})),
        (
            "version_not_ascii",
            json!({"version": "1.1é", "build": "553"}),
        ),
        (
            "version_33_characters",
            json!({"version": "1".repeat(33), "build": "553"}),
        ),
        (
            "build_33_characters",
            json!({"version": "1.1", "build": "5".repeat(33)}),
        ),
    ]
}

/// Every sample goes through the real exchange, which must open the session.
/// `app_version` in a sample is what the receiver read, `null` for nothing.
#[tokio::test]
async fn app_version_hello_vectors_match_production() {
    let mut hellos = vec![
        ("phone_with_app_version".to_owned(), ordinary(Some(named()))),
        (
            "phone_with_longest_app_version".to_owned(),
            ordinary(Some(
                AppVersion::new("1.2.3-beta_4+Example.0123456789A", "5".repeat(32)).unwrap(),
            )),
        ),
        ("phone_without_app_version".to_owned(), ordinary(None)),
    ];
    for (name, member) in malformed() {
        let mut hello = ordinary(None);
        hello["app_version"] = member;
        hellos.push((format!("ignored_{name}"), hello));
    }
    let mut cases = Vec::new();
    for (name, hello) in hellos {
        let read = read_by_a_computer(&hello).await.peer_app_version;
        assert_eq!(read.is_some(), name.starts_with("phone_with_"), "{name}");
        let read = read.map(|read| json!({"version": read.version(), "build": read.build()}));
        if read.is_some() {
            assert_eq!(read.as_ref(), hello.get("app_version"), "{name}");
        }
        cases.push(json!({"name": name, "header": hello, "app_version": read}));
    }
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"cases": cases})).unwrap()
    );
    if let Some(output) = std::env::var_os("APP_VERSION_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("hello.json"), bytes).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/app-version-v1/hello.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}
