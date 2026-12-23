//! Real-daemon coexistence: one held app subscription observes two share sessions.
use crate::common::{
    ckdev_binary,
    conformance_peer::{ConformancePeer, ReadOutcome},
    forwarded_provider::wait_pinned,
    serving_peer::{start_serving_peer_rig, start_serving_peer_rig_with_modules, ServingPeerRig},
};
use fed_core::{
    frame::{FedFrame, FedHeader},
    identity::DeviceKeypair,
    session::{encode_share_hello, HelloParams},
    share::{share_call_header, ShareResultKind, BYE_SHARE_DONE},
};
use serde_json::json;
use std::{
    path::PathBuf,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn params() -> HelloParams {
    HelloParams {
        max_subscriptions: 16,
        max_body_bytes: 16_777_216,
        max_in_flight: 64,
        keepalive_interval_ms: 1000,
        incarnation: "11111111-1111-4111-8111-111111111111".into(),
        ledger_epoch: "share-coexistence".into(),
        device_name: "phone".into(),
        features: vec!["mgmt-v1".into(), "subscribe-v1".into()],
        connection_attempt_id: None,
    }
}
fn fixture() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = root.join("target/share-fixture");
    let status = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args([
            "build",
            "--locked",
            "-p",
            "fed-module",
            "--example",
            "share_fixture",
            "--target-dir",
        ])
        .arg(&target)
        .env("RUSTC_WRAPPER", "")
        .env("CARGO_BUILD_RUSTC_WRAPPER", "")
        .status()
        .unwrap();
    assert!(status.success(), "management watch fixture must build");
    ckdev_binary(target.join("debug/examples/share_fixture"))
}
async fn frame(peer: &mut ConformancePeer) -> FedFrame {
    loop {
        match peer.read(Duration::from_secs(30)).await {
            ReadOutcome::Frame(frame)
                if !matches!(
                    frame.header,
                    FedHeader::Keepalive { .. } | FedHeader::Catalog { .. }
                ) =>
            {
                return *frame
            }
            ReadOutcome::Frame(_) => {}
            other => panic!("live session unexpectedly closed: {other:?}"),
        }
    }
}
async fn notice(peer: &mut ConformancePeer, expected: u64) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let frame = frame(peer).await;
            assert!(
                matches!(frame.header, FedHeader::Notice { id: 1 }),
                "ordinary subscription must stay open: {frame:?}"
            );
            if serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["sent"] == expected
            {
                return;
            }
        }
    })
    .await
    .unwrap();
}

async fn open_share(rig: &ServingPeerRig) -> ConformancePeer {
    let mut share = ConformancePeer::dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        params(),
    )
    .await;
    let hello = encode_share_hello(&share.ours, &Default::default());
    assert!(
        matches!(share.raw_hello(&hello,Duration::from_secs(30)).await,ReadOutcome::Frame(frame) if matches!(frame.header,FedHeader::Hello(_)))
    );
    assert_eq!(frame(&mut share).await.header, FedHeader::ShareReady);
    share
}

fn share_id(suffix: u64) -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    format!(
        "{:08x}-{:04x}-7000-8000-{:012x}",
        ms >> 16,
        ms & 0xffff,
        suffix
    )
}

/// A customer's phone has no access list. What the module declares to the real
/// daemon is enough for its share sheet, once its pairing holds the proof of
/// the genuine app.
#[tokio::test]
#[ignore = "runs a real daemon with a module that declares phone operations"]
async fn a_proven_phone_without_an_access_list_uses_the_share_sheet() {
    const WAIT: Duration = Duration::from_secs(30);
    const MODULE: &str = "occipital";
    let rig = start_serving_peer_rig_with_modules(
        Vec::new(),
        json!({(MODULE): {"program": fixture(), "reserved": true,
            "env": {"SHARE_FIXTURE_DECLARES": MODULE}}}),
        Duration::from_secs(60),
        WAIT,
    )
    .await;
    let connection = rig.daemon.as_ref().unwrap().connection_file.clone();
    wait_pinned(&connection, MODULE, None, WAIT).await;
    let key = DeviceKeypair::load(&rig.peer_key).unwrap().public();
    let change_roster = |change: &str| {
        let changed = rusqlite::Connection::open(rig.store_path())
            .unwrap()
            .execute(
                &format!(
                    "UPDATE roster SET {change}, roster_version = roster_version + 1
                     WHERE peer_pubkey_hex = ?1"
                ),
                [key.to_hex()],
            )
            .unwrap();
        assert_eq!(changed, 1);
    };
    let call = async |suffix: u64, method: &str| {
        let mut share = open_share(&rig).await;
        share
            .send_frame(
                &share_call_header(&share_id(suffix), MODULE).unwrap(),
                &serde_json::to_vec(&json!({"method":method,"params":{}})).unwrap(),
            )
            .await;
        let result = frame(&mut share).await;
        share.bye(BYE_SHARE_DONE).await;
        let FedHeader::ShareResult {
            kind, never_ran, ..
        } = result.header
        else {
            panic!("not a share result: {result:?}");
        };
        let body: serde_json::Value = serde_json::from_slice(&result.body).unwrap();
        (kind, never_ran, body)
    };
    let (handle, observer) = crate::federated_scopes::observer_at(&connection).await;
    change_roster("device_class = 'phone', ceremony_counter = 1");
    // The scope's name contains the pairing's number, so read it after the change.
    let scope = crate::federated_scopes::scope_ref_for(key, &rig.store_path());
    crate::federated_scopes::wait_scope(&handle, &scope, |scope| {
        scope.attributes.federated.as_ref().unwrap().peer_class
            == subc_protocol::scope::FederatedPeerClass::Phone
    })
    .await;
    observer.abort();
    let (kind, never_ran, body) = call(1, "upload.begin").await;
    assert_eq!((kind, never_ran), (ShareResultKind::Error, true), "{body}");

    change_roster(
        "attest_public_key = zeroblob(65), attest_counter = 0, build_class = 'production'",
    );
    // The daemon notices a change from outside only at its next look at the
    // store, and until then it answers that it isn't ready. Each try dials, and
    // the listener refuses a source that dials too often.
    let deadline = tokio::time::Instant::now() + 2 * WAIT;
    let mut suffix = 2;
    loop {
        let (kind, never_ran, body) = call(suffix, "upload.begin").await;
        suffix += 1;
        if kind == ShareResultKind::Response {
            assert_eq!(body, json!({"done":"upload.begin"}));
            break;
        }
        assert!(never_ran && body["code"] == "fed_not_ready", "{body}");
        assert!(tokio::time::Instant::now() < deadline, "{body}");
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    let (kind, _, body) = call(suffix, "session.enqueue_user_message").await;
    assert_eq!(kind, ShareResultKind::Response, "{body}");
    assert_eq!(body, json!({"done":"session.enqueue_user_message"}));
    let (kind, never_ran, body) = call(suffix + 1, "messages.send").await;
    assert_eq!((kind, never_ran), (ShareResultKind::Error, true), "{body}");
}

#[tokio::test]
#[ignore = "runs a real daemon with a held management subscription"]
async fn app_subscription_survives_share_calls_and_share_close() {
    let fixture = fixture();
    let mut rig = start_serving_peer_rig(
        vec![
            json!({"module":"stub","operation":"messages.watch"}),
            json!({"module":"stub","operation":"messages.send"}),
        ],
        json!({}),
        json!({}),
        Duration::from_secs(60),
        Duration::from_secs(30),
    )
    .await;
    rig.fixture_devices()["expose_profiles"]["scripted_peer"]["share_operations"] =
        json!([{"module":"stub","operation":"messages.send"}]);
    rig.daemon_config["modules"]["stub"]["program"] = json!(fixture);
    rig.respawn(Duration::from_secs(60), Duration::from_secs(30))
        .await;
    let mut app = ConformancePeer::dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        params(),
    )
    .await;
    assert!(app
        .hello()
        .await
        .peer_features
        .iter()
        .any(|f| f == "share-v1"));
    app.keepalives_during_hold(true);
    app.send_frame(
        br#"{"type":"subscribe","id":1,"module":"stub","op":"messages.watch"}"#,
        b"{}",
    )
    .await;
    assert_eq!(frame(&mut app).await.header, FedHeader::Open { id: 1 });
    notice(&mut app, 0).await;
    for suffix in 1..=2 {
        let mut share = open_share(&rig).await;
        let id = share_id(suffix);
        share
            .send_frame(
                &share_call_header(&id, "stub").unwrap(),
                br#"{"method":"messages.send","params":{}}"#,
            )
            .await;
        let result = frame(&mut share).await;
        assert!(matches!(
            result.header,
            FedHeader::ShareResult {
                kind: ShareResultKind::Response,
                ..
            }
        ));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&result.body).unwrap()["sent"],
            suffix
        );
        share.bye(BYE_SHARE_DONE).await;
        notice(&mut app, suffix).await;
    }
    app.send_frame(br#"{"type":"unsubscribe","id":1}"#, &[])
        .await;
    loop {
        let result = frame(&mut app).await;
        if matches!(result.header, FedHeader::End { id: 1, .. }) {
            break;
        }
        assert!(matches!(result.header, FedHeader::Notice { id: 1 }));
    }
}
