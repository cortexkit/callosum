//! Real-daemon coexistence: one held app subscription observes two share sessions.
use crate::common::{
    ckdev_binary,
    conformance_peer::{ConformancePeer, ReadOutcome},
    serving_peer::start_serving_peer_rig,
};
use fed_core::{
    frame::{FedFrame, FedHeader},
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
    let mut profile: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&rig.profile).unwrap()).unwrap();
    profile["expose_profiles"]["scripted_peer"]["share_operations"] =
        json!([{"module":"stub","operation":"messages.send"}]);
    std::fs::write(&rig.profile, serde_json::to_vec_pretty(&profile).unwrap()).unwrap();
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
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let id = format!(
            "{:08x}-{:04x}-7000-8000-{:012x}",
            ms >> 16,
            ms & 0xffff,
            suffix
        );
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
