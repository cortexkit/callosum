use std::{path::PathBuf, time::Duration};

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use fed_core::{
    frame::{CallFrameKind, CallSurface, FedHeader},
    identity::DeviceKeypair,
};
use fed_module::{
    local_approval_key, APPROVAL_KEY_CONFIRM_OPERATION, REMOTE_PAIRING_PERMISSION_SET_OPERATION,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{CallError, CallOptions, ConsumerOptions, SubcConsumer};
use subc_protocol::{BindIdentity, RouteTarget};

use crate::common::{
    binary_cache::ckdev_binary,
    conformance::serving::hello_params,
    conformance_peer::{ConformancePeer, ReadOutcome},
    seed_roster_class,
};
use crate::remote_pairing::{
    call, seed_registry, start_computer, start_computer_with_roster, DESKTOP_APPROVAL_HARNESS,
};

const WAIT: Duration = Duration::from_secs(30);

#[tokio::test]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn desktop_approval_confirms_on_one_daemon_and_registers_on_the_other() {
    let approval = p256::ecdsa::SigningKey::from_slice(&[0x5a; 32]).unwrap();
    let key = approval.verifying_key().to_encoded_point(false);
    confirm_desktop_approval_key(key.as_bytes()).await;
}

#[tokio::test]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn desktop_approval_confirms_rsa_on_one_daemon_and_registers_on_the_other() {
    let key = include_bytes!("../fixtures/approval-rsa/test-only-rsa-primary.spki.der");
    confirm_desktop_approval_key(key).await;
}

#[tokio::test]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn desktop_approval_local_key_requires_the_stamp_and_a_real_operator_answer() {
    let binary = ckdev_binary(PathBuf::from(
        std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON")
            .expect("set CALLOSUM_OPERATOR_TEST_DAEMON"),
    ));
    let device = DeviceKeypair::generate().unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    let (daemon, _, _) = start_computer(
        &binary,
        &device,
        peer,
        None,
        "approve-interactively\napprove-interactively\ndecline\n",
        |_| {},
    )
    .await;
    let client = SubcConsumer::connect(&daemon.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    async fn desktop(
        client: &SubcConsumer,
        method: &str,
        params: Value,
    ) -> Result<Value, CallError> {
        let body = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
        let bytes = client
            .call(
                RouteTarget::ManagementSurface {
                    module_id: "callosum".into(),
                },
                BindIdentity::new(DESKTOP_APPROVAL_HARNESS, "operator"),
                body,
                CallOptions {
                    timeout: WAIT,
                    ..Default::default()
                },
            )
            .await?;
        Ok(serde_json::from_slice(&bytes).unwrap())
    }
    let params = |byte| {
        let key = p256::ecdsa::SigningKey::from_slice(&[byte; 32]).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        json!({"public_key_b64url":URL_SAFE_NO_PAD.encode(point.as_bytes())})
    };
    for (method, body) in [
        (local_approval_key::REGISTER, params(1)),
        (local_approval_key::STATUS, json!({})),
        (local_approval_key::STANDING, json!({})),
        (local_approval_key::REMOVE, json!({})),
    ] {
        assert!(matches!(call(&client, method, body).await,
            Err(CallError::Module(error)) if error.code == "fed_operator_app_only"));
    }
    let first = desktop(&client, local_approval_key::REGISTER, params(1))
        .await
        .unwrap();
    assert_eq!(first["registered"], true);
    assert_eq!(
        desktop(&client, local_approval_key::REGISTER, params(1))
            .await
            .unwrap(),
        first
    );
    let second = desktop(&client, local_approval_key::REGISTER, params(2))
        .await
        .unwrap();
    assert_ne!(second["fingerprint"], first["fingerprint"]);
    // The third change gets the scripted decline. An identical registration
    // must not consume an answer, and a change must not bypass the script.
    assert!(
        matches!(desktop(&client, local_approval_key::REGISTER, params(3)).await,
        Err(CallError::Module(error)) if error.code == "fed_operator_confirmation_refused")
    );
    let computer = device.public().to_hex();
    let mut registered = second.clone();
    registered["computer"] = json!(computer);
    assert_eq!(
        desktop(&client, local_approval_key::STATUS, json!({}))
            .await
            .unwrap(),
        registered
    );
    // The service itself says that it took the key with the person's answer.
    assert_eq!(
        desktop(&client, local_approval_key::STANDING, json!({}))
            .await
            .unwrap(),
        json!({"approving": "counts", "fingerprint": second["fingerprint"]})
    );
    assert_eq!(
        desktop(&client, local_approval_key::REMOVE, json!({}))
            .await
            .unwrap(),
        json!({"removed":true})
    );
    assert_eq!(
        desktop(&client, local_approval_key::STATUS, json!({}))
            .await
            .unwrap(),
        json!({"registered":false, "computer":computer})
    );
}

async fn confirm_desktop_approval_key(key: &[u8]) {
    let binary = ckdev_binary(PathBuf::from(
        std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON")
            .expect("set CALLOSUM_OPERATOR_TEST_DAEMON"),
    ));
    let a = DeviceKeypair::generate().unwrap();
    let b = DeviceKeypair::generate().unwrap();
    let app = DeviceKeypair::generate().unwrap();
    let (target, target_store, target_addr) = start_computer_with_roster(
        &binary, &b, a.public(), None, "approve\n", |profile| {
            profile["peers"].as_array_mut().unwrap().push(json!({
                "name":"Alfonso Desktop", "public_key_hex": app.public().to_hex(), "bind_identity":{"session":"desktop"}
            }));
        }, |path| {
            seed_roster_class(path, app.public(), Some("app"), None);
            rusqlite::Connection::open(path).unwrap().execute("UPDATE roster SET ceremony_counter = 1 WHERE peer_pubkey_hex = ?1", [app.public().to_hex()]).unwrap();
        }).await;
    let (confirmer, confirmer_store, _) = start_computer(
        &binary,
        &a,
        b.public(),
        Some(&target_addr),
        "approve\n",
        |_| {},
    )
    .await;
    seed_registry(
        &target_store,
        &[
            (a.public(), "Confirmer", "linux", r#"["fed-serve"]"#),
            (app.public(), "Alfonso Desktop", "linux", "[]"),
        ],
    );
    seed_registry(
        &confirmer_store,
        &[(app.public(), "Alfonso Desktop", "linux", "[]")],
    );
    let target_client = SubcConsumer::connect(&target.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    let confirmer_client =
        SubcConsumer::connect(&confirmer.connection_file, ConsumerOptions::default())
            .await
            .unwrap();
    call(
        &target_client,
        REMOTE_PAIRING_PERMISSION_SET_OPERATION,
        json!({
            "fingerprint": a.public().fingerprint(), "phone": false, "app": true,
        }),
    )
    .await
    .unwrap();

    let params = json!({"computer": b.public().fingerprint(), "device_key": app.public().to_hex(),
        "approval_key": STANDARD.encode(key)});
    assert!(
        matches!(call(&confirmer_client, APPROVAL_KEY_CONFIRM_OPERATION, params.clone()).await,
        Err(CallError::Module(error)) if error.code == "fed_operator_app_only")
    );
    let body =
        serde_json::to_vec(&json!({"method": APPROVAL_KEY_CONFIRM_OPERATION, "params": params}))
            .unwrap();
    let mut withdrawn = false;
    let confirmed: Value = tokio::time::timeout(WAIT, async {
        loop {
            let result = confirmer_client
                .call(
                    RouteTarget::ManagementSurface {
                        module_id: "callosum".into(),
                    },
                    BindIdentity::new(DESKTOP_APPROVAL_HARNESS, "operator"),
                    body.clone(),
                    CallOptions {
                        timeout: WAIT,
                        ..Default::default()
                    },
                )
                .await;
            match result {
                Ok(bytes) => break serde_json::from_slice(&bytes).unwrap(),
                // Until the two computers are connected, the question is withdrawn.
                Err(CallError::Module(error)) if error.code == "fed_peer_unreachable" => {
                    withdrawn = true;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                // The stand-in for the prompt can still be closing the withdrawn question
                // and then fails to ask the next one.
                Err(CallError::Module(error))
                    if std::mem::take(&mut withdrawn)
                        && error.code == "fed_operator_confirmation_refused"
                        && error
                            .detail
                            .as_ref()
                            .is_some_and(|d| d["reason"] == "unavailable") =>
                {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Err(other) => panic!("desktop key confirmation failed: {other:?}"),
            }
        }
    })
    .await
    .expect("verified computer session with approval-key-v1");
    assert_eq!(confirmed["state"], "registered");
    assert_eq!(confirmed["computer"], b.public().to_hex());
    assert_eq!(confirmed["fingerprint"], hex::encode(Sha256::digest(key)));

    let key_path = target.rig.join("app.key");
    app.save(&key_path).unwrap();
    let hello = hello_params(
        "a2a2a2a2-a2a2-42a2-82a2-a2a2a2a2a2a2",
        &["mgmt-v1", "subscribe-v1", "effects-v1", "effects-v2"],
        "e2e2e2e2-e2e2-42e2-82e2-e2e2e2e2e2e2",
    );
    let mut device =
        ConformancePeer::dial(&target_addr, &key_path, &b.public().to_hex(), hello).await;
    assert!(device.hello().await.peer_supports_mgmt());
    device
        .call(
            1,
            "callosum",
            Some(&CallSurface::Management),
            Some(false),
            None,
            10_000,
            &json!({"method": "callosum.consent_key_status", "params": {}}),
        )
        .await;
    let status: Value = tokio::time::timeout(WAIT, async {
        loop {
            match device.read(WAIT).await {
                ReadOutcome::Frame(frame) => {
                    if let FedHeader::CallFrame {
                        effect,
                        last: true,
                        kind,
                        ..
                    } = &frame.header
                    {
                        if effect.seq == 1 {
                            assert_eq!(*kind, CallFrameKind::Response, "{frame:?}");
                            break serde_json::from_slice(&frame.body).unwrap();
                        }
                    }
                }
                other => panic!("app session ended before status: {other:?}"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(status["fleet_records"], true);
    assert!(status["fleet_since_ms"].is_u64());
    let mut legacy_status = status;
    let fields = legacy_status.as_object_mut().unwrap();
    fields.remove("fleet_records");
    fields.remove("fleet_since_ms");
    assert_eq!(
        legacy_status, confirmed,
        "B serves the registered key under the app's live pairing"
    );

    // Once the daemon routes app presence requests, ask B through that route
    // and finish the app watch/answer exchange here. The module-side daemon
    // request and encrypted app exchange are tested together in the runtime.
}
