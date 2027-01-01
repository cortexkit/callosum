use crate::common::{
    binary_cache::ckdev_binary, ckdev_callosum, conformance_peer::ConformancePeer, rig_profile,
    seed_computer_roster, start_installed_daemon, unique_temp_dir, wait_for_callosum_listener,
    DaemonRig,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    remote_pair::{self as wire, Frame, Mode, Outcome, Purpose, ReceivedFrame},
    transport::{initiate_remote_pairing, NoiseSession},
};
use fed_module::{store::enrollment_cli_account_binding, *};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use subc_client_rs::{CallError, CallOptions, ConsumerOptions, SubcConsumer, SubscribeOptions};
use subc_protocol::{BindIdentity, RouteTarget};
use tokio::net::TcpStream;

const WAIT: Duration = Duration::from_secs(30);
const PROMPT_TIMEOUT_MS: &str = "1000";
pub(super) const DESKTOP_APPROVAL_HARNESS: &str = "desktop-approval-e2e";

fn route() -> RouteTarget {
    RouteTarget::ManagementSurface {
        module_id: "callosum".into(),
    }
}
fn identity() -> BindIdentity {
    BindIdentity::new("remote-pairing-e2e", "operator")
}
fn request(method: &str, params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"method": method, "params": params})).unwrap()
}
pub(super) async fn call(
    consumer: &SubcConsumer,
    method: &str,
    params: Value,
) -> Result<Value, CallError> {
    let result = consumer
        .call(
            route(),
            identity(),
            request(method, params),
            CallOptions {
                timeout: WAIT,
                ..Default::default()
            },
        )
        .await?;
    Ok(serde_json::from_slice(&result).unwrap())
}

pub(super) fn seed_registry(path: &Path, devices: &[(PublicKey, &str, &str, &str)]) {
    let binding = enrollment_cli_account_binding(path)
        .unwrap()
        .expect("daemon imported account binding");
    let mut conn = rusqlite::Connection::open(path).unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute("INSERT INTO qr_account_snapshot VALUES (1,?1)", [binding])
        .unwrap();
    for &(key, name, platform, capabilities) in devices {
        tx.execute(
            "INSERT INTO qr_account_devices VALUES (?1,?2)",
            rusqlite::params![key.to_hex(), name],
        )
        .unwrap();
        tx.execute("INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms, registry_name, enrollment_id, supersession_generation, capabilities)
            VALUES (?1, ?2, 0, ?3, 'test-enrollment', '0', ?4)", rusqlite::params![key.to_hex(), platform, name, capabilities]).unwrap();
    }
    tx.commit().unwrap();
}

async fn daemon(
    binary: &Path,
    key: &DeviceKeypair,
    peer: PublicKey,
    peer_address: Option<&str>,
    script: &str,
) -> (DaemonRig, PathBuf, String) {
    start_computer(binary, key, peer, peer_address, script, |_| {}).await
}

pub(super) async fn start_computer(
    binary: &Path,
    key: &DeviceKeypair,
    peer: PublicKey,
    peer_address: Option<&str>,
    script: &str,
    configure_profile: impl FnOnce(&mut Value),
) -> (DaemonRig, PathBuf, String) {
    start_computer_with_roster(
        binary,
        key,
        peer,
        peer_address,
        script,
        configure_profile,
        |_| {},
    )
    .await
}

pub(super) async fn start_computer_with_roster(
    binary: &Path,
    key: &DeviceKeypair,
    peer: PublicKey,
    peer_address: Option<&str>,
    script: &str,
    configure_profile: impl FnOnce(&mut Value),
    configure_store: impl FnOnce(&Path),
) -> (DaemonRig, PathBuf, String) {
    start_computer_configured(
        binary,
        key,
        peer,
        peer_address,
        script,
        configure_profile,
        (configure_store, json!({}), PROMPT_TIMEOUT_MS),
    )
    .await
}

pub(super) async fn start_computer_with_modules(
    binary: &Path,
    key: &DeviceKeypair,
    peer: PublicKey,
    script: &str,
    configure_profile: impl FnOnce(&mut Value),
    modules: Value,
) -> (DaemonRig, PathBuf, String) {
    start_computer_configured(
        binary,
        key,
        peer,
        None,
        script,
        configure_profile,
        (|_: &Path| {}, modules, PROMPT_TIMEOUT_MS),
    )
    .await
}

/// `prompt_timeout_ms` is how long the service waits for a person.
pub(super) async fn start_computer_configured(
    binary: &Path,
    key: &DeviceKeypair,
    peer: PublicKey,
    peer_address: Option<&str>,
    script: &str,
    configure_profile: impl FnOnce(&mut Value),
    (configure_store, mut modules, prompt_timeout_ms): (impl FnOnce(&Path), Value, &str),
) -> (DaemonRig, PathBuf, String) {
    let rig = unique_temp_dir("remote-pairing-computer");
    let store = seed_computer_roster(&rig, peer);
    configure_store(&store);
    let key_path = rig.join("key");
    key.save(&key_path).unwrap();
    let credential = rig.join("account.json");
    let body = URL_SAFE_NO_PAD.encode(json!({"account_id":"remote-pairing", "x25519_pubkey_hex": key.public().to_hex(), "token_id":"seeded", "token_version":"1", "expires_at_ms":"4102444800000"}).to_string());
    let credential_data = serde_json::from_value(json!({"device_token":format!("{body}.seeded"),"account_signing_key":{"key_id":"seeded","ed25519_pubkey_hex":"11".repeat(32)}})).unwrap();
    rdv_control::write_credential(&credential, &credential_data).unwrap();
    let mut peer_settings = json!({"name":"Other computer", "public_key_hex":peer.to_hex(), "bind_identity":{"session":"remote-pairing"}});
    if let Some(address) = peer_address {
        peer_settings["address"] = json!(address);
    }
    let phone_vault = fed_core::profile::PHONE_VAULT_OPERATIONS[0];
    // rig_profile() below also sets this; it is spelled out here because the
    // profile is built in a variable, which the rig-profile guard cannot trace.
    let mut settings = json!({"device_key_path":key_path,"mdns_advertise":false,"listen_addr":"127.0.0.1:0","peers":[peer_settings],
        "expose_profiles":{"mobile":{"expose":[{"module":"claustrum","operation":phone_vault}]}},"remote_pairing":{"profiles":{"phone":"mobile"}},
        "rendezvous":{"account":true,"control_url":"wss://127.0.0.1:9","relay_base_url":"wss://127.0.0.1:9/relay","device_token_path":credential}});
    configure_profile(&mut settings);
    // The account service's stand-in has no TLS.
    let stand_in = settings["rendezvous"]["control_url"]
        .as_str()
        .is_some_and(|url| url.starts_with("ws://"));
    let fixture = rig_profile(settings);
    let script_path = rig.join("operator-script");
    std::fs::write(&script_path, script).unwrap();
    let operator_events = rig.join("operator-events");
    assert!(modules.get("callosum").is_none());
    modules["callosum"] = json!({"program":ckdev_callosum(),"test_fixture":fixture,"reserved":true,"reserved_prefixes":["fed:"]});
    if stand_in {
        modules["callosum"]["env"] = json!({"CALLOSUM_ALLOW_INSECURE_ENROLLMENT": "1"});
    }
    // Both the approval key list and the terminal policy need the service's settings store.
    let daemon = start_installed_daemon(
        binary,
        rig,
        json!({"version":1,"storage":{"backend":"sqlite"},"modules":modules}),
        WAIT,
        &[
            ("SUBC_TEST_OPERATOR_SCRIPT", script_path.into_os_string()),
            (
                "SUBC_TEST_OPERATOR_EVENTS",
                operator_events.into_os_string(),
            ),
            ("SUBC_TEST_OPERATOR_TIMEOUT_MS", prompt_timeout_ms.into()),
            (
                "SUBC_TEST_OPERATOR_APP_HARNESS",
                DESKTOP_APPROVAL_HARNESS.into(),
            ),
        ],
    )
    .await;
    let address = wait_for_callosum_listener(&daemon, WAIT).await;
    (daemon, store, address)
}

async fn receive(noise: &mut NoiseSession, stream: &mut TcpStream) -> Frame {
    let mut decoder = wire::Decoder::new();
    loop {
        let mut bytes = Vec::new();
        noise.recv_chunk(stream, &mut bytes).await.unwrap();
        let (read, frame) = decoder.feed(&bytes).unwrap();
        assert_eq!(read, bytes.len());
        if let Some(ReceivedFrame::Frame(frame)) = frame {
            return frame;
        }
    }
}

#[tokio::test]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn remote_pairing_direct_grant_decline_mismatch_and_vault_hold() {
    let binary = ckdev_binary(PathBuf::from(std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON")
        .expect("set CALLOSUM_OPERATOR_TEST_DAEMON to ck-subc-under-test built with --features test-support")));
    let c = DeviceKeypair::generate().unwrap();
    let t = DeviceKeypair::generate().unwrap();
    let d = DeviceKeypair::generate().unwrap();
    let (target, target_store, address) =
        daemon(&binary, &t, c.public(), None, "approve\napprove\n").await;
    let machine_id_text = std::fs::read_to_string(target.rig.join("data/cortexkit/machine-id"))
        .expect("read the target daemon's machine ID");
    let mut target_machine_id = fed_core::cpair::MachineId::default();
    hex::decode_to_slice(machine_id_text.trim(), &mut target_machine_id)
        .expect("the target daemon's machine ID is hex");
    let (confirmer, confirmer_store, _) = daemon(
        &binary,
        &c,
        t.public(),
        Some(&address),
        "approve\ndecline\n",
    )
    .await;
    seed_registry(
        &target_store,
        &[
            (c.public(), "Confirmer", "linux", r#"["fed-serve"]"#),
            (d.public(), "Phone", "ios", "[]"),
        ],
    );
    seed_registry(&confirmer_store, &[(d.public(), "Phone", "ios", "[]")]);
    let phone_key = target.rig.join("phone.key");
    d.save(&phone_key).unwrap();
    let t_client = SubcConsumer::connect(&target.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    let c_client = SubcConsumer::connect(&confirmer.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    assert_eq!(
        call(
            &t_client,
            REMOTE_PAIRING_PERMISSION_SET_OPERATION,
            json!({"fingerprint": c.public().fingerprint(),"phone":true,"app":false})
        )
        .await
        .unwrap(),
        json!({})
    );

    // Put the declined prompt last: the daemon backs off later prompts after
    // a decline, even across attempts.
    for case in ["mismatch", "grant", "decline"] {
        tokio::time::timeout(WAIT, async {
            let attempt_id = loop {
                match call(&c_client, REMOTE_PAIRING_OPEN_OPERATION, json!({"target":t.public().fingerprint(),"device":d.public().fingerprint(),"class":"phone"})).await {
                    Ok(value) => break value["attempt_id"].as_str().unwrap().to_owned(),
                    Err(CallError::Module(error)) if error.code == "fed_target_unavailable" => tokio::time::sleep(Duration::from_millis(100)).await,
                    Err(error) => panic!("remote pairing open: {error:?}"),
                }
            };
            let mut watch = c_client.subscribe(route(), identity(), request(REMOTE_PAIRING_WATCH_OPERATION, json!({})), SubscribeOptions::default()).await.unwrap();
            loop {
                let notice: Value = serde_json::from_slice(&watch.events().recv().await.unwrap()).unwrap();
                assert_eq!(notice["attempt_id"], attempt_id);
                match notice["state"].as_str().unwrap() { "connecting" => break, "open" => {}, other => panic!("unexpected state {other}: {notice}") }
            }

            let mut stream = TcpStream::connect(&address).await.unwrap();
            let mut noise = initiate_remote_pairing(&mut stream, std::sync::Arc::new(d.clone()), t.public(), Purpose::Pair, Mode::Direct).await.unwrap();
            let Frame::Window(binding) = receive(&mut noise, &mut stream).await else { panic!("first frame was not the binding"); };
            assert_eq!(binding.confirmer_key, *c.public().as_bytes());
            let dh = noise.handshake_hash();
            let device_key = d.public();
            let target_key = t.public();
            let exchange = wire::Exchange { binding: &binding, device_key: device_key.as_bytes(), target_key: target_key.as_bytes(), mode: Mode::Direct, handshake_hash: &dh };
            let nonce = [37; 32];
            let commit = exchange.commitment(&nonce);
            noise.send_all(&mut stream, &Frame::Commit(commit).encode()).await.unwrap();
            let Frame::Nonce(other) = receive(&mut noise, &mut stream).await else { panic!("expected nonce"); };
            noise.send_all(&mut stream, &Frame::Reveal(nonce).encode()).await.unwrap();
            let transcript = exchange.transcript_hash(&commit, &other, &nonce);
            let code: Value = serde_json::from_slice(&watch.events().recv().await.unwrap()).unwrap();
            assert_eq!(code["code"], wire::code(&transcript).render());
            noise.send_all(&mut stream, &Frame::Match(case != "mismatch").encode()).await.unwrap();
            if case != "mismatch" {
                let response = call(&c_client, REMOTE_PAIRING_CONFIRM_OPERATION, json!({"attempt_id":attempt_id,"decision":"confirm"})).await;
                if case == "decline" {
                    assert!(matches!(response, Err(CallError::Module(error)) if error.code == "fed_operator_confirmation_refused"));
                } else { assert_eq!(response.unwrap(), json!({})); }
            }
            let expected = if case == "grant" { Outcome::Granted { target_key: *t.public().as_bytes(), machine_id: Some(target_machine_id) } } else { Outcome::NotGranted };
            assert_eq!(receive(&mut noise, &mut stream).await, Frame::Result(expected));
            if case == "grant" {
                let params = crate::common::conformance::serving::hello_params(
                    "a1a1a1a1-a1a1-41a1-81a1-a1a1a1a1a1a1",
                    &["mgmt-v1"],
                    "e1e1e1e1-e1e1-41e1-81e1-e1e1e1e1e1e1",
                );
                let mut peer = ConformancePeer::try_dial(&address, &phone_key, &t.public().to_hex(), params)
                    .await.expect("first ordinary dial immediately after the remote grant");
                assert!(peer.hello().await.peer_supports_mgmt());
            }
            let terminal: Value = serde_json::from_slice(&watch.events().recv().await.unwrap()).unwrap();
            assert_eq!(terminal["state"], if case == "grant" { "granted" } else { "declined" });
        }).await.expect("direct remote ceremony did not finish");
    }

    let before = call(&t_client, DEVICES_READ_OPERATION, json!({}))
        .await
        .unwrap();
    assert!(before["devices"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["fingerprint"] == d.public().fingerprint() && row["vault_held"] == true));
    assert_eq!(
        call(
            &t_client,
            VAULT_HOLD_CLEAR_OPERATION,
            json!({"fingerprint":d.public().fingerprint(),"clear":true})
        )
        .await
        .unwrap(),
        json!({})
    );
    let after = call(&t_client, DEVICES_READ_OPERATION, json!({}))
        .await
        .unwrap();
    let phone = after["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["fingerprint"] == d.public().fingerprint())
        .unwrap();
    assert!(phone["vault_held"].is_null());
}

#[tokio::test]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn remote_pairing_batch_two_daemons_grant_only_after_d_reports() {
    use crate::common::conformance_peer::ReadOutcome;
    use fed_core::frame::{subscription_header, CallFrameKind, CallSurface, FedHeader};
    use fed_core::remote_pair_batch as b;
    use fed_module::remote_pairing_batch::*;

    let daemon_path = std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON")
        .expect("set CALLOSUM_OPERATOR_TEST_DAEMON");
    let binary = ckdev_binary(PathBuf::from(daemon_path));
    let (c, t, d) = (
        DeviceKeypair::generate().unwrap(),
        DeviceKeypair::generate().unwrap(),
        DeviceKeypair::generate().unwrap(),
    );
    let (target, target_store, target_addr) =
        daemon(&binary, &t, c.public(), None, "approve\n").await;
    let (confirmer, confirmer_store, confirmer_addr) = start_computer_with_roster(&binary, &c, t.public(), Some(&target_addr), "approve\n", |settings| {
        settings["peers"][0]["name"] = json!("T");
        settings["peers"].as_array_mut().unwrap().push(json!({"name":"D","public_key_hex":d.public().to_hex(),"bind_identity":{"session":"batch-phone"}}));
    }, |store| {
        crate::common::seed_roster_class(store, d.public(), Some("phone"), None);
        rusqlite::Connection::open(store).unwrap().execute("UPDATE roster SET ceremony_counter = 1 WHERE peer_pubkey_hex = ?1", [d.public().to_hex()]).unwrap();
    }).await;
    seed_registry(
        &target_store,
        &[
            (c.public(), "Confirmer", "linux", r#"["fed-serve"]"#),
            (d.public(), "Phone", "ios", "[]"),
        ],
    );
    seed_registry(&confirmer_store, &[(d.public(), "Phone", "ios", "[]")]);
    let t_client = SubcConsumer::connect(&target.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    let c_client = SubcConsumer::connect(&confirmer.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    call(
        &t_client,
        REMOTE_PAIRING_PERMISSION_SET_OPERATION,
        json!({"fingerprint":c.public().fingerprint(),"phone":true,"app":false}),
    )
    .await
    .unwrap();

    let phone_key = confirmer.rig.join("phone.key");
    d.save(&phone_key).unwrap();
    let params = crate::common::conformance::serving::hello_params(
        "a2a2a2a2-a2a2-42a2-82a2-a2a2a2a2a2a2",
        &["mgmt-v1", "subscribe-v1", "effects-v1", "effects-v2"],
        "e2e2e2e2-e2e2-42e2-82e2-e2e2e2e2e2e2",
    );
    let mut device =
        ConformancePeer::dial(&confirmer_addr, &phone_key, &c.public().to_hex(), params).await;
    let negotiated = device.hello().await;
    assert!(negotiated.peer_supports_subscriptions());
    assert!(negotiated.peer_supports_effects_v2());
    device.keepalives_during_hold(true);
    let subscribe = subscription_header(&FedHeader::Subscribe {
        id: 1,
        module: "callosum".into(),
        op: OFFER_WATCH.into(),
    })
    .unwrap();
    device.send_frame(&subscribe, b"{}").await;
    batch_peer_frame(&mut device, |header| {
        matches!(header, FedHeader::Open { id: 1 })
    })
    .await;

    for (seq, op, params) in [
        (1, BATCH_OPEN, json!({"device": d.public().fingerprint()})),
        (2, BATCH_CANCEL, json!({"batch_id": "42".repeat(16)})),
    ] {
        device
            .call(
                seq,
                "callosum",
                Some(&CallSurface::Management),
                Some(true),
                None,
                10_000,
                &json!({"method":op, "params":params}),
            )
            .await;
        let frame = batch_peer_frame(&mut device, |header| matches!(header, FedHeader::CallFrame { effect, last: true, .. } if effect.seq == seq)).await;
        assert!(
            matches!(
                frame.header,
                FedHeader::CallFrame {
                    kind: CallFrameKind::Error,
                    ..
                }
            ),
            "peer reached a local batch operation: {frame:?}"
        );
    }

    // A single open blocks the batch until cancellation settles. It also
    // waits for the confirmer-to-target session without spending an operator prompt.
    let single = tokio::time::timeout(WAIT, async {
        loop {
            match call(&c_client, REMOTE_PAIRING_OPEN_OPERATION, json!({"target":t.public().fingerprint(),"device":d.public().fingerprint(),"class":"phone"})).await {
                Ok(reply) => break reply["attempt_id"].clone(),
                Err(CallError::Module(error)) if error.code == "fed_target_unavailable" => tokio::time::sleep(Duration::from_millis(100)).await,
                Err(other) => panic!("could not open single: {other:?}"),
            }
        }
    }).await.unwrap();
    let batch_params = json!({"device":d.public().fingerprint()});
    assert!(
        matches!(call(&c_client, BATCH_OPEN, batch_params.clone()).await, Err(CallError::Module(error)) if error.code == "fed_pairing_busy")
    );
    let mut single_watch = c_client
        .subscribe(
            route(),
            identity(),
            request(REMOTE_PAIRING_WATCH_OPERATION, json!({})),
            SubscribeOptions::default(),
        )
        .await
        .unwrap();
    call(
        &c_client,
        REMOTE_PAIRING_CANCEL_OPERATION,
        json!({"attempt_id":single}),
    )
    .await
    .unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            let value: Value =
                serde_json::from_slice(&single_watch.events().recv().await.unwrap()).unwrap();
            if value["state"] == "expired" {
                break;
            }
        }
    })
    .await
    .unwrap();

    let open: b::PairedDeviceOpenReply =
        serde_json::from_value(call(&c_client, BATCH_OPEN, batch_params).await.unwrap()).unwrap();
    let mut local = c_client
        .subscribe(
            route(),
            identity(),
            request(BATCH_WATCH, json!({"batch_id":open.batch_id})),
            SubscribeOptions::default(),
        )
        .await
        .unwrap();
    let first = batch_device_notice(&mut device).await;
    assert_eq!(
        (first.batch_id, first.state),
        (open.batch_id, b::BatchState::Offered)
    );
    assert_eq!(open.targets.len(), 1);
    let accepted_key = b::LowerHex(*t.public().as_bytes());
    assert_eq!(first.targets[0].target_key, accepted_key);
    let accept = b::OfferAcceptParams {
        batch_id: open.batch_id,
        targets: vec![accepted_key],
        excluded: vec![],
        capability: None,
    };
    device
        .call(
            3,
            "callosum",
            Some(&CallSurface::Management),
            Some(true),
            None,
            10_000,
            &json!({"method":OFFER_ACCEPT,"params":accept}),
        )
        .await;
    let opened = loop {
        let notice = batch_device_notice(&mut device).await;
        if notice.targets[0].state == b::TargetState::Opened {
            break notice.targets[0].clone();
        }
    };
    let mut stream = TcpStream::connect(&target_addr).await.unwrap();
    let mut noise = initiate_remote_pairing(
        &mut stream,
        std::sync::Arc::new(d.clone()),
        t.public(),
        Purpose::Pair,
        Mode::Direct,
    )
    .await
    .unwrap();
    let Frame::Window(binding) = receive(&mut noise, &mut stream).await else {
        panic!("missing remote pairing window");
    };
    assert_eq!(binding.confirmer_key, *c.public().as_bytes());
    assert_eq!(opened.window_id.unwrap().0, binding.window.id);
    let dh = noise.handshake_hash();
    let device_key = d.public();
    let target_key = t.public();
    let exchange = wire::Exchange {
        binding: &binding,
        device_key: device_key.as_bytes(),
        target_key: target_key.as_bytes(),
        mode: Mode::Direct,
        handshake_hash: &dh,
    };
    let nonce = [37; 32];
    let commit = exchange.commitment(&nonce);
    noise
        .send_all(&mut stream, &Frame::Commit(commit).encode())
        .await
        .unwrap();
    let Frame::Nonce(other) = receive(&mut noise, &mut stream).await else {
        panic!("missing nonce");
    };
    noise
        .send_all(&mut stream, &Frame::Reveal(nonce).encode())
        .await
        .unwrap();
    let digest = b::LowerHex(exchange.transcript_hash(&commit, &other, &nonce));
    let report = b::OfferReportParams {
        batch_id: open.batch_id,
        target_key: accepted_key,
        window_id: b::LowerHex(binding.window.id),
        generation: b::Generation(binding.window.generation),
        transcript_hash: digest,
        capability: None,
    };
    device
        .call(
            4,
            "callosum",
            Some(&CallSurface::Management),
            Some(true),
            None,
            10_000,
            &json!({"method":OFFER_REPORT,"params":report}),
        )
        .await;
    let verdict = loop {
        let notice = batch_device_notice(&mut device).await;
        if let Some(verdict) = notice.targets[0].verdict.clone() {
            break verdict;
        }
    };
    assert_eq!(verdict.transcript_hash, digest);
    assert_eq!(
        (verdict.window_id, verdict.generation),
        (report.window_id, report.generation)
    );
    noise
        .send_all(&mut stream, &Frame::Match(true).encode())
        .await
        .unwrap();
    assert!(
        matches!(receive(&mut noise, &mut stream).await, Frame::Result(Outcome::Granted { target_key, .. }) if target_key == accepted_key.0)
    );
    let end: b::BatchWatchReply = tokio::time::timeout(WAIT, async {
        loop {
            let state: b::BatchWatchReply =
                serde_json::from_slice(&local.events().recv().await.unwrap()).unwrap();
            if state.state == b::BatchState::Ended {
                break state;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(end.targets[0].state, b::TargetState::Granted);
    let ended = batch_device_notice(&mut device).await;
    assert_eq!(ended.targets[0].state, b::TargetState::Granted);

    async fn batch_peer_frame(
        peer: &mut ConformancePeer,
        wanted: impl Fn(&FedHeader) -> bool,
    ) -> fed_core::frame::FedFrame {
        tokio::time::timeout(WAIT, async {
            loop {
                match peer.read(WAIT).await {
                    ReadOutcome::Frame(frame) if wanted(&frame.header) => return *frame,
                    ReadOutcome::Frame(frame)
                        if matches!(
                            frame.header,
                            FedHeader::SubscriptionRefused { .. }
                                | FedHeader::CallFrame {
                                    kind: CallFrameKind::Error,
                                    ..
                                }
                        ) =>
                    {
                        panic!("batch operation refused: {frame:?}")
                    }
                    ReadOutcome::Frame(_) => {}
                    other => panic!("batch session ended: {other:?}"),
                }
            }
        })
        .await
        .expect("expected batch frame")
    }

    async fn batch_device_notice(peer: &mut ConformancePeer) -> b::OfferWatchReply {
        let frame =
            batch_peer_frame(peer, |header| matches!(header, FedHeader::Notice { id: 1 })).await;
        serde_json::from_slice(&frame.body).unwrap()
    }
}

#[tokio::test]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn remote_pairing_batch_reference_leaf_declines_then_accepts() {
    use cortexkit_fed_client::remote_pairing::{
        BatchAlert, BatchConsentTarget, BatchDecision, BatchEnd, BatchHooks, BatchTargetState,
    };
    use fed_core::rdv::{
        Candidate, CandidateKind, CandidateProvenance, RegistryRow, FED_SERVE_CAPABILITY,
    };
    use fed_core::remote_pair_batch::{BatchOutcome, PairedDeviceOpenReply, TargetState};
    use fed_module::remote_pairing_batch::BATCH_OPEN;
    use rusqlite::OptionalExtension;
    use std::sync::Arc;

    struct Consent {
        target: PublicKey,
        answer: BatchDecision,
    }

    #[async_trait::async_trait]
    impl BatchHooks for Consent {
        async fn accept(&self, targets: Vec<BatchConsentTarget>) -> BatchDecision {
            assert_eq!(targets.len(), 1);
            assert_eq!(&targets[0].target_key.0, self.target.as_bytes());
            assert_eq!(
                targets[0].name.as_deref(),
                Some("Target from device registry")
            );
            assert_eq!(targets[0].short_fingerprint, self.target.fingerprint()[..8]);
            assert_eq!(targets[0].excluded, None);
            self.answer.clone()
        }

        fn alert(&self, target: &BatchConsentTarget, kind: BatchAlert) {
            panic!("unexpected pairing alert {kind:?} for {target:?}");
        }
    }

    let daemon_path = std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON")
        .expect("set CALLOSUM_OPERATOR_TEST_DAEMON");
    let binary = ckdev_binary(PathBuf::from(daemon_path));
    let (c, t, d) = (
        DeviceKeypair::generate().unwrap(),
        DeviceKeypair::generate().unwrap(),
        Arc::new(DeviceKeypair::generate().unwrap()),
    );
    let (target, target_store, target_addr) =
        daemon(&binary, &t, c.public(), None, "approve\n").await;
    let (confirmer, confirmer_store, confirmer_addr) = start_computer_with_roster(
        &binary,
        &c,
        t.public(),
        Some(&target_addr),
        "approve\napprove\n",
        |settings| {
            settings["peers"][0]["name"] = json!("Target at confirmer");
            settings["peers"].as_array_mut().unwrap().push(json!({
                "name":"Reference phone","public_key_hex":d.public().to_hex(),
                "bind_identity":{"session":"batch-reference-phone"}
            }));
        },
        |store| {
            crate::common::seed_roster_class(store, d.public(), Some("phone"), None);
            rusqlite::Connection::open(store)
                .unwrap()
                .execute(
                    "UPDATE roster SET ceremony_counter = 1 WHERE peer_pubkey_hex = ?1",
                    [d.public().to_hex()],
                )
                .unwrap();
        },
    )
    .await;
    seed_registry(
        &target_store,
        &[
            (c.public(), "Confirmer", "linux", r#"["fed-serve"]"#),
            (d.public(), "Reference phone", "ios", "[]"),
        ],
    );
    seed_registry(
        &confirmer_store,
        &[(d.public(), "Reference phone", "ios", "[]")],
    );
    let target_api = SubcConsumer::connect(&target.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    let confirmer_api =
        SubcConsumer::connect(&confirmer.connection_file, ConsumerOptions::default())
            .await
            .unwrap();
    call(
        &target_api,
        REMOTE_PAIRING_PERMISSION_SET_OPERATION,
        json!({"fingerprint":c.public().fingerprint(),"phone":true,"app":false}),
    )
    .await
    .unwrap();

    wait_for_reference_batch_target(&confirmer_api, t.public(), d.public()).await;
    let leaf = super::reference_leaf::BatchLeaf::connect(
        d.clone(),
        c.public(),
        confirmer_addr,
        RegistryRow {
            x25519_pubkey_hex: t.public().to_hex(),
            ed25519_pubkey_hex: "11".repeat(32),
            name: "Target from device registry".into(),
            platform: "linux".into(),
            capabilities: vec![FED_SERVE_CAPABILITY.into()],
            candidates: vec![Candidate {
                kind: CandidateKind::Lan,
                provenance: CandidateProvenance::SelfReported,
                addr: Some(target_addr),
                generation: 1u64.into(),
                observed_at_ms: 1u64.into(),
                expires_at_ms: u64::MAX.into(),
            }],
            last_seen_ms: 1u64.into(),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: "target-test-enrollment".into(),
            supersession_generation: None,
        },
    )
    .await;
    let roster = rusqlite::Connection::open(&target_store).unwrap();
    for (answer, outcome, expected, observed) in [
        (
            BatchDecision::Decline,
            BatchOutcome::Declined,
            BatchTargetState::Declined,
            TargetState::Declined,
        ),
        (
            BatchDecision::AcceptAll,
            BatchOutcome::Completed,
            BatchTargetState::Granted,
            TargetState::Granted,
        ),
    ] {
        let run = leaf.run(Arc::new(Consent {
            target: t.public(),
            answer,
        }));
        let open: PairedDeviceOpenReply = serde_json::from_value(
            call(
                &confirmer_api,
                BATCH_OPEN,
                json!({"device":d.public().fingerprint()}),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(open.targets.len(), 1);
        assert_eq!(&open.targets[0].target_key.0, t.public().as_bytes());

        let mut states = run.states();
        let state = tokio::time::timeout(WAIT, states.wait_for(|state| state.end.is_some()))
            .await
            .expect("the reference leaf never received a terminal batch state")
            .unwrap()
            .clone();
        assert_eq!(state.batch_id, Some(open.batch_id));
        assert_eq!(state.end, Some(BatchEnd::Finished(outcome)));
        assert_eq!(state.targets[0].state, expected);
        assert_eq!(state.targets[0].confirmer_state, observed);
        let granted = expected == BatchTargetState::Granted;
        assert_eq!(state.targets[0].attempt_ref.is_some(), granted);
        assert_eq!(leaf.pinned(t.public()), granted);
        assert!(leaf.pinned(c.public()));
        let target_pairing: Option<(String, i64)> = roster
            .query_row(
                "SELECT device_class, ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
                [d.public().to_hex()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .unwrap();
        assert_eq!(target_pairing, granted.then(|| ("phone".to_owned(), 1)));
        // The next open uses the same device session, so it also checks that
        // a decline releases the confirmer's reservation without an expiry.
    }
    leaf.shutdown().await;
}

async fn wait_for_reference_batch_target(
    confirmer: &SubcConsumer,
    target: PublicKey,
    device: PublicKey,
) {
    // A single open is refused until the computer session is ready. Cancelling
    // the unused pairing attempt avoids consuming either of the batch approval prompts.
    let attempt = tokio::time::timeout(WAIT, async {
        loop {
            match call(
                confirmer,
                REMOTE_PAIRING_OPEN_OPERATION,
                json!({
                    "target":target.fingerprint(),"device":device.fingerprint(),"class":"phone"
                }),
            )
            .await
            {
                Ok(reply) => break reply["attempt_id"].clone(),
                Err(CallError::Module(error)) if error.code == "fed_target_unavailable" => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => panic!("could not check target session: {error:?}"),
            }
        }
    })
    .await
    .expect("target computer session never became ready");
    let mut watch = confirmer
        .subscribe(
            route(),
            identity(),
            request(REMOTE_PAIRING_WATCH_OPERATION, json!({})),
            SubscribeOptions::default(),
        )
        .await
        .unwrap();
    call(
        confirmer,
        REMOTE_PAIRING_CANCEL_OPERATION,
        json!({"attempt_id":attempt}),
    )
    .await
    .unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            let value: Value =
                serde_json::from_slice(&watch.events().recv().await.unwrap()).unwrap();
            if value["state"] == "expired" {
                break;
            }
        }
    })
    .await
    .expect("readiness probe did not release its pairing reservation");
}
