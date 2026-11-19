use crate::common::{
    binary_cache::ckdev_binary, ckdev_callosum, conformance_peer::ConformancePeer, rig_profile,
    seed_computer_roster, start_daemon_in_with_env, unique_temp_dir, wait_for_callosum_listener,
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
    let rig = unique_temp_dir("remote-pairing-computer");
    let store = seed_computer_roster(&rig, peer);
    let key_path = rig.join("key");
    key.save(&key_path).unwrap();
    let credential = rig.join("account.json");
    let body = URL_SAFE_NO_PAD.encode(json!({"account_id":"remote-pairing", "x25519_pubkey_hex": key.public().to_hex(), "token_id":"seeded", "token_version":"1", "expires_at_ms":"4102444800000"}).to_string());
    let credential_data = serde_json::from_value(json!({"device_token":format!("{body}.seeded"),"account_signing_key":{"key_id":"seeded","ed25519_pubkey_hex":"11".repeat(32)}})).unwrap();
    rdv_control::write_credential(&credential, &credential_data).unwrap();
    let profile = rig.join("profile.json");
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
    std::fs::write(
        &profile,
        serde_json::to_vec(&rig_profile(settings)).unwrap(),
    )
    .unwrap();
    let script_path = rig.join("operator-script");
    std::fs::write(&script_path, script).unwrap();
    let daemon = start_daemon_in_with_env(binary, rig, None,
        json!({"version":1,"storage":{"backend":"sqlite"},"modules":{"callosum":{"program":ckdev_callosum(),"env":{"FED_PROFILE":profile},"reserved":true,"reserved_prefixes":["fed:"]}}}),
        WAIT, &[("SUBC_TEST_OPERATOR_SCRIPT", script_path.into_os_string()), ("SUBC_TEST_OPERATOR_TIMEOUT_MS", "1000".into())]).await;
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
            let expected = if case == "grant" { Outcome::Granted { target_key: *t.public().as_bytes() } } else { Outcome::NotGranted };
            assert_eq!(receive(&mut noise, &mut stream).await, Frame::Result(expected));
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

    // A device with a receipt must also be able to start an ordinary session.
    let phone_key = target.rig.join("phone.key");
    d.save(&phone_key).unwrap();
    let mut peer = tokio::time::timeout(WAIT, async {
        // The profile watcher publishes the new peer after the grant.
        loop {
            let params = crate::common::conformance::serving::hello_params(
                "a1a1a1a1-a1a1-41a1-81a1-a1a1a1a1a1a1",
                &["mgmt-v1"],
                "e1e1e1e1-e1e1-41e1-81e1-e1e1e1e1e1e1",
            );
            if let Ok(peer) =
                ConformancePeer::try_dial(&address, &phone_key, &t.public().to_hex(), params).await
            {
                break peer;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("granted phone did not get an ordinary session");
    assert!(peer.hello().await.peer_supports_mgmt());
}
