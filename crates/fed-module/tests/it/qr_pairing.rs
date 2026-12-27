use crate::common::{ckdev_callosum, rig_profile, unique_temp_dir, wait_for_callosum_listener};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    pairing::{confirmation_words, derive_psk, granted_frame, PAIRING_PATTERN},
};
use fed_module::store::enrollment_cli_account_binding;
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A device that is paired already, so that the daemon accepts connections:
/// these tests write their QR windows into the store themselves, and only a
/// window opened through the daemon makes it listen.
fn paired_device() -> (serde_json::Value, String) {
    let key = DeviceKeypair::generate().unwrap().public().to_hex();
    (
        json!({"name":"Paired already","public_key_hex":key,"verified":true,"bind_identity":{"session":"paired-already"}}),
        key,
    )
}

pub(super) fn seed_window(conn: &rusqlite::Connection, psk: &[u8; 32]) -> i64 {
    let now = i64::try_from(now_ms()).unwrap();
    conn.execute(
        "INSERT INTO qr_pairing_windows (psk, device_class, expose_group, opened_at_ms, expires_at_ms, state) VALUES (?1, 'phone', 'mobile', ?2, ?3, 'open')",
        rusqlite::params![psk.as_slice(), now, now + 300_000],
    ).unwrap();
    conn.last_insert_rowid()
}

fn daemon_store(root: &Path) -> Option<PathBuf> {
    if root.is_dir() {
        for entry in std::fs::read_dir(root).ok()?.flatten() {
            if let Some(path) = daemon_store(&entry.path()) {
                return Some(path);
            }
        }
        return None;
    }
    let conn =
        rusqlite::Connection::open_with_flags(root, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .ok()?;
    conn.query_row("SELECT COUNT(*) FROM qr_account_snapshot", [], |r| {
        r.get::<_, i64>(0)
    })
    .ok()?;
    Some(root.to_owned())
}

#[tokio::test]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn seeded_account_phone_pairs_through_daemon_accept_path() {
    use crate::common::{binary_cache::ckdev_binary, start_daemon_in_with_env};
    use subc_client_rs::{CallOptions, ConsumerOptions, SubcConsumer};
    use subc_protocol::{BindIdentity, RouteTarget};
    let keys = unique_temp_dir("qr-daemon-keys");
    std::fs::create_dir_all(&keys).unwrap();
    let local = DeviceKeypair::generate().unwrap();
    let key_path = keys.join("local.key");
    local.save(&key_path).unwrap();
    let credential = keys.join("account.json");
    let body=URL_SAFE_NO_PAD.encode(json!({"account_id":"qr-test-account","x25519_pubkey_hex":local.public().to_hex(),"token_id":"seeded","token_version":"1","expires_at_ms":"4102444800000"}).to_string());
    let cred=serde_json::from_value(json!({"device_token":format!("{body}.seeded"),"account_signing_key":{"key_id":"seeded","ed25519_pubkey_hex":"11".repeat(32)}})).unwrap();
    fed_module::rdv_control::write_credential(&credential, &cred).unwrap();
    let (paired, _) = paired_device();
    let fixture = rig_profile(
        json!({"device_key_path":key_path,"listen_addr":"127.0.0.1:0","peers":[paired],"expose_profiles":{"mobile":{"expose":[]}},"rendezvous":{"account":true,"control_url":"wss://127.0.0.1:9","relay_base_url":"wss://127.0.0.1:9/relay","device_token_path":credential}}),
    );
    let subc = ckdev_binary(PathBuf::from(
        std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON")
            .expect("set CALLOSUM_OPERATOR_TEST_DAEMON"),
    ));
    let script = keys.join("operator-script");
    std::fs::write(&script, "approve\n").unwrap();
    let events = keys.join("operator-events");
    let _events_on_failure = OperatorEventsOnFailure(events.clone());
    let mut daemon=start_daemon_in_with_env(&subc, unique_temp_dir("qr-pairing"), None, json!({"version":1,"storage":{"backend":"sqlite"},"modules":{"callosum":{"program":ckdev_callosum(),"test_fixture":fixture,"reserved":true,"reserved_prefixes":["fed:"]}}}), Duration::from_secs(90), &[
        ("SUBC_TEST_OPERATOR_SCRIPT", script.into_os_string()),
        ("SUBC_TEST_OPERATOR_EVENTS", events.clone().into_os_string()),
    ]).await;
    let address = wait_for_callosum_listener(&daemon, Duration::from_secs(90)).await;
    let store = daemon_store(&daemon.rig.join("data")).expect("daemon migrated its QR store");
    let phone =
        PublicKey::from_hex("8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f")
            .unwrap();
    let binding = enrollment_cli_account_binding(&store)
        .unwrap()
        .expect("daemon imported the public account binding");
    // Seed the projection that verified registry ingress commits, not a live
    // rendezvous server: this rig tests the daemon's actual TCP admission path.
    let mut conn = rusqlite::Connection::open(&store).unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute("INSERT INTO qr_account_snapshot VALUES (1,?1)", [binding])
        .unwrap();
    tx.execute(
        "INSERT INTO qr_account_devices VALUES (?1,'Seeded phone')",
        [phone.to_hex()],
    )
    .unwrap();
    tx.commit().unwrap();
    let secret = [0x83; 32];
    let psk = derive_psk(local.public(), &secret);
    let id = seed_window(&conn, &psk);
    let private: [u8; 32] = std::array::from_fn(|i| i as u8);
    let mut hs = snow::Builder::new(PAIRING_PATTERN.parse().unwrap())
        .prologue(b"subc-fed/1")
        .unwrap()
        .local_private_key(&private)
        .unwrap()
        .remote_public_key(local.public().as_bytes())
        .unwrap()
        .psk(1, &psk)
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut msg1 = [0; 96];
    hs.write_message(&[], &mut msg1).unwrap();
    let mut socket = TcpStream::connect(address).await.unwrap();
    let mut framed = 96u32.to_le_bytes().to_vec();
    framed.extend_from_slice(&msg1);
    socket.write_all(&framed).await.unwrap();
    assert_eq!(socket.read_u32_le().await.unwrap(), 48);
    let mut msg2 = [0; 48];
    socket.read_exact(&mut msg2).await.unwrap();
    hs.read_message(&msg2, &mut []).unwrap();
    let words = confirmation_words(hs.get_handshake_hash().try_into().unwrap()).join(" ");
    let mut transport = hs.into_transport_mode().unwrap();
    let mut stray = [0; 128];
    let n = transport
        .write_message(b"an unsolicited phone frame", &mut stray)
        .unwrap();
    let mut framed = (n as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(&stray[..n]);
    socket.write_all(&framed).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), socket.read_u32_le())
            .await
            .is_err(),
        "pending pairing sends no hello or dispatch response"
    );
    let consumer = SubcConsumer::connect(&daemon.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    let reply = consumer.call(RouteTarget::ManagementSurface { module_id: "callosum".into() },
        BindIdentity::new("qr-accept-e2e", "session"),
        json!({"method":fed_module::PAIRING_QR_CONFIRM_OPERATION,"params":{"window_id":id,"words":words}}).to_string().into_bytes(),
        CallOptions::default()).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&reply).unwrap(),
        json!({"result":"granted"})
    );
    expect_operator_result(&events, 1, "approved").await;
    let len = tokio::time::timeout(Duration::from_secs(30), socket.read_u32_le())
        .await
        .unwrap()
        .unwrap();
    let mut ciphertext = vec![0; len as usize];
    socket.read_exact(&mut ciphertext).await.unwrap();
    let mut plain = vec![0; len as usize];
    let n = transport.read_message(&ciphertext, &mut plain).unwrap();
    assert_eq!(&plain[..n], granted_frame());
    let provenance: String = conn
        .query_row(
            "SELECT provenance FROM roster WHERE peer_pubkey_hex=?1",
            [phone.to_hex()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(provenance, "local_verified");
    assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
    drop(conn);
    daemon.shutdown(Duration::from_secs(20)).await.unwrap();
    drop(daemon);
    std::fs::remove_dir_all(keys).unwrap();
}

/// Exercise the real daemon's operator provider, route principal and SDK stream.
/// The caller supplies a test-support daemon; the normal daemon intentionally
/// ignores scripted approvals.
#[tokio::test]
#[ignore = "requires CALLOSUM_OPERATOR_TEST_DAEMON built with subc-core/test-support"]
async fn pairing_qr_management_scripted_operator_and_subscription() {
    use crate::common::{binary_cache::ckdev_binary, start_daemon_in_with_env};
    use crate::common::{conformance::serving::hello_params, conformance_peer::ConformancePeer};
    use fed_module::{PAIRING_QR_CONFIRM_OPERATION, PAIRING_QR_WATCH_OPERATION};
    use subc_client_rs::{
        CallError, CallOptions, ConsumerOptions, SubcConsumer, SubscribeOptions, SubscriptionEnd,
    };
    use subc_protocol::{BindIdentity, RouteTarget};
    assert!(
        std::env::var_os("SUBC_MODULE_ID").is_none(),
        "run this direct-consumer rig without a supervised module identity"
    );
    let binary = std::env::var_os("CALLOSUM_OPERATOR_TEST_DAEMON")
        .expect("set CALLOSUM_OPERATOR_TEST_DAEMON to ck-subc-under-test built with --features test-support");
    let subc = ckdev_binary(PathBuf::from(binary));
    let keys = unique_temp_dir("qr-management-keys");
    std::fs::create_dir_all(&keys).unwrap();
    let local = DeviceKeypair::generate().unwrap();
    let key_path = keys.join("local.key");
    local.save(&key_path).unwrap();
    let credential = keys.join("account.json");
    let body = URL_SAFE_NO_PAD.encode(json!({"account_id":"qr-management","x25519_pubkey_hex":local.public().to_hex(),"token_id":"seeded","token_version":"1","expires_at_ms":"4102444800000"}).to_string());
    let cred = serde_json::from_value(json!({"device_token":format!("{body}.seeded"),"account_signing_key":{"key_id":"seeded","ed25519_pubkey_hex":"11".repeat(32)}})).unwrap();
    fed_module::rdv_control::write_credential(&credential, &cred).unwrap();
    let (paired, paired_key) = paired_device();
    let fixture = rig_profile(
        json!({"device_key_path":key_path,"listen_addr":"127.0.0.1:0","peers":[paired],"expose_profiles":{"mobile":{"expose":[]}},"rendezvous":{"account":true,"control_url":"wss://127.0.0.1:9","relay_base_url":"wss://127.0.0.1:9/relay","device_token_path":credential}}),
    );
    let script = keys.join("operator-script");
    std::fs::write(&script, "decline\nunavailable\nhang\napprove\napprove\n").unwrap();
    let events = keys.join("operator-events");
    let _events_on_failure = OperatorEventsOnFailure(events.clone());
    let mut daemon = start_daemon_in_with_env(&subc, unique_temp_dir("qr-management-daemon"), None,
        json!({"version":1,"storage":{"backend":"sqlite"},"modules":{"callosum":{"program":ckdev_callosum(),"test_fixture":fixture,"reserved":true,"reserved_prefixes":["fed:"]}}}),
        Duration::from_secs(90), &[
            ("SUBC_TEST_OPERATOR_SCRIPT", script.into_os_string()),
            ("SUBC_TEST_OPERATOR_EVENTS", events.clone().into_os_string()),
            ("SUBC_TEST_OPERATOR_TIMEOUT_MS", "1000".into()),
        ]).await;
    let address = wait_for_callosum_listener(&daemon, Duration::from_secs(90)).await;
    let store = daemon_store(&daemon.rig.join("data")).unwrap();
    let phone_keypair = DeviceKeypair::generate().unwrap();
    let phone = phone_keypair.public();
    let phone_key = keys.join("phone.key");
    phone_keypair.save(&phone_key).unwrap();
    let phone_secret = phone_keypair.secret_bytes().unwrap();
    let binding = enrollment_cli_account_binding(&store)
        .unwrap()
        .expect("daemon imported the public account binding");
    let conn = rusqlite::Connection::open(&store).unwrap();
    conn.execute("INSERT INTO qr_account_snapshot VALUES (1,?1)", [binding])
        .unwrap();
    conn.execute(
        "INSERT INTO qr_account_devices VALUES (?1,'iPhone')",
        [phone.to_hex()],
    )
    .unwrap();
    let consumer = SubcConsumer::connect(&daemon.connection_file, ConsumerOptions::default())
        .await
        .unwrap();
    let target = RouteTarget::ManagementSurface {
        module_id: "callosum".into(),
    };
    let identity = BindIdentity::new("qr-management-e2e", "session");
    let options = CallOptions {
        timeout: Duration::from_secs(300),
        ..CallOptions::default()
    };
    let secret = [0x83; 32];
    let psk = derive_psk(local.public(), &secret);
    let mut all_notices = Vec::new();
    let mut transcripts = Vec::new();
    let mut prompts = 0;
    for grant in [false, true] {
        // Seeding the window avoids depending on a LAN interface in a loopback
        // rig. The open operation's payload and validation have unit coverage.
        let id = seed_window(&conn, &psk);
        let watch_request = json!({"method":PAIRING_QR_WATCH_OPERATION,"params":{"window_id":id}})
            .to_string()
            .into_bytes();
        let mut watch = consumer
            .subscribe(
                target.clone(),
                identity.clone(),
                watch_request,
                SubscribeOptions::default(),
            )
            .await
            .unwrap();
        let open = management_notice(&mut watch).await;
        assert_eq!(open, json!({"state":"open"}));
        all_notices.push(open);
        let (mut socket, mut transport, words) =
            management_phone(&address, local.public(), &psk, &phone_secret[1..33]).await;
        transcripts.push(words.clone());
        let claimed = management_notice(&mut watch).await;
        assert_eq!(claimed["state"], "claimed");
        assert_eq!(claimed["fingerprint"], phone.fingerprint());
        all_notices.push(claimed);
        let request = |words: &str| {
            json!({"method":PAIRING_QR_CONFIRM_OPERATION,"params":{"window_id":id,"words":words}})
                .to_string()
                .into_bytes()
        };
        if !grant {
            for outcome in ["decline", "unavailable", "hang"] {
                let result = consumer
                    .call(
                        target.clone(),
                        identity.clone(),
                        request(&words),
                        options.clone(),
                    )
                    .await;
                assert!(
                    matches!(result, Err(CallError::Module(ref e)) if e.code == "fed_operator_confirmation_refused"),
                    "{outcome}: {result:?}"
                );
                prompts += 1;
                let expected = match outcome {
                    "decline" => "declined",
                    "hang" => "error",
                    _ => "unavailable",
                };
                expect_operator_result(&events, prompts, expected).await;
                assert_eq!(
                    fed_module::store::qr_cli_window(&store, id, now_ms())
                        .unwrap()
                        .unwrap()
                        .state,
                    "pending"
                );
                let grants: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM roster WHERE provenance='local_verified' AND peer_pubkey_hex != ?1",
                        [&paired_key],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(grants, 0, "operator refusal grants nothing");
                if outcome == "decline" {
                    let backoff = consumer
                        .call(
                            target.clone(),
                            identity.clone(),
                            request(&words),
                            options.clone(),
                        )
                        .await;
                    match backoff {
                        Err(CallError::Module(error)) => {
                            assert_eq!(error.code, "fed_operator_confirmation_backoff");
                            if let Some(detail) = error.detail {
                                let ms = detail["retry_after_ms"]
                                    .as_u64()
                                    .expect("retry-after milliseconds");
                                assert!(ms <= 30_000, "backoff is bounded by daemon policy");
                            }
                        }
                        other => {
                            panic!("expected immediate operator backoff refusal, got {other:?}")
                        }
                    }
                    expect_operator_result(&events, prompts, "declined").await;
                    assert_eq!(
                        fed_module::store::qr_cli_window(&store, id, now_ms())
                            .unwrap()
                            .unwrap()
                            .state,
                        "pending"
                    );
                    // SUBC backs off prompts for the same module and principal
                    // for 30 seconds after a person declines. Wait from receipt
                    // of that refusal, with a margin, before consuming the next
                    // scripted outcome. A new route or QR window cannot reset it.
                    tokio::time::sleep(Duration::from_secs(31)).await;
                }
            }
        }
        let typed = if grant {
            words.as_str()
        } else {
            "wrong four words here"
        };
        let result = consumer
            .call(
                target.clone(),
                identity.clone(),
                request(typed),
                options.clone(),
            )
            .await
            .unwrap();
        let len = tokio::time::timeout(Duration::from_secs(30), socket.read_u32_le())
            .await
            .unwrap()
            .unwrap();
        let mut ciphertext = vec![0; len as usize];
        socket.read_exact(&mut ciphertext).await.unwrap();
        let mut plain = vec![0; len as usize];
        let n = transport.read_message(&ciphertext, &mut plain).unwrap();
        assert_eq!(
            &plain[..n],
            if grant {
                granted_frame()
            } else {
                fed_core::pairing::declined_frame()
            }
        );
        if grant {
            let params = hello_params(
                "a1a1a1a1-a1a1-41a1-81a1-a1a1a1a1a1a1",
                &["mgmt-v1"],
                "e1e1e1e1-e1e1-41e1-81e1-e1e1e1e1e1e1",
            );
            let mut peer =
                ConformancePeer::try_dial(&address, &phone_key, &local.public().to_hex(), params)
                    .await
                    .expect("first ordinary dial immediately after the QR grant");
            assert!(peer.hello().await.peer_supports_mgmt());
        }
        prompts += 1;
        expect_operator_result(&events, prompts, "approved").await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&result).unwrap(),
            if grant {
                json!({"result": "granted"})
            } else {
                json!({"result": "mismatch", "causes": [{"code": "words_wrong", "group": "input"}]})
            }
        );
        let terminal = management_notice(&mut watch).await;
        assert_eq!(
            terminal,
            if grant {
                json!({"state": "granted"})
            } else {
                json!({"state": "declined", "causes": [
                    {"code": "pairing_declined", "group": "permission", "values": {"where": "unknown"}}
                ]})
            }
        );
        all_notices.push(terminal);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(30), watch.ended())
                .await
                .unwrap(),
            SubscriptionEnd::StreamEnd
        ));
        assert!(
            watch.events().recv().await.is_none(),
            "one terminal notice then end"
        );
        // The SDK serves subscriptions and unary calls as held requests.
        // Even a unary caller's held request must finish at a terminal window.
        let unary = consumer
            .call(
                target.clone(),
                identity.clone(),
                json!({"method":PAIRING_QR_WATCH_OPERATION,"params":{"window_id":id}})
                    .to_string()
                    .into_bytes(),
                CallOptions {
                    timeout: Duration::from_secs(30),
                    ..CallOptions::default()
                },
            )
            .await;
        assert!(
            unary.is_ok(),
            "terminal window must bound a unary watch: {unary:?}"
        );
        for notice in &all_notices {
            assert!(notice.get("words").is_none() && notice.get("words_hash").is_none());
            assert!(!notice.to_string().contains(&words));
        }
        let retry = consumer
            .call(
                target.clone(),
                identity.clone(),
                request(&words),
                options.clone(),
            )
            .await;
        assert!(
            matches!(retry, Err(CallError::Module(ref e)) if e.code == "fed_pairing_not_pending")
        );
    }
    let grants: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM fed_audit WHERE decision='granted'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(grants, 1, "the approved transcript grants exactly once");
    let events = std::fs::read_to_string(events).unwrap();
    for words in transcripts {
        assert!(
            !events.contains(&words),
            "operator audit never carries confirmation words"
        );
    }
    assert!(
        !events.contains("wrong four words here"),
        "operator audit never carries words"
    );
    drop(conn);
    consumer.close().await;
    daemon.shutdown(Duration::from_secs(20)).await.unwrap();
    drop(daemon);
    std::fs::remove_dir_all(keys).unwrap();
}

async fn management_notice(watch: &mut subc_client_rs::Subscription) -> serde_json::Value {
    let bytes = tokio::time::timeout(Duration::from_secs(30), watch.events().recv())
        .await
        .unwrap()
        .expect("QR notice");
    serde_json::from_slice(&bytes).unwrap()
}

async fn management_phone(
    address: &str,
    computer: PublicKey,
    psk: &[u8; 32],
    private: &[u8],
) -> (TcpStream, snow::TransportState, String) {
    let mut hs = snow::Builder::new(PAIRING_PATTERN.parse().unwrap())
        .prologue(b"subc-fed/1")
        .unwrap()
        .local_private_key(private)
        .unwrap()
        .remote_public_key(computer.as_bytes())
        .unwrap()
        .psk(1, psk)
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut msg = [0; 96];
    hs.write_message(&[], &mut msg).unwrap();
    let mut socket = TcpStream::connect(address).await.unwrap();
    socket.write_u32_le(96).await.unwrap();
    socket.write_all(&msg).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(30), socket.read_u32_le())
            .await
            .unwrap()
            .unwrap(),
        48
    );
    let mut msg2 = [0; 48];
    socket.read_exact(&mut msg2).await.unwrap();
    hs.read_message(&msg2, &mut []).unwrap();
    let words = confirmation_words(hs.get_handshake_hash().try_into().unwrap()).join(" ");
    (socket, hs.into_transport_mode().unwrap(), words)
}

pub(super) struct OperatorEventsOnFailure(pub(super) PathBuf);

impl Drop for OperatorEventsOnFailure {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // Provider events contain prompts and outcomes, never submitted words.
            eprintln!(
                "scripted operator events at {}:\n{}",
                self.0.display(),
                std::fs::read_to_string(&self.0).unwrap_or_else(|e| format!(
                    "events unavailable: {e}; the scripted provider may not have activated"
                ))
            );
        }
    }
}

async fn expect_operator_result(path: &Path, prompts: usize, expected: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut poll = tokio::time::interval(Duration::from_millis(20));
    loop {
        poll.tick().await;
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let events: Vec<serde_json::Value> = text
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        let shown = events
            .iter()
            .filter(|event| event["event"] == "prompt_shown")
            .count();
        let returned: Vec<_> = events
            .iter()
            .filter(|event| event["event"] == "provider_returned")
            .collect();
        if returned.len() >= prompts {
            assert_eq!(shown, prompts, "scripted provider prompt count: {text}");
            assert_eq!(
                returned.len(),
                prompts,
                "one consumed script entry per shown prompt: {text}"
            );
            assert_eq!(
                returned[prompts - 1]["result"],
                expected,
                "script outcome order: {text}"
            );
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected scripted result {expected} for prompt {prompts}; events at {}: {text}",
            path.display()
        );
    }
}
