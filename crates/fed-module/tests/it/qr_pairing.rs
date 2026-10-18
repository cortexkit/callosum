use crate::common::{
    ckdev_callosum, ckdev_subc, rig_profile, start_daemon, unique_temp_dir,
    wait_for_callosum_listener,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    pairing::{confirmation_words, derive_psk, granted_frame, PAIRING_PATTERN},
};
use fed_module::{
    rdv_control::{decode_device_token_account_id, load_credential},
    store::{qr_cli_confirm, qr_cli_open},
};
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
#[ignore = "builds sibling ck-subc and starts a real daemon"]
async fn seeded_account_phone_pairs_through_daemon_accept_path() {
    let keys = unique_temp_dir("qr-daemon-keys");
    std::fs::create_dir_all(&keys).unwrap();
    let local = DeviceKeypair::generate().unwrap();
    let key_path = keys.join("local.key");
    local.save(&key_path).unwrap();
    let credential = keys.join("account.json");
    let body=URL_SAFE_NO_PAD.encode(json!({"account_id":"qr-test-account","x25519_pubkey_hex":local.public().to_hex(),"token_id":"seeded","token_version":"1","expires_at_ms":"4102444800000"}).to_string());
    let cred=serde_json::from_value(json!({"device_token":format!("{body}.seeded"),"account_signing_key":{"key_id":"seeded","ed25519_pubkey_hex":"11".repeat(32)}})).unwrap();
    fed_module::rdv_control::write_credential(&credential, &cred).unwrap();
    let profile = keys.join("profile.json");
    std::fs::write(&profile,rig_profile(json!({"device_key_path":key_path,"listen_addr":"127.0.0.1:0","peers":[],"expose_profiles":{"mobile":{"expose":[]}},"rendezvous":{"account":true,"control_url":"wss://127.0.0.1:9","relay_base_url":"wss://127.0.0.1:9/relay","device_token_path":credential}})).to_string()).unwrap();
    fed_core::profile::Profile::parse(&std::fs::read_to_string(&profile).unwrap(), local.public())
        .expect("valid daemon pairing profile");
    let subc = ckdev_subc();
    let mut daemon=start_daemon(&subc,"qr-pairing",json!({"version":1,"storage":{"backend":"sqlite"},"modules":{"callosum":{"program":ckdev_callosum(),"env":{"FED_PROFILE":profile},"reserved":true,"reserved_prefixes":["fed:"]}}}),Duration::from_secs(90)).await;
    let address = wait_for_callosum_listener(&daemon, Duration::from_secs(90)).await;
    let store = daemon_store(&daemon.rig.join("data")).expect("daemon migrated its QR store");
    let phone =
        PublicKey::from_hex("8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f")
            .unwrap();
    let cred = load_credential(&credential).unwrap();
    let binding = blake3::hash(
        &serde_json::to_vec(&(
            decode_device_token_account_id(&cred.device_token).unwrap(),
            &cred.account_signing_key,
        ))
        .unwrap(),
    )
    .to_hex()
    .to_string();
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
    let id = qr_cli_open(&store, &psk, "phone", "mobile", &credential, now_ms()).unwrap();
    let private: [u8; 32] = std::array::from_fn(|i| i as u8);
    let mut hs = snow::Builder::new(PAIRING_PATTERN.parse().unwrap())
        .prologue(b"subc-fed/1")
        .unwrap()
        .local_private_key(&private)
        .unwrap()
        .remote_public_key(&local.public().0)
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
    assert!(qr_cli_confirm(&store, id, &words, now_ms()).unwrap());
    let len = tokio::time::timeout(Duration::from_secs(5), socket.read_u32_le())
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
