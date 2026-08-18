use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::identity::{DeviceKeypair, PublicKey, PushSealKeypair};
use fed_core::profile::Profile;
use fed_core::rdv::{
    parse_enroll_challenge_request, parse_enroll_request, prove_enroll_context,
    AccountSigningKeyPin, ChallengeBody, DecimalString, EnrollPopContext, EnrollmentResponse,
    LocalTombstoneRecord, RegistrySnapshot, SignedEnvelope, SignedPayload,
};
use fed_module::rdv_control::load_credential;
use fed_module::roster::{LocalTrust, Provenance, RosterEntry};
use fed_module::store::FedStore;

// The operator CLI is now the same binary subc supervises: `ck-callosum <cmd>` with
// no `--subc` runs in CLI mode. The Cargo bin name stays `fed-module`, so the
// harness locates it via CARGO_BIN_EXE_ck-callosum.
fn fed_cli() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ck-callosum"))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fed-cli-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn fed_cli_pairs_and_gates_exposure_end_to_end() {
    let temp = TempDir::new("pair");
    let a_key = temp.path.join("a.key");
    let b_key = temp.path.join("b.key");
    let a_profile = temp.path.join("a-profile.json");
    let b_profile = temp.path.join("b-profile.json");
    let a_store = temp.path.join("a-store.db");
    let b_store = temp.path.join("b-store.db");

    let (a_pub, a_fp) = keygen(&a_key);
    let (b_pub, _b_fp) = keygen(&b_key);

    assert_eq!(fingerprint(&a_key), a_fp);

    run_ok(&[
        "add-peer",
        a_profile.to_str().unwrap(),
        "--device-key",
        a_key.to_str().unwrap(),
        "--name",
        "box-b",
        "--pubkey",
        &b_pub,
    ]);
    run_ok(&[
        "add-peer",
        b_profile.to_str().unwrap(),
        "--device-key",
        b_key.to_str().unwrap(),
        "--name",
        "box-a",
        "--pubkey",
        &a_pub,
        "--address",
        "127.0.0.1:7841",
    ]);

    assert_eq!(fingerprint(&a_profile), a_fp);

    let code_a = stdout(&[
        "verify-code",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
    ]);
    let code_b = stdout(&[
        "verify-code",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
    ]);
    assert_eq!(code_a, code_b);
    initialize_store(&a_store);
    initialize_store(&b_store);

    let refused = run(&[
        "expose",
        "add",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
        "--module",
        "stub",
        "--tool",
        "stub_echo",
        "--store",
        a_store.to_str().unwrap(),
    ]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("unverified"));

    run_ok(&[
        "pair",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
        "--window",
        "600",
        "--store",
        a_store.to_str().unwrap(),
    ]);
    run_ok(&[
        "pair",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
        "--window",
        "600",
        "--store",
        b_store.to_str().unwrap(),
    ]);
    run_ok(&[
        "pair",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
        "--window",
        "600",
        "--confirm-code",
        &code_a,
        "--store",
        a_store.to_str().unwrap(),
    ]);
    run_ok(&[
        "pair",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
        "--window",
        "600",
        "--confirm-code",
        &code_b,
        "--store",
        b_store.to_str().unwrap(),
    ]);

    run_ok(&[
        "expose",
        "add",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
        "--module",
        "stub",
        "--tool",
        "stub_echo",
        "--store",
        a_store.to_str().unwrap(),
    ]);
    run_ok(&[
        "expose",
        "add",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
        "--module",
        "stub",
        "--tool",
        "stub_echo",
        "--store",
        b_store.to_str().unwrap(),
    ]);

    let a_profile = load_profile(&a_profile);
    let a_peer = &a_profile.peers[0];
    assert!(a_peer.exposes_tool("stub", "stub_echo", true, None));

    let b_profile = load_profile(&b_profile);
    let b_peer = &b_profile.peers[0];
    assert!(b_peer.exposes_tool("stub", "stub_echo", true, None));
}

#[test]
fn fed_cli_pair_window_opens_and_clears_for_both_comparison_outcomes() {
    let temp = TempDir::new("pair-window");
    let local_key = temp.path.join("local.key");
    let peer_key = temp.path.join("peer.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&peer_key);

    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    let peer = PublicKey::from_hex(&peer_pub).unwrap();
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store.roster_entry(peer).unwrap().is_none());
    drop(store);

    let initial = stdout(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let code = initial.lines().next().unwrap().to_string();
    assert!(pairing_window_open(&store_path, &peer_pub));

    let mismatch = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--confirm-code",
        "00000 00000 00000 00000 00000 00000",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(!pairing_window_open(&store_path, &peer_pub));

    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert!(pairing_window_open(&store_path, &peer_pub));

    let confirmed = stdout(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--confirm-code",
        &code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert!(confirmed.contains("paired peer"));
    assert!(!pairing_window_open(&store_path, &peer_pub));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let first_pairing = store.roster_entry(peer).unwrap().unwrap();
    assert!(first_pairing.effective_verified());
    assert_eq!(first_pairing.roster_version, 1);
    assert!(first_pairing.reenrollment_enrollment_id.is_none());
}

#[test]
fn fed_cli_expired_pairing_ceremony_cannot_grant_trust() {
    let temp = TempDir::new("expired-pairing-ceremony");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);

    let opened = stdout(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "0",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let code = opened.lines().next().unwrap();
    assert!(!pairing_window_open(&store_path, &peer_pub));

    let expired = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "0",
        "--confirm-code",
        code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert_eq!(expired.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&expired.stderr).contains("expired"));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store
        .roster_entry(PublicKey::from_hex(&peer_pub).unwrap())
        .unwrap()
        .is_none());
}

#[test]
fn fed_cli_modern_first_contact_pairs_after_registry_sync() {
    let temp = TempDir::new("modern-first-contact");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    let peer = PublicKey::from_hex(&peer_pub).unwrap();
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    store
        .rdv_apply_authoritative_registry_row(
            peer,
            &[],
            Some(1),
            Some("first-enrollment"),
            1,
            false,
        )
        .unwrap();
    assert!(store.roster_entry(peer).unwrap().is_none());
    drop(store);

    let opened = stdout(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let code = opened.lines().next().unwrap();
    let confirmed = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--confirm-code",
        code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert!(
        confirmed.status.success(),
        "modern first-contact confirmation failed: {}",
        String::from_utf8_lossy(&confirmed.stderr)
    );

    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let granted = store.roster_entry(peer).unwrap().unwrap();
    assert_eq!(granted.provenance, Provenance::Local(LocalTrust::Verified));
    assert_eq!(granted.roster_version, 1);
    assert_eq!(
        granted.reenrollment_enrollment_id.as_deref(),
        Some("first-enrollment")
    );
}

#[test]
fn fed_cli_first_contact_refuses_a_moved_registry_lineage() {
    let temp = TempDir::new("first-contact-moved-lineage");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    let peer = PublicKey::from_hex(&peer_pub).unwrap();
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    store
        .rdv_apply_authoritative_registry_row(peer, &[], Some(1), Some("enrollment-a"), 1, false)
        .unwrap();
    drop(store);

    let opened = stdout(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let code = opened.lines().next().unwrap();
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    store
        .rdv_apply_authoritative_registry_row(peer, &[], Some(2), Some("enrollment-b"), 2, false)
        .unwrap();
    drop(store);

    let stale = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--confirm-code",
        code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert_eq!(stale.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("stale"));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store.roster_entry(peer).unwrap().is_none());
}

#[test]
fn fed_cli_stale_null_ceremony_cannot_verify_a_reenrollment() {
    let temp = TempDir::new("stale-null-ceremony");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    let peer = PublicKey::from_hex(&peer_pub).unwrap();
    let code = stdout(&[
        "verify-code",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
    ]);

    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store.roster_entry(peer).unwrap().is_none());
    store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: peer_pub.clone(),
            enrollment_id: "enrollment-old".into(),
            generation: DecimalString::from(1),
            supersession_generation: Some(DecimalString::from(3)),
            issued_at_ms: DecimalString::from(1),
        })
        .unwrap();
    let mut replacement = RosterEntry::local(LocalTrust::Pending, 0);
    replacement.reenrollment_enrollment_id = Some("enrollment-replacement".into());
    let replacement = store.roster_commit(peer, replacement).unwrap();
    assert_eq!(replacement.roster_version, 1);
    store
        .rdv_record_supersession(peer, 5, "enrollment-replacement", 10)
        .unwrap();
    drop(store);

    let stale = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--confirm-code",
        &code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert_eq!(stale.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("stale"));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let current = store.roster_entry(peer).unwrap().unwrap();
    assert!(!current.effective_verified());
    assert_eq!(current.roster_version, 1);
    assert_eq!(
        current.reenrollment_enrollment_id.as_deref(),
        Some("enrollment-replacement")
    );
}

#[test]
fn verify_code_confirm_requires_and_consumes_a_pairing_ceremony() {
    let temp = TempDir::new("verify-code-ceremony");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);

    let missing = run_with_store(
        &[
            "verify-code",
            profile_path.to_str().unwrap(),
            "--peer",
            "peer",
            "--confirm",
        ],
        &store_path,
    );
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("ceremony"));

    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let confirmed = run_with_store(
        &[
            "verify-code",
            profile_path.to_str().unwrap(),
            "--peer",
            "peer",
            "--confirm",
        ],
        &store_path,
    );
    assert!(confirmed.status.success());
    assert!(!pairing_window_open(&store_path, &peer_pub));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store
        .roster_entry(PublicKey::from_hex(&peer_pub).unwrap())
        .unwrap()
        .unwrap()
        .effective_verified());
}

#[test]
fn fed_cli_enroll_generates_independent_push_seal_x25519_key() {
    let temp = TempDir::new("enroll");
    let key_path = temp.path.join("device.key");
    let (_, fingerprint) = keygen(&key_path);
    let device = DeviceKeypair::load(&key_path).unwrap();
    let challenge = ChallengeBody {
        challenge_id: "01HYENROLLCHALLENGE7Q59P7R1F".to_string(),
        nonce: "11".repeat(32),
        server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
        expires_at_ms: DecimalString::new("1710000000000").unwrap(),
    };
    let account_signing_key = AccountSigningKeyPin {
        key_id: "acct-key-01".to_string(),
        ed25519_pubkey_hex: "ab".repeat(32),
    };
    let enrollment = EnrollmentResponse {
        device_token: "device-token-abc".to_string(),
        token_expires_at_ms: DecimalString::new("1710003600000").unwrap(),
        account_signing_key: account_signing_key.clone(),
        registry_snapshot: SignedEnvelope {
            key_id: account_signing_key.key_id.clone(),
            payload: SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::new("1").unwrap(),
                devices: Vec::new(),
            }),
            sig_hex: "cd".repeat(64),
        },
    };
    let (control_url, server) = spawn_enroll_server(challenge.clone(), enrollment.clone());
    let credential_path = temp.path.join("rendezvous.json");
    let secret_path = temp.path.join("dev-secret.txt");
    std::fs::write(&secret_path, "topsecret\n").unwrap();

    let output = run_ok(&[
        "enroll",
        credential_path.to_str().unwrap(),
        "--key",
        key_path.to_str().unwrap(),
        "--control-url",
        &control_url,
        "--account",
        "acct-example",
        "--device-name",
        "Alice Laptop",
        "--platform",
        "macos",
        "--dev-operator-secret",
        &format!("@{}", secret_path.display()),
        "--fake-verifier",
    ]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains(&format!(
        "wrote rendezvous credential: {}",
        credential_path.display()
    )));
    assert!(stdout.contains("account_signing_key_id: acct-key-01"));
    assert!(stdout.contains(&format!("fingerprint:            {fingerprint}")));

    let credential = load_credential(&credential_path).unwrap();
    assert_eq!(credential.device_token, enrollment.device_token);
    assert_eq!(credential.account_signing_key, account_signing_key);
    assert!(credential.device_joined.is_empty());
    assert!(credential.acked_device_fingerprints.is_empty());
    assert!(credential.tombstones.is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&credential_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].path, "/v1/device/enroll/challenge");
    assert_eq!(
        requests[0].headers.get("authorization"),
        Some(&"Bearer fake:acct-example".to_string())
    );
    assert_eq!(
        requests[0].headers.get("x-dev-enroll-secret"),
        Some(&"topsecret".to_string())
    );
    let challenge_request = parse_enroll_challenge_request(&requests[0].body).unwrap();
    assert_eq!(
        challenge_request.x25519_pubkey_hex,
        device.public().to_hex()
    );
    assert_eq!(
        challenge_request.ed25519_pubkey_hex,
        device.cloud_signing_public_hex().unwrap()
    );
    let push_seal_pubkey_hex = challenge_request
        .push_seal_pubkey_hex
        .clone()
        .expect("enrollment sends a push sealing public key");
    assert_eq!(push_seal_pubkey_hex.len(), 64);
    assert!(PublicKey::from_hex(&push_seal_pubkey_hex).is_ok());
    assert_ne!(push_seal_pubkey_hex, device.public().to_hex());
    let persisted_push_seal =
        PushSealKeypair::load(&key_path.with_extension("push-seal.key")).unwrap();
    assert_eq!(persisted_push_seal.public().to_hex(), push_seal_pubkey_hex);
    assert_eq!(challenge_request.device_name, "Alice Laptop");
    assert_eq!(challenge_request.platform, "macos");

    assert_eq!(requests[1].method, "POST");
    assert_eq!(requests[1].path, "/v1/device/enroll");
    assert_eq!(
        requests[1].headers.get("authorization"),
        Some(&"Bearer fake:acct-example".to_string())
    );
    assert_eq!(
        requests[1].headers.get("x-dev-enroll-secret"),
        Some(&"topsecret".to_string())
    );
    let enroll_request = parse_enroll_request(&requests[1].body).unwrap();
    assert_eq!(enroll_request.challenge_id, challenge.challenge_id);
    assert_eq!(enroll_request.rotation_sig_hex, None);
    assert_eq!(enroll_request.ed25519_sig_hex.len(), 128);
    assert!(is_lower_hex(&enroll_request.ed25519_sig_hex));
    assert_eq!(enroll_request.x25519_proof_hex.len(), 64);
    assert!(is_lower_hex(&enroll_request.x25519_proof_hex));

    let context = EnrollPopContext::new(
        &device,
        "acct-example",
        &challenge,
        "Alice Laptop",
        "macos",
        Some(push_seal_pubkey_hex),
    )
    .unwrap();
    let expected_pop = prove_enroll_context(&device, &context).unwrap();
    assert_eq!(enroll_request.ed25519_sig_hex, expected_pop.ed25519_sig_hex);
    assert_eq!(
        enroll_request.x25519_proof_hex,
        expected_pop.x25519_proof_hex
    );
}

#[test]
fn fed_cli_reenrollment_mints_fresh_push_seal_key() {
    let temp = TempDir::new("reenroll-push-seal");
    let key_path = temp.path.join("device.key");
    keygen(&key_path);
    let challenge = ChallengeBody {
        challenge_id: "01HYREENROLLPUSHSEAL7Q59P7".to_string(),
        nonce: "22".repeat(32),
        server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
        expires_at_ms: DecimalString::new("1710000000000").unwrap(),
    };
    let account_signing_key = AccountSigningKeyPin {
        key_id: "acct-key-01".to_string(),
        ed25519_pubkey_hex: "ab".repeat(32),
    };
    let enrollment = EnrollmentResponse {
        device_token: "device-token-abc".to_string(),
        token_expires_at_ms: DecimalString::new("1710003600000").unwrap(),
        account_signing_key: account_signing_key.clone(),
        registry_snapshot: SignedEnvelope {
            key_id: account_signing_key.key_id.clone(),
            payload: SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::new("1").unwrap(),
                devices: Vec::new(),
            }),
            sig_hex: "cd".repeat(64),
        },
    };

    let first_credential = temp.path.join("first-rendezvous.json");
    let (first_url, first_server) = spawn_enroll_server(challenge.clone(), enrollment.clone());
    run_fake_enroll(&first_credential, &key_path, &first_url);
    let first_requests = first_server.join().unwrap();
    let first_push_seal = parse_enroll_challenge_request(&first_requests[0].body)
        .unwrap()
        .push_seal_pubkey_hex
        .expect("first enrollment sends push sealing key");

    let second_credential = temp.path.join("second-rendezvous.json");
    let (second_url, second_server) = spawn_enroll_server(challenge, enrollment);
    run_fake_enroll(&second_credential, &key_path, &second_url);
    let second_requests = second_server.join().unwrap();
    let second_push_seal = parse_enroll_challenge_request(&second_requests[0].body)
        .unwrap()
        .push_seal_pubkey_hex
        .expect("re-enrollment sends push sealing key");

    assert_ne!(second_push_seal, first_push_seal);
}

#[test]
fn fed_cli_enrollment_replaces_existing_push_seal_key_on_disk() {
    let temp = TempDir::new("replace-push-seal");
    let key_path = temp.path.join("device.key");
    keygen(&key_path);
    let push_seal_path = key_path.with_extension("push-seal.key");
    let old_push_seal = PushSealKeypair::generate();
    old_push_seal.save(&push_seal_path).unwrap();

    let challenge = ChallengeBody {
        challenge_id: "01HYREPLACEPUSHSEAL7Q59P7R1F".to_string(),
        nonce: "33".repeat(32),
        server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
        expires_at_ms: DecimalString::new("1710000000000").unwrap(),
    };
    let account_signing_key = AccountSigningKeyPin {
        key_id: "acct-key-01".to_string(),
        ed25519_pubkey_hex: "ab".repeat(32),
    };
    let enrollment = EnrollmentResponse {
        device_token: "device-token-abc".to_string(),
        token_expires_at_ms: DecimalString::new("1710003600000").unwrap(),
        account_signing_key: account_signing_key.clone(),
        registry_snapshot: SignedEnvelope {
            key_id: account_signing_key.key_id.clone(),
            payload: SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::new("1").unwrap(),
                devices: Vec::new(),
            }),
            sig_hex: "cd".repeat(64),
        },
    };
    let credential_path = temp.path.join("rendezvous.json");
    let (control_url, server) = spawn_enroll_server(challenge, enrollment);
    run_fake_enroll(&credential_path, &key_path, &control_url);

    let requests = server.join().unwrap();
    let new_push_seal = parse_enroll_challenge_request(&requests[0].body)
        .unwrap()
        .push_seal_pubkey_hex
        .expect("enrollment sends push sealing key");
    assert_ne!(new_push_seal, old_push_seal.public().to_hex());

    let persisted_push_seal = PushSealKeypair::load(&push_seal_path).unwrap();
    assert_eq!(persisted_push_seal.public().to_hex(), new_push_seal);
    let push_seal_files: Vec<_> = std::fs::read_dir(&temp.path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name == "device.push-seal.key")
        .collect();
    assert_eq!(push_seal_files, vec!["device.push-seal.key"]);
}

#[test]
fn fed_cli_key_upgrade_preserves_x25519_identity() {
    let temp = TempDir::new("key-upgrade");
    let key = temp.path.join("device.key");
    let (public_before, fingerprint_before) = keygen(&key);

    let mut doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&key).unwrap()).unwrap();
    doc.as_object_mut().unwrap().remove("ed25519_private_hex");
    std::fs::write(&key, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let output = run_ok(&["key", "upgrade", key.to_str().unwrap()]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains(&format!("public_key_hex: {public_before}")));
    assert!(stdout.contains(&format!("fingerprint:    {fingerprint_before}")));
    assert!(stdout.contains("ed25519_public_key_hex:"));

    let upgraded = DeviceKeypair::load(&key).unwrap();
    assert_eq!(upgraded.public().to_hex(), public_before);
    assert!(upgraded.has_cloud_signing_key());
}

#[test]
fn fed_cli_verify_code_detects_swapped_keys() {
    let temp = TempDir::new("mitm");
    let a_key = temp.path.join("a.key");
    let b_key = temp.path.join("b.key");
    let c_key = temp.path.join("c.key");
    let a_profile = temp.path.join("a-profile.json");
    let b_profile = temp.path.join("b-profile.json");

    let (a_pub, _) = keygen(&a_key);
    let (b_pub, _) = keygen(&b_key);
    let (c_pub, _) = keygen(&c_key);

    run_ok(&[
        "add-peer",
        a_profile.to_str().unwrap(),
        "--device-key",
        a_key.to_str().unwrap(),
        "--name",
        "box-b",
        "--pubkey",
        &c_pub,
    ]);
    run_ok(&[
        "add-peer",
        b_profile.to_str().unwrap(),
        "--device-key",
        b_key.to_str().unwrap(),
        "--name",
        "box-a",
        "--pubkey",
        &a_pub,
        "--address",
        "127.0.0.1:7841",
    ]);

    let code_a = stdout(&[
        "verify-code",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
    ]);
    let code_b = stdout(&[
        "verify-code",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
    ]);
    assert_ne!(code_a, code_b);
    assert_ne!(a_pub, b_pub);
}

#[test]
fn fed_cli_roster_lists_and_retires_a_pinned_unconfigured_peer() {
    let temp = TempDir::new("roster");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (configured_peer_hex, _) = keygen(&temp.path.join("configured-peer.key"));
    let (retired_peer_hex, _) = keygen(&temp.path.join("retired-peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "configured",
        "--pubkey",
        &configured_peer_hex,
    ]);
    initialize_store(&store_path);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let configured_peer = PublicKey::from_hex(&configured_peer_hex).unwrap();
    let retired_peer = PublicKey::from_hex(&retired_peer_hex).unwrap();
    let configured = store
        .roster_commit(configured_peer, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    let retired = store
        .roster_commit(retired_peer, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    drop(store);

    let list = run_with_store_and_profile(&["roster", "list"], &store_path, &profile_path);
    assert!(list.status.success());
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(list_stdout.contains(&format!(
        "peer_pubkey_hex={retired_peer_hex} provenance=local_verified roster_version={} profile_peer=no",
        retired.roster_version
    )));
    assert!(list_stdout.contains(&format!(
        "peer_pubkey_hex={configured_peer_hex} provenance=local_verified roster_version={} profile_peer=yes",
        configured.roster_version
    )));

    let configured_version = configured.roster_version.to_string();
    let still_configured = run_with_store_and_profile(
        &[
            "roster",
            "retire",
            "--pubkey",
            &configured_peer_hex,
            "--expect-version",
            &configured_version,
        ],
        &store_path,
        &profile_path,
    );
    assert_eq!(still_configured.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&still_configured.stderr).contains("still configured"));

    let retired_version = retired.roster_version.to_string();
    let retired_result = run_with_store_and_profile(
        &[
            "roster",
            "retire",
            "--pubkey",
            &retired_peer_hex,
            "--expect-version",
            &retired_version,
        ],
        &store_path,
        &profile_path,
    );
    assert!(retired_result.status.success());
    assert!(String::from_utf8_lossy(&retired_result.stdout)
        .contains(&format!("retired {retired_peer_hex}")));

    let after = run_with_store_and_profile(&["roster", "list"], &store_path, &profile_path);
    assert!(after.status.success());
    let after_stdout = String::from_utf8_lossy(&after.stdout);
    assert!(!after_stdout.contains(&retired_peer_hex));
    assert!(after_stdout.contains(&configured_peer_hex));

    let unavailable = run_with_store(&["roster", "list"], &store_path);
    assert!(unavailable.status.success());
    assert!(String::from_utf8_lossy(&unavailable.stdout)
        .contains("profile_peer=unavailable (FED_PROFILE is not set)"));
}

#[test]
fn fed_cli_reenrollment_pairing_is_conditional_and_devices_surface_pending() {
    let temp = TempDir::new("reenrollment-pair");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    let peer = PublicKey::from_hex(&peer_pub).unwrap();
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let mut pending = RosterEntry::local(LocalTrust::Pending, 0);
    pending.reenrollment_enrollment_id = Some("enrollment-a".into());
    store.roster_commit(peer, pending).unwrap();
    store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: peer_pub.clone(),
            enrollment_id: "enrollment-old".into(),
            generation: DecimalString::from(1),
            supersession_generation: Some(DecimalString::from(3)),
            issued_at_ms: DecimalString::from(1),
        })
        .unwrap();
    store
        .rdv_record_supersession(peer, 5, "enrollment-a", 10)
        .unwrap();
    drop(store);

    let devices = run_ok(&["devices", "--store", store_path.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&devices.stdout)
        .contains("previously removed device re-enrolling — re-pair required"));
    let code = stdout(&[
        "verify-code",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
    ]);
    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--confirm-code",
        &code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store
        .roster_entry(peer)
        .unwrap()
        .unwrap()
        .effective_verified());
    let mut second = RosterEntry::local(LocalTrust::Pending, 0);
    second.reenrollment_enrollment_id = Some("enrollment-b".into());
    store.roster_commit(peer, second).unwrap();
    store
        .rdv_record_supersession(peer, 7, "enrollment-b", 11)
        .unwrap();
    drop(store);

    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let mut third = RosterEntry::local(LocalTrust::Pending, 0);
    third.reenrollment_enrollment_id = Some("enrollment-c".into());
    store.roster_commit(peer, third).unwrap();
    store
        .rdv_record_supersession(peer, 9, "enrollment-c", 12)
        .unwrap();
    drop(store);
    let stale = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--confirm-code",
        &code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert_eq!(stale.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("stale"));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let current = store.roster_entry(peer).unwrap().unwrap();
    assert!(!current.effective_verified());
    assert_eq!(
        current.reenrollment_enrollment_id.as_deref(),
        Some("enrollment-c")
    );
}

fn keygen(path: &Path) -> (String, String) {
    let output = run_ok(&["keygen", path.to_str().unwrap()]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut public_key = None;
    let mut fingerprint = None;
    for line in stdout.lines() {
        if let Some(value) = line.strip_prefix("public_key_hex: ") {
            public_key = Some(value.to_string());
        }
        if let Some(value) = line.strip_prefix("fingerprint:    ") {
            fingerprint = Some(value.to_string());
        }
    }
    (public_key.unwrap(), fingerprint.unwrap())
}

fn fingerprint(path: &Path) -> String {
    stdout(&["fingerprint", path.to_str().unwrap()])
}

fn load_profile(path: &Path) -> Profile {
    let raw = std::fs::read_to_string(path).unwrap();
    let own_public_key = DeviceKeypair::load(path.with_extension("key").as_path())
        .ok()
        .map(|kp| kp.public())
        .unwrap_or_else(|| {
            let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
            let key_path = PathBuf::from(doc["device_key_path"].as_str().unwrap());
            DeviceKeypair::load(&key_path).unwrap().public()
        });
    Profile::parse(&raw, own_public_key).unwrap()
}

fn store_descriptor(path: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "fed-cli-test".to_string(),
        storage_namespace: "pair-window".to_string(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    }
}

fn initialize_store(path: &Path) {
    drop(FedStore::open(&store_descriptor(path)).unwrap());
}

fn pairing_window_open(path: &Path, peer_pubkey_hex: &str) -> bool {
    let store = FedStore::open(&store_descriptor(path)).unwrap();
    store
        .rdv_pairing_window_open(
            peer_pubkey_hex,
            u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap(),
        )
        .unwrap()
}

fn stdout(args: &[&str]) -> String {
    String::from_utf8(run_ok(args).stdout)
        .unwrap()
        .trim()
        .to_string()
}

fn run_fake_enroll(credential_path: &Path, key_path: &Path, control_url: &str) {
    run_ok(&[
        "enroll",
        credential_path.to_str().unwrap(),
        "--key",
        key_path.to_str().unwrap(),
        "--control-url",
        control_url,
        "--account",
        "acct-example",
        "--fake-verifier",
    ]);
}

fn run_ok(args: &[&str]) -> std::process::Output {
    let output = run(args);
    assert!(
        output.status.success(),
        "command {:?} failed\nstdout:\n{}\nstderr:\n{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(fed_cli()).args(args).output().unwrap()
}

fn run_with_store(args: &[&str], store_path: &Path) -> std::process::Output {
    Command::new(fed_cli())
        .env("FED_STORE_PATH", store_path)
        .env_remove("FED_PROFILE")
        .args(args)
        .output()
        .unwrap()
}

fn run_with_store_and_profile(
    args: &[&str],
    store_path: &Path,
    profile_path: &Path,
) -> std::process::Output {
    Command::new(fed_cli())
        .env("FED_STORE_PATH", store_path)
        .env("FED_PROFILE", profile_path)
        .args(args)
        .output()
        .unwrap()
}

#[derive(Debug)]
struct CapturedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn spawn_enroll_server(
    challenge: ChallengeBody,
    enrollment: EnrollmentResponse,
) -> (String, thread::JoinHandle<Vec<CapturedHttpRequest>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let handle = thread::spawn(move || {
        let mut requests = Vec::new();
        for body in [
            serde_json::to_vec(&challenge).unwrap(),
            serde_json::to_vec(&enrollment).unwrap(),
        ] {
            let mut stream = accept_with_timeout(&listener, Duration::from_secs(30));
            // CLEAR THE INHERITED NONBLOCKING FLAG BEFORE THE READ TIMEOUT CAN
            // MEAN ANYTHING. The listener is nonblocking (so `accept` can poll a
            // deadline), and on macOS/BSD the ACCEPTED socket inherits O_NONBLOCK,
            // where Linux does not. On an inherited-nonblocking socket `read`
            // returns WouldBlock IMMEDIATELY whenever bytes have not arrived yet,
            // and `set_read_timeout` governs nothing at all -- so the deadline
            // below was decorative on the platform where this actually failed.
            //
            // That is why the failure was load-sensitive and Mac-only: the test
            // spawns the real CLI binary, which must be scheduled and finish its
            // Ed25519/X25519 proof work before its first byte arrives, and under
            // saturation it loses that race. Reproduced at 1 in 8 with the cores
            // busy; CI never saw it because Linux does not inherit the flag.
            //
            // My first fix raised the timeouts and changed nothing, which is what
            // exposed the real mechanism: a deadline cannot be too short if it is
            // never consulted.
            stream
                .set_nonblocking(false)
                .expect("the accepted stream must block so the read timeout applies");
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            let request = read_http_request(&mut stream);
            write_json_response(&mut stream, &body);
            requests.push(request);
        }
        requests
    });
    (address, handle)
}

fn accept_with_timeout(listener: &TcpListener, timeout: Duration) -> TcpStream {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for enroll request"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept failed: {error}"),
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> CapturedHttpRequest {
    let mut bytes = Vec::new();
    let mut header_end = None;
    let mut body_len = None;
    loop {
        let mut buf = [0u8; 4096];
        // Name the timeout explicitly. A read deadline expiring here arrives as
        // an Err(WouldBlock/TimedOut), and unwrapping it reported only a line
        // number -- while a genuine early close arrives as Ok(0) and reports
        // "client closed". Two different faults that read identically in a CI
        // log are two hours of looking in the wrong place.
        let read = match stream.read(&mut buf) {
            Ok(read) => read,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                panic!(
                    "timed out waiting for the CLI subprocess to finish sending its \
                     request ({error}) -- the subprocess must be scheduled and \
                     complete its PoP crypto before the first byte arrives, so this \
                     is load-sensitive rather than a client defect"
                )
            }
            Err(error) => panic!("reading the enroll request failed: {error}"),
        };
        assert!(read > 0, "client closed before sending a full request");
        bytes.extend_from_slice(&buf[..read]);
        if header_end.is_none() {
            if let Some(idx) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                header_end = Some(idx + 4);
                body_len = Some(parse_content_length(&bytes[..idx + 4]));
            }
        }
        if let (Some(header_end), Some(body_len)) = (header_end, body_len) {
            if bytes.len() >= header_end + body_len {
                let header = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
                let mut lines = header.split("\r\n");
                let request_line = lines.next().unwrap();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap().to_string();
                let path = parts.next().unwrap().to_string();
                let mut headers = BTreeMap::new();
                for line in lines {
                    if line.is_empty() {
                        continue;
                    }
                    let (name, value) = line.split_once(':').unwrap();
                    headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
                }
                let body = bytes[header_end..header_end + body_len].to_vec();
                return CapturedHttpRequest {
                    method,
                    path,
                    headers,
                    body,
                };
            }
        }
    }
}

fn parse_content_length(header: &[u8]) -> usize {
    let header = String::from_utf8(header.to_vec()).unwrap();
    for line in header.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            return value.trim().parse().unwrap();
        }
    }
    panic!("request missing content-length header");
}

fn write_json_response(stream: &mut TcpStream, body: &[u8]) {
    write!(
        stream,
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();
}

fn is_lower_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
