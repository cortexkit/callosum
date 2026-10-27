// Computer pairing management: direct-caller policy, candidate classification,
// unpair, and the generated request/reply vectors the desktop app pins.

use super::*;
use crate::devices_read::fixture::InventoryFixture;
use crate::roster::{DeviceClass, LocalTrust, RosterEntry};
use crate::runtime::qr_pairing_tests::Fixture;
use crate::DEVICES_WATCH_OPERATION;
use fed_core::rdv::{DecimalString, LocalTombstoneRecord};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

const VECTOR_DIR: &str = "../../test-vectors/computer-pairing-ops-v1";
const UPDATE_ENV: &str = "UPDATE_COMPUTER_PAIRING_VECTORS";

/// A fixed, valid X25519 public key whose 32 bytes all equal `byte`.
fn key(byte: u8) -> PublicKey {
    PublicKey::from_hex(&format!("{byte:02x}").repeat(32)).unwrap()
}

fn available() -> PublicKey {
    key(0x11)
}
fn paired() -> PublicKey {
    key(0x22)
}
fn revoked() -> PublicKey {
    key(0x33)
}
fn tombstoned() -> PublicKey {
    key(0x44)
}
fn pending() -> PublicKey {
    key(0x55)
}
fn partly_unpaired() -> PublicKey {
    key(0x66)
}

fn direct() -> Principal {
    Principal::Direct
}

fn module_caller() -> Principal {
    Principal::Reserved {
        module_id: "ck".into(),
    }
}

fn caller_label(caller: &Principal) -> &'static str {
    match caller {
        Principal::Direct => "direct",
        _ => "reserved:ck",
    }
}

fn roster_row(f: &Fixture, peer: PublicKey, provenance: &str) {
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    conn.execute(
        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class)
         VALUES (?1, ?2, 1, 0, 'computer')",
        rusqlite::params![peer.to_hex(), provenance],
    )
    .unwrap();
}

/// A signed account device list naming this computer, a phone, and one
/// computer in each roster state.
fn synced_registry(f: &Fixture) -> Arc<LocalPairing> {
    let own = f.local.public();
    let devices = [
        (own, "macos", "This Mac"),
        (f.phone, "ios", "Alice's phone"),
        (available(), "linux", "Build box"),
        (paired(), "macos", "Office\u{200b} Mac"),
        (revoked(), "windows", "Old laptop"),
        (tombstoned(), "linux", "Retired server"),
        (pending(), "windows", "Studio PC"),
    ];
    let rows: Vec<_> = devices
        .iter()
        .map(|(key, ..)| (*key, &[][..], None, None, false))
        .collect();
    let platforms: Vec<_> = devices.iter().map(|(key, p, _)| (*key, *p)).collect();
    let names: Vec<_> = devices.iter().map(|(key, _, n)| (*key, *n)).collect();
    let binding = crate::rdv_control::selected_qr_credential_binding(&f.credential)
        .unwrap()
        .unwrap();
    f.store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &rows,
            2,
            &platforms,
            &names,
            Some(&binding),
            &[],
        )
        .unwrap();
    roster_row(f, paired(), "local_verified");
    roster_row(f, revoked(), "local_revoked");
    roster_row(f, pending(), "local_pending");
    f.store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: tombstoned().to_hex(),
            enrollment_id: "old".into(),
            generation: DecimalString::from(1),
            supersession_generation: None,
            issued_at_ms: DecimalString::from(1),
        })
        .unwrap();
    LocalPairing::new(f.dir.join("profile.json"), f.path.clone(), own)
}

/// A profile naming `peer`, which is also verified on the roster.
fn paired_peer(f: &Fixture, peer: PublicKey) -> Arc<LocalPairing> {
    let profile = f.dir.join("profile.json");
    std::fs::write(
        &profile,
        serde_json::to_vec_pretty(&json!({
            "device_key_path": f.dir.join("key.json"),
            "peers": [{
                "name": "Office Mac",
                "public_key_hex": peer.to_hex(),
                "bind_identity": {"session": "fed-peer-Office Mac"},
            }],
        }))
        .unwrap(),
    )
    .unwrap();
    roster_row(f, peer, "local_verified");
    LocalPairing::new(profile, f.path.clone(), f.local.public())
}

fn profile_keys(path: &Path) -> Vec<String> {
    let document: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    document["peers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|peer| peer["public_key_hex"].as_str().unwrap().to_string())
        .collect()
}

fn candidates_request() -> Value {
    json!({"method": PAIRING_CANDIDATES_READ_OPERATION, "params": {}})
}

fn unpair_request(peer: PublicKey) -> Value {
    json!({"method": UNPAIR_OPERATION, "params": {"fingerprint": peer.fingerprint()}})
}

#[derive(Serialize)]
struct ErrorBody {
    code: String,
    message: String,
}

/// One request and what the production handler answered. A reply body is
/// the compact serialization of `reply`, so a reader can rebuild its bytes.
#[derive(Serialize)]
struct Case {
    id: &'static str,
    caller: &'static str,
    request: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    reply: Option<Value>,
    /// A watch's notices, in order; a notice body is the compact
    /// serialization of its JSON, like a reply.
    #[serde(skip_serializing_if = "Option::is_none")]
    notices: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ErrorBody>,
}

async fn run(
    id: &'static str,
    pairing: &Arc<LocalPairing>,
    caller: &Principal,
    request: Value,
) -> Case {
    let (reply, error) = match handle_value(Some(pairing), Some(caller), &request).await {
        HandlerOutcome::Response(bytes) => {
            let reply: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                serde_json::to_vec(&reply).unwrap(),
                bytes,
                "{id}: a reply body is the compact serialization of its JSON"
            );
            (Some(reply), None)
        }
        HandlerOutcome::Error { code, message } => (None, Some(ErrorBody { code, message })),
        other => panic!("{id}: unexpected outcome {other:?}"),
    };
    Case {
        id,
        caller: caller_label(caller),
        request,
        reply,
        notices: None,
        error,
    }
}

/// The watched device in the devices_watch sample: on the roster but not in
/// the profile, so no peer runtime records a tunnel for it and every field in
/// its row is fixed (a profile peer's row carries the wall-clock time its
/// runtime started).
fn watched_phone() -> PublicKey {
    key(0x77)
}

/// The devices_watch sample's one profile peer, named "phone". It has no
/// roster row, so it is not listed; it only fills `self.expose_profiles`.
fn profile_only_peer() -> PublicKey {
    key(0x88)
}

/// Run the production `callosum.devices_watch` until its first notice, then
/// stop reading, which ends the watch.
async fn run_devices_watch(
    id: &'static str,
    runtime: &Arc<crate::runtime::RendezvousRuntime>,
    caller: &Principal,
    request: Value,
) -> Case {
    let mut notices = Vec::new();
    let outcome = crate::devices_watch::serve(
        Some(runtime),
        Some(caller),
        &request,
        Some("192.168.1.2:7841".parse().unwrap()),
        || Some(vec!["192.168.1.2:7841".to_string()]),
        |notice: Vec<u8>| {
            notices.push(notice);
            async { false }
        },
        std::future::pending(),
        crate::devices_watch::NOTICE_INTERVAL,
    )
    .await;
    let error = match outcome {
        HandlerOutcome::Streamed => None,
        HandlerOutcome::Error { code, message } => Some(ErrorBody { code, message }),
        other => panic!("{id}: unexpected outcome {other:?}"),
    };
    let notices = (error.is_none()).then(|| {
        notices
            .iter()
            .map(|body| {
                let notice: Value = serde_json::from_slice(body).unwrap();
                assert_eq!(
                    &serde_json::to_vec(&notice).unwrap(),
                    body,
                    "{id}: a notice body is the compact serialization of its JSON"
                );
                notice
            })
            .collect()
    });
    Case {
        id,
        caller: caller_label(caller),
        request,
        reply: None,
        notices,
        error,
    }
}

async fn generated_cases() -> String {
    let mut cases = Vec::new();

    let f = Fixture::new();
    let pairing = synced_registry(&f);
    cases.push(
        run(
            "candidates_synced",
            &pairing,
            &direct(),
            candidates_request(),
        )
        .await,
    );
    cases.push(
        run(
            "candidates_not_direct",
            &pairing,
            &module_caller(),
            candidates_request(),
        )
        .await,
    );

    let f = Fixture::new();
    f.store.qr_select_credential(None, now_ms()).unwrap();
    let pairing = LocalPairing::new(f.dir.join("profile.json"), f.path.clone(), f.local.public());
    cases.push(
        run(
            "candidates_waiting",
            &pairing,
            &direct(),
            candidates_request(),
        )
        .await,
    );

    let f = Fixture::new();
    let pairing = paired_peer(&f, paired());
    cases.push(
        run(
            "unpair_not_direct",
            &pairing,
            &module_caller(),
            unpair_request(paired()),
        )
        .await,
    );
    cases.push(
        run(
            "unpair_success",
            &pairing,
            &direct(),
            unpair_request(paired()),
        )
        .await,
    );
    cases.push(
        run(
            "unpair_unknown_fingerprint",
            &pairing,
            &direct(),
            unpair_request(paired()),
        )
        .await,
    );

    // The profile entry goes first, then the roster retirement fails before
    // it commits. The key is used by no other test, so no parallel test can
    // consume the armed fault.
    let f = Fixture::new();
    let pairing = paired_peer(&f, partly_unpaired());
    crate::store::arm_roster_retirement_before_commit_fault(&partly_unpaired().to_hex());
    cases.push(
        run(
            "unpair_partly_done",
            &pairing,
            &direct(),
            unpair_request(partly_unpaired()),
        )
        .await,
    );
    assert!(profile_keys(&f.dir.join("profile.json")).is_empty());
    assert!(f.store.roster_entry(partly_unpaired()).unwrap().is_some());

    // This computer's identity and signed device list come from the QR
    // fixture, so its fingerprint and account name are fixed.
    let f = Fixture::new();
    let own = f.local.public();
    let binding = crate::rdv_control::selected_qr_credential_binding(&f.credential)
        .unwrap()
        .unwrap();
    f.store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &[(own, &[][..], None, None, false)],
            2,
            &[(own, "macos")],
            &[(own, "This\u{200b} Mac")],
            Some(&binding),
            &[],
        )
        .unwrap();
    let fixture = InventoryFixture::with_store(
        "devices-watch-vector",
        profile_only_peer(),
        Arc::clone(&f.store),
        Arc::clone(&f.local),
    );
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Phone);
    fixture
        .runtime
        .publish_roster_entry_startup(watched_phone(), entry);
    let watch = || json!({"method": DEVICES_WATCH_OPERATION, "params": {}});
    cases.push(
        run_devices_watch(
            "devices_watch_first_notice",
            &fixture.runtime,
            &direct(),
            watch(),
        )
        .await,
    );
    cases.push(
        run_devices_watch(
            "devices_watch_not_direct",
            &fixture.runtime,
            &module_caller(),
            watch(),
        )
        .await,
    );
    cases.push(
        run_devices_watch(
            "devices_watch_bad_params",
            &fixture.runtime,
            &direct(),
            json!({"method": DEVICES_WATCH_OPERATION, "params": {"since": 0}}),
        )
        .await,
    );

    #[derive(Serialize)]
    struct Document {
        version: &'static str,
        cases: Vec<Case>,
    }
    format!(
        "{}\n",
        serde_json::to_string_pretty(&Document {
            version: "computer-pairing-ops-v1",
            cases,
        })
        .unwrap()
    )
}

fn now_ms() -> u64 {
    crate::qr_pairing::now_ms()
}

fn vector_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(VECTOR_DIR)
        .join(name)
}

#[tokio::test]
async fn vectors_match_production() {
    let generated = generated_cases().await;
    if std::env::var_os(UPDATE_ENV).is_some() {
        std::fs::write(vector_path("cases.json"), &generated).unwrap();
        let mut sums = String::new();
        for name in ["README.md", "cases.json"] {
            let digest = Sha256::digest(std::fs::read(vector_path(name)).unwrap());
            sums.push_str(&format!("{}  {name}\n", hex::encode(digest)));
        }
        std::fs::write(vector_path("SHA256SUMS"), sums).unwrap();
    }
    let committed = std::fs::read_to_string(vector_path("cases.json")).unwrap();
    assert_eq!(
        committed, generated,
        "regenerate with {UPDATE_ENV}=1 cargo test -p fed-module --lib computer_pairing::tests::vectors_match_production"
    );
    let document: Value = serde_json::from_str(&committed).unwrap();
    assert_eq!(document["cases"].as_array().unwrap().len(), 10);
}

#[test]
fn vector_checksums() {
    let manifest = std::fs::read_to_string(vector_path("SHA256SUMS")).unwrap();
    let mut named = Vec::new();
    for line in manifest.lines() {
        let (digest, name) = line.split_once("  ").expect("sha256sum line format");
        let content = std::fs::read(vector_path(name)).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&content)), digest, "{name}");
        named.push(name.to_string());
    }
    named.sort_unstable();
    let mut on_disk: Vec<_> = std::fs::read_dir(vector_path(""))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "SHA256SUMS")
        .collect();
    on_disk.sort();
    assert_eq!(named, on_disk, "SHA256SUMS names every vector file");
}

#[tokio::test]
async fn candidates_classify_states_and_leave_out_phones_and_this_computer() {
    let f = Fixture::new();
    let pairing = synced_registry(&f);
    let case = run("synced", &pairing, &direct(), candidates_request()).await;
    let reply = case.reply.expect("candidates reply");
    assert_eq!(reply["registry"], "synced");
    let states: Vec<(String, String, String)> = reply["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|device| {
            (
                device["fingerprint"].as_str().unwrap().to_string(),
                device["name"].as_str().unwrap().to_string(),
                device["state"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let expected = [
        (available(), "Build box", "available"),
        (paired(), "Office Mac", "paired"),
        (revoked(), "Old laptop", "unavailable"),
        (tombstoned(), "Retired server", "unavailable"),
        (pending(), "Studio PC", "available"),
    ];
    assert_eq!(
        states,
        expected
            .iter()
            .map(|(key, name, state)| (key.fingerprint(), name.to_string(), state.to_string()))
            .collect::<Vec<_>>(),
        "ordered by registry name, display-safe, without the phone or this computer"
    );
    for excluded in [f.phone, f.local.public()] {
        assert!(!states.iter().any(|(fp, ..)| *fp == excluded.fingerprint()));
    }
}

#[tokio::test]
async fn candidates_wait_without_a_signed_device_list() {
    let f = Fixture::new();
    synced_registry(&f);
    f.store.qr_select_credential(None, now_ms()).unwrap();
    let pairing = LocalPairing::new(f.dir.join("profile.json"), f.path.clone(), f.local.public());
    let case = run("waiting", &pairing, &direct(), candidates_request()).await;
    assert_eq!(
        case.reply.unwrap(),
        json!({"registry": "waiting", "devices": []})
    );
}

#[tokio::test]
async fn unpair_removes_profile_entry_and_roster_row_once_and_only_for_direct_callers() {
    let f = Fixture::new();
    let peer = paired();
    let pairing = paired_peer(&f, peer);
    let profile = f.dir.join("profile.json");

    for caller in [module_caller(), Principal::Unverified] {
        let refused = run("not_direct", &pairing, &caller, unpair_request(peer)).await;
        assert_eq!(refused.error.unwrap().code, "fed_not_authorized");
    }
    assert_eq!(profile_keys(&profile), vec![peer.to_hex()]);
    assert!(f.store.roster_entry(peer).unwrap().is_some());

    let done = run("unpair", &pairing, &direct(), unpair_request(peer)).await;
    assert_eq!(done.reply.unwrap(), json!({}));
    assert!(profile_keys(&profile).is_empty());
    assert!(f.store.roster_entry(peer).unwrap().is_none());
    let journal = std::fs::read_to_string(f.dir.join("roster-retirements.jsonl")).unwrap();
    assert!(journal.contains(&peer.to_hex()), "retirement is journalled");

    // Unpairing a device that is already gone is its own outcome, not a
    // malformed request.
    let again = run("again", &pairing, &direct(), unpair_request(peer)).await;
    assert_eq!(again.error.unwrap().code, "fed_not_paired");
}

#[tokio::test]
async fn unpair_retires_a_roster_only_peer_and_refuses_malformed_fingerprints() {
    let f = Fixture::new();
    let pairing = paired_peer(&f, paired());
    roster_row(&f, available(), "local_verified");
    let done = run(
        "roster_only",
        &pairing,
        &direct(),
        unpair_request(available()),
    )
    .await;
    assert_eq!(done.reply.unwrap(), json!({}));
    assert!(f.store.roster_entry(available()).unwrap().is_none());
    assert_eq!(profile_keys(&f.dir.join("profile.json")).len(), 1);

    let upper = paired().fingerprint().to_uppercase();
    for params in [
        json!({"fingerprint": upper}),
        json!({"fingerprint": "abc"}),
        json!({"fingerprint": paired().fingerprint(), "extra": 1}),
        json!({}),
    ] {
        let request = json!({"method": UNPAIR_OPERATION, "params": params});
        let refused = run("malformed", &pairing, &direct(), request).await;
        assert_eq!(refused.error.unwrap().code, "fed_bad_request");
    }
    assert!(f.store.roster_entry(paired()).unwrap().is_some());
}
