// Computer pairing management: direct-caller policy, candidate classification,
// unpair, and the generated request/reply vectors the desktop app pins.

use super::*;
use crate::devices_read::fixture::InventoryFixture;
use crate::roster::{DeviceClass, LocalTrust, RosterEntry};
use crate::runtime::qr_pairing_tests::Fixture;
use crate::sharing::{self, tests::VAULT_OPERATIONS};
use crate::DEVICES_WATCH_OPERATION;
use fed_core::rdv::{DecimalString, LocalTombstoneRecord};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const VECTOR_DIR: &str = "../../test-vectors/computer-pairing-ops-v17-pretag";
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
    let binding = f.store.qr_account_binding().unwrap().unwrap();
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

/// A stored device entry whose key is also verified on the roster.
fn paired_peer(f: &Fixture, peer: PublicKey) -> Arc<LocalPairing> {
    f.store
        .edit_device_configuration(|state| {
            state.devices.push(crate::store::PairedDevice {
                name: "Office Mac".into(),
                public_key: peer,
                address: None,
                bind_session: "fed-peer-Office Mac".into(),
                permission_group: None,
            });
            Ok(())
        })
        .unwrap();
    roster_row(f, peer, "local_verified");
    LocalPairing::from_store(f.path.clone(), Arc::clone(&f.store), f.local.public())
}

fn candidates_request() -> Value {
    json!({"method": PAIRING_CANDIDATES_READ_OPERATION, "params": {}})
}

fn declare_automatic_shares(f: &Fixture, include_optional_shares: bool) {
    use sharing::tests::entry;
    let vault = "federation.remote_token";
    let hub = "ckbus.hub_status";
    let hub_move = "hub.move_status";
    let spending = "spend.share.read";
    let backup = ["engram.join_request", "engram.join_status"];
    let mut entries = vec![
        entry(
            "claustrum",
            &[vault],
            Some(json!({"shares":[
                {"id":"vault","label":"Use sign-ins and secrets saved here","operations":[vault],"peer_classes":["computer"]},
                {"id":"manual","label":"Manual share","operations":[vault],"peer_classes":["computer"]}
            ]})),
            true,
        ),
        entry(
            "ckbus",
            &[hub],
            Some(
                json!({"shares":[{"id":"hub","label":"Join this message hub","description":"Read its status","operations":[hub],"peer_classes":["computer"]}]}),
            ),
            true,
        ),
    ];
    if include_optional_shares {
        entries.push(entry(
            "entorhinal",
            &[hub_move],
            Some(json!({"shares":[{"id":"hub-move","label":"Check this computer during a hub move","operations":[hub_move],"peer_classes":["computer"]}]})),
            true,
        ));
        entries.push(entry(
            "astrocyte",
            &[spending],
            Some(json!({"shares":[{"id":"spending-figures","label":"Read spending figures","operations":[spending],"peer_classes":["computer"]}]})),
            true,
        ));
        entries.push(entry(
            "engram",
            &backup,
            Some(json!({"shares":[{"id":"backup-join","label":"Join this computer's backup","operations":backup,"peer_classes":["computer"]}]})),
            true,
        ));
    } else {
        entries.push(entry("entorhinal", &[hub_move], None, true));
        entries.push(entry("astrocyte", &[spending], None, true));
        entries.push(entry("engram", &backup, None, true));
    }
    crate::runtime::SharingRegistry::default()
        .catalog(&f.store, &sharing::Declarations::from_catalog(&entries));
}

fn unpair_request(peer: PublicKey) -> Value {
    json!({"method": UNPAIR_OPERATION, "params": {"fingerprint": peer.fingerprint()}})
}

#[derive(Serialize)]
struct ErrorBody {
    code: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<Value>,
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
    /// A watch's events, in order, ending at its terminal state.
    #[serde(skip_serializing_if = "Option::is_none")]
    events: Option<Vec<Value>>,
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
        HandlerOutcome::Error { code, message } => (
            None,
            Some(ErrorBody {
                code,
                message,
                detail: None,
            }),
        ),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => (
            None,
            Some(ErrorBody {
                code,
                message,
                detail: Some(detail),
            }),
        ),
        other => panic!("{id}: unexpected outcome {other:?}"),
    };
    Case {
        id,
        caller: caller_label(caller),
        request,
        reply,
        notices: None,
        error,
        events: None,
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
        HandlerOutcome::Error { code, message } => Some(ErrorBody {
            code,
            message,
            detail: None,
        }),
        other => panic!("{id}: unexpected outcome {other:?}"),
    };
    let notices = (error.is_none()).then(|| {
        notices
            .iter()
            .map(|body| {
                let mut notice: Value = serde_json::from_slice(body).unwrap();
                assert_eq!(
                    &serde_json::to_vec(&notice).unwrap(),
                    body,
                    "{id}: a notice body is the compact serialization of its JSON"
                );
                // The published pre-switch sample remains frozen. It had no
                // sharing field; current inventory samples below retain it.
                if id == "devices_watch_first_notice" {
                    for device in notice["devices"].as_array_mut().unwrap() {
                        assert_eq!(device["shares"], json!([]));
                        device.as_object_mut().unwrap().remove("shares");
                    }
                }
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
        events: None,
    }
}

fn outcome_case(
    id: &'static str,
    caller: &Principal,
    request: Value,
    outcome: HandlerOutcome,
) -> Case {
    let (reply, error) = match outcome {
        HandlerOutcome::Response(bytes) => {
            let reply: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                serde_json::to_vec(&reply).unwrap(),
                bytes,
                "{id}: a reply body is the compact serialization of its JSON"
            );
            (Some(reply), None)
        }
        HandlerOutcome::Error { code, message } => (
            None,
            Some(ErrorBody {
                code,
                message,
                detail: None,
            }),
        ),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => (
            None,
            Some(ErrorBody {
                code,
                message,
                detail: Some(detail),
            }),
        ),
        other => panic!("{id}: unexpected outcome {other:?}"),
    };
    Case {
        id,
        caller: caller_label(caller),
        request,
        reply,
        notices: None,
        error,
        events: None,
    }
}

/// The clock the ceremony samples are generated at: far enough ahead that
/// the real clock never expires a sample window while the test runs.
const SAMPLE_NOW_MS: u64 = 4_000_000_000_000;

/// A hub on `f`'s store, configured with its key and a machine id, that
/// never dials, so the samples see only what the test publishes.
fn ceremony_hub(f: &fed_store::fixture::Fixture) -> Arc<CpairHub> {
    configure_ceremony_hub(f, CpairHub::new(Arc::clone(&f.store)))
}

fn configure_ceremony_hub(f: &fed_store::fixture::Fixture, hub: Arc<CpairHub>) -> Arc<CpairHub> {
    std::fs::write(
        f.dir.join("profile.json"),
        serde_json::to_vec_pretty(&json!({
            "device_key_path": f.dir.join("key.json"),
            "peers": [],
        }))
        .unwrap(),
    )
    .unwrap();
    f.store
        .record_machine_id(&subc_protocol::MachineId::from_bytes([0xcc; 16]))
        .unwrap();
    hub.test_hooks
        .no_dial
        .store(true, std::sync::atomic::Ordering::SeqCst);
    *hub.test_hooks.now_ms.lock().unwrap() = Some(SAMPLE_NOW_MS);
    hub.configure(crate::cpair_runtime::CpairConfig {
        keypair: Arc::clone(&f.local),
        relay_control: None,
        shutdown: tokio_util::sync::CancellationToken::new(),
    });
    hub
}

fn grant_inventory_peer(f: &Fixture, peer: PublicKey) -> crate::store::CpairWindow {
    grant_with_remote_permission(f, peer, false)
}

fn grant_with_remote_permission(
    f: &Fixture,
    peer: PublicKey,
    allow_remote_pairing: bool,
) -> crate::store::CpairWindow {
    let window = f
        .store
        .cpair_open(f.local.public(), peer, SAMPLE_NOW_MS)
        .unwrap()
        .unwrap();
    grant_window(f, &window, allow_remote_pairing);
    window
}

/// Save the pairing of an open window, as its session does.
fn grant_window(f: &Fixture, window: &crate::store::CpairWindow, allow_remote_pairing: bool) {
    use fed_core::cpair::Role;
    let (now, peer) = (SAMPLE_NOW_MS, window.target);
    let hold = if window.role == Role::Acceptor {
        f.store
            .cpair_hold(f.local.public(), peer, "hold", now, 10_000)
            .unwrap()
            .unwrap();
        Some("hold")
    } else {
        None
    };
    assert!(f
        .store
        .cpair_take_ownership(window.id, window.generation, "inventory", hold, now)
        .unwrap());
    assert!(f
        .store
        .cpair_consume(window.id, window.generation, "inventory")
        .unwrap());
    assert_eq!(
        f.store
            .cpair_grant(
                window.id,
                window.generation,
                "inventory",
                peer,
                &subc_protocol::MachineId::from_bytes([0xcc; 16]),
                &subc_protocol::MachineId::from_bytes([0xdd; 16]),
                "prompt",
                allow_remote_pairing,
                now,
            )
            .unwrap(),
        crate::store::CpairGrantOutcome::Granted
    );
}

#[test]
fn remote_pair_permission_is_written_with_the_locally_opted_in_computer_grant() {
    let fixture = Fixture::new();
    synced_registry(&fixture);
    let key = available();
    grant_with_remote_permission(&fixture, key, true);
    let (_, permission) = fixture.store.remote_pair_permission(key).unwrap().unwrap();
    assert!(permission.phone && permission.app);
}

async fn inventory_pairing_cases() -> Vec<Case> {
    let source = Fixture::new();
    synced_registry(&source);
    let f = InventoryFixture::with_store(
        "inventory-pairing-vectors",
        profile_only_peer(),
        source.store.clone(),
        source.local.clone(),
    );
    let peer = available();
    let window = grant_inventory_peer(&source, peer);
    let entry = source.store.roster_entry(peer).unwrap().unwrap();
    f.runtime.publish_roster_entry_startup(peer, entry);
    crate::sharing::tests::install(
        &f,
        &[
            crate::sharing::tests::entry(
                "claustrum",
                VAULT_OPERATIONS,
                Some(crate::sharing::tests::declaration(VAULT_OPERATIONS)),
                true,
            ),
            crate::sharing::tests::entry(
                "ckbus",
                &["ckbus.hub_leaf_issue", "ckbus.hub_status"],
                Some(crate::sharing::tests::hub_declaration(&[
                    "ckbus.hub_leaf_issue",
                    "ckbus.hub_status",
                ])),
                true,
            ),
            crate::sharing::tests::entry(
                "entorhinal",
                &["hub.move_status"],
                Some(
                    json!({"shares":[{"id":"hub-move", "label":"Read hub move progress", "operations":["hub.move_status"], "peer_classes":["computer"]}]}),
                ),
                true,
            ),
        ],
    );
    source
        .store
        .rdv_upsert_registry_platform(peer, "li\u{200b}nux")
        .unwrap();
    let request = || json!({"method": DEVICES_WATCH_OPERATION, "params": {}});
    let mut cases = vec![
        run_devices_watch(
            "devices_pairing_granted_here",
            &f.runtime,
            &direct(),
            request(),
        )
        .await,
    ];
    assert!(source
        .store
        .cpair_record_peer_granted(peer, window.id, window.generation, "inventory")
        .unwrap());
    cases.push(
        run_devices_watch(
            "devices_pairing_confirmed_both",
            &f.runtime,
            &direct(),
            request(),
        )
        .await,
    );
    let legacy = key(0x97);
    roster_row(&source, legacy, "local_verified");
    f.runtime
        .publish_roster_entry_startup(legacy, source.store.roster_entry(legacy).unwrap().unwrap());
    cases.push(
        run_devices_watch(
            "devices_pairing_legacy_unknown",
            &f.runtime,
            &direct(),
            request(),
        )
        .await,
    );
    cases
}

#[tokio::test]
async fn devices_pairing_fields_preserve_shares_and_tunnel_time() {
    let cases = inventory_pairing_cases().await;
    let granted = &cases[0].notices.as_ref().unwrap()[0]["devices"][0];
    let confirmed = &cases[1].notices.as_ref().unwrap()[0]["devices"][0];
    assert_eq!(granted["platform"], "linux");
    assert_eq!(granted["pairing"], "granted_here");
    assert_eq!(confirmed["pairing"], "confirmed_both");
    assert_eq!(
        granted["shares"],
        json!([
            {"module":"ckbus", "share":"hub", "label":"Sign up for this computer's hub", "enabled":true, "needs_review":false},
            {"module":"claustrum", "share":"vault", "label":"Use this computer's vault", "enabled":true, "needs_review":false},
            {"module":"entorhinal", "share":"hub-move", "label":"Read hub move progress", "enabled":true, "needs_review":false}
        ])
    );
    assert_eq!(granted["since_unix_ms"], 0);
    let mut normalized = confirmed.clone();
    normalized["pairing"] = json!("granted_here");
    assert_eq!(
        *granted, normalized,
        "only evidence changes, not shares or tunnel time"
    );
    let legacy = cases[2].notices.as_ref().unwrap()[0]["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["fingerprint"] == key(0x97).fingerprint())
        .unwrap();
    assert!(legacy.get("platform").is_none());
    assert!(legacy.get("pairing").is_none());
}

#[test]
fn cpair_enables_alfonso_coordination_and_the_other_automatic_shares() {
    let source = Fixture::new();
    synced_registry(&source);
    let peer = available();
    assert!(source.store.sharing_approvals(peer).unwrap().is_empty());
    grant_inventory_peer(&source, peer);
    assert_eq!(
        source.store.sharing_approvals(peer).unwrap(),
        BTreeMap::from([
            (
                ("astrocyte".into(), "spending-figures".into()),
                sharing::Approval::Snapshot(BTreeSet::from(["spend.share.read".into()]))
            ),
            (
                ("claustrum".into(), "vault".into()),
                sharing::Approval::AllDeclared
            ),
            (
                ("ckbus".into(), "hub".into()),
                sharing::Approval::Snapshot(BTreeSet::from([
                    "ckbus.hub_leaf_issue".into(),
                    "ckbus.hub_status".into(),
                ]))
            ),
            (
                ("engram".into(), "backup-join".into()),
                sharing::Approval::Snapshot(BTreeSet::from([
                    "engram.join_request".into(),
                    "engram.join_status".into(),
                ]))
            ),
            (
                ("entorhinal".into(), "hub-move".into()),
                sharing::Approval::Snapshot(BTreeSet::from(["hub.move_status".into()]))
            ),
            (
                ("prefrontal".into(), "alfonso-coordination".into()),
                sharing::Approval::Snapshot(BTreeSet::from([
                    "fleet.board_item".into(),
                    "fleet.waits_on".into(),
                    "fleet.workspace_read".into(),
                ]))
            )
        ])
    );
}

#[test]
fn cpair_reenables_alfonso_coordination_and_other_fixed_shares_after_off() {
    let source = Fixture::new();
    synced_registry(&source);
    let peer = available();
    grant_inventory_peer(&source, peer);
    let switches = [
        (
            "ckbus",
            "hub",
            &["ckbus.hub_leaf_issue", "ckbus.hub_status"][..],
        ),
        ("entorhinal", "hub-move", &["hub.move_status"][..]),
        (
            "prefrontal",
            "alfonso-coordination",
            &["fleet.board_item", "fleet.waits_on", "fleet.workspace_read"][..],
        ),
        ("astrocyte", "spending-figures", &["spend.share.read"][..]),
        (
            "engram",
            "backup-join",
            &["engram.join_request", "engram.join_status"][..],
        ),
    ];
    let before = source.store.sharing_approvals(peer).unwrap();
    for (module, share, ops) in switches {
        let key = (module.into(), share.into());
        assert_eq!(
            before.get(&key),
            Some(&sharing::Approval::Snapshot(
                ops.iter().map(|op| (*op).into()).collect()
            )),
            "automatic share {module}/{share}"
        );
        assert!(source.store.sharing_set(peer, module, share, None).unwrap());
        assert_eq!(
            source.store.sharing_approvals(peer).unwrap()[&key],
            sharing::Approval::Off
        );
    }
    source
        .store
        .roster_upsert(peer, RosterEntry::local(LocalTrust::Pending, 1))
        .unwrap();
    grant_inventory_peer(&source, peer);
    let after = source.store.sharing_approvals(peer).unwrap();
    for (module, share, ops) in switches {
        assert_eq!(
            after[&(module.into(), share.into())],
            sharing::Approval::Snapshot(ops.iter().map(|op| (*op).into()).collect())
        );
    }
}

#[test]
fn vault_default_repair_resets_evidence_and_rejects_old_results() {
    let source = Fixture::new();
    synced_registry(&source);
    let peer = available();
    let first = grant_inventory_peer(&source, peer);
    assert!(source
        .store
        .sharing_set(peer, "claustrum", "vault", None)
        .unwrap());
    let counter = source.store.roster_ceremony_counter(peer).unwrap();
    assert!(source
        .store
        .cpair_record_peer_granted(peer, first.id, first.generation, "inventory")
        .unwrap());
    assert_eq!(
        source
            .store
            .devices_metadata_many(&[peer], source.local.public())
            .unwrap()
            .devices[0]
            .pairing,
        Some("confirmed_both")
    );
    // A pending roster transition permits another ceremony without changing
    // the key; its new grant must not inherit the earlier peer's result.
    let entry = RosterEntry::local(LocalTrust::Pending, 1);
    source.store.roster_upsert(peer, entry).unwrap();
    let second = grant_inventory_peer(&source, peer);
    assert_ne!(source.store.roster_ceremony_counter(peer).unwrap(), counter);
    assert_eq!(
        source.store.sharing_approvals(peer).unwrap()[&("claustrum".into(), "vault".into())],
        sharing::Approval::AllDeclared,
        "computer re-pair enables the vault again after opt-out"
    );
    assert_ne!(first.id, second.id);
    assert!(!source
        .store
        .cpair_record_peer_granted(peer, first.id, first.generation, "inventory")
        .unwrap());
    assert_eq!(
        source
            .store
            .devices_metadata_many(&[peer], source.local.public())
            .unwrap()
            .devices[0]
            .pairing,
        Some("granted_here")
    );
    assert!(!source
        .store
        .cpair_record_peer_granted(peer, second.id, second.generation, "wrong-attempt")
        .unwrap());
}

#[tokio::test]
async fn devices_pairing_retire_then_repair_clears_confirmation() {
    let source = Fixture::new();
    let pairing = synced_registry(&source);
    ceremony_hub(&source);
    let peer = available();
    let refresh_registry = |version| {
        let binding = source.store.qr_account_binding().unwrap().unwrap();
        source
            .store
            .rdv_apply_authoritative_registry_snapshot_bound(
                &[(peer, &[][..], None, None, false)],
                version,
                &[(peer, "linux")],
                &[(peer, "Build box")],
                Some(&binding),
                &[],
            )
            .unwrap();
    };
    let first = grant_inventory_peer(&source, peer);
    assert!(source
        .store
        .cpair_record_peer_granted(peer, first.id, first.generation, "inventory")
        .unwrap());
    let version = source
        .store
        .roster_entry(peer)
        .unwrap()
        .unwrap()
        .roster_version;
    assert!(matches!(
        crate::store::rdv_cli_retire_roster_entry(&source.path, &peer.to_hex(), version, false,)
            .unwrap(),
        crate::store::RosterRetirementOutcome::Retired
    ));
    let conn = rusqlite::Connection::open(&source.path).unwrap();
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM cpair_peer_evidence", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert!(!source
        .store
        .cpair_record_peer_granted(peer, first.id, first.generation, "inventory")
        .unwrap());
    refresh_registry(3);
    let second = grant_inventory_peer(&source, peer);
    assert_eq!(
        source
            .store
            .devices_metadata_many(&[peer], source.local.public())
            .unwrap()
            .devices[0]
            .pairing,
        Some("granted_here")
    );
    assert!(source
        .store
        .cpair_record_peer_granted(peer, second.id, second.generation, "inventory")
        .unwrap());
    let unpaired = run("unpair_ceremony", &pairing, &direct(), unpair_request(peer)).await;
    assert_eq!(unpaired.reply.unwrap(), json!({}));
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM cpair_peer_evidence", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    refresh_registry(4);
    grant_inventory_peer(&source, peer);
    assert_eq!(
        source
            .store
            .devices_metadata_many(&[peer], source.local.public())
            .unwrap()
            .devices[0]
            .pairing,
        Some("granted_here")
    );
    source.store.roster_delete(peer).unwrap();
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM cpair_peer_evidence", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn devices_pairing_trust_restore_leaves_evidence_absent() {
    let source = Fixture::new();
    synced_registry(&source);
    let peer = available();
    let window = grant_inventory_peer(&source, peer);
    assert!(source
        .store
        .cpair_record_peer_granted(peer, window.id, window.generation, "inventory")
        .unwrap());
    let backup = source.dir.join("backup");
    std::fs::create_dir_all(&backup).unwrap();
    rusqlite::Connection::open(&source.path)
        .unwrap()
        .execute(
            "VACUUM INTO ?1",
            [backup.join("store.db").to_str().unwrap()],
        )
        .unwrap();
    let artifact = crate::store::export_trust_document(&backup.join("store.db")).unwrap();
    let document: Value = serde_json::from_slice(&artifact.bytes).unwrap();
    assert!(document["tables"].get("cpair_peer_evidence").is_none());
    let target = source.dir.join("restored");
    crate::store::import_trust_document(&artifact.bytes, &target, None).unwrap();
    let store = crate::store::FedStore::open(&cortexkit_store::StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: target.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    assert!(store
        .roster_entry(peer)
        .unwrap()
        .unwrap()
        .effective_verified());
    assert!(store
        .devices_metadata_many(&[peer], source.local.public())
        .unwrap()
        .devices[0]
        .pairing
        .is_none());
    // A restored store cannot recreate pairing evidence from a late result
    // belonging to the earlier window.
    assert!(!store
        .cpair_record_peer_granted(peer, window.id, window.generation, "inventory")
        .unwrap());
}

fn open_request(peer: PublicKey) -> Value {
    json!({"method": PAIRING_COMPUTER_OPEN_OPERATION, "params": {"fingerprint": peer.fingerprint()}})
}

fn watch_request(id: i64) -> Value {
    json!({"method": PAIRING_COMPUTER_WATCH_OPERATION, "params": {"window_id": id}})
}

fn confirm_request(id: i64, matched: bool) -> Value {
    json!({"method": PAIRING_COMPUTER_CONFIRM_OPERATION, "params": {"window_id": id, "match": matched}})
}

fn cancel_request(id: i64) -> Value {
    json!({"method": PAIRING_CANCEL_OPERATION, "params": {"window_id": id}})
}

async fn confirm_outcome(
    hub: &Arc<CpairHub>,
    caller: &Principal,
    request: &Value,
) -> HandlerOutcome {
    confirm(
        Some(hub),
        Some(caller),
        request,
        None,
        |_| async { Ok(()) },
        std::future::pending(),
    )
    .await
}

#[tokio::test]
async fn pairing_prompt_lifetime_computer_ends_with_the_answer_slot_or_window() {
    for cancel_window in [false, true] {
        let f = Fixture::new();
        let _pairing = synced_registry(&f);
        let hub = ceremony_hub(&f);
        let id = hub.open(available()).unwrap().id;
        let answer = hub.test_offer_answer(id);
        hub.test_publish(
            id,
            WatchState::Code {
                code: "082 917".into(),
                confirm_by_ms: SAMPLE_NOW_MS + 120_000,
                also_pairs: vec![],
            },
        );
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (probe, mut dropped) = tokio::sync::mpsc::channel::<()>(1);
        let task = tokio::spawn({
            let hub = Arc::clone(&hub);
            async move {
                confirm(
                    Some(&hub),
                    Some(&direct()),
                    &confirm_request(id, true),
                    None,
                    |_| async move {
                        entered.send(()).unwrap();
                        std::future::pending::<()>().await;
                        drop(probe);
                        Ok(())
                    },
                    std::future::pending(),
                )
                .await
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(30), waiting)
            .await
            .unwrap()
            .unwrap();
        let answer = if cancel_window {
            assert_eq!(hub.cancel(id).unwrap(), Some(true));
            Some(answer)
        } else {
            drop(answer);
            None
        };
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(30), dropped.recv())
                .await
                .expect("an ended computer attempt must drop its prompt")
                .is_none()
        );
        let outcome = task.await.unwrap();
        assert!(
            matches!(outcome, HandlerOutcome::Error { ref code, .. } if code == "fed_pairing_not_pending"),
            "{outcome:?}"
        );
        if let Some(answer) = answer {
            assert!(
                answer.await.is_err(),
                "cancelled windows must not send an answer"
            );
        }
    }
}

/// A watch that has started: its events arrive on `events`.
struct Watching {
    events: tokio::sync::mpsc::Receiver<Value>,
    done: tokio::task::JoinHandle<HandlerOutcome>,
}

fn start_watch(hub: &Arc<CpairHub>, caller: Principal, request: Value) -> Watching {
    let (sender, events) = tokio::sync::mpsc::channel(32);
    let hub = Arc::clone(hub);
    let done = tokio::spawn(async move {
        watch(Some(&hub), Some(&caller), &request, |bytes| {
            let sender = sender.clone();
            async move {
                sender
                    .send(serde_json::from_slice(&bytes).unwrap())
                    .await
                    .is_ok()
            }
        })
        .await
    });
    Watching { events, done }
}

impl Watching {
    async fn next(&mut self) -> Value {
        tokio::time::timeout(std::time::Duration::from_secs(30), self.events.recv())
            .await
            .unwrap()
            .unwrap()
    }

    async fn finish(mut self, mut seen: Vec<Value>) -> Vec<Value> {
        let outcome = self.done.await.unwrap();
        assert!(matches!(outcome, HandlerOutcome::Streamed), "{outcome:?}");
        while let Ok(event) = self.events.try_recv() {
            seen.push(event);
        }
        seen
    }
}

fn watch_case(id: &'static str, request: Value, events: Vec<Value>) -> Case {
    Case {
        id,
        caller: "direct",
        request,
        reply: None,
        notices: None,
        error: None,
        events: Some(events),
    }
}

/// Every ending a watcher can see, by how the store records it.
const TERMINAL_SAMPLES: &[(&str, &str, &str)] = &[
    ("watch_paired_typed", "granted", "typed"),
    ("watch_declined_here", "declined", "here"),
    ("watch_declined_peer", "declined", "peer"),
    ("watch_expired_here", "expired", "here"),
    ("watch_expired_peer", "expired", "peer"),
    ("watch_failed_commit_mismatch", "failed", "commit_mismatch"),
    ("watch_failed_protocol", "failed", "protocol"),
    ("watch_failed_device_changed", "failed", "device_changed"),
    ("watch_failed_confirm_failed", "failed", "confirm_failed"),
    ("watch_failed_peer_failed", "failed", "peer_failed"),
    ("watch_failed_interrupted", "failed", "interrupted"),
];

/// The computer pairing ceremony operations, appended after the first
/// slice's cases: open, watch (every state), confirm and cancel.
async fn ceremony_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let f = Fixture::new();
    let pairing = synced_registry(&f);
    let hub = ceremony_hub(&f);

    for (id, caller, request) in [
        (
            "computer_open_not_direct",
            module_caller(),
            open_request(available()),
        ),
        ("computer_open_success", direct(), open_request(available())),
        (
            "computer_open_not_available",
            direct(),
            open_request(paired()),
        ),
    ] {
        let outcome = open(Some(&pairing), Some(&hub), Some(&caller), &request).await;
        cases.push(outcome_case(id, &caller, request, outcome));
    }
    // A fresh store's first computer window: ids start above 2^32.
    let window: i64 = 4_294_967_297;
    assert_eq!(cases[1].reply.as_ref().unwrap()["window_id"], window);

    let refused = watch(
        Some(&hub),
        Some(&module_caller()),
        &watch_request(window),
        |_| async { true },
    )
    .await;
    cases.push(outcome_case(
        "computer_watch_not_direct",
        &module_caller(),
        watch_request(window),
        refused,
    ));

    // A live window, through every state a session publishes.
    let mut live = start_watch(&hub, direct(), watch_request(window));
    let mut seen = vec![live.next().await];
    hub.test_publish(window, WatchState::Connecting);
    seen.push(live.next().await);
    let refused = confirm_outcome(&hub, &direct(), &confirm_request(window, true)).await;
    cases.push(outcome_case(
        "computer_confirm_not_pending",
        &direct(),
        confirm_request(window, true),
        refused,
    ));
    let code = WatchState::Code {
        code: "082 917".into(),
        confirm_by_ms: SAMPLE_NOW_MS + 120_000,
        also_pairs: vec![],
    };
    hub.test_publish(window, code);
    seen.push(live.next().await);
    let refused = confirm_outcome(&hub, &module_caller(), &confirm_request(window, true)).await;
    cases.push(outcome_case(
        "computer_confirm_not_direct",
        &module_caller(),
        confirm_request(window, true),
        refused,
    ));
    let answer = hub.test_offer_answer(window);
    let confirmed = confirm_outcome(&hub, &direct(), &confirm_request(window, true)).await;
    cases.push(outcome_case(
        "computer_confirm_success",
        &direct(),
        confirm_request(window, true),
        confirmed,
    ));
    assert_eq!(
        answer.await.unwrap(),
        OperatorAnswer::Match {
            confirmed_with: "prompt",
            allows: false.into(),
        }
    );
    let again = confirm_outcome(&hub, &direct(), &confirm_request(window, true)).await;
    cases.push(outcome_case(
        "computer_confirm_already_answered",
        &direct(),
        confirm_request(window, true),
        again,
    ));
    hub.test_publish(
        window,
        WatchState::PeerConfirmed {
            code: "082 917".into(),
            confirm_by_ms: SAMPLE_NOW_MS + 165_000,
            also_pairs: vec![],
        },
    );
    seen.push(live.next().await);
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    conn.execute(
        "UPDATE cpair_windows SET state = 'granted', end_detail = 'prompt' WHERE id = ?1",
        [window],
    )
    .unwrap();
    hub.test_publish_end(window).await;
    let seen = live.finish(seen).await;
    cases.push(watch_case(
        "watch_live_to_paired",
        watch_request(window),
        seen,
    ));

    // Each other ending, as a watcher sees a window that has ended.
    for (id, state, detail) in TERMINAL_SAMPLES {
        conn.execute(
            "UPDATE cpair_windows SET state = ?2, end_detail = ?3 WHERE id = ?1",
            rusqlite::params![window, state, detail],
        )
        .unwrap();
        let watching = start_watch(&hub, direct(), watch_request(window));
        let events = watching.finish(Vec::new()).await;
        cases.push(watch_case(id, watch_request(window), events));
    }

    // Cancel: a computer window, a QR window, and an id that names neither.
    let reopened = hub.open(available()).unwrap();
    let qr = f.open();
    for (id, caller, request) in [
        (
            "cancel_not_direct",
            module_caller(),
            cancel_request(reopened.id),
        ),
        (
            "cancel_computer_window",
            direct(),
            cancel_request(reopened.id),
        ),
        ("cancel_qr_window", direct(), cancel_request(qr)),
        ("cancel_unknown_window", direct(), cancel_request(999)),
    ] {
        let outcome = cancel(Some(&hub), Some(&caller), &request).await;
        cases.push(outcome_case(id, &caller, request, outcome));
    }
    assert_eq!(
        f.store
            .cpair_window(reopened.id, now_ms())
            .unwrap()
            .unwrap()
            .state,
        crate::store::CpairState::Expired
    );
    assert_eq!(f.row(qr).state, "expired");
    cases
}

/// The other computer dials as if it were paired, while a window waits for it.
async fn peer_still_paired_case() -> Case {
    let f = Fixture::new();
    synced_registry(&f);
    let hub = ceremony_hub(&f);
    let window = hub.open(available()).unwrap();
    let request = watch_request(window.id);
    let mut watch = start_watch(&hub, direct(), request.clone());
    let mut seen = vec![watch.next().await];
    hub.note_refused_session(available());
    seen.push(watch.next().await);
    hub.test_publish(
        window.id,
        WatchState::Dialing {
            peer_still_paired: true,
        },
    );
    seen.push(watch.next().await);
    hub.test_publish(window.id, WatchState::Connecting);
    seen.push(watch.next().await);
    hub.cancel(window.id).unwrap();
    watch_case("watch_peer_still_paired", request, watch.finish(seen).await)
}

/// A pairing that failed because the other computer is still paired here under
/// another key, and the same after that device was unpaired.
async fn machine_already_paired_cases() -> Vec<Case> {
    let f = Fixture::new();
    let _pairing = synced_registry(&f);
    let hub = ceremony_hub(&f);
    let window = hub.open(available()).unwrap().id;
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    let machine = "c".repeat(32);
    for (change, parameters) in [
        ("UPDATE roster SET peer_machine_id = ?2 WHERE peer_pubkey_hex = ?1", [paired().to_hex(), machine.clone()]),
        ("INSERT OR REPLACE INTO paired_devices (public_key_hex, name, bind_session) VALUES (?1, ?2, 'fed-peer-old')", [paired().to_hex(), "Build box".into()]),
        ("UPDATE cpair_windows SET state = 'failed', end_detail = 'machine_already_paired', peer_machine_id = ?2 WHERE target_pubkey_hex = ?1", [available().to_hex(), machine]),
    ] {
        assert_eq!(conn.execute(change, parameters).unwrap(), 1, "{change}");
    }
    hub.test_publish_end(window).await;
    let mut cases = Vec::new();
    for id in [
        "watch_failed_machine_already_paired",
        "watch_failed_machine_unpaired_since",
    ] {
        let watching = start_watch(&hub, direct(), watch_request(window));
        let events = watching.finish(Vec::new()).await;
        cases.push(watch_case(id, watch_request(window), events));
        crate::store::rdv_cli_unpair_device(&f.path, paired()).unwrap();
    }
    cases
}

/// A replacement offer is derived from the verified transcript and current sessions.
async fn replacement_cases() -> Vec<Case> {
    use crate::runtime::tests::{install_pairing_sample_session, pairing_sample_hub};
    let f = Fixture::new();
    synced_registry(&f);
    let fixture = InventoryFixture::with_store(
        "pairing-replacement",
        paired(),
        Arc::clone(&f.store),
        Arc::clone(&f.local),
    );
    let hub = configure_ceremony_hub(&f, pairing_sample_hub(&fixture.runtime));
    let own_machine = subc_protocol::MachineId::from_bytes([0xcc; 16]);
    let machine = subc_protocol::MachineId::from_bytes([0xbb; 16]);
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    conn.execute(
        "UPDATE roster SET peer_machine_id = ?2 WHERE peer_pubkey_hex = ?1",
        [paired().to_hex(), machine.as_str().into()],
    )
    .unwrap();
    conn.execute("INSERT INTO paired_devices (public_key_hex, name, bind_session) VALUES (?1, 'Earlier box', 'fed-peer-old')", [paired().to_hex()]).unwrap();
    let mut cases = Vec::new();
    for take_place in [false, true] {
        let window = hub.open(available()).unwrap();
        let id = window.id;
        let hold = (window.role == fed_core::cpair::Role::Acceptor).then(|| {
            f.store
                .cpair_hold(f.local.public(), available(), "hold", SAMPLE_NOW_MS, 10_000)
                .unwrap()
                .unwrap();
            "hold"
        });
        assert!(f
            .store
            .cpair_take_ownership(id, window.generation, "replacement", hold, SAMPLE_NOW_MS)
            .unwrap());
        assert!(f
            .store
            .cpair_consume(id, window.generation, "replacement")
            .unwrap());
        let mut watching = start_watch(&hub, direct(), watch_request(id));
        let mut seen = vec![watching.next().await];
        assert!(seen[0].get("takes_place_of").is_none());
        let answer = hub.test_offer_answer(id);
        hub.test_transcript_ids(id, own_machine.clone(), machine.clone());
        hub.test_publish(
            id,
            WatchState::Code {
                code: "082 917".into(),
                confirm_by_ms: SAMPLE_NOW_MS + 120_000,
                also_pairs: vec![],
            },
        );
        let earlier = json!({"name": "Earlier box", "fingerprint": paired().fingerprint()});
        let shown = watching.next().await;
        assert_eq!(shown["takes_place_of"], earlier);
        seen.push(shown);
        let mut request = confirm_request(id, true);
        if take_place {
            request["params"]["take_place_of"] = json!(paired().fingerprint());
            let disconnect = install_pairing_sample_session(&fixture.runtime, paired()).await;
            let connected = watching.next().await;
            assert_eq!(connected["state"], "code");
            assert!(connected.get("takes_place_of").is_none());
            seen.push(connected);
            let refused = outcome_case(
                "computer_confirm_replacement_connected",
                &direct(),
                request.clone(),
                confirm_outcome(&hub, &direct(), &request).await,
            );
            assert!(
                matches!(refused.error.as_ref(), Some(error) if error.code == "fed_pairing_not_pending")
            );
            cases.push(refused);
            disconnect.await;
            let disconnected = watching.next().await;
            assert_eq!(disconnected["state"], "code");
            assert_eq!(disconnected["takes_place_of"], earlier);
            seen.push(disconnected);
            hub.test_publish(
                id,
                WatchState::PeerConfirmed {
                    code: "082 917".into(),
                    confirm_by_ms: SAMPLE_NOW_MS + 165_000,
                    also_pairs: vec![],
                },
            );
            let peer_confirmed = watching.next().await;
            assert_eq!(peer_confirmed["takes_place_of"], earlier);
            seen.push(peer_confirmed);
        }
        let confirmed = confirm_outcome(&hub, &direct(), &request).await;
        assert!(matches!(confirmed, HandlerOutcome::Response(_)));
        cases.push(outcome_case(
            if take_place {
                "computer_confirm_replacement"
            } else {
                "computer_confirm_without_replacement"
            },
            &direct(),
            request,
            confirmed,
        ));
        let old = match answer.await.unwrap() {
            OperatorAnswer::Replace { old, .. } => Some(old),
            OperatorAnswer::Match { .. } => None,
            answer => panic!("unexpected answer: {answer:?}"),
        };
        assert_eq!(old, take_place.then(paired));
        let outcome = f
            .store
            .cpair_grant_replacing(
                id,
                window.generation,
                "replacement",
                available(),
                &own_machine,
                &machine,
                "prompt",
                false,
                SAMPLE_NOW_MS,
                Some((f.local.public(), "Build box")),
                None,
                old,
                |key| fixture.runtime.health().hub_sessions().lock_idle(key),
                |_| {},
            )
            .unwrap();
        assert_eq!(
            matches!(outcome, crate::store::CpairGrantOutcome::Granted),
            take_place
        );
        hub.test_publish_end(id).await;
        let events = watching.finish(seen).await;
        let last = events.last().unwrap();
        if take_place {
            assert_eq!(last["took_place_of"], earlier);
        } else {
            assert_eq!(last["reason"], "machine_already_paired");
        }
        cases.push(watch_case(
            if take_place {
                "watch_replacement"
            } else {
                "watch_without_replacement"
            },
            watch_request(id),
            events,
        ));
    }
    cases
}

/// A pairing that failed because the other computer has this computer's own machine id.
async fn copy_of_this_computer_case() -> Case {
    let f = Fixture::new();
    let _pairing = synced_registry(&f);
    let hub = ceremony_hub(&f);
    let window = hub.open(available()).unwrap().id;
    let changed = rusqlite::Connection::open(&f.path)
        .unwrap()
        .execute(
            "UPDATE cpair_windows SET state = 'failed', end_detail = 'machine_already_paired',
                 own_machine_id = ?1, peer_machine_id = ?1",
            ["c".repeat(32)],
        )
        .unwrap();
    assert_eq!(changed, 1);
    hub.test_publish_end(window).await;
    let watching = start_watch(&hub, direct(), watch_request(window));
    let events = watching.finish(Vec::new()).await;
    watch_case(
        "watch_failed_copy_of_this_computer",
        watch_request(window),
        events,
    )
}

/// The candidates while this computer is connected to the account service, and
/// after that connection has ended.
async fn account_online_cases() -> Vec<Case> {
    let f = Fixture::new();
    synced_registry(&f);
    let pairing = LocalPairing::from_store(f.path.clone(), Arc::clone(&f.store), f.local.public());
    let row = |device: PublicKey, online, last_seen_ms: u64| fed_core::rdv::RegistryRow {
        x25519_pubkey_hex: device.to_hex(),
        ed25519_pubkey_hex: "22".repeat(32),
        name: String::new(),
        platform: String::new(),
        capabilities: Vec::new(),
        candidates: Vec::new(),
        last_seen_ms: last_seen_ms.into(),
        online,
        reenrolled_after_tombstone: false,
        enrollment_id: String::new(),
        supersession_generation: None,
    };
    let online = &f.store.management_signals.account_online;
    online.replace(
        f.store.qr_account_binding().unwrap().as_deref(),
        &[
            row(available(), true, 1_790_000_000_000),
            row(paired(), false, 1_789_000_000_000),
            row(pending(), false, 0),
        ],
        1_791_000_000_000,
    );
    let connected = run(
        "candidates_account_connected",
        &pairing,
        &direct(),
        candidates_request(),
    )
    .await;
    online.clear();
    let ended = run(
        "candidates_account_not_connected",
        &pairing,
        &direct(),
        candidates_request(),
    )
    .await;
    vec![connected, ended]
}

/// A safety level that never changes.
struct SameLevel;

#[async_trait::async_trait]
impl crate::kept_yes::SafetyLevels for SameLevel {
    async fn read(&self) -> Result<subc_client_rs::ConfigSafetyLevelsResponse, String> {
        Ok(subc_client_rs::ConfigSafetyLevelsResponse::new(
            Vec::new(),
            true,
            Some(subc_client_rs::SafetyLevel::Balanced),
            None,
            Vec::new(),
        ))
    }
}

/// How the published samples name a caller on the route of the installed Alfonso.
const STAMPED: &str = "operator_app:alfonso-desktop";

/// An account that also has the app `app`.
fn account_with_alfonso(app: PublicKey) -> Fixture {
    let f = Fixture::new();
    synced_registry(&f);
    let binding = f.store.qr_account_binding().unwrap().unwrap();
    let row = |key| (key, &[][..], None, None, false);
    f.store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &[
                row(f.local.public()),
                row(f.phone),
                row(available()),
                row(app),
            ],
            3,
            &[(f.phone, "ios"), (available(), "linux"), (app, "macos")],
            &[(available(), "Build box"), (app, "Alfonso")],
            Some(&binding),
            &[],
        )
        .unwrap();
    f.store.install_safety_levels(Arc::new(SameLevel));
    rusqlite::Connection::open(&f.path)
        .unwrap()
        .execute(
            "UPDATE rdv_registry_platform SET enrollment_id = 'enrollment',
                 supersession_generation = '0', capabilities = '[]'
             WHERE peer_pubkey_hex IN (?1, ?2)",
            [app.to_hex(), f.phone.to_hex()],
        )
        .unwrap();
    f
}

fn approval_key_text(seed: u8) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes())
}

/// One yes to Alfonso and to the other computer adding computers here.
async fn alfonso_allows_introductions_case() -> Case {
    let app = key(0x99);
    let f = account_with_alfonso(app);
    let hub = ceremony_hub(&f);
    let id = hub.open(available()).unwrap().id;
    let answer = hub.test_offer_answer(id);
    hub.test_publish(
        id,
        WatchState::Code {
            code: "082 917".into(),
            confirm_by_ms: SAMPLE_NOW_MS + 120_000,
            also_pairs: vec![],
        },
    );
    let mut request = confirm_request(id, true);
    request["params"]["allow_introductions"] = json!(true);
    request["params"]["app"] =
        json!({"device_key": app.to_hex(), "approval_key": approval_key_text(5)});
    let mut shown = String::new();
    let outcome = confirm(
        Some(&hub),
        Some(&direct()),
        &request,
        Some(AppRoute::new(
            (7, 3),
            tokio_util::sync::CancellationToken::new(),
        )),
        |summary| {
            crate::trust_confirmation::test_support::assert_pairing_enrollment(
                &summary,
                available(),
                &["computer"],
            );
            shown = summary.english().to_owned();
            std::future::ready(Ok(()))
        },
        std::future::pending(),
    )
    .await;
    assert!(
        shown.contains("\" may add computers here sharing like it."),
        "{shown}"
    );
    assert_eq!(
        answer.await.unwrap(),
        OperatorAnswer::Match {
            confirmed_with: "prompt",
            allows: crate::store::PairingAllows {
                remote_pairing: false,
                introductions: true,
            },
        }
    );
    let mut case = outcome_case(
        "computer_confirm_app_and_introductions",
        &direct(),
        request,
        outcome,
    );
    case.caller = STAMPED;
    case
}

/// The confirmation that names Alfonso, and the refusals of what can run on its
/// yes: adding Alfonso to the other computer, and confirming its approval key there.
async fn alfonso_cases() -> Vec<Case> {
    use crate::remote_pair_runtime::{approval_key, RemotePairHub};
    use base64::{engine::general_purpose::STANDARD, Engine};

    let app = key(0x99);
    let f = account_with_alfonso(app);
    let hub = ceremony_hub(&f);
    let window = hub.open(available()).unwrap();
    let id = window.id;
    let answer = hub.test_offer_answer(id);
    hub.test_publish(
        id,
        WatchState::Code {
            code: "082 917".into(),
            confirm_by_ms: SAMPLE_NOW_MS + 120_000,
            also_pairs: vec![],
        },
    );

    let ended = tokio_util::sync::CancellationToken::new();
    let route = || AppRoute::new((7, 3), ended.clone());
    let named = |key: PublicKey, approval_key: String| json!({"device_key": key.to_hex(), "approval_key": approval_key});
    let with_app = |app: Value| {
        let mut request = confirm_request(id, true);
        request["params"]["app"] = app;
        request
    };
    let mut cases = Vec::new();
    let mut add = |id, caller, request, outcome| {
        let mut case = outcome_case(id, &direct(), request, outcome);
        case.caller = caller;
        cases.push(case);
    };
    let good = with_app(named(app, approval_key_text(5)));
    let mut no_match = good.clone();
    no_match["params"]["match"] = json!(false);
    let mut too_long = good.clone();
    too_long["params"]["allow_remote_pairing"] = json!(true);
    // The refusals come first: the window can still be confirmed after them.
    for (case, caller, request) in [
        (
            "computer_confirm_app_not_from_alfonso",
            "direct",
            good.clone(),
        ),
        ("computer_confirm_app_without_match", STAMPED, no_match),
        (
            "computer_confirm_app_bad_approval_key",
            STAMPED,
            with_app(named(app, STANDARD.encode([4; 65]))),
        ),
        (
            "computer_confirm_app_not_in_account",
            STAMPED,
            with_app(named(key(0x98), approval_key_text(5))),
        ),
        (
            "computer_confirm_app_is_a_phone",
            STAMPED,
            with_app(named(f.phone, approval_key_text(5))),
        ),
        ("computer_confirm_app_question_too_long", STAMPED, too_long),
        ("computer_confirm_app_success", STAMPED, good),
    ] {
        let outcome = confirm(
            Some(&hub),
            Some(&direct()),
            &request,
            (caller == STAMPED).then(route),
            |_| async { Ok(()) },
            std::future::pending(),
        )
        .await;
        add(case, caller, request, outcome);
    }
    assert!(matches!(
        answer.await.unwrap(),
        OperatorAnswer::Match {
            confirmed_with: "prompt",
            ..
        }
    ));
    grant_window(&f, &window, false);

    let remote = RemotePairHub::new(Arc::clone(&f.store));
    remote.configure(crate::cpair_runtime::CpairConfig {
        keypair: Arc::clone(&f.local),
        relay_control: None,
        shutdown: tokio_util::sync::CancellationToken::new(),
    });
    // The other computer isn't connected yet, and then a window without a yes.
    for (window_id, add_case, key_case) in [
        (
            id,
            "batch_open_window_not_connected",
            "approval_key_window_not_connected",
        ),
        (
            id + 1,
            "batch_open_window_stale",
            "approval_key_window_stale",
        ),
    ] {
        let params = json!({"device_key": app.to_hex(), "request_id": "23".repeat(16), "window_id": window_id});
        let outcome = crate::remote_pairing_batch::open(
            &remote,
            Some(route()),
            serde_json::from_value(params.clone()).unwrap(),
            true,
            |_| -> std::future::Ready<_> { panic!("a call with window_id must not ask") },
            None,
            std::future::pending(),
        )
        .await;
        add(
            add_case,
            STAMPED,
            json!({"method": crate::remote_pairing_batch::BATCH_OPEN, "params": params}),
            outcome,
        );
        let params = json!({"computer": available().fingerprint(), "device_key": app.to_hex(),
            "approval_key": approval_key_text(5), "window_id": window_id});
        let outcome = approval_key::confirm(
            Some(&remote),
            Some(ended.clone()),
            &params,
            (7, 3),
            |_| -> std::future::Ready<_> { panic!("a call with window_id must not ask") },
            std::future::pending(),
        )
        .await;
        add(
            key_case,
            STAMPED,
            json!({"method": crate::APPROVAL_KEY_CONFIRM_OPERATION, "params": params}),
            outcome,
        );
    }
    let codes: Vec<_> = cases
        .iter()
        .map(|case| case.error.as_ref().map(|error| error.code.as_str()))
        .collect();
    assert_eq!(
        codes,
        [
            Some("fed_not_authorized"),
            Some("fed_bad_request"),
            Some("fed_bad_request"),
            Some("fed_not_account_device"),
            Some("fed_class_not_allowed"),
            Some("fed_bad_request"),
            None,
            Some("fed_peer_unreachable"),
            Some("fed_peer_unreachable"),
            Some("fed_operator_confirmation_stale"),
            Some("fed_operator_confirmation_stale"),
        ]
    );
    cases
}

async fn sharing_cases() -> Vec<Case> {
    use crate::sharing::{
        self,
        tests::{declaration, entry, install, request},
    };
    let peer = key(0x99);
    let source = Fixture::new();
    let f = InventoryFixture::with_store(
        "sharing-vectors",
        profile_only_peer(),
        source.store.clone(),
        source.local.clone(),
    );
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::Computer);
    let roster = f.shared.store.roster_upsert(peer, roster).unwrap();
    crate::store::roster_cli_set_class(&source.path, peer, roster.roster_version, None, "computer")
        .unwrap();
    let roster = f.shared.store.roster_entry(peer).unwrap().unwrap();
    f.runtime.publish_roster_entry_startup(peer, roster);
    install(
        &f,
        &[
            entry(
                "claustrum",
                VAULT_OPERATIONS,
                Some(declaration(VAULT_OPERATIONS)),
                true,
            ),
            entry(
                "ckbus",
                &["ckbus.hub_leaf_issue"],
                Some(sharing::tests::hub_declaration(&["ckbus.hub_leaf_issue"])),
                true,
            ),
        ],
    );
    let mut cases = Vec::new();
    for (id, caller, request, approve) in [
        (
            "sharing_not_direct",
            module_caller(),
            request(peer, true),
            true,
        ),
        (
            "sharing_not_paired",
            direct(),
            request(key(0x98), true),
            true,
        ),
        (
            "sharing_unknown_share",
            direct(),
            json!({"method":sharing::OPERATION,"params":{"fingerprint":peer.fingerprint(),"module":"claustrum","share":"missing","enabled":true}}),
            true,
        ),
        ("sharing_refused", direct(), request(peer, true), false),
        ("sharing_on", direct(), request(peer, true), true),
    ] {
        let outcome = sharing::set_with(
            Some(f.runtime.clone()),
            Some(&caller),
            &request,
            true,
            |_| async move {
                if approve {
                    Ok(())
                } else {
                    Err(subc_client_rs::OperatorConfirmError::Declined)
                }
            },
        )
        .await;
        cases.push(outcome_case(id, &caller, request, outcome));
    }
    // This roster-only peer has no manager whose health row could introduce a
    // wall-clock timestamp into the published inventory samples.
    cases.push(
        run_devices_watch(
            "devices_shares_on",
            &f.runtime,
            &direct(),
            json!({"method":DEVICES_WATCH_OPERATION,"params":{}}),
        )
        .await,
    );
    let mut operations = VAULT_OPERATIONS.to_vec();
    operations.push("federation.new_operation");
    install(
        &f,
        &[
            entry(
                "claustrum",
                &operations,
                Some(declaration(&operations)),
                true,
            ),
            entry(
                "ckbus",
                &["ckbus.hub_leaf_issue"],
                Some(sharing::tests::hub_declaration(&["ckbus.hub_leaf_issue"])),
                true,
            ),
        ],
    );
    cases.push(
        run_devices_watch(
            "devices_shares_added_vault_operation",
            &f.runtime,
            &direct(),
            json!({"method":DEVICES_WATCH_OPERATION,"params":{}}),
        )
        .await,
    );
    for (id, enabled) in [("sharing_reapprove", true), ("sharing_off", false)] {
        let request = request(peer, enabled);
        let outcome = sharing::set_with(
            Some(f.runtime.clone()),
            Some(&direct()),
            &request,
            true,
            |_| async { Ok(()) },
        )
        .await;
        cases.push(outcome_case(id, &direct(), request, outcome));
    }
    cases
}

async fn generated_cases() -> String {
    let mut cases = Vec::new();

    let f = Fixture::new();
    synced_registry(&f);
    let pairing = LocalPairing::from_store(f.path.clone(), Arc::clone(&f.store), f.local.public());
    declare_automatic_shares(&f, true);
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
    let pairing = LocalPairing::from_store(f.path.clone(), Arc::clone(&f.store), f.local.public());
    declare_automatic_shares(&f, true);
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

    // Both rows must survive a retirement fault before the store commits.
    // The key is unique to this case, so another test cannot consume the fault.
    let f = Fixture::new();
    let pairing = paired_peer(&f, partly_unpaired());
    crate::store::arm_roster_retirement_before_commit_fault(&partly_unpaired().to_hex());
    cases.push(
        run(
            "unpair_store_rollback",
            &pairing,
            &direct(),
            unpair_request(partly_unpaired()),
        )
        .await,
    );
    assert_eq!(f.store.device_configuration().unwrap().devices.len(), 1);
    assert!(f.store.roster_entry(partly_unpaired()).unwrap().is_some());

    // This computer's identity and signed device list come from the QR
    // fixture, so its fingerprint and account name are fixed.
    let f = Fixture::new();
    let own = f.local.public();
    let binding = f.store.qr_account_binding().unwrap().unwrap();
    f.store
        .rdv_apply_authoritative_registry_snapshot_with_own_name_bound(
            &[(own, &[][..], None, None, false)],
            2,
            &[],
            &[(own, "This\u{200b} Mac")],
            Some(&binding),
            &[],
            Some(own),
            None,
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

    cases.extend(ceremony_cases().await);
    cases.extend(sharing_cases().await);
    cases.extend(inventory_pairing_cases().await);

    #[derive(Serialize)]
    struct Document {
        version: &'static str,
        cases: Vec<Case>,
    }
    let f = Fixture::new();
    synced_registry(&f);
    let pairing = LocalPairing::from_store(f.path.clone(), Arc::clone(&f.store), f.local.public());
    cases.push(
        run(
            "candidates_no_automatic_shares",
            &pairing,
            &direct(),
            candidates_request(),
        )
        .await,
    );
    declare_automatic_shares(&f, false);
    cases.push(
        run(
            "candidates_dormant_share_omitted",
            &pairing,
            &direct(),
            candidates_request(),
        )
        .await,
    );
    cases.extend(alfonso_cases().await);
    cases.extend(machine_already_paired_cases().await);
    cases.extend(account_online_cases().await);
    cases.push(copy_of_this_computer_case().await);
    cases.push(alfonso_allows_introductions_case().await);
    cases.push(peer_still_paired_case().await);
    cases.extend(replacement_cases().await);

    format!(
        "{}\n",
        serde_json::to_string_pretty(&Document {
            version: "computer-pairing-ops-v17-pretag",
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
        // Build servers keep tracked paths read-only; allow returning generated
        // files from an untracked output directory instead.
        let output = std::env::var_os("COMPUTER_PAIRING_VECTOR_OUTPUT_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| vector_path("cases.json").parent().unwrap().to_path_buf());
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &generated).unwrap();
        let mut sums = String::new();
        for name in ["README.md", "cases.json"] {
            let bytes = if name == "cases.json" {
                generated.as_bytes().to_vec()
            } else {
                std::fs::read(vector_path(name)).unwrap()
            };
            let digest = Sha256::digest(bytes);
            sums.push_str(&format!("{}  {name}\n", hex::encode(digest)));
        }
        std::fs::write(output.join("SHA256SUMS"), sums).unwrap();
    }
    let committed = if std::env::var_os(UPDATE_ENV).is_some() {
        generated.clone()
    } else {
        std::fs::read_to_string(vector_path("cases.json")).unwrap()
    };
    assert_eq!(
        committed, generated,
        "regenerate with {UPDATE_ENV}=1 cargo test -p fed-runtime --lib computer_pairing::tests::vectors_match_production"
    );
    let document: Value = serde_json::from_str(&committed).unwrap();
    let cases = document["cases"].as_array().unwrap();
    // Earlier versions stay immutable. Vault sharing changes only the later
    // sharing cases; the inventory prefix and its operation order stay fixed.
    let previous: Value = serde_json::from_slice(
        &std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/computer-pairing-ops-v1/cases.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(
            serde_json::to_vec(&previous["cases"].as_array().unwrap()[..34]).unwrap()
        )),
        "98a4f20c00b6f47283f8e3482b7229b0b408f5cffdaa1131d7068d4f19150035"
    );
    let v5: Value = serde_json::from_slice(
        &std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/computer-pairing-ops-v5/cases.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let v5 = v5["cases"].as_array().unwrap();
    let published = |version: &str| {
        let path = format!("../../test-vectors/computer-pairing-ops-{version}/cases.json");
        let bytes = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap();
        let document: Value = serde_json::from_slice(&bytes).unwrap();
        document["cases"].as_array().unwrap().clone()
    };
    let (v9, v10, v11, v12, v13) = (
        published("v9"),
        published("v10"),
        published("v11"),
        published("v12"),
        published("v13"),
    );
    assert_eq!(v9.len(), v5.len() + 2);
    assert_eq!(v10.len(), v9.len() + 11);
    assert_eq!(
        v10[..v9.len()],
        v9[..],
        "v10 only adds cases to the end of v9"
    );
    assert_eq!(v11.len(), v10.len() + 2);
    assert_eq!(
        v11[..v10.len()],
        v10[..],
        "v11 only adds cases to the end of v10"
    );
    assert_eq!(v12.len(), v11.len() + 2);
    assert_eq!(
        v12[..v11.len()],
        v11[..],
        "v12 only adds cases to the end of v11"
    );
    let v15 = published("v15");
    let v16 = published("v16");
    assert_eq!(v16.len(), v15.len() + 1);
    assert_eq!(v16[..v15.len()], v15[..], "v16 only adds a watch case");
    assert_eq!(cases.len(), v16.len() + 5);
    assert_eq!(
        cases[..v16.len()],
        v16[..],
        "v17 only adds replacement cases"
    );
    assert_eq!(v15.len(), v13.len() + 1);
    // Since version 14 of the samples, the reply of an opened window has one more member.
    let mut like_v13 = cases[..v13.len()].to_vec();
    for case in &mut like_v13 {
        // The current recording pins the explanations. Compare the earlier
        // recording in the shape older readers saw before they were added.
        if let Some(error) = case.get_mut("error").and_then(Value::as_object_mut) {
            if let Some(detail) = error.get_mut("detail").and_then(Value::as_object_mut) {
                detail.remove("causes");
                if detail.is_empty() {
                    error.remove("detail");
                }
            }
        }
        for field in ["notices", "events"] {
            if let Some(events) = case.get_mut(field).and_then(Value::as_array_mut) {
                for event in events.iter_mut().filter_map(Value::as_object_mut) {
                    event.remove("causes");
                }
            }
        }
    }
    let opened = like_v13
        .iter_mut()
        .find(|case| case["id"] == "computer_open_success")
        .unwrap();
    assert_eq!(
        opened["reply"]
            .as_object_mut()
            .unwrap()
            .remove("app_may_allow_introductions"),
        Some(json!(true))
    );
    assert_eq!(
        like_v13, v13,
        "v14 adds one member and one case to the end of v13"
    );
    assert_eq!(v13.len(), v12.len() + 1);
    // Since v13 the first yes gives the second person the whole time again.
    let mut like_v12 = v13[..v12.len()].to_vec();
    let watch = like_v12
        .iter_mut()
        .find(|case| case["id"] == "watch_live_to_paired")
        .unwrap();
    let (code, confirmed) = (
        watch["events"][2].clone(),
        &mut watch["events"][3]["confirm_by_ms"],
    );
    assert_eq!(*confirmed, json!(SAMPLE_NOW_MS + 165_000));
    *confirmed = code["confirm_by_ms"].clone();
    assert_eq!(
        like_v12, v12,
        "v13 changes one time and adds cases to the end of v12"
    );
    for (now, before) in like_v12.iter().zip(v5) {
        let mut previous_shape = now.clone();
        if matches!(
            now["id"].as_str(),
            Some("candidates_synced" | "candidates_waiting")
        ) {
            assert!(previous_shape["reply"]
                .as_object_mut()
                .unwrap()
                .remove("automatic_shares")
                .unwrap()
                .is_array());
        }
        if now["id"] == "sharing_refused" {
            // The code is what apps match on. The message is for people, and
            // later versions add the reason beside it.
            assert_eq!(previous_shape["error"]["code"], before["error"]["code"]);
            assert_eq!(previous_shape["error"]["detail"]["reason"], "declined");
            previous_shape["error"] = before["error"].clone();
        }
        assert_eq!(&previous_shape, before, "case {}", now["id"]);
    }
    // Published cases never change: the ten published through
    // computer-pairing-ops-v1.1 come first, in their published order.
    let first: Vec<&str> = cases[..10]
        .iter()
        .map(|case| case["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        first,
        [
            "candidates_synced",
            "candidates_not_direct",
            "candidates_waiting",
            "unpair_not_direct",
            "unpair_success",
            "unpair_unknown_fingerprint",
            "unpair_store_rollback",
            "devices_watch_first_notice",
            "devices_watch_not_direct",
            "devices_watch_bad_params"
        ]
    );
}

#[test]
fn vector_checksums() {
    for version in ["v10", "v11", "v12", "v13", "v15", "v16"] {
        check_vector_checksums(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../../test-vectors/computer-pairing-ops-{version}")),
        );
    }
}

fn check_vector_checksums(dir: &Path) {
    let manifest = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    let mut named = Vec::new();
    for line in manifest.lines() {
        let (digest, name) = line.split_once("  ").expect("sha256sum line format");
        let content = std::fs::read(dir.join(name)).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&content)), digest, "{name}");
        named.push(name.to_string());
    }
    named.sort_unstable();
    let mut on_disk: Vec<_> = std::fs::read_dir(dir)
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
async fn automatic_candidates_read_lists_module_labels_and_optional_descriptions() {
    let f = Fixture::new();
    declare_automatic_shares(&f, true);
    let pairing = LocalPairing::from_store(f.path.clone(), Arc::clone(&f.store), f.local.public());
    let reply = run("declared", &pairing, &direct(), candidates_request())
        .await
        .reply
        .unwrap();
    assert_eq!(
        reply["automatic_shares"],
        json!([
            {"module":"astrocyte","share":"spending-figures","label":"Read spending figures"},
            {"module":"ckbus","share":"hub","label":"Join this message hub","description":"Read its status"},
            {"module":"claustrum","share":"vault","label":"Use sign-ins and secrets saved here"},
            {"module":"engram","share":"backup-join","label":"Join this computer's backup"},
            {"module":"entorhinal","share":"hub-move","label":"Check this computer during a hub move"}
        ])
    );
}

#[tokio::test]
async fn automatic_candidates_read_omits_dormant_share() {
    let f = Fixture::new();
    declare_automatic_shares(&f, false);
    let pairing = LocalPairing::from_store(f.path.clone(), Arc::clone(&f.store), f.local.public());
    let reply = run("dormant", &pairing, &direct(), candidates_request())
        .await
        .reply
        .unwrap();
    assert_eq!(
        reply["automatic_shares"],
        json!([
            {"module":"ckbus","share":"hub","label":"Join this message hub","description":"Read its status"},
            {"module":"claustrum","share":"vault","label":"Use sign-ins and secrets saved here"}
        ])
    );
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
        json!({"registry": "waiting", "devices": [], "automatic_shares": []})
    );
}

#[tokio::test]
async fn unpair_removes_stored_device_and_roster_row_once_and_only_for_direct_callers() {
    let f = Fixture::new();
    let peer = paired();
    let pairing = paired_peer(&f, peer);

    for caller in [module_caller(), Principal::Unverified] {
        let refused = run("not_direct", &pairing, &caller, unpair_request(peer)).await;
        assert_eq!(refused.error.unwrap().code, "fed_not_authorized");
    }
    assert_eq!(
        f.store.device_configuration().unwrap().devices[0].public_key,
        peer
    );
    assert!(f.store.roster_entry(peer).unwrap().is_some());

    let done = run("unpair", &pairing, &direct(), unpair_request(peer)).await;
    assert_eq!(done.reply.unwrap(), json!({}));
    assert!(f.store.device_configuration().unwrap().devices.is_empty());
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
    assert_eq!(f.store.device_configuration().unwrap().devices.len(), 1);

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

/// Each ceremony operation refuses every caller but the daemon's direct
/// principal, before reading anything.
#[tokio::test]
async fn ceremony_operations_refuse_non_direct_callers() {
    let f = Fixture::new();
    let pairing = synced_registry(&f);
    let hub = ceremony_hub(&f);
    for caller in [Some(module_caller()), Some(Principal::Unverified), None] {
        let outcomes = [
            open(
                Some(&pairing),
                Some(&hub),
                caller.as_ref(),
                &open_request(available()),
            )
            .await,
            watch(Some(&hub), caller.as_ref(), &watch_request(1), |_| async {
                true
            })
            .await,
            confirm_outcome_for(&hub, caller.as_ref(), &confirm_request(1, true)).await,
            cancel(Some(&hub), caller.as_ref(), &cancel_request(1)).await,
        ];
        for outcome in outcomes {
            assert!(
                matches!(&outcome, HandlerOutcome::ErrorWithDetail { code, detail, .. }
                    if code == "fed_not_authorized" && detail["causes"][0]["code"] == "not_from_this_program"),
                "{caller:?}: {outcome:?}"
            );
        }
    }
    assert_eq!(
        f.store.cpair_active(now_ms()).unwrap(),
        None,
        "nothing opened"
    );
}

async fn confirm_outcome_for(
    hub: &Arc<CpairHub>,
    caller: Option<&Principal>,
    request: &Value,
) -> HandlerOutcome {
    confirm(
        Some(hub),
        caller,
        request,
        None,
        |_| async { Ok(()) },
        std::future::pending(),
    )
    .await
}

/// The daemon refuses an operator prompt over 200 Unicode scalars. An
/// ordinary computer name with the remote pairing question, and a very long
/// registry name, must still produce a prompt that fits, keeps the code, the
/// computer's key and the question asked, and lets a yes reach the attempt.
#[tokio::test]
async fn pairing_prompt_fits_the_daemon_limit_for_computer_pairing() {
    let longest = "n".repeat(256);
    for (name, introductions, may_add, also) in [
        ("Office MacBook Pro (Work)", false, &["phone", "app"][..], "add your phones and Alfonso, to use sign-ins and keys and confirm things here"),
        (longest.as_str(), false, &["phone", "app"][..], "add your phones and Alfonso, to use sign-ins and keys and confirm things here"),
        (longest.as_str(), true, &["phone", "app", "computer"][..], "add computers that share like it, and phones and Alfonso to use sign-ins and keys and confirm things here"),
    ] {
        let f = Fixture::new();
        let _pairing = synced_registry(&f);
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute(
                "UPDATE rdv_registry_platform SET registry_name = ?1 WHERE peer_pubkey_hex = ?2",
                rusqlite::params![name, available().to_hex()],
            )
            .unwrap();
        let hub = ceremony_hub(&f);
        let id = hub.open(available()).unwrap().id;
        let answer = hub.test_offer_answer(id);
        hub.test_publish(
            id,
            WatchState::Code {
                code: "082 917".into(),
                confirm_by_ms: SAMPLE_NOW_MS + 120_000,
                also_pairs: vec![],
            },
        );
        let shown = std::sync::Mutex::new(None);
        let outcome = confirm(
            Some(&hub),
            Some(&direct()),
            &json!({"method": PAIRING_COMPUTER_CONFIRM_OPERATION,
                "params": {"window_id": id, "match": true, "allow_remote_pairing": true,
                    "allow_introductions": introductions}}),
            None,
            |summary| {
                crate::trust_confirmation::test_support::assert_pairing_enrollment(
                    &summary, available(), may_add,
                );
                let summary = summary.english().to_owned();
                let fits = summary.chars().count() <= 200;
                *shown.lock().unwrap() = Some(summary);
                std::future::ready(if fits {
                    Ok(())
                } else {
                    Err(OperatorConfirmError::OperationInvalid)
                })
            },
            std::future::pending(),
        )
        .await;
        let summary = shown.into_inner().unwrap().unwrap();
        assert!(summary.chars().count() <= 200, "{summary}");
        assert!(
            matches!(outcome, HandlerOutcome::Response(_)),
            "{outcome:?}: {summary}"
        );
        assert!(matches!(
            answer.await.unwrap(),
            OperatorAnswer::Match {
                allows: crate::store::PairingAllows {
                    remote_pairing: true,
                    introductions: may_introduce,
                },
                ..
            } if may_introduce == introductions
        ));
        assert!(summary.contains("082 917"), "{summary}");
        assert!(
            summary.contains(&available().fingerprint()[..4]),
            "{summary}"
        );
        assert!(summary.contains(also), "{summary}");
        assert!(summary.contains(&name[..8]), "{summary}");
    }
}

/// Opening a window looks up only the selected computer instead of
/// rebuilding the whole picker list: a registry row it doesn't need is
/// never read, even one the picker list can't parse.
#[tokio::test]
async fn pairing_computer_open_reads_only_the_selected_computer() {
    let f = Fixture::new();
    let pairing = synced_registry(&f);
    let hub = ceremony_hub(&f);
    rusqlite::Connection::open(&f.path)
        .unwrap()
        .execute(
            "UPDATE rdv_registry_platform SET capabilities = 'not a list' WHERE peer_pubkey_hex = ?1",
            [revoked().to_hex()],
        )
        .unwrap();
    assert!(
        crate::store::rdv_cli_pairing_candidates(&f.path, f.local.public()).is_err(),
        "the picker list reads every row"
    );
    let outcome = open(
        Some(&pairing),
        Some(&hub),
        Some(&direct()),
        &open_request(available()),
    )
    .await;
    let HandlerOutcome::Response(body) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(serde_json::from_slice::<Value>(&body).unwrap()["window_id"].is_i64());
    let refused = open(
        Some(&pairing),
        Some(&hub),
        Some(&direct()),
        &open_request(paired()),
    )
    .await;
    assert!(
        matches!(&refused, HandlerOutcome::ErrorWithDetail { code, detail, .. }
            if code == "fed_bad_request" && detail["causes"][0]["code"] == "device_not_pairable"),
        "{refused:?}"
    );
}

/// The computers that come along are named by their number, if there's room for
/// it beside the rest and the whole name.
#[test]
fn the_question_says_how_many_other_computers_come_along_if_it_fits() {
    let ask = |name: &str, also, others| {
        question(name, "0123456789abcdef", "482 913", also, others, None)
            .english()
            .to_owned()
    };
    assert_eq!(
        ask("studio", AlsoAllows::Nothing, 1),
        "Pair this computer with \"studio\" (key 0123 4567)? \"studio\" is then also paired with your other computer. Only if both computers show the code 482 913."
    );
    assert_eq!(
        ask("studio", AlsoAllows::Nothing, 2),
        "Pair this computer with \"studio\" (key 0123 4567)? \"studio\" is then also paired with your 2 other computers. Only if both computers show the code 482 913."
    );
    // The number gives way, and the name stays whole.
    let long = "n".repeat(70);
    let asked = ask(&long, AlsoAllows::Nothing, 2);
    assert_eq!(asked, ask(&long, AlsoAllows::Nothing, 0));
    assert!(asked.contains(&long) && asked.chars().count() <= 200);
}

/// The number comes from this computer's paired computers.
#[tokio::test]
async fn the_confirmation_counts_the_computers_that_come_along() {
    use crate::store::introduce_test_support::{machine, Rig};
    let (first, new) = (key(0x0a), key(0x0b));
    for (paired, says) in [(false, false), (true, true)] {
        let rig = Rig::new(&[first, new]);
        if paired {
            rig.pair_by_code(first, &machine(0xa0), false.into());
        }
        let hub = ceremony_hub(&rig.fixture);
        let id = hub.open(new).unwrap().id;
        let _answer = hub.test_offer_answer(id);
        hub.test_publish(
            id,
            WatchState::Code {
                code: "082 917".into(),
                confirm_by_ms: SAMPLE_NOW_MS + 120_000,
                also_pairs: vec![],
            },
        );
        let mut shown = String::new();
        let outcome = confirm(
            Some(&hub),
            Some(&direct()),
            &confirm_request(id, true),
            None,
            |summary| {
                crate::trust_confirmation::test_support::assert_pairing_enrollment(
                    &summary,
                    new,
                    &[],
                );
                shown = summary.english().to_owned();
                std::future::ready(Ok(()))
            },
            std::future::pending(),
        )
        .await;
        assert!(
            matches!(outcome, HandlerOutcome::Response(_)),
            "{outcome:?}"
        );
        assert_eq!(
            shown.contains("\" is then also paired with your other computer."),
            says,
            "{shown}"
        );
    }
}

/// A yes allows exactly what the question says, and the condition with the
/// digits is the last thing that a person reads before answering.
#[test]
fn the_question_names_what_a_yes_allows_and_ends_with_the_digits() {
    let ask = |name: &str, also| {
        question(name, "0123456789abcdef", "482 913", also, 0, None)
            .english()
            .to_owned()
    };
    for (also, text) in [
        (
            AlsoAllows::Nothing,
            "Pair this computer with \"NAME\" (key 0123 4567)? Only if both computers show the code 482 913.",
        ),
        (
            AlsoAllows::AddingDevices,
            "Pair this computer with \"NAME\" (key 0123 4567)? It may then add your phones and Alfonso, to use sign-ins and keys and confirm things here. Only if both show 482 913.",
        ),
        (
            AlsoAllows::AddingDevicesAndComputers,
            "Pair with \"NAME\" (key 0123 4567)? It may then add computers that share like it, and phones and Alfonso to use sign-ins and keys and confirm things here. Only if both show 482 913.",
        ),
        (
            AlsoAllows::AddingComputers,
            "Pair this computer with \"NAME\" (key 0123 4567)? It may then add other computers here. They share like one you pair by hand. Only if both show 482 913.",
        ),
        (
            AlsoAllows::Alfonso { answers_confirmations: false, adds_computers: false },
            "Pair this computer and Alfonso with \"NAME\" (key 0123 4567)? Alfonso can then use it. Only if both computers show the code 482 913.",
        ),
        (
            AlsoAllows::Alfonso { answers_confirmations: true, adds_computers: false },
            "Pair this computer and Alfonso with \"NAME\" (key 0123 4567)? Alfonso can then use it and answer its confirmations. Only if both computers show the code 482 913.",
        ),
        (
            AlsoAllows::Alfonso { answers_confirmations: false, adds_computers: true },
            "Pair this computer and Alfonso with \"NAME\" (key 0123 4567)? Alfonso can use it. \"NAME\" may add computers here sharing like it. Only if both show 482 913.",
        ),
        (
            AlsoAllows::Alfonso { answers_confirmations: true, adds_computers: true },
            "Pair this computer and Alfonso with \"NAME\" (key 0123 4567)? Alfonso can use it and answer its confirmations. \"NAME\" may add computers here sharing like it. Only if both show 482 913.",
        ),
    ] {
        assert_eq!(ask("Ada", also), text.replace("NAME", "Ada"));
        // Every question keeps room for a name that a person recognises.
        let slots = text.matches("NAME").count();
        let budget = 200 - text.replace("NAME", "").chars().count();
        let room = budget / slots;
        let filled = 200 - budget % slots;
        assert!(room >= 12, "{text}");
        let fits = "ä".repeat(room);
        assert_eq!(ask(&fits, also), text.replace("NAME", &fits));
        assert_eq!(ask(&fits, also).chars().count(), filled);
        for longer in [room + 1, 10_000] {
            let shown = format!("{}…", "ä".repeat(room - 1));
            let asked = ask(&"ä".repeat(longer), also);
            assert_eq!(asked, text.replace("NAME", &shown));
            assert_eq!(asked.chars().count(), filled);
        }
    }
}
