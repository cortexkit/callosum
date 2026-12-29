use super::*;
use crate::{
    computer_pairing::{self, LocalPairing},
    roster::{LocalTrust, RosterEntry},
    runtime::{build_runtimes_with_control, Shared},
    store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        rdv_cli_retire_roster_entry, roster_cli_set_class, FaultPoint, FedStore,
        RdvPairingConfirmationOutcome, RosterRetirementOutcome,
    },
    PEER_KEYS_WATCH_OPERATION, UNPAIR_OPERATION,
};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::{
    frame::{HelloAnnouncement, KeyRecord, VersionedKey},
    identity::{DeviceKeypair, PublicKey},
    profile::Profile,
    rdv::{DecimalString, LocalTombstoneRecord},
};
use serde_json::json;
use std::path::{Path, PathBuf};
use subc_protocol::MachineId;
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

const HANG_GUARD: Duration = Duration::from_secs(30);
const SIGNAL_ONLY: Duration = Duration::from_secs(60);
const NO_NOTICE: Duration = Duration::from_millis(100);
const MACHINE_ID: &str = "fedcba9876543210fedcba9876543210";

struct Fixture {
    root: PathBuf,
    store: Arc<FedStore>,
    runtime: Arc<RendezvousRuntime>,
    pairing: Arc<LocalPairing>,
    peer: PublicKey,
}

impl Fixture {
    fn new(class: Option<&str>) -> Self {
        let root = std::env::temp_dir().join(format!("peer-keys-watch-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("store.db");
        let descriptor = StorageDescriptor {
            module_id: "peer-keys-watch-test".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        };
        drop(FedStore::open(&descriptor).unwrap());
        // Pairing IDs in the published examples must survive regeneration byte for byte.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE fed_identity SET incarnation = ?1 WHERE id = 0",
                ["9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e"],
            )
            .unwrap();
        let peer = PublicKey::from_hex(&"01".repeat(32)).unwrap();
        if let Some(class) = class {
            pair(&path, peer, class);
        }
        let store = Arc::new(FedStore::open(&descriptor).unwrap());
        let keypair = Arc::new(DeviceKeypair::generate().unwrap());
        store.record_public_key(keypair.public(), None).unwrap();
        let profile_json = json!({
            "device_key_path": "unused",
            "peers": [{"name": "fixture", "public_key_hex": peer.to_hex(),
                "bind_identity": {"project_root": ".", "session": "peer-keys-watch"}}],
        })
        .to_string();
        let profile_path = root.join("profile.json");
        std::fs::write(&profile_path, &profile_json).unwrap();
        let pairing = LocalPairing::new(profile_path, path, keypair.public());
        let profile = Profile::parse(&profile_json, keypair.public()).unwrap();
        let shared = Arc::new(Shared::for_test(
            keypair,
            profile,
            Arc::clone(&store),
            &root,
        ));
        let (_, _, runtime) = build_runtimes_with_control(shared);
        Self {
            root,
            store,
            runtime,
            pairing,
            peer,
        }
    }

    fn pair(&self, class: &str) {
        pair(&self.root.join("store.db"), self.peer, class);
    }

    fn announce(&self, keys: &[(&str, &str, u64)]) {
        let counter = self
            .store
            .roster_ceremony_counter(self.peer)
            .unwrap()
            .unwrap();
        let record = KeyRecord::new(
            keys.iter()
                .map(|&(kind, public, version)| (kind.into(), VersionedKey::new(public, version))),
        )
        .unwrap();
        self.store
            .record_session_facts(
                self.peer,
                counter,
                fed_store::store::HubHelloAttempt {
                    role_revision: 0,
                    pairing: Some(counter),
                },
                &HelloAnnouncement {
                    key_record: Some(record),
                    ..Default::default()
                },
                1,
            )
            .unwrap();
    }

    fn watch(&self, caller: Option<Principal>, backstop: Duration) -> Watch {
        let (tx, notices) = mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let ended = cancel.clone();
        let runtime = Arc::clone(&self.runtime);
        let task = tokio::spawn(async move {
            local_peer_keys_watch(
                Some(&runtime),
                caller,
                |body| std::future::ready(tx.send(body).is_ok()),
                ended.cancelled(),
                backstop,
            )
            .await
        });
        Watch {
            notices,
            cancel,
            task,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn pair(path: &Path, peer: PublicKey, class: &str) {
    let machine_id = MachineId::parse(MACHINE_ID).unwrap();
    rdv_cli_begin_pairing_ceremony_for_machine(path, peer, i64::MAX as u64, Some(&machine_id))
        .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(path, peer, Some(&machine_id), class).unwrap(),
        RdvPairingConfirmationOutcome::Granted,
    );
}

struct Watch {
    notices: mpsc::UnboundedReceiver<Vec<u8>>,
    cancel: CancellationToken,
    task: JoinHandle<HandlerOutcome>,
}

impl Watch {
    async fn next_bytes(&mut self) -> Vec<u8> {
        timeout(HANG_GUARD, self.notices.recv())
            .await
            .expect("watch did not emit after a change")
            .expect("watch ended before emitting")
    }

    async fn next(&mut self) -> Value {
        serde_json::from_slice(&self.next_bytes().await).unwrap()
    }

    async fn assert_quiet(&mut self) {
        assert!(
            timeout(NO_NOTICE, self.notices.recv()).await.is_err(),
            "watch emitted an unexpected notice or ended"
        );
    }

    async fn close(self) {
        self.cancel.cancel();
        assert!(matches!(
            timeout(HANG_GUARD, self.task).await.unwrap().unwrap(),
            HandlerOutcome::Streamed
        ));
    }
}

fn reserved(module: &str) -> Option<Principal> {
    Some(Principal::Reserved {
        module_id: module.into(),
    })
}

#[tokio::test]
async fn pair_notice_sees_new_admission_after_roster_publication() {
    let f = Fixture::new(None);
    let mut watch = f.watch(None, SIGNAL_ONLY);
    assert_eq!(watch.next().await, json!({"peers": []}));

    f.pair("computer");
    // The separate ceremony connection has committed but the peer is not yet
    // admitted by the runtime. The publication wake must come after admission.
    assert!(f.runtime.peer_keys_read().unwrap().is_empty());
    let ((), notice) = tokio::join!(f.runtime.refresh_roster_from_store(), watch.next());
    assert_eq!(
        notice,
        json!({"peers": [{"fingerprint": f.peer.fingerprint(), "machine_id": MACHINE_ID}]})
    );
    watch.close().await;
}

#[tokio::test]
async fn repair_replaces_pairing_id_and_clears_old_key_record() {
    let f = Fixture::new(Some("computer"));
    f.announce(&[("msgsig_ed25519", "aa01", 1)]);
    let mut watch = f.watch(reserved("claustrum"), SIGNAL_ONLY);
    let before = watch.next().await;
    assert!(before["peers"][0].get("key_record").is_some());

    f.pair("computer");
    f.runtime.refresh_roster_from_store().await;
    let after = watch.next().await;
    assert_eq!(after["peers"][0]["machine_id"], MACHINE_ID);
    assert!(after["peers"][0].get("key_record").is_none());
    assert_ne!(
        before["peers"][0]["pairing_id"],
        after["peers"][0]["pairing_id"]
    );
    watch.close().await;
}

#[tokio::test]
async fn unpair_removes_the_peer_after_roster_publication() {
    let f = Fixture::new(Some("computer"));
    let mut watch = f.watch(None, SIGNAL_ONLY);
    assert_eq!(watch.next().await["peers"][0]["machine_id"], MACHINE_ID);

    let request =
        json!({"method": UNPAIR_OPERATION, "params": {"fingerprint": f.peer.fingerprint()}});
    let reply =
        computer_pairing::handle_value(Some(&f.pairing), Some(&Principal::Direct), &request).await;
    assert!(
        matches!(reply, HandlerOutcome::Response(_)),
        "unpair failed: {reply:?}"
    );
    f.runtime.refresh_roster_from_store().await;
    assert_eq!(watch.next().await, json!({"peers": []}));
    watch.close().await;
}

#[tokio::test]
async fn fallback_notices_retirement_by_a_separate_connection() {
    let f = Fixture::new(Some("computer"));
    let mut watch = f.watch(None, Duration::from_millis(200));
    assert_eq!(watch.next().await["peers"][0]["machine_id"], MACHINE_ID);

    let version = f
        .store
        .roster_entry(f.peer)
        .unwrap()
        .unwrap()
        .roster_version;
    let changes = f.runtime.management_signals().subscribe_pairing();
    assert_eq!(
        rdv_cli_retire_roster_entry(&f.root.join("store.db"), &f.peer.to_hex(), version, false)
            .unwrap(),
        RosterRetirementOutcome::Retired
    );
    assert!(!changes.has_changed().unwrap());
    assert_eq!(watch.next().await, json!({"peers": []}));
    watch.close().await;
}

/// A burst of pairing signals costs at most two reads: the first change is
/// read at once and everything inside the notice interval after it is folded
/// into one more read.
#[tokio::test]
async fn a_burst_of_pairing_signals_is_folded_into_two_reads() {
    let f = Fixture::new(Some("computer"));
    let mut watch = f.watch(None, SIGNAL_ONLY);
    watch.next().await;
    let before = f.runtime.inventory_read_count();
    for _ in 0..50 {
        f.runtime.management_signals().pairing_changed();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // Long enough for the folded read at the end of the notice interval.
    tokio::time::sleep(crate::devices_watch::NOTICE_INTERVAL + Duration::from_millis(500)).await;
    let reads = f.runtime.inventory_read_count() - before;
    assert!(
        (1..=2).contains(&reads),
        "{reads} reads for one burst of 50 signals"
    );
    watch.close().await;
}

#[tokio::test]
async fn simultaneous_peer_key_watches_share_one_projection_per_change() {
    let f = Fixture::new(Some("computer"));
    f.announce(&[("msgsig_ed25519", "aa01", 1)]);
    let mut ordinary = f.watch(None, SIGNAL_ONLY);
    let mut vault = f.watch(reserved("claustrum"), SIGNAL_ONLY);
    assert!(ordinary.next().await["peers"][0].get("class").is_none());
    assert_eq!(vault.next().await["peers"][0]["class"], "computer");

    let before = f.runtime.inventory_read_count();
    f.announce(&[("msgsig_ed25519", "aa02", 2)]);
    assert_ne!(ordinary.next().await, vault.next().await);
    assert_eq!(f.runtime.inventory_read_count() - before, 1);
    ordinary.close().await;
    vault.close().await;
}

#[tokio::test]
async fn opening_a_watch_does_not_send_a_snapshot_older_than_a_known_commit() {
    let f = Fixture::new(Some("computer"));
    f.announce(&[("msgsig_ed25519", "aa01", 1)]);
    let mut existing = f.watch(None, SIGNAL_ONLY);
    existing.next().await;

    f.announce(&[("msgsig_ed25519", "aa02", 2)]);
    let mut opened = f.watch(None, SIGNAL_ONLY);
    let expected = handle_local_peer_keys_read(Some(&f.runtime), None);
    let HandlerOutcome::Response(expected) = expected else {
        panic!("the peer key read must be ready");
    };
    assert_eq!(opened.next_bytes().await, expected);
    assert_eq!(existing.next_bytes().await, expected);
    opened.close().await;
    existing.close().await;
}

#[tokio::test]
async fn class_backfill_notifies_only_a_vault_watch() {
    let f = Fixture::new(None);
    assert!(
        f.runtime
            .apply_roster_change(f.peer, RosterEntry::local(LocalTrust::Verified, 1))
            .await
    );
    f.announce(&[("msgsig_ed25519", "aa01", 1)]);
    let mut ordinary = f.watch(reserved("entorhinal"), SIGNAL_ONLY);
    let mut vault = f.watch(reserved("claustrum"), SIGNAL_ONLY);
    assert!(ordinary.next().await["peers"][0].get("class").is_none());
    let before = vault.next().await;
    assert_eq!(before["peers"][0]["class"], "unknown");

    let version = f
        .store
        .roster_entry(f.peer)
        .unwrap()
        .unwrap()
        .roster_version;
    roster_cli_set_class(&f.root.join("store.db"), f.peer, version, None, "computer").unwrap();
    f.runtime.refresh_roster_from_store().await;
    let after = vault.next().await;
    assert_eq!(after["peers"][0]["class"], "computer");
    assert_eq!(
        after["peers"][0]["pairing_id"],
        before["peers"][0]["pairing_id"]
    );
    ordinary.assert_quiet().await;
    ordinary.close().await;
    vault.close().await;
}

#[tokio::test]
async fn tombstone_commit_removes_the_peer() {
    let f = Fixture::new(Some("computer"));
    let mut watch = f.watch(None, SIGNAL_ONLY);
    assert_eq!(watch.next().await["peers"][0]["machine_id"], MACHINE_ID);

    f.store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: f.peer.to_hex(),
            enrollment_id: "enrollment-1".into(),
            generation: DecimalString::from(1),
            supersession_generation: None,
            issued_at_ms: DecimalString::from(1),
        })
        .unwrap();
    assert_eq!(watch.next().await, json!({"peers": []}));
    watch.close().await;
}

const INITIAL_KEYS: &[(&str, &str, u64)] = &[
    ("msgsig_ed25519", "aa01", 1),
    ("vault_transfer_x25519", "bb02", 2),
    ("fleet_epoch_wrap_x25519", "cc03", 3),
    ("bus_seal_x25519", "dd04", 4),
];

#[tokio::test]
async fn open_matches_read_bytes_and_never_shares_another_callers_keys() {
    let f = Fixture::new(Some("computer"));
    f.announce(INITIAL_KEYS);
    for (caller, sees_vault, sees_bus) in [
        (None, false, false),
        (Some(Principal::Direct), false, false),
        (reserved("entorhinal"), false, false),
        (reserved("claustrum"), true, true),
        (reserved("ckbus"), false, true),
        (reserved("engram"), false, true),
    ] {
        let mut watch = f.watch(caller.clone(), SIGNAL_ONLY);
        let notice = watch.next_bytes().await;
        let reply = local_peer_keys_read(Some(Arc::clone(&f.runtime)), caller).await;
        let HandlerOutcome::Response(reply) = reply else {
            panic!("read failed: {reply:?}")
        };
        assert_eq!(notice, reply);
        let notice: Value = serde_json::from_slice(&notice).unwrap();
        let peer = &notice["peers"][0];
        let keys = &peer["key_record"]["keys"];
        assert_eq!(keys["msgsig_ed25519"]["pub"], "aa01");
        assert_eq!(keys.get("vault_transfer_x25519").is_some(), sees_vault);
        assert_eq!(keys.get("fleet_epoch_wrap_x25519").is_some(), sees_vault);
        assert_eq!(keys.get("bus_seal_x25519").is_some(), sees_bus);
        assert_eq!(peer.get("class").is_some(), sees_vault);
        assert_eq!(peer.get("pairing_id").is_some(), sees_vault);
        watch.close().await;
    }
}

/// A reader takes an empty list for the news that nobody is paired any more, so
/// a store that can't be read is a refusal, for the read and for an open watch.
#[tokio::test]
async fn an_unreadable_store_is_never_answered_as_an_empty_list() {
    let refusal = |outcome| match outcome {
        HandlerOutcome::Error { code, message } => (code, message),
        other => panic!("expected a refusal: {other:?}"),
    };
    let unreadable = (
        "fed_target_unavailable".to_owned(),
        "could not read peer keys".to_owned(),
    );
    let f = Fixture::new(Some("computer"));

    // Before a watch is open: it reads the store by itself, too, and could take
    // the fault that is meant for this read.
    f.store.fault_hooks().arm(FaultPoint::RosterRead);
    let read = local_peer_keys_read(Some(Arc::clone(&f.runtime)), None).await;
    assert_eq!(refusal(read), unreadable);
    let read = local_peer_keys_read(Some(Arc::clone(&f.runtime)), None).await;
    let HandlerOutcome::Response(listed) = read else {
        panic!("the store can be read again: {read:?}");
    };

    let mut watch = f.watch(None, SIGNAL_ONLY);
    assert_eq!(watch.next_bytes().await, listed);
    f.store.fault_hooks().arm(FaultPoint::RosterRead);
    f.runtime.management_signals().pairing_changed();
    let ended = timeout(HANG_GUARD, watch.task).await.unwrap().unwrap();
    assert_eq!(refusal(ended), unreadable);
    assert!(watch.notices.recv().await.is_none());

    let mut again = f.watch(None, SIGNAL_ONLY);
    assert_eq!(again.next_bytes().await, listed);
    again.close().await;
}

#[tokio::test]
async fn unchanged_session_facts_do_not_bump_revision() {
    let f = Fixture::new(Some("computer"));
    f.announce(INITIAL_KEYS);
    let changes = f.runtime.management_signals().subscribe_pairing();
    f.announce(INITIAL_KEYS);
    assert!(!changes.has_changed().unwrap());
}

#[tokio::test]
async fn vectors_match_production() {
    let f = Fixture::new(Some("computer"));
    f.announce(INITIAL_KEYS);
    let request = json!({"method": PEER_KEYS_WATCH_OPERATION, "params": {}});
    let mut ordinary = f.watch(reserved("occipital"), SIGNAL_ONLY);
    let mut vault = f.watch(reserved("claustrum"), SIGNAL_ONLY);
    let ordinary_open = ordinary.next().await;
    let vault_open = vault.next().await;

    f.announce(&[("msgsig_ed25519", "ee05", 5)]);
    let changed = ordinary.next().await;
    assert_eq!(
        changed["peers"][0]["key_record"]["keys"]["msgsig_ed25519"]["pub"],
        "ee05"
    );
    assert_eq!(
        vault.next().await["peers"][0]["key_record"]["keys"]["msgsig_ed25519"]["pub"],
        "ee05"
    );

    f.announce(&[("vault_transfer_x25519", "ff06", 6)]);
    assert_eq!(
        vault.next().await["peers"][0]["key_record"]["keys"]["vault_transfer_x25519"]["pub"],
        "ff06"
    );
    ordinary.assert_quiet().await;
    ordinary.close().await;
    vault.close().await;

    let not_ready = local_peer_keys_watch(
        None,
        reserved("occipital"),
        |_| -> std::future::Ready<bool> { panic!("not-ready watch emitted a notice") },
        std::future::pending(),
        SIGNAL_ONLY,
    )
    .await;
    let HandlerOutcome::Error { code, message } = not_ready else {
        panic!("expected refusal: {not_ready:?}")
    };
    assert_eq!(code, "fed_not_ready");
    assert_eq!(message, "peer runtimes are not ready yet");

    let vectors = json!({"version": 2, "cases": [
        {"name": "ordinary_open", "caller": "reserved:occipital", "request": request, "notices": [ordinary_open]},
        {"name": "vault_open", "caller": "reserved:claustrum", "request": request, "notices": [vault_open]},
        {"name": "visible_key_change", "caller": "reserved:occipital", "request": request,
         "key_update": {"kind": "msgsig_ed25519", "pub": "ee05", "version": "5"}, "notices": [changed]},
        {"name": "invisible_key_change", "caller": "reserved:occipital", "request": request,
         "key_update": {"kind": "vault_transfer_x25519", "pub": "ff06", "version": "6"}, "notices": []},
        {"name": "not_ready", "caller": "reserved:occipital", "request": request,
         "notices": [], "refusal": {"code": code, "message": message}},
    ]});
    let generated = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/peer-keys-watch-v2/cases.json");
    if std::env::var_os("UPDATE_PEER_KEYS_WATCH_VECTORS").is_some() {
        std::fs::write(&path, &generated).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), generated);
}
