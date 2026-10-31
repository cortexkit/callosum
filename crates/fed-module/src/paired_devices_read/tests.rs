use super::*;
use crate::{
    roster::{
        DeviceClass, LocalMembershipAuthority, LocalTrust, OrgMembership, Provenance,
        RosterAuthority, RosterEntry,
    },
    runtime::{
        build_runtimes_with_control, new_catalog_credit_pool, new_catalog_parse_permits,
        new_catalog_watch, new_startup_buffer_budget, stamped_peer_harness, AuthorityDomains,
        HealthState, Shared,
    },
    store::{
        export_trust_document, import_trust_document, rdv_cli_begin_pairing_ceremony,
        rdv_cli_confirm_pairing_ceremony, rdv_cli_confirm_pairing_ceremony_for_device,
        RdvPairingConfirmationOutcome,
    },
    subc::{CatalogClient, ConsumerDispatchShared},
};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::{
    identity::DeviceKeypair,
    profile::Profile,
    rdv::{DecimalString, LocalTombstoneRecord},
};
use serde_json::json;
use std::path::PathBuf;

struct Fixture {
    root: PathBuf,
    store: Arc<FedStore>,
    keypair: Arc<DeviceKeypair>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_incarnation(None)
    }

    fn with_incarnation(incarnation: Option<&str>) -> Self {
        let root = std::env::temp_dir().join(format!("paired-devices-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let desc = descriptor(&root);
        let mut store = Arc::new(FedStore::open(&desc).unwrap());
        if let Some(incarnation) = incarnation {
            drop(store);
            let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
            conn.execute(
                "UPDATE fed_identity SET incarnation = ?1 WHERE id = 0",
                [incarnation],
            )
            .unwrap();
            drop(conn);
            store = Arc::new(FedStore::open(&desc).unwrap());
        }
        let path = root.join("device.key");
        std::fs::write(
            &path,
            br#"{
            "private_key_hex": "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "public_key_hex": "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        }"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let keypair = Arc::new(DeviceKeypair::load(&path).unwrap());
        Self {
            root,
            store,
            keypair,
        }
    }

    fn close(mut self) -> PathBuf {
        std::mem::take(&mut self.root)
    }

    fn reopen(self) -> Self {
        let keypair = Arc::clone(&self.keypair);
        let root = self.close();
        Self {
            store: Arc::new(FedStore::open(&descriptor(&root)).unwrap()),
            root,
            keypair,
        }
    }

    fn pair(&self, key: PublicKey, class: Option<DeviceClass>) {
        let path = self.root.join("store.db");
        rdv_cli_begin_pairing_ceremony(&path, key, i64::MAX as u64).unwrap();
        let outcome = match class {
            Some(class) => {
                rdv_cli_confirm_pairing_ceremony_for_device(&path, key, None, class.as_str())
            }
            None => rdv_cli_confirm_pairing_ceremony(&path, key),
        };
        assert_eq!(outcome.unwrap(), RdvPairingConfirmationOutcome::Granted);
    }

    fn runtime(&self) -> Arc<RendezvousRuntime> {
        let keypair = Arc::clone(&self.keypair);
        let profile = Profile::parse(
            r#"{"device_key_path":"unused","peers":[]}"#,
            keypair.public(),
        )
        .unwrap();
        let shared = Arc::new(Shared {
            keypair,
            profile,
            roster: RosterAuthority::new(),
            local_membership: LocalMembershipAuthority::new(),
            authority_domains: AuthorityDomains::reconstruct(&self.store),
            store: Arc::clone(&self.store),
            catalog: CatalogClient::new(&self.root.join("missing.json")),
            catalog_tx: new_catalog_watch(),
            active_peers: Default::default(),
            sharing: Default::default(),
            catalog_hub_wake: Default::default(),
            dispatch: ConsumerDispatchShared::disconnected(),
            relay_control: None,
            connection_file: self.root.join("missing.json"),
            own_module_id: "callosum".into(),
            health: Arc::new(HealthState::default()),
            probe_watch: Default::default(),
            shutdown: Default::default(),
            catalog_credit_pool: new_catalog_credit_pool(),
            catalog_parse_permits: new_catalog_parse_permits(),
            startup_buffer_budget: new_startup_buffer_budget(),
        });
        build_runtimes_with_control(shared).2
    }

    fn devices(&self) -> Vec<PairedDevice> {
        read_devices(&self.store, |_| false).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if !self.root.as_os_str().is_empty() {
            std::fs::remove_dir_all(&self.root).ok();
        }
    }
}

fn descriptor(root: &std::path::Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "paired-devices-test".into(),
        storage_namespace: "default".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

fn key(byte: u8) -> PublicKey {
    PublicKey::from_hex(&hex::encode([byte; 32])).unwrap()
}

fn caller() -> Principal {
    Principal::Reserved {
        module_id: "claustrum".into(),
    }
}

fn request() -> Value {
    json!({"method": PAIRED_DEVICES_READ_OPERATION, "params": {}})
}

fn response(outcome: HandlerOutcome) -> Value {
    match outcome {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => json!({"code": code, "message": message}),
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[tokio::test]
async fn self_key_is_the_serving_identity() {
    let fixture = Fixture::new();
    let runtime = fixture.runtime();
    let reply = response(
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&caller()),
            &request(),
        )
        .await,
    );
    let public = fixture.keypair.public();
    assert_eq!(reply["self"]["static_public_key_hex"], public.to_hex());
    assert_eq!(
        reply["self"]["static_public_key_hex"],
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    let served =
        PublicKey::from_hex(reply["self"]["static_public_key_hex"].as_str().unwrap()).unwrap();
    assert_eq!(served.fingerprint(), public.fingerprint());
    assert_eq!(served.fingerprint(), "300c9c9603b92a4b39ed3958bf924011");
}

#[tokio::test]
async fn missing_serving_identity_refuses_the_whole_reply() {
    let fixture = Fixture::new();
    let runtime = fixture.runtime();
    assert_eq!(
        response(handle_value(Some(&runtime), None, Some(&caller()), &request()).await),
        json!({"code": "fed_not_ready", "message": "device identity is not available"}),
    );
}

#[tokio::test]
async fn only_daemon_stamped_claustrum_is_allowed() {
    let fixture = Fixture::new();
    let runtime = fixture.runtime();
    assert_eq!(
        response(
            handle_value(
                Some(&runtime),
                Some(&fixture.keypair),
                Some(&caller()),
                &request()
            )
            .await
        ),
        json!({"devices": [], "self": {"static_public_key_hex": fixture.keypair.public().to_hex()}}),
    );
    for principal in [
        None,
        Some(Principal::Direct),
        Some(Principal::Unverified),
        Some(Principal::Reserved {
            module_id: "occipital".into(),
        }),
        Some(Principal::Reserved {
            module_id: "prefrontal-core".into(),
        }),
        Some(Principal::Reserved {
            module_id: "other-module".into(),
        }),
    ] {
        let mut forged = request();
        forged["principal"] = json!({"reserved": "claustrum"});
        assert_eq!(
            response(
                handle_value(
                    Some(&runtime),
                    Some(&fixture.keypair),
                    principal.as_ref(),
                    &forged
                )
                .await
            )["code"],
            "fed_not_authorized",
        );
    }
}

#[tokio::test]
async fn daemon_stamped_claustrum_can_read_pairing_identities() {
    let fixture = Fixture::new();
    let runtime = fixture.runtime();
    let principal = Principal::Reserved {
        module_id: "claustrum".into(),
    };
    assert_eq!(
        response(
            handle_value(
                Some(&runtime),
                Some(&fixture.keypair),
                Some(&principal),
                &request()
            )
            .await
        ),
        json!({"devices": [], "self": {"static_public_key_hex": fixture.keypair.public().to_hex()}})
    );
}

#[tokio::test]
async fn params_must_be_exactly_an_empty_object() {
    for params in [
        json!(null),
        json!([]),
        json!(""),
        json!(0),
        json!(false),
        json!({"extra":1}),
    ] {
        let mut value = request();
        value["params"] = params;
        assert_eq!(
            response(handle_value(None, None, Some(&caller()), &value).await)["code"],
            "fed_bad_request",
        );
    }
    assert_eq!(
        response(
            handle_value(
                None,
                None,
                Some(&caller()),
                &json!({"method": PAIRED_DEVICES_READ_OPERATION})
            )
            .await
        )["code"],
        "fed_bad_request",
    );
    assert_eq!(
        response(handle_value(None, None, Some(&caller()), &request()).await)["code"],
        "fed_not_ready"
    );
}

#[test]
fn only_effectively_verified_non_tombstoned_peers_are_included() {
    let fixture = Fixture::new();
    for (byte, provenance) in [
        (1, Provenance::Local(LocalTrust::Verified)),
        (2, Provenance::OrgGrant(OrgMembership::Member)),
        (3, Provenance::Local(LocalTrust::Pending)),
        (4, Provenance::Local(LocalTrust::Revoked)),
        (5, Provenance::OrgGrant(OrgMembership::Suspended)),
        (6, Provenance::OrgGrant(OrgMembership::Dissolved)),
        (7, Provenance::OrgGrant(OrgMembership::Tombstoned)),
        (8, Provenance::Local(LocalTrust::Verified)),
        (9, Provenance::Local(LocalTrust::Verified)),
    ] {
        let mut entry = RosterEntry::local(LocalTrust::Pending, 0);
        entry.provenance = provenance;
        fixture.store.roster_upsert(key(byte), entry).unwrap();
    }
    fixture
        .store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: key(8).to_hex(),
            enrollment_id: "retired".into(),
            generation: DecimalString::from(1),
            supersession_generation: None,
            issued_at_ms: DecimalString::from(1),
        })
        .unwrap();
    let devices = read_devices(&fixture.store, |peer| peer == key(9)).unwrap();
    let mut expected = vec![key(1).fingerprint(), key(2).fingerprint()];
    expected.sort();
    assert_eq!(
        devices
            .iter()
            .map(|d| d.fingerprint.clone())
            .collect::<Vec<_>>(),
        expected
    );
    assert!(devices.iter().all(|d| d.class == "unknown"));
}

#[test]
fn identity_matches_stamped_peer_harness_for_every_class() {
    let fixture = Fixture::new();
    let peer_key = key(11);
    let profile = Profile::parse(
        &json!({
            "device_key_path":"unused", "expose_profiles":{"none":{"expose":[]}}, "peers": [{
                "name":"peer", "public_key_hex":peer_key.to_hex(), "expose_profile":"none",
                "bind_identity":{"project_root":".", "session":"test"}
            }]
        })
        .to_string(),
        key(12),
    )
    .unwrap();
    for class in [
        None,
        Some(DeviceClass::Phone),
        Some(DeviceClass::Sim),
        Some(DeviceClass::Computer),
    ] {
        fixture.pair(peer_key, class);
        let entry = fixture.store.roster_entry(peer_key).unwrap().unwrap();
        let devices = fixture.devices();
        assert_eq!(devices.len(), 1);
        assert_eq!(
            format!("fed-{}:{}", devices[0].class, devices[0].fingerprint),
            stamped_peer_harness(&profile.peers[0], Some(&entry)),
        );
        assert_eq!(devices[0].fingerprint.len(), 32);
        assert!(devices[0]
            .fingerprint
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }
}

#[test]
fn pairing_id_changes_on_repair_and_survives_reopen() {
    let mut fixture = Fixture::new();
    let peer = key(13);
    fixture.pair(peer, None);
    let first = fixture.devices()[0].pairing_id.clone();
    assert_eq!(first, format!("{}:1", fixture.store.incarnation()));
    let entry = fixture.store.roster_entry(peer).unwrap().unwrap();
    fixture.store.roster_commit(peer, entry).unwrap();
    assert_eq!(fixture.devices()[0].pairing_id, first);
    fixture.pair(peer, Some(DeviceClass::Phone));
    let second = fixture.devices()[0].pairing_id.clone();
    assert_ne!(second, first, "re-pair must change pairing_id");
    fixture = fixture.reopen();
    assert_eq!(
        fixture.devices()[0].pairing_id,
        second,
        "reopen must preserve pairing_id"
    );
    fixture.pair(peer, Some(DeviceClass::Sim));
    let third = fixture.devices()[0].pairing_id.clone();
    assert_ne!(third, second);
    fixture.store.roster_delete(peer).unwrap();
    fixture.pair(peer, Some(DeviceClass::Computer));
    assert_ne!(fixture.devices()[0].pairing_id, third);
}

#[test]
fn pairing_id_changes_across_trust_import_even_when_counter_repeats() {
    let fixture = Fixture::new();
    let peer = key(15);
    fixture.pair(peer, Some(DeviceClass::Phone));
    let original_id = fixture.devices()[0].pairing_id.clone();
    let original_incarnation = fixture.store.incarnation().to_string();
    let keypair = Arc::clone(&fixture.keypair);
    let root = fixture.close();
    let exported = export_trust_document(&root.join("store.db")).unwrap();
    let imported_root = root.join("imported");
    import_trust_document(&exported.bytes, &imported_root, None).unwrap();
    let imported = Fixture {
        store: Arc::new(FedStore::open(&descriptor(&imported_root)).unwrap()),
        root: imported_root,
        keypair,
    };
    assert_ne!(imported.store.incarnation(), original_incarnation);
    assert_eq!(
        imported.store.roster_ceremony_counter(peer).unwrap(),
        Some(0)
    );
    assert_ne!(
        imported.devices()[0].pairing_id,
        original_id,
        "import must change pairing_id"
    );
    imported.pair(peer, Some(DeviceClass::Phone));
    // The imported sequence repeats the old counter, but never the old approval identity.
    assert_eq!(
        imported.store.roster_ceremony_counter(peer).unwrap(),
        Some(1)
    );
    assert_ne!(
        imported.devices()[0].pairing_id,
        original_id,
        "a repeated counter after import must not revive an approval"
    );
    drop(imported);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn each_read_observes_unpair_and_repair_without_a_roster_poll() {
    let fixture = Fixture::new();
    let runtime = fixture.runtime();
    let peer = key(14);
    fixture.pair(peer, Some(DeviceClass::Phone));
    let first = response(
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&caller()),
            &request(),
        )
        .await,
    );
    assert_eq!(first["devices"].as_array().unwrap().len(), 1);
    fixture.store.roster_delete(peer).unwrap();
    assert_eq!(
        response(
            handle_value(
                Some(&runtime),
                Some(&fixture.keypair),
                Some(&caller()),
                &request()
            )
            .await
        ),
        json!({"devices": [], "self": {"static_public_key_hex": fixture.keypair.public().to_hex()}}),
    );
    fixture.pair(peer, Some(DeviceClass::Computer));
    let second = response(
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&caller()),
            &request(),
        )
        .await,
    );
    assert_eq!(second["devices"][0]["class"], "computer");
    assert_ne!(
        first["devices"][0]["pairing_id"],
        second["devices"][0]["pairing_id"]
    );
}

#[tokio::test]
async fn vectors_match_production() {
    let fixture = Fixture::with_incarnation(Some("11111111-2222-4333-8444-555555555555"));
    let runtime = fixture.runtime();
    let mut cases = Vec::new();
    cases.push(json!({
        "name": "empty", "request": request(),
        "reply": response(handle_value(Some(&runtime), Some(&fixture.keypair), Some(&caller()), &request()).await),
    }));
    let mut peers = Vec::new();
    for (byte, class) in [
        (1, Some(DeviceClass::Phone)),
        (2, Some(DeviceClass::Sim)),
        (3, Some(DeviceClass::Computer)),
        (4, None),
    ] {
        fixture.pair(key(byte), class);
        peers.push(json!({"public_key_hex": key(byte).to_hex()}));
    }
    cases.push(json!({
        "name": "all_classes", "request": request(), "peers": peers,
        "reply": response(handle_value(Some(&runtime), Some(&fixture.keypair), Some(&caller()), &request()).await),
    }));
    let occipital = Principal::Reserved {
        module_id: "occipital".into(),
    };
    cases.push(json!({
        "name": "occipital_caller", "caller": "reserved:occipital", "request": request(),
        "reply": response(handle_value(Some(&runtime), Some(&fixture.keypair), Some(&occipital), &request()).await),
    }));
    for (name, principal, value) in [
        ("wrong_caller", Some(Principal::Direct), request()),
        (
            "nonempty_params",
            Some(caller()),
            json!({"method":PAIRED_DEVICES_READ_OPERATION,"params":{"extra":1}}),
        ),
        (
            "missing_params",
            Some(caller()),
            json!({"method":PAIRED_DEVICES_READ_OPERATION}),
        ),
    ] {
        cases.push(json!({"name": name, "request": value,
            "reply": response(handle_value(Some(&runtime), Some(&fixture.keypair), principal.as_ref(), &value).await)}));
    }
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(
            &json!({"version":1, "caller":"reserved:claustrum", "cases":cases})
        )
        .unwrap()
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/paired-devices/cases.json");
    if std::env::var_os("UPDATE_PAIRED_DEVICES_VECTORS").is_some() {
        std::fs::write(&path, &generated).unwrap();
        println!("{generated}");
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), generated,
        "regenerate with UPDATE_PAIRED_DEVICES_VECTORS=1 cargo test -p fed-module --lib paired_devices_read::tests::vectors_match_production -- --exact --nocapture");
}
