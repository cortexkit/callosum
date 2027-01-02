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
    rdv::{DecimalString, LocalTombstoneRecord, RegistryRow},
};
use serde_json::json;
use std::{collections::BTreeSet, path::PathBuf};

pub(crate) async fn desktop_app_paired_devices_cases() -> Value {
    let key = p256::ecdsa::SigningKey::from_slice(&[0x5a; 32]).unwrap();
    let point = key.verifying_key().to_encoded_point(false);
    let mut cases = desktop_app_paired_devices_cases_for_key(
        point.as_bytes(),
        &crate::consent_statement::key_fingerprint(point.as_bytes()),
    )
    .await;
    strip_desktop_approval_fields_for_legacy_vector(&mut cases["with_key"]);
    cases
        .as_object_mut()
        .unwrap()
        .remove("without_fleet_permission");
    cases
}

pub(crate) async fn desktop_rsa_paired_devices_case() -> Value {
    use crate::approval_public_key::fixture as rsa;
    let mut row = desktop_app_paired_devices_cases_for_key(rsa::SPKI, rsa::FINGERPRINT).await
        ["with_key"]
        .take();
    strip_desktop_approval_fields_for_legacy_vector(&mut row);
    row
}

pub(crate) fn strip_desktop_approval_fields_for_legacy_vector(row: &mut Value) {
    // Older desktop vectors predate the additive approval key fields.
    crate::consent_key::strip_fleet_for_legacy_vector(row);
    row.as_object_mut().unwrap().remove("approval_key_source");
    strip_public_key_for_legacy_vector(row);
}

fn phone_approval_key(secret: u8) -> [u8; 65] {
    let signer = p256::ecdsa::SigningKey::from_slice(&[secret; 32]).unwrap();
    signer
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

fn device_row(snapshot: &Value, peer: PublicKey) -> &Value {
    snapshot["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["fingerprint"] == peer.fingerprint())
        .unwrap()
}

fn assert_no_approval_key(row: &Value) {
    for member in APPROVAL_MEMBERS {
        assert!(row.get(member).is_none(), "unexpected {member}: {row}");
    }
}

const APPROVAL_MEMBERS: [&str; 6] = [
    "approval_key_fingerprint",
    "approval_key_source",
    "fleet_records",
    "fleet_since_ms",
    "approval_key_form",
    "approval_public_key_b64url",
];

fn assert_approval_public_key(row: &Value, bytes: &[u8], form: &str) {
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    assert_eq!(
        (
            row["approval_key_form"].as_str(),
            row["approval_public_key_b64url"].as_str()
        ),
        (Some(form), Some(encoded.as_str())),
    );
}

#[tokio::test]
async fn app_approval_key_projects_p256_sec1_and_exact_bytes() {
    assert_app_approval_key(&phone_approval_key(42), "p256_sec1").await;
}

#[tokio::test]
async fn app_approval_key_projects_rsa2048_spki_and_exact_bytes() {
    assert_app_approval_key(crate::approval_public_key::fixture::SPKI, "rsa2048_spki").await;
}

async fn assert_app_approval_key(bytes: &[u8], form: &str) {
    let fingerprint = crate::approval_public_key::key_fingerprint(bytes);
    let cases = desktop_app_paired_devices_cases_for_key(bytes, &fingerprint).await;
    assert_approval_public_key(&cases["with_key"], bytes, form);
    assert_approval_public_key(&cases["without_fleet_permission"], bytes, form);
}

#[tokio::test]
async fn self_app_approval_key_projects_p256_sec1_and_exact_bytes_only_to_vault() {
    assert_self_app_approval_key(&phone_approval_key(42), "p256_sec1").await;
}

#[tokio::test]
async fn self_app_approval_key_projects_rsa2048_spki_and_exact_bytes_only_to_vault() {
    assert_self_app_approval_key(crate::approval_public_key::fixture::SPKI, "rsa2048_spki").await;
}

async fn assert_self_app_approval_key(bytes: &[u8], form: &str) {
    let fixture = Fixture::new();
    fixture
        .store
        .local_approval_key_register(
            None,
            crate::approval_public_key::ApprovalKey::parse(bytes).unwrap(),
            || 100,
            || true,
        )
        .unwrap()
        .unwrap();
    assert_approval_public_key(&fixture.read().await["self_app"], bytes, form);
    let ckbus = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    let reply = response(
        handle_value(
            Some(&fixture.runtime()),
            Some(&fixture.keypair),
            Some(&ckbus),
            &request(),
        )
        .await,
    );
    assert_eq!(
        reply["self_app"],
        json!({
            "approval_key_fingerprint": crate::approval_public_key::key_fingerprint(bytes),
            "approval_key_source": "self",
            "fleet_records": true,
            "fleet_since_ms": 100,
        })
    );
}

#[tokio::test]
async fn phone_approval_key_projects_current_registration() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    let phone = key(1);
    fixture.pair(phone, Some(DeviceClass::Phone));
    let initial = fixture.read().await;
    assert_no_approval_key(device_row(&initial, phone));

    let public_key = phone_approval_key(42);
    let (state, pairing_id) = fixture
        .store
        .consent_key_register(phone, fixture.counter(phone), &public_key, || 100)
        .unwrap()
        .unwrap();
    assert_eq!(state, crate::store::ConsentKeyRegistration::Registered);
    let reply = fixture.read().await;
    let row = device_row(&reply, phone);
    assert_eq!(row["class"], "phone");
    assert_eq!(row["pairing_id"], pairing_id);
    assert_eq!(
        row["approval_key_fingerprint"],
        hex::encode(Sha256::digest(public_key))
    );
    assert_eq!(row["approval_key_source"], "self");
    assert_eq!(row["fleet_records"], true);
    assert_eq!(row["fleet_since_ms"], 100);
    assert_eq!(row["approval_key_form"], "p256_sec1");
    let bytes = URL_SAFE_NO_PAD
        .decode(
            row["approval_public_key_b64url"]
                .as_str()
                .expect("phone approval key bytes"),
        )
        .unwrap();
    assert_eq!(bytes, public_key);
    assert_eq!(
        row["approval_key_fingerprint"],
        hex::encode(Sha256::digest(bytes))
    );

    let ckbus = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    let reply = response(
        handle_value(
            Some(&fixture.runtime()),
            Some(&fixture.keypair),
            Some(&ckbus),
            &request(),
        )
        .await,
    );
    assert_eq!(
        device_row(&reply, phone),
        &json!({"class":"phone","fingerprint":phone.fingerprint()})
    );
}

#[tokio::test]
async fn phone_approval_key_ignores_stale_pairings_and_sim_keys() {
    let fixture = Fixture::new();
    let phone = key(1);
    let sim = key(2);
    fixture.pair(phone, Some(DeviceClass::Phone));
    let old_pairing = crate::store::pairing_id(fixture.store.incarnation(), fixture.counter(phone));
    fixture.pair(phone, Some(DeviceClass::Phone));
    fixture.pair(sim, Some(DeviceClass::Sim));
    let sim_pairing = crate::store::pairing_id(fixture.store.incarnation(), fixture.counter(sim));

    // Inject rows registration cannot create: a stale pairing and a simulator key.
    let conn = rusqlite::Connection::open(fixture.root.join("store.db")).unwrap();
    for (peer, pairing) in [(phone, &old_pairing), (sim, &sim_pairing)] {
        conn.execute(
            "INSERT INTO consent_keys
                (peer_pubkey_hex, pairing_id, public_key, registered_ms, fleet_since_ms)
             VALUES (?1, ?2, ?3, 100, 100)",
            rusqlite::params![peer.to_hex(), pairing, phone_approval_key(42).as_slice()],
        )
        .unwrap();
    }
    let reply = fixture.read().await;
    let phone_row = device_row(&reply, phone);
    assert_ne!(phone_row["pairing_id"], old_pairing);
    assert_no_approval_key(phone_row);
    let sim_row = device_row(&reply, sim);
    assert_eq!(sim_row["class"], "sim");
    assert_eq!(sim_row["pairing_id"], sim_pairing);
    assert_no_approval_key(sim_row);
}

async fn desktop_app_paired_devices_cases_for_key(
    bytes: &[u8],
    expected_fingerprint: &str,
) -> Value {
    let fixture = Fixture::with_incarnation(Some("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"));
    let app = PublicKey::from_hex(&"02".repeat(32)).unwrap();
    let computer = PublicKey::from_hex(&"03".repeat(32)).unwrap();
    fixture.pair(app, Some(DeviceClass::App));
    fixture.pair(computer, Some(DeviceClass::Computer));
    let runtime = fixture.runtime();
    let runtime = &runtime;
    let keypair = &fixture.keypair;
    let read = |principal| async move {
        let value = response(
            handle_value(Some(runtime), Some(keypair), Some(&principal), &request()).await,
        );
        value["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["fingerprint"] == app.fingerprint())
            .unwrap()
            .clone()
    };
    let without = read(caller()).await;
    assert!(without.get("approval_key_fingerprint").is_none());
    assert!(without.get("approval_key_source").is_none());

    let generation = allow_app_vouches(&fixture, computer);
    let key = crate::approval_public_key::ApprovalKey::parse(bytes).unwrap();
    assert!(matches!(
        fixture
            .store
            .approval_key_vouch(
                computer,
                generation,
                [1; 16],
                *app.as_bytes(),
                Some(&key),
                || true
            )
            .unwrap(),
        Some(fed_core::approval_key::Outcome::Stored { .. })
    ));
    rusqlite::Connection::open(fixture.root.join("store.db"))
        .unwrap()
        .execute(
            "UPDATE consent_keys SET fleet_since_ms = 100 WHERE peer_pubkey_hex = ?1",
            [app.to_hex()],
        )
        .unwrap();
    let with = read(caller()).await;
    assert_eq!(with["approval_key_fingerprint"], expected_fingerprint);
    assert_eq!(with["approval_key_source"], "vouched");
    assert_eq!(with["fleet_records"], true);
    assert_eq!(with["fleet_since_ms"], 100);
    let ckbus = read(Principal::Reserved {
        module_id: "ckbus".into(),
    })
    .await;
    assert_eq!(
        ckbus,
        json!({"class":"app","fingerprint":app.fingerprint()})
    );
    let (_, current) = fixture
        .store
        .remote_pair_permission(computer)
        .unwrap()
        .unwrap();
    assert!(fixture
        .store
        .remote_pair_permission_set(computer, generation, current, Default::default())
        .unwrap());
    let no_fleet = read(caller()).await;
    assert_eq!(no_fleet["approval_key_fingerprint"], expected_fingerprint);
    assert_eq!(no_fleet["fleet_records"], false);
    assert_eq!(no_fleet["fleet_since_ms"], Value::Null);
    json!({"without_key": without, "with_key": with, "without_fleet_permission": no_fleet})
}

fn allow_app_vouches(fixture: &Fixture, computer: PublicKey) -> u64 {
    let (generation, expected) = fixture
        .store
        .remote_pair_permission(computer)
        .unwrap()
        .unwrap();
    assert!(fixture
        .store
        .remote_pair_permission_set(
            computer,
            generation,
            expected,
            crate::store::RemotePairPermission {
                phone: false,
                app: true,
                computer: false,
                one_app: false,
            },
        )
        .unwrap());
    generation
}

struct Fixture {
    root: PathBuf,
    store: Arc<FedStore>,
    keypair: Arc<DeviceKeypair>,
}

const SAMPLE_MEMBERSHIP: &str = "11111111111111111111111111111111";
const RETURNED_MEMBERSHIP: &str = "22222222222222222222222222222222";

impl Fixture {
    fn new() -> Self {
        Self::with_incarnation(None)
    }

    fn for_vectors() -> Self {
        let fixture = Self::with_incarnation(Some("11111111-2222-4333-8444-555555555555"));
        fixture.set_membership(SAMPLE_MEMBERSHIP);
        fixture
    }

    fn set_membership(&self, membership: &str) {
        self.store
            .set_shared_membership_for_test(membership)
            .unwrap();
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

    fn seed_code_pairing(&self, peers: &[PublicKey]) {
        let account = "synthetic-account";
        let pin = fed_core::rdv::AccountSigningKeyPin {
            key_id: account.into(),
            ed25519_pubkey_hex: "11".repeat(32),
        };
        self.store
            .record_public_key(
                self.keypair.public(),
                self.keypair.cloud_signing_public_hex(),
            )
            .unwrap();
        self.store
            .set_sign_in_fields(&[
                ("account_signing_key", json!(pin)),
                ("account_id", json!(account)),
            ])
            .unwrap();
        self.store
            .qr_select_credential(
                Some(&self.root.join("synthetic-credential")),
                fed_core::time::now_ms(),
            )
            .unwrap();
        let binding = self.store.qr_account_binding().unwrap().unwrap();
        let rows: Vec<_> = peers
            .iter()
            .map(|peer| (*peer, &[][..], None, None, false))
            .collect();
        self.store
            .rdv_apply_authoritative_registry_snapshot_bound(
                &rows,
                1,
                &[],
                &[],
                Some(&binding),
                &[],
            )
            .unwrap();
    }

    fn grant_code(&self, peer: PublicKey, class: DeviceClass, attest_only: bool) {
        use crate::store::{qr_cli_confirm_managed, qr_cli_open_managed, QrConfirmation};
        use fed_core::app_attest::{AttestedKey, Environment};

        let path = self.root.join("store.db");
        let now = fed_core::time::now_ms();
        let target = attest_only.then(|| peer.fingerprint());
        let id = qr_cli_open_managed(
            &path,
            &[19; 32],
            class.as_str(),
            None,
            target.as_deref(),
            now,
        )
        .unwrap();
        assert!(self.store.qr_claim(id, peer, "192.0.2.1:80", now).unwrap());
        let words = "river apple cloud lamp";
        assert!(self
            .store
            .qr_pending(id, &fed_core::pairing::typed_words_audit_hash(words))
            .unwrap());
        if attest_only {
            let proof = AttestedKey {
                public_key: [0x44; 65],
                counter: 0,
                environment: Environment::Production,
            };
            assert!(self
                .store
                .qr_record_attestation(id, Some(&proof), now)
                .unwrap());
        }
        assert!(matches!(
            qr_cli_confirm_managed(&path, id, words, now, Some(self.keypair.public()), None)
                .unwrap(),
            QrConfirmation::Granted {
                journal_error: None,
                ..
            }
        ));
    }

    fn counter(&self, key: PublicKey) -> u64 {
        self.store
            .roster_ceremony_counter(key)
            .unwrap()
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn runtime(&self) -> Arc<RendezvousRuntime> {
        self.runtime_with_sharing(self.loaded_registry())
    }

    fn runtime_with_sharing(
        &self,
        sharing: crate::runtime::SharingRegistry,
    ) -> Arc<RendezvousRuntime> {
        let keypair = Arc::clone(&self.keypair);
        let profile = Profile::parse(
            r#"{"device_key_path":"unused","peers":[]}"#,
            keypair.public(),
        )
        .unwrap();
        let shared = Arc::new(Shared {
            settings: None,
            remote_pairing: Default::default(),
            secrets: Default::default(),
            local_pairing: Default::default(),
            keypair,
            profile,
            roster: RosterAuthority::new(),
            transient_tombstones: Arc::default(),
            local_membership: LocalMembershipAuthority::new(),
            authority_domains: AuthorityDomains::reconstruct(&self.store),
            store: Arc::clone(&self.store),
            catalog: CatalogClient::new(&self.root.join("missing.json")),
            catalog_tx: new_catalog_watch(),
            active_peers: Default::default(),
            sharing,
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
            effect_rollback: Default::default(),
            leaf_bridges: Default::default(),
        });
        build_runtimes_with_control(shared).2
    }

    fn devices(&self) -> Vec<PairedDevice> {
        read_devices(&self.store, &self.loaded_registry(), "claustrum", |_| false)
            .unwrap()
            .unwrap()
            .devices
    }

    async fn read(&self) -> Value {
        response(
            handle_value(
                Some(&self.runtime()),
                Some(&self.keypair),
                Some(&caller()),
                &request(),
            )
            .await,
        )
    }

    /// A registry whose installed catalog lists the vault with no switches.
    fn loaded_registry(&self) -> crate::runtime::SharingRegistry {
        use crate::sharing::{tests::entry, Declarations};
        let sharing = crate::runtime::SharingRegistry::default();
        sharing.catalog(
            &self.store,
            &Declarations::from_catalog(&[entry(
                "claustrum",
                &[],
                Some(json!({"shares": []})),
                true,
            )]),
        );
        sharing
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
        module_id: "callosum".into(),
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

fn tombstone(
    peer: PublicKey,
    generation: u64,
    supersession: Option<u64>,
    issued_at_ms: u64,
) -> LocalTombstoneRecord {
    LocalTombstoneRecord {
        x25519_pubkey_hex: peer.to_hex(),
        enrollment_id: format!("enrollment-{generation}"),
        generation: DecimalString::from(generation),
        supersession_generation: supersession.map(DecimalString::from),
        issued_at_ms: DecimalString::from(issued_at_ms),
    }
}

fn caller() -> Principal {
    Principal::Reserved {
        module_id: "claustrum".into(),
    }
}

fn request() -> Value {
    json!({"method": PAIRED_DEVICES_READ_OPERATION, "params": {}})
}

fn watch_request() -> Value {
    json!({"method": PAIRED_DEVICES_WATCH_OPERATION, "params": {}})
}

fn contract_reply() -> Value {
    json!({
        "self": {"static_public_key_hex": "ab".repeat(32)},
        "devices": [{
            "fingerprint": "cd".repeat(16),
            "class": "computer",
            "pairing_id": "incarnation:1",
            "shares": [{"share": "vault", "enabled": false}]
        }],
        "tombstones": [{"fingerprint": "ef".repeat(16), "removal_id": "1:permanent:2"}],
    })
}

/// A phone's row always says which proof counts, and no other row does.
fn set_class(device: &mut Value, class: &str) {
    device["class"] = json!(class);
    if class == "phone" {
        device["attested_by"] = json!("none");
    }
}

#[test]
fn every_phone_row_and_no_other_says_which_proof_counts() {
    for (class, attested_by, valid) in [
        ("phone", Some(json!("app_attest")), true),
        ("phone", Some(json!("android_key")), true),
        ("phone", Some(json!("none")), true),
        ("phone", None, false),
        ("phone", Some(Value::Null), false),
        ("phone", Some(json!("production")), false),
        ("sim", Some(json!("none")), false),
        ("app", Some(json!("none")), false),
        ("computer", Some(json!("none")), false),
        ("unknown", Some(json!("none")), false),
    ] {
        let mut reply = contract_reply();
        reply["devices"][0]["class"] = json!(class);
        if let Some(kind) = &attested_by {
            reply["devices"][0]["attested_by"] = kind.clone();
        }
        let expected = if valid {
            Ok(())
        } else {
            Err("device_attested_by")
        };
        assert_eq!(
            validate_reply(&reply, "claustrum"),
            expected,
            "{class} {attested_by:?}"
        );
    }
}

#[test]
fn direct_pairing_is_optional_true_and_only_on_vault_phones() {
    let mut reply = contract_reply();
    set_class(&mut reply["devices"][0], "phone");
    assert_eq!(validate_reply(&reply, "claustrum"), Ok(()));
    reply["devices"][0]["direct_pairing"] = json!(true);
    assert_eq!(validate_reply(&reply, "claustrum"), Ok(()));
    for wrong in [json!(false), Value::Null, json!("true")] {
        reply["devices"][0]["direct_pairing"] = wrong;
        assert_eq!(
            validate_reply(&reply, "claustrum"),
            Err("device_direct_pairing")
        );
    }
    let mut reply = contract_reply();
    assert_eq!(validate_reply(&reply, "claustrum"), Ok(()));
    reply["devices"][0]["direct_pairing"] = json!(true);
    assert_eq!(
        validate_reply(&reply, "claustrum"),
        Err("device_direct_pairing")
    );
}

#[test]
fn phone_approval_key_contract_requires_all_six_members_and_self_source() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use sha2::{Digest, Sha256};

    let mut reply = contract_reply();
    let row = reply["devices"][0].as_object_mut().unwrap();
    let public_key = phone_approval_key(42);
    let encoded = URL_SAFE_NO_PAD.encode(public_key);
    row.extend([
        ("class".into(), json!("phone")),
        ("attested_by".into(), json!("app_attest")),
        (
            "approval_key_fingerprint".into(),
            json!(hex::encode(Sha256::digest(public_key))),
        ),
        ("approval_key_source".into(), json!("self")),
        ("fleet_records".into(), json!(true)),
        ("fleet_since_ms".into(), json!(100)),
        ("approval_key_form".into(), json!("p256_sec1")),
        ("approval_public_key_b64url".into(), json!(encoded)),
    ]);
    assert_eq!(validate_reply(&reply, "claustrum"), Ok(()));

    let set = |member: &str, value: Value| {
        let mut bad = reply.clone();
        bad["devices"][0][member] = value;
        assert!(validate_reply(&bad, "claustrum").is_err(), "{bad}");
    };
    for class in ["computer", "sim"] {
        let mut bad = reply.clone();
        bad["devices"][0]["class"] = json!(class);
        bad["devices"][0]
            .as_object_mut()
            .unwrap()
            .remove("attested_by");
        assert_eq!(
            validate_reply(&bad, "claustrum"),
            Err("device_approval_key"),
            "{class}"
        );
    }
    set("approval_key_source", json!("vouched"));
    set("fleet_records", json!(false));
    set("fleet_since_ms", Value::Null);
    set("approval_key_form", json!("rsa2048_spki"));
    set("approval_key_form", json!("unknown"));
    set("approval_key_form", Value::Null);
    set("approval_public_key_b64url", json!(format!("{encoded}=")));
    set(
        "approval_public_key_b64url",
        json!(URL_SAFE_NO_PAD.encode([4; 65])),
    );

    for member in APPROVAL_MEMBERS {
        let mut partial = reply.clone();
        partial["devices"][0]
            .as_object_mut()
            .unwrap()
            .remove(member);
        assert!(validate_reply(&partial, "claustrum").is_err(), "{member}");
    }
    reply["devices"][0]["fleet_records"] = json!(false);
    reply["devices"][0]["fleet_since_ms"] = Value::Null;
    assert_eq!(validate_reply(&reply, "claustrum"), Ok(()));
}

fn contract_approval_key(bytes: &[u8], form: &str) -> Value {
    json!({
        "approval_key_fingerprint": crate::approval_public_key::key_fingerprint(bytes),
        "approval_key_source": "self",
        "fleet_records": true,
        "fleet_since_ms": 100,
        "approval_key_form": form,
        "approval_public_key_b64url": URL_SAFE_NO_PAD.encode(bytes),
    })
}

fn contract_with_app_key(key: &Value, local: bool) -> Value {
    let mut reply = contract_reply();
    if local {
        reply["self_app"] = key.clone();
    } else {
        let row = reply["devices"][0].as_object_mut().unwrap();
        row.insert("class".into(), json!("app"));
        row.extend(key.as_object().unwrap().clone());
    }
    reply
}

#[test]
fn app_approval_key_contract_accepts_both_forms_and_requires_all_six_members() {
    let p256 = phone_approval_key(42);
    for (bytes, form) in [
        (p256.as_slice(), "p256_sec1"),
        (crate::approval_public_key::fixture::SPKI, "rsa2048_spki"),
    ] {
        let key = contract_approval_key(bytes, form);
        for local in [false, true] {
            let reply = contract_with_app_key(&key, local);
            assert_eq!(validate_reply(&reply, "claustrum"), Ok(()));
            for member in APPROVAL_MEMBERS {
                let mut partial = key.clone();
                partial.as_object_mut().unwrap().remove(member);
                let reply = contract_with_app_key(&partial, local);
                assert!(
                    validate_reply(&reply, "claustrum").is_err(),
                    "missing {member}, local={local}"
                );
            }
        }

        let mut vouched = key.clone();
        vouched["approval_key_source"] = json!("vouched");
        assert_eq!(
            validate_reply(&contract_with_app_key(&vouched, false), "claustrum"),
            Ok(())
        );
        assert!(validate_reply(&contract_with_app_key(&vouched, true), "claustrum").is_err());
    }
}

#[test]
fn app_approval_key_contract_rejects_metadata_without_form_and_bytes() {
    let mut key = contract_approval_key(&phone_approval_key(42), "p256_sec1");
    let members = key.as_object_mut().unwrap();
    members.remove("approval_key_form");
    members.remove("approval_public_key_b64url");
    let accepted = [false, true].map(|local| {
        let reply = contract_with_app_key(&key, local);
        validate_reply(&reply, "claustrum").is_ok()
    });
    assert_eq!(
        accepted,
        [false, false],
        "app and self_app without form and bytes"
    );
}

#[test]
fn approval_key_contract_refuses_members_in_isolation_and_on_ineligible_classes() {
    let key = contract_approval_key(&phone_approval_key(42), "p256_sec1");
    let mut unexpectedly_accepted = Vec::new();
    for class in ["phone", "app", "computer", "sim", "unknown"] {
        for member in APPROVAL_MEMBERS {
            let mut reply = contract_reply();
            set_class(&mut reply["devices"][0], class);
            reply["devices"][0][member] = key[member].clone();
            if validate_reply(&reply, "claustrum").is_ok() {
                unexpectedly_accepted.push((class, member));
            }
        }
    }
    assert!(
        unexpectedly_accepted.is_empty(),
        "unexpectedly accepted: {unexpectedly_accepted:?}"
    );
    for class in ["computer", "sim", "unknown"] {
        let mut reply = contract_with_app_key(&key, false);
        reply["devices"][0]["class"] = json!(class);
        assert!(validate_reply(&reply, "claustrum").is_err(), "{class}");
    }
}

#[test]
fn approval_key_contract_requires_the_declared_form_to_match_strictly_parsed_bytes() {
    let p256 = phone_approval_key(42);
    let rsa = crate::approval_public_key::fixture::SPKI;
    let mut wrong_exponent = rsa.to_vec();
    // The final three bytes encode e=65537. Set e=65539 without changing DER lengths.
    assert_eq!(&rsa[rsa.len() - 3..], &[0x01, 0x00, 0x01]);
    *wrong_exponent.last_mut().unwrap() = 0x03;
    for (bytes, form) in [
        (p256.as_slice(), "rsa2048_spki"),
        (rsa, "p256_sec1"),
        (&[4; 65], "p256_sec1"),
        (&[0; 294], "rsa2048_spki"),
        (&wrong_exponent, "rsa2048_spki"),
    ] {
        let key = contract_approval_key(bytes, form);
        for local in [false, true] {
            let reply = contract_with_app_key(&key, local);
            assert!(
                validate_reply(&reply, "claustrum").is_err(),
                "{key}, local={local}"
            );
        }
    }
    let mut phone_with_rsa =
        contract_with_app_key(&contract_approval_key(rsa, "rsa2048_spki"), false);
    set_class(&mut phone_with_rsa["devices"][0], "phone");
    assert_eq!(
        validate_reply(&phone_with_rsa, "claustrum"),
        Err("device_approval_key")
    );
}

#[test]
fn ckbus_approval_key_contract_rejects_key_form_and_bytes_even_when_null() {
    let mut reply = contract_reply();
    let row = reply["devices"][0].as_object_mut().unwrap();
    row.remove("pairing_id");
    row.remove("shares");
    reply["self_app"] = json!({
        "approval_key_fingerprint": "ab".repeat(32),
        "approval_key_source": "self",
        "fleet_records": true,
        "fleet_since_ms": 100,
    });
    assert_eq!(validate_reply(&reply, "ckbus"), Ok(()));
    for member in ["approval_key_form", "approval_public_key_b64url"] {
        let mut bad = reply.clone();
        bad["devices"][0][member] = Value::Null;
        assert!(
            validate_reply(&bad, "ckbus").is_err(),
            "device carried {member}"
        );
        let mut bad = reply.clone();
        bad["self_app"][member] = Value::Null;
        assert!(
            validate_reply(&bad, "ckbus").is_err(),
            "self_app carried {member}"
        );
    }
}

#[test]
fn valid_replies_pass_for_both_callers() {
    let mut reply = contract_reply();
    let mut other = reply["devices"][0].clone();
    other["fingerprint"] = json!("12".repeat(16));
    other["pairing_id"] = json!(" ");
    reply["devices"][0]["pairing_id"] = json!("~".repeat(128));
    reply["devices"].as_array_mut().unwrap().push(other);
    assert_eq!(validate_reply(&reply, "claustrum"), Ok(()));

    for device in reply["devices"].as_array_mut().unwrap() {
        let device = device.as_object_mut().unwrap();
        device.remove("pairing_id");
        device.remove("shares");
    }
    assert_eq!(validate_reply(&reply, "ckbus"), Ok(()));
}

#[test]
fn every_roster_device_class_passes_the_reply_contract() {
    // The reply carries each device's roster class (or "unknown"). A class
    // the contract check refused would turn every read into fed_not_ready for
    // as long as one such device stayed paired.
    let classes = [
        DeviceClass::Phone,
        DeviceClass::Sim,
        DeviceClass::App,
        DeviceClass::Computer,
    ];
    for class in classes
        .into_iter()
        .map(DeviceClass::as_str)
        .chain(["unknown"])
    {
        let mut reply = contract_reply();
        set_class(&mut reply["devices"][0], class);
        assert_eq!(validate_reply(&reply, "claustrum"), Ok(()), "{class}");
        let device = reply["devices"][0].as_object_mut().unwrap();
        device.remove("attested_by");
        device.remove("pairing_id");
        device.remove("shares");
        assert_eq!(validate_reply(&reply, "ckbus"), Ok(()), "{class}");
    }
}

#[test]
fn malformed_reply_fields_are_rejected() {
    for (path, field, reason) in [
        ("/self", Value::Null, "self_key_shape"),
        ("/self/static_public_key_hex", json!(1), "self_key_shape"),
        ("/devices", Value::Null, "devices_shape"),
        ("/devices/0", Value::Null, "device_shape"),
        ("/devices/0/class", json!(true), "device_class"),
        ("/devices/0/class", json!("tablet"), "device_class"),
        ("/devices/0/fingerprint", Value::Null, "device_fingerprint"),
        ("/devices/0/shares", json!({}), "shares_shape"),
        ("/devices/0/shares/0/share", json!(2), "share_name"),
        ("/devices/0/shares/0/share", json!(""), "share_name"),
        (
            "/devices/0/shares/0/enabled",
            json!("false"),
            "share_enabled",
        ),
        ("/tombstones", json!({}), "tombstones_shape"),
        (
            "/tombstones/0/fingerprint",
            Value::Null,
            "tombstone_fingerprint",
        ),
        ("/tombstones/0/removal_id", json!(3), "tombstone_removal_id"),
        (
            "/tombstones/0/removal_id",
            json!(""),
            "tombstone_removal_id",
        ),
    ] {
        let mut reply = contract_reply();
        *reply.pointer_mut(path).unwrap() = field;
        assert_eq!(validate_reply(&reply, "claustrum"), Err(reason), "{path}");
    }
}

#[test]
fn malformed_hex_fields_are_rejected() {
    for (path, len, reason) in [
        ("/self/static_public_key_hex", 64, "self_key_hex"),
        ("/devices/0/fingerprint", 32, "device_fingerprint"),
        ("/tombstones/0/fingerprint", 32, "tombstone_fingerprint"),
    ] {
        for value in ["a".repeat(len - 1), "A".repeat(len), "g".repeat(len)] {
            let mut reply = contract_reply();
            *reply.pointer_mut(path).unwrap() = json!(value);
            assert_eq!(validate_reply(&reply, "claustrum"), Err(reason), "{path}");
        }
    }
}

#[test]
fn pairing_ids_must_be_present_nonempty_printable_ascii_and_at_most_128_bytes() {
    let mut reply = contract_reply();
    reply["devices"][0]
        .as_object_mut()
        .unwrap()
        .remove("pairing_id");
    assert_eq!(
        validate_reply(&reply, "claustrum"),
        Err("device_pairing_id")
    );
    for id in ["".to_owned(), "x".repeat(129), "x\ny".into(), "é".into()] {
        reply["devices"][0]["pairing_id"] = json!(id);
        assert_eq!(
            validate_reply(&reply, "claustrum"),
            Err("device_pairing_id")
        );
    }
}

#[test]
fn fingerprints_and_share_names_must_be_unique_in_their_lists() {
    for (path, field, new_value, reason) in [
        (
            "/devices",
            "pairing_id",
            json!("different"),
            "duplicate_device",
        ),
        (
            "/devices/0/shares",
            "enabled",
            json!(true),
            "duplicate_share",
        ),
        (
            "/tombstones",
            "removal_id",
            json!("different"),
            "duplicate_tombstone",
        ),
    ] {
        let mut reply = contract_reply();
        let list = reply.pointer_mut(path).unwrap().as_array_mut().unwrap();
        let mut duplicate = list[0].clone();
        duplicate[field] = new_value;
        list.push(duplicate);
        assert_eq!(validate_reply(&reply, "claustrum"), Err(reason), "{path}");
    }
}

#[test]
fn ckbus_rejects_either_vault_only_field_even_when_null() {
    for (omitted, present) in [("pairing_id", "shares"), ("shares", "pairing_id")] {
        let mut reply = contract_reply();
        let device = reply["devices"][0].as_object_mut().unwrap();
        device.remove(omitted);
        device.insert(present.into(), Value::Null);
        assert_eq!(validate_reply(&reply, "ckbus"), Err("ckbus_device_shape"));
    }
}

fn vault_registry(fixture: &Fixture) -> crate::runtime::SharingRegistry {
    use crate::sharing::{tests::entry, Declarations};
    let sharing = crate::runtime::SharingRegistry::default();
    sharing.catalog(&fixture.store, &Declarations::from_catalog(&[
        entry("claustrum", &["federation.remote_token", "new_operation"], Some(json!({"shares": [
            {"id":"vault", "label":"Vault", "operations":["federation.remote_token"], "peer_classes":["computer"]},
            {"id":"alpha", "label":"Disabled", "operations":["federation.remote_token"], "peer_classes":["computer"]},
            {"id":"stale", "label":"Changed operations", "operations":["new_operation"], "peer_classes":["computer"]},
            {"id":"phone_only", "label":"Phone", "operations":["new_operation"], "peer_classes":["phone"]}
        ]})), true),
        entry("other", &["files_read"], Some(json!({"shares":[
            {"id":"files", "label":"Files", "operations":["files_read"], "peer_classes":["computer"]}
        ]})), true),
    ]));
    sharing
}

fn approve(fixture: &Fixture, peer: PublicKey, module: &str, share: &str, operation: &str) {
    let operations = [operation.to_string()].into_iter().collect();
    assert!(fixture
        .store
        .sharing_set(peer, module, share, Some(&operations))
        .unwrap());
}

#[tokio::test]
async fn paired_snapshot_keeps_switches_with_their_own_pairing_id() {
    let fixture = Fixture::new();
    let peer = key(20);
    fixture.pair(peer, Some(DeviceClass::Computer));
    fixture
        .store
        .sharing_set(peer, "claustrum", "vault", None)
        .unwrap();
    let sharing = vault_registry(&fixture);
    let read = || {
        serde_json::to_value(
            read_devices(&fixture.store, &sharing, "claustrum", |_| false)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    };
    let old = read();
    assert_eq!(
        old["devices"][0]["shares"][2],
        json!({"share":"vault", "enabled":false})
    );
    // The eligibility callback runs after the account snapshot but before the
    // reader projects the switches for this peer.
    let during = read_devices(&fixture.store, &sharing, "claustrum", |key| {
        assert_eq!(key, peer);
        fixture.pair(peer, Some(DeviceClass::Computer));
        false
    })
    .unwrap()
    .unwrap();
    assert_eq!(serde_json::to_value(during).unwrap(), old);
    let new = read();
    assert_ne!(
        new["devices"][0]["pairing_id"],
        old["devices"][0]["pairing_id"]
    );
    assert_eq!(
        new["devices"][0]["shares"][2],
        json!({"share":"vault", "enabled":true})
    );
}

#[tokio::test]
async fn shares_are_caller_scoped_class_filtered_sorted_and_effective() {
    let fixture = Fixture::new();
    let peer = key(20);
    fixture.pair(peer, Some(DeviceClass::Computer));
    approve(
        &fixture,
        peer,
        "claustrum",
        "vault",
        "federation.remote_token",
    );
    approve(&fixture, peer, "claustrum", "stale", "old_operation");
    approve(&fixture, peer, "other", "files", "files_read");
    let runtime = fixture.runtime_with_sharing(vault_registry(&fixture));
    let read = response(
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&caller()),
            &request(),
        )
        .await,
    );
    assert_eq!(
        read["devices"][0]["shares"],
        json!([
            {"share":"alpha", "enabled":false},
            {"share":"stale", "enabled":false},
            {"share":"vault", "enabled":true}
        ])
    );
    fixture
        .store
        .sharing_set(peer, "claustrum", "vault", None)
        .unwrap();
    let read = response(
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&caller()),
            &request(),
        )
        .await,
    );
    assert_eq!(read["devices"][0]["shares"][2]["enabled"], false);
    fixture.pair(peer, Some(DeviceClass::Phone));
    let read = response(
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&caller()),
            &request(),
        )
        .await,
    );
    assert_eq!(
        read["devices"][0]["shares"],
        json!([{"share":"phone_only", "enabled":false}])
    );
}

#[tokio::test]
async fn watch_observes_switch_unpair_repair_and_class_changes_without_roster_poll() {
    use tokio_util::sync::CancellationToken;
    let fixture = Fixture::new();
    let peer = key(21);
    fixture.seed_code_pairing(&[peer]);
    fixture.pair(peer, Some(DeviceClass::Computer));
    fixture
        .store
        .sharing_set(peer, "claustrum", "vault", None)
        .unwrap();
    let runtime = fixture.runtime_with_sharing(vault_registry(&fixture));
    let (send, mut received) = tokio::sync::mpsc::channel(16);
    let ended = CancellationToken::new();
    let cancel = ended.clone();
    let serving = Arc::clone(&runtime);
    let keypair = Arc::clone(&fixture.keypair);
    let task = tokio::spawn(async move {
        serve_watch(
            Some(&serving),
            Some(&keypair),
            Some(&caller()),
            &watch_request(),
            |bytes| {
                std::future::ready(
                    send.try_send(serde_json::from_slice::<Value>(&bytes).unwrap())
                        .is_ok(),
                )
            },
            cancel.cancelled(),
            Duration::from_millis(25),
            // No backstop within the test: each notice must come from a change signal.
            Duration::from_secs(3600),
        )
        .await
    });
    async fn next(received: &mut tokio::sync::mpsc::Receiver<Value>, change: &str) -> Value {
        tokio::time::timeout(Duration::from_secs(30), received.recv())
            .await
            .unwrap_or_else(|_| panic!("no notice for {change}"))
            .unwrap()
    }
    let initial = next(&mut received, "the open").await;
    assert_eq!(initial["devices"][0]["shares"][2]["enabled"], false);
    assert_eq!(
        initial,
        response(
            handle_value(
                Some(&runtime),
                Some(&fixture.keypair),
                Some(&caller()),
                &request()
            )
            .await
        )
    );
    approve(&fixture, peer, "other", "files", "files_read");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), received.recv())
            .await
            .is_err(),
        "another module's switches never change the snapshot"
    );
    approve(
        &fixture,
        peer,
        "claustrum",
        "vault",
        "federation.remote_token",
    );
    let enabled = next(&mut received, "the claustrum switch").await;
    assert_eq!(enabled["devices"][0]["shares"][2]["enabled"], true);
    // Ceremonies commit through another SQLite connection, as `ck` does. The
    // daemon's roster refresh is what announces such a commit to the watch.
    fixture.pair(peer, Some(DeviceClass::Computer));
    runtime.refresh_roster_from_store().await;
    let repaired = next(&mut received, "the re-pair").await;
    assert_ne!(
        repaired["devices"][0]["pairing_id"],
        enabled["devices"][0]["pairing_id"]
    );
    assert_eq!(repaired["devices"][0]["shares"][2]["enabled"], true);
    fixture.pair(peer, Some(DeviceClass::Phone));
    runtime.refresh_roster_from_store().await;
    let phone = next(&mut received, "the class change").await;
    assert_eq!(phone["devices"][0]["class"], "phone");
    assert_eq!(
        phone["devices"][0]["shares"],
        json!([{"share":"phone_only", "enabled":false}])
    );
    assert!(phone["devices"][0].get("direct_pairing").is_none());
    fixture.grant_code(peer, DeviceClass::Phone, false);
    runtime.refresh_roster_from_store().await;
    let direct = next(&mut received, "the direct phone re-pair").await;
    assert_ne!(
        direct["devices"][0]["pairing_id"],
        phone["devices"][0]["pairing_id"]
    );
    assert_eq!(direct["devices"][0]["direct_pairing"], true);
    fixture.store.roster_delete(peer).unwrap();
    runtime.refresh_roster_from_store().await;
    assert_eq!(
        next(&mut received, "the unpair").await["devices"],
        json!([])
    );
    fixture.pair(peer, Some(DeviceClass::Computer));
    runtime.refresh_roster_from_store().await;
    assert_eq!(
        next(&mut received, "the second pairing").await["devices"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

fn watch_approval_keys(
    fixture: &Fixture,
) -> (
    tokio::sync::mpsc::Receiver<Value>,
    tokio_util::sync::CancellationToken,
    tokio::task::JoinHandle<HandlerOutcome>,
) {
    use tokio_util::sync::CancellationToken;

    let runtime = fixture.runtime();
    let keypair = Arc::clone(&fixture.keypair);
    let (send, received) = tokio::sync::mpsc::channel(8);
    let ended = CancellationToken::new();
    let cancel = ended.clone();
    let task = tokio::spawn(async move {
        serve_watch(
            Some(&runtime),
            Some(&keypair),
            Some(&caller()),
            &watch_request(),
            |bytes| {
                std::future::ready(
                    send.try_send(serde_json::from_slice(&bytes).unwrap())
                        .is_ok(),
                )
            },
            cancel.cancelled(),
            Duration::ZERO,
            // A notice must come from the write signal, not the watch's hourly
            // re-read, which this test sets far beyond the hang guard.
            Duration::from_secs(3600),
        )
        .await
    });
    (received, ended, task)
}

async fn key_notice(receiver: &mut tokio::sync::mpsc::Receiver<Value>, change: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(30), receiver.recv())
        .await
        .unwrap_or_else(|_| panic!("no snapshot after {change}"))
        .unwrap_or_else(|| panic!("watch closed after {change}"))
}

#[tokio::test]
async fn own_app_key_paired_devices_and_inventory_match_production() {
    use fed_core::approval_key::{Outcome, OwnAppOutcome};

    let fixture = Fixture::for_vectors();
    let computer = key(3);
    let app = key(4);
    let box_id = "11223344556677889900112233445566";
    fixture.pair(computer, Some(DeviceClass::Computer));
    let db = || rusqlite::Connection::open(fixture.root.join("store.db")).unwrap();
    db().execute(
        "UPDATE roster SET peer_machine_id = ?1 WHERE peer_pubkey_hex = ?2",
        rusqlite::params![box_id, computer.to_hex()],
    )
    .unwrap();
    let generation = fixture.counter(computer);
    let (_, no_permission) = fixture
        .store
        .remote_pair_permission(computer)
        .unwrap()
        .unwrap();
    let permission = crate::store::RemotePairPermission {
        app: true,
        ..no_permission
    };
    assert!(fixture
        .store
        .remote_pair_permission_set(computer, generation, no_permission, permission)
        .unwrap());
    let approval = ApprovalKey::parse(&phone_approval_key(5)).unwrap();
    let fingerprint = approval.fingerprint();
    let receive = |key| {
        fixture
            .store
            .own_app_key_receive(computer, generation, Ok(key), || true)
            .unwrap()
    };
    let (mut notices, ended, task) = watch_approval_keys(&fixture);
    let before = key_notice(&mut notices, "starting the watch").await;
    assert!(before.get("own_apps").is_none());
    assert_eq!(receive(Some(&approval)), Some(OwnAppOutcome::Kept));
    let after = key_notice(&mut notices, "the own app key").await;
    let owner = device_row(&after, computer);
    assert_no_approval_key(owner);
    assert_eq!(after["own_apps"][0]["computer"], owner["fingerprint"]);
    assert_eq!(after["own_apps"][0]["pairing_id"], owner["pairing_id"]);
    assert_eq!(after["own_apps"][0]["fleet_since_ms"], 0);
    assert_approval_public_key(&after["own_apps"][0], approval.as_bytes(), "p256_sec1");
    assert_eq!(fixture.read().await, after);
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    let watch = json!({"request":watch_request(), "notices":[before, after]});

    let runtime = fixture.runtime();
    let bus = response(
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&Principal::Reserved {
                module_id: "ckbus".into(),
            }),
            &request(),
        )
        .await,
    );
    assert!(bus.get("own_apps").is_none());
    runtime.refresh_roster_from_store().await;
    let inventory_request = json!({"method":crate::DEVICES_READ_OPERATION, "params":{}});
    let inventory = response(
        crate::devices_read::handle_value(
            Some(&runtime),
            Some(&Principal::Direct),
            &inventory_request,
            None,
            Some(Vec::new()),
        )
        .await,
    );
    assert_eq!(
        device_row(&inventory, computer)["own_app"],
        json!({"approval_key_fingerprint":fingerprint,"since_ms":0})
    );
    crate::remote_pair_runtime::own_app_key_sample(
        "devices-read.json",
        json!({"version":1,"request":inventory_request,"reply":inventory}),
    );

    let mut cases = vec![json!({"name":"computer_only", "reply":after})];
    let vouch = || {
        assert!(matches!(
            fixture
                .store
                .approval_key_vouch(
                    computer,
                    generation,
                    [7; 16],
                    *app.as_bytes(),
                    Some(&approval),
                    || true
                )
                .unwrap(),
            Some(Outcome::Stored { .. })
        ))
    };
    let set_since = |own, device| {
        db().execute("UPDATE own_app_keys SET fleet_since_ms = ?1", [own])
            .unwrap();
        db().execute("UPDATE consent_keys SET registered_ms = ?1, fleet_since_ms = ?1 WHERE peer_pubkey_hex = ?2", rusqlite::params![device, app.to_hex()]).unwrap();
    };
    fixture.pair(app, Some(DeviceClass::App));
    vouch();
    for (name, own, device) in [("own_app_first", 120, 130), ("paired_app_first", 120, 100)] {
        set_since(own, device);
        let reply = fixture.read().await;
        assert_eq!(device_row(&reply, app)["fleet_since_ms"], device);
        assert_eq!(reply["own_apps"][0]["fleet_since_ms"], own);
        cases.push(json!({"name":name, "reply":reply}));
    }
    // Load the same fixed history that a vault compares against these rows.
    let mut write = db();
    let tx = write.transaction().unwrap();
    tx.execute(
        "DELETE FROM consent_keys WHERE peer_pubkey_hex = ?1",
        [app.to_hex()],
    )
    .unwrap();
    tx.execute("INSERT INTO approval_key_removals (fingerprint, removed_ms, public_key) VALUES (?1, 150, ?2)", rusqlite::params![fingerprint, approval.as_bytes()]).unwrap();
    tx.commit().unwrap();
    fixture.store.roster_delete(app).unwrap();
    let reply = fixture.read().await;
    assert_eq!(reply["own_apps"][0]["fleet_since_ms"], 120);
    cases.push(json!({"name":"paired_app_removed", "removed_at_ms":150, "reply":reply}));
    fixture.pair(app, Some(DeviceClass::App));
    vouch();
    set_since(120, 300);
    let reply = fixture.read().await;
    assert_eq!(reply["own_apps"][0]["fleet_since_ms"], 120);
    assert_eq!(device_row(&reply, app)["fleet_since_ms"], 300);
    cases.push(json!({"name":"paired_app_returns", "removed_at_ms":150, "reply":reply}));
    assert_eq!(receive(None), Some(OwnAppOutcome::None));
    assert_eq!(
        fixture
            .store
            .approval_key_removed_after(&fingerprint)
            .unwrap(),
        Some(150)
    );
    let reply = fixture.read().await;
    assert!(reply.get("own_apps").is_none());
    assert_eq!(device_row(&reply, app)["fleet_since_ms"], 300);
    cases.push(json!({"name":"own_app_off", "reply":reply}));
    assert_eq!(receive(Some(&approval)), Some(OwnAppOutcome::Kept));
    assert!(fixture
        .store
        .remote_pair_permission_set(computer, generation, permission, no_permission)
        .unwrap());
    let reply = fixture.read().await;
    assert!(reply.get("own_apps").is_none());
    cases.push(json!({"name":"computer_loses_app_permission", "reply":reply}));
    crate::remote_pair_runtime::own_app_key_sample(
        "paired-devices.json",
        json!({"version":1,"request":request(),"cases":cases,"watch":watch,"ckbus":bus}),
    );
}

async fn phone_approval_key_cases() -> [Value; 2] {
    use crate::store::ConsentKeyRegistration;
    use sha2::{Digest, Sha256};

    let fixture = Fixture::for_vectors();
    let phone = key(1);
    let no_key = key(2);
    for peer in [phone, no_key] {
        fixture.pair(peer, Some(DeviceClass::Phone));
    }
    let counter = fixture.counter(phone);
    let (mut received, ended, task) = watch_approval_keys(&fixture);
    let initial = key_notice(&mut received, "starting the watch").await;
    assert_no_approval_key(device_row(&initial, phone));
    let register = |secret, time, expected| {
        let public_key = phone_approval_key(secret);
        let (state, pairing_id) = fixture
            .store
            .consent_key_register(phone, counter, &public_key, || time)
            .unwrap()
            .unwrap();
        assert_eq!(state, expected);
        assert_eq!(device_row(&initial, phone)["pairing_id"], pairing_id);
        hex::encode(Sha256::digest(public_key))
    };
    let first = register(42, 100, ConsentKeyRegistration::Registered);
    let registered = key_notice(&mut received, "registration").await;
    assert_eq!(
        device_row(&registered, phone)["approval_key_fingerprint"],
        first
    );
    assert_no_approval_key(device_row(&registered, no_key));
    let read = fixture.read().await;
    assert_eq!(registered, read);

    let second = register(43, 200, ConsentKeyRegistration::Replaced);
    let replaced = key_notice(&mut received, "replacement").await;
    assert_ne!(first, second);
    assert_eq!(
        device_row(&replaced, phone)["approval_key_fingerprint"],
        second
    );
    assert_eq!(device_row(&replaced, phone)["fleet_since_ms"], 200);
    assert_eq!(
        fixture.store.consent_key_remove(phone, counter).unwrap(),
        Some(true)
    );
    let removed = key_notice(&mut received, "removal").await;
    assert_eq!(removed, initial);
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    [
        json!({"name":"phone_approval_key_read", "request":request(), "reply":read}),
        json!({"name":"phone_approval_key_watch", "request":watch_request(), "notices":[initial, registered, replaced, removed]}),
    ]
}

/// Four phones: an iPhone and an Android phone, each with its proof and an
/// approval key, an Android phone without a key, and a phone without a proof.
/// Then Google withdraws the key of the second Android phone.
async fn phone_proof_cases() -> [Value; 2] {
    use crate::android_proof::{
        fixture::{list_json, passed_with_serials},
        ProofState,
    };
    use fed_core::app_attest::{AttestedKey, Environment};

    let fixture = Fixture::for_vectors();
    let [iphone, android, no_key, no_proof] = [1, 2, 3, 4].map(key);
    for peer in [iphone, android, no_key, no_proof] {
        fixture.pair(peer, Some(DeviceClass::Phone));
    }
    let app_attest = |environment| AttestedKey {
        public_key: [0x44; 65],
        counter: 3,
        environment,
    };
    for (peer, environment) in [
        (iphone, Environment::Production),
        // A development build has a valid proof that doesn't count.
        (no_proof, Environment::Development),
    ] {
        assert!(fixture
            .store
            .roster_set_attestation(peer, Some(&app_attest(environment)))
            .unwrap());
    }
    let now = fed_core::time::now_ms();
    fixture.store.android_put_list_for_test(now, &["ff"]);
    for (peer, serial) in [(android, "a1"), (no_key, "b2")] {
        let proof = passed_with_serials(vec![serial.to_owned()], now);
        assert_eq!(
            fixture.store.android_record_for_test(peer, &proof),
            ProofState::Accepted
        );
    }
    let certificates = crate::android_proof::fixture::kept_certificates("a1");
    for (peer, secret, certificates) in [(iphone, 42, None), (android, 43, Some(&certificates))] {
        let registered = fixture
            .store
            .phone_key_register(
                peer,
                fixture.counter(peer),
                &phone_approval_key(secret),
                certificates,
                // Google's list was fetched at the real time.
                || if certificates.is_some() { now } else { 100 },
            )
            .unwrap();
        assert!(matches!(
            registered,
            crate::store::PhoneKeyRegistration::Stored(..)
        ));
    }
    // The recorded examples have fixed times.
    rusqlite::Connection::open(fixture.root.join("store.db"))
        .unwrap()
        .execute(
            "UPDATE consent_keys SET registered_ms = 100, fleet_since_ms = 100",
            [],
        )
        .unwrap();

    let (mut received, ended, task) = watch_approval_keys(&fixture);
    let initial = key_notice(&mut received, "starting the watch").await;
    let kinds = |snapshot: &Value| {
        [iphone, android, no_key, no_proof]
            .map(|peer| device_row(snapshot, peer)["attested_by"].clone())
    };
    assert_eq!(
        kinds(&initial),
        ["app_attest", "android_key", "android_key", "none"].map(|kind| json!(kind))
    );
    assert_no_approval_key(device_row(&initial, no_key));
    assert_eq!(fixture.read().await, initial);

    let changes = fixture
        .store
        .android_install_list_for_test(&list_json(&["b2"]), now)
        .unwrap();
    assert_eq!(changes.len(), 1);
    let withdrawn = key_notice(&mut received, "the withdrawal").await;
    assert_eq!(
        kinds(&withdrawn),
        ["app_attest", "android_key", "none", "none"].map(|kind| json!(kind))
    );
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    [
        json!({"name":"phone_proofs_read", "request":request(), "reply":initial}),
        json!({"name":"phone_proofs_watch", "request":watch_request(), "notices":[initial, withdrawn]}),
    ]
}

/// The vault takes an Android phone's approval key from this row alone. The row
/// loses it with the phone's proof, and also when Google's list names one of
/// the key's own certificates.
#[tokio::test]
async fn vault_loses_an_android_phones_approval_key_with_its_proof_or_its_certificates() {
    use crate::android_proof::fixture::{
        kept_certificates, list_json, passed, APPROVAL_SERIAL, OTHER_SERIAL, SERIAL,
    };

    for (listed, attested_by) in [(SERIAL, "none"), (APPROVAL_SERIAL, "android_key")] {
        let fixture = Fixture::new();
        let phone = key(1);
        fixture.pair(phone, Some(DeviceClass::Phone));
        let now = fed_core::time::now_ms();
        fixture
            .store
            .android_put_list_for_test(now, &[OTHER_SERIAL]);
        fixture.store.android_record_for_test(phone, &passed(now));
        fixture
            .store
            .phone_key_register(
                phone,
                fixture.counter(phone),
                &phone_approval_key(43),
                Some(&kept_certificates(APPROVAL_SERIAL)),
                || now,
            )
            .unwrap();
        let (mut received, ended, task) = watch_approval_keys(&fixture);
        let before = key_notice(&mut received, "starting the watch").await;
        let row = device_row(&before, phone);
        assert_approval_public_key(row, &phone_approval_key(43), "p256_sec1");
        assert_eq!(row["attested_by"], "android_key");

        fixture
            .store
            .android_install_list_for_test(&list_json(&[listed]), now)
            .unwrap();
        let after = key_notice(&mut received, listed).await;
        let row = device_row(&after, phone);
        assert_no_approval_key(row);
        assert_eq!(row["attested_by"], attested_by);
        assert_eq!(fixture.read().await, after);
        ended.cancel();
        assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    }
}

async fn app_approval_key_watch_case() -> Value {
    use crate::approval_public_key::{fixture::SPKI, ApprovalKey};
    use fed_core::approval_key::{Outcome, State};

    let fixture = Fixture::for_vectors();
    let app = key(3);
    let computer = key(4);
    fixture.pair(app, Some(DeviceClass::App));
    fixture.pair(computer, Some(DeviceClass::Computer));
    let generation = allow_app_vouches(&fixture, computer);
    let counter = fixture.counter(app);
    let (mut received, ended, task) = watch_approval_keys(&fixture);
    let initial = key_notice(&mut received, "starting the watch").await;
    assert_no_approval_key(device_row(&initial, app));
    let mut notices = vec![initial.clone()];

    let p256 = phone_approval_key(43);
    for (bytes, form, state, sequence, change) in [
        (
            p256.as_slice(),
            "p256_sec1",
            State::Registered,
            1_u8,
            "vouching for the app key",
        ),
        (
            SPKI,
            "rsa2048_spki",
            State::Replaced,
            2,
            "replacing the app key",
        ),
    ] {
        let outcome = fixture
            .store
            .approval_key_vouch(
                computer,
                generation,
                [sequence; 16],
                *app.as_bytes(),
                ApprovalKey::parse(bytes).as_ref(),
                || true,
            )
            .unwrap();
        assert!(matches!(outcome, Some(Outcome::Stored { state: actual, .. }) if actual == state));
        let mut notice = key_notice(&mut received, change).await;
        let row = device_row(&notice, app);
        assert_approval_public_key(row, bytes, form);
        assert_eq!(row["approval_key_source"], "vouched");
        assert_eq!(row["fleet_records"], true);
        assert!(row["fleet_since_ms"].is_u64());
        assert_eq!(notice, fixture.read().await);
        // Vouching uses wall time. Use fixed times in the recorded examples.
        for row in notice["devices"].as_array_mut().unwrap() {
            if row["fingerprint"] == app.fingerprint() {
                row["fleet_since_ms"] = json!(100 * u64::from(sequence));
            }
        }
        notices.push(notice);
    }
    assert_eq!(
        fixture.store.consent_key_remove(app, counter).unwrap(),
        Some(true)
    );
    let removed = key_notice(&mut received, "removing the app key").await;
    assert_eq!(removed, initial);
    notices.push(removed);
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    json!({"name":"paired_desktop_approval_key_watch", "request":watch_request(), "notices":notices})
}

/// The watch re-reads when its inputs change, not on a timer: with nothing
/// changing it does not read again, however short its notice interval.
#[tokio::test]
async fn watch_does_not_reread_while_nothing_changes() {
    use tokio_util::sync::CancellationToken;
    let fixture = Fixture::new();
    let peer = key(21);
    fixture.pair(peer, Some(DeviceClass::Computer));
    let runtime = fixture.runtime_with_sharing(vault_registry(&fixture));
    let (send, mut received) = tokio::sync::mpsc::channel(16);
    let ended = CancellationToken::new();
    let cancel = ended.clone();
    let serving = Arc::clone(&runtime);
    let keypair = Arc::clone(&fixture.keypair);
    let task = tokio::spawn(async move {
        serve_watch(
            Some(&serving),
            Some(&keypair),
            Some(&caller()),
            &watch_request(),
            |bytes| std::future::ready(send.try_send(bytes).is_ok()),
            cancel.cancelled(),
            Duration::from_millis(25),
            crate::devices_watch::SIGNALLED_BACKSTOP,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(30), received.recv())
        .await
        .unwrap()
        .unwrap();
    let after_first = runtime.inventory_read_count();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let reads = runtime.inventory_read_count() - after_first;
    assert!(reads <= 1, "an idle watch read {reads} times in 500 ms");
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

async fn watch_once(
    fixture: &Fixture,
    runtime: Option<&Arc<RendezvousRuntime>>,
    principal: Option<&Principal>,
    value: &Value,
) -> Value {
    let mut notices = Vec::new();
    let outcome = serve_watch(
        runtime,
        Some(&fixture.keypair),
        principal,
        value,
        |bytes| {
            notices.push(serde_json::from_slice::<Value>(&bytes).unwrap());
            std::future::ready(false)
        },
        std::future::pending(),
        crate::devices_watch::NOTICE_INTERVAL,
        crate::devices_watch::SIGNALLED_BACKSTOP,
    )
    .await;
    match outcome {
        HandlerOutcome::Streamed => json!({"notices": notices}),
        refusal => {
            assert!(notices.is_empty(), "refusals must precede any notice");
            response(refusal)
        }
    }
}

#[tokio::test]
async fn watch_initial_snapshot_equals_read_and_checks_the_same_refusals_in_order() {
    let fixture = Fixture::new();
    fixture.pair(key(19), Some(DeviceClass::Computer));
    let runtime = fixture.runtime();
    let read = response(
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&caller()),
            &request(),
        )
        .await,
    );
    assert_eq!(
        watch_once(&fixture, Some(&runtime), Some(&caller()), &watch_request()).await,
        json!({"notices": [read]})
    );
    for principal in [
        None,
        Some(Principal::Direct),
        Some(Principal::Unverified),
        Some(Principal::Reserved {
            module_id: "occipital".into(),
        }),
        Some(Principal::Reserved {
            module_id: "prefrontal".into(),
        }),
    ] {
        let mut forged = watch_request();
        forged["caller"] = json!("reserved:claustrum");
        assert_eq!(
            watch_once(&fixture, Some(&runtime), principal.as_ref(), &forged).await["code"],
            "fed_not_authorized"
        );
        forged["params"] = json!({"extra": true});
        assert_eq!(
            watch_once(&fixture, None, principal.as_ref(), &forged).await["code"],
            "fed_bad_request"
        );
    }
    for params in [
        json!(null),
        json!([]),
        json!(""),
        json!(0),
        json!(false),
        json!({"extra":1}),
    ] {
        let mut bad = watch_request();
        bad["params"] = params;
        assert_eq!(
            watch_once(&fixture, Some(&runtime), Some(&caller()), &bad).await["code"],
            "fed_bad_request"
        );
    }
    assert_eq!(
        watch_once(&fixture, None, Some(&caller()), &watch_request()).await["code"],
        "fed_not_ready"
    );
    let missing_identity = serve_watch(
        Some(&runtime),
        None,
        Some(&caller()),
        &watch_request(),
        |_| async { panic!("no notice without identity") },
        std::future::pending(),
        crate::devices_watch::NOTICE_INTERVAL,
        crate::devices_watch::SIGNALLED_BACKSTOP,
    )
    .await;
    assert_eq!(response(missing_identity)["code"], "fed_not_ready");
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
async fn only_daemon_stamped_inventory_readers_are_allowed() {
    let fixture = Fixture::new();
    fixture.set_membership(SAMPLE_MEMBERSHIP);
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
        json!({"devices": [], "tombstones": [], "self": {"static_public_key_hex": fixture.keypair.public().to_hex(), "membership": SAMPLE_MEMBERSHIP}}),
    );
    for principal in [
        None,
        Some(Principal::Direct),
        Some(Principal::Unverified),
        Some(Principal::Reserved {
            module_id: "occipital".into(),
        }),
        Some(Principal::Reserved {
            module_id: "prefrontal".into(),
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
    fixture.set_membership(SAMPLE_MEMBERSHIP);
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
        json!({"devices": [], "tombstones": [], "self": {"static_public_key_hex": fixture.keypair.public().to_hex(), "membership": SAMPLE_MEMBERSHIP}})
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
    let devices = read_devices(
        &fixture.store,
        &fixture.loaded_registry(),
        "claustrum",
        |peer| peer == key(9),
    )
    .unwrap()
    .unwrap()
    .devices;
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
    assert_eq!(first, Some(format!("{}:1", fixture.store.incarnation())));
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
fn cli_repair_clears_only_that_peers_other_switches_and_enables_automatic_shares() {
    let fixture = Fixture::new();
    let peer = key(17);
    let other = key(18);
    let approved = ["federation.remote_token".to_string()]
        .into_iter()
        .collect();
    for key in [peer, other] {
        fixture.pair(key, Some(DeviceClass::Computer));
        assert!(fixture
            .store
            .sharing_set(key, "claustrum", "vault", Some(&approved))
            .unwrap());
        assert!(fixture
            .store
            .sharing_set(key, "other", "files", Some(&approved))
            .unwrap());
    }
    assert!(fixture
        .store
        .sharing_set(peer, "engram", "backup-join", None)
        .unwrap());
    assert_eq!(
        fixture.store.sharing_approvals(peer).unwrap()[&("engram".into(), "backup-join".into())],
        crate::sharing::Approval::Off
    );
    let before = fixture.store.roster_ceremony_counter(peer).unwrap();
    fixture.pair(peer, Some(DeviceClass::Computer));
    assert_ne!(fixture.store.roster_ceremony_counter(peer).unwrap(), before);
    // Re-pairing keeps only the automatic shares, each with its own policy.
    let approvals = fixture.store.sharing_approvals(peer).unwrap();
    assert_eq!(
        approvals.len(),
        6,
        "other switches must not survive re-pairing"
    );
    assert!(!approvals.contains_key(&("other".into(), "files".into())));
    assert_eq!(
        approvals[&("astrocyte".into(), "spending-figures".into())],
        crate::sharing::Approval::Snapshot(BTreeSet::from(["spend.share.read".into()]))
    );
    assert_eq!(
        approvals[&("engram".into(), "backup-join".into())],
        crate::sharing::Approval::Snapshot(BTreeSet::from([
            "engram.join_request".into(),
            "engram.join_status".into(),
        ]))
    );
    assert_eq!(
        approvals[&("claustrum".into(), "vault".into())],
        crate::sharing::Approval::AllDeclared
    );
    assert_eq!(
        approvals[&("ckbus".into(), "hub".into())],
        crate::sharing::Approval::Snapshot(BTreeSet::from([
            "ckbus.hub_leaf_issue".into(),
            "ckbus.hub_status".into()
        ]))
    );
    assert_eq!(
        approvals[&("entorhinal".into(), "hub-move".into())],
        crate::sharing::Approval::Snapshot(BTreeSet::from(["hub.move_status".into()]))
    );
    assert_eq!(
        approvals[&("prefrontal".into(), "alfonso-coordination".into())],
        crate::sharing::Approval::Snapshot(BTreeSet::from([
            "fleet.board_item".into(),
            "fleet.waits_on".into(),
            "fleet.workspace_read".into(),
        ]))
    );
    // The other computer keeps its automatic shares and its own files switch.
    assert_eq!(fixture.store.sharing_approvals(other).unwrap().len(), 7);
}

#[test]
fn qr_repair_clears_switches_in_the_counter_bumping_grant() {
    use crate::{
        qr_pairing::now_ms, runtime::qr_pairing_tests::Fixture as QrFixture, store::qr_cli_confirm,
    };
    let fixture = QrFixture::new();
    let words = "river apple cloud lamp";
    let pair = || {
        let id = fixture.open();
        assert!(fixture
            .store
            .qr_claim(id, fixture.phone, "192.0.2.1:80", now_ms())
            .unwrap());
        assert!(fixture
            .store
            .qr_pending(id, &fed_core::pairing::typed_words_audit_hash(words))
            .unwrap());
        assert_eq!(
            qr_cli_confirm(&fixture.path, id, words, now_ms()).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    };
    pair();
    let direct = || {
        let snapshot = fixture.store.paired_devices_account_snapshot(true).unwrap();
        let row = snapshot
            .devices
            .iter()
            .find(|row| row.device.key == fixture.phone)
            .unwrap();
        assert!(row.direct_pairing);
        row.device.ceremony_counter
    };
    let approved = ["federation.secret_use".to_string()].into_iter().collect();
    assert!(fixture
        .store
        .sharing_set(fixture.phone, "claustrum", "vault", Some(&approved))
        .unwrap());
    let counter = direct();
    pair();
    let repaired = direct();
    assert_ne!(repaired, counter);
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT ceremony_counter FROM direct_phone_pairings WHERE peer_pubkey_hex = ?1",
            [fixture.phone.to_hex()],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        i64::try_from(repaired).unwrap()
    );
    assert_eq!(direct_pairing_count(&conn), 1);
    assert!(
        fixture
            .store
            .sharing_approvals(fixture.phone)
            .unwrap()
            .is_empty(),
        "QR re-pair must clear every switch"
    );
}

#[test]
fn pairing_id_changes_across_trust_import_even_when_counter_repeats() {
    let fixture = Fixture::new();
    let peer = key(15);
    fixture.seed_code_pairing(&[peer]);
    fixture.grant_code(peer, DeviceClass::Phone, false);
    let devices = fixture.devices();
    assert_eq!(devices[0].direct_pairing, Some(true));
    let original_id = devices[0].pairing_id.clone();
    let original_incarnation = fixture.store.incarnation().to_string();
    let keypair = Arc::clone(&fixture.keypair);
    let root = fixture.close();
    let exported = export_trust_document(&root.join("store.db")).unwrap();
    let document: Value = serde_json::from_slice(&exported.bytes).unwrap();
    assert!(document["tables"].get("direct_phone_pairings").is_none());
    let imported_root = root.join("imported");
    std::fs::create_dir(&imported_root).unwrap();
    drop(FedStore::open(&descriptor(&imported_root)).unwrap());
    // Even a leftover fact without a roster row must not survive the import.
    let conn = rusqlite::Connection::open(imported_root.join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO direct_phone_pairings VALUES (?1, 1)",
        [peer.to_hex()],
    )
    .unwrap();
    import_trust_document(&exported.bytes, &imported_root, None).unwrap();
    assert_eq!(direct_pairing_count(&conn), 0);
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
    assert_eq!(imported.devices()[0].direct_pairing, None);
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
    assert_eq!(imported.devices()[0].direct_pairing, None);
    drop(conn);
    drop(imported);
    std::fs::remove_dir_all(root).ok();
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
        json!({"devices": [], "tombstones": [], "self": {"static_public_key_hex": fixture.keypair.public().to_hex(), "membership": first["self"]["membership"]}}),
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
async fn tombstones_include_every_class_and_absent_roster_but_not_local_unpairs() {
    let fixture = Fixture::new();
    assert_eq!(fixture.read().await["tombstones"], json!([]));
    for (byte, class) in [
        (1, Some(DeviceClass::Computer)),
        (2, Some(DeviceClass::Phone)),
        (3, Some(DeviceClass::Sim)),
        (4, None),
        (5, Some(DeviceClass::Computer)),
        (6, Some(DeviceClass::Computer)),
    ] {
        fixture.pair(key(byte), class);
    }
    fixture.store.roster_delete(key(5)).unwrap();
    fixture.store.roster_delete(key(6)).unwrap();
    assert_eq!(fixture.read().await["tombstones"], json!([]));
    let records = [
        tombstone(key(1), 7, None, 100),
        tombstone(key(2), 8, Some(9), 200),
        tombstone(key(3), 10, Some(11), 300),
        tombstone(key(4), 12, Some(13), 400),
        tombstone(key(6), 14, Some(15), 500),
    ];
    for record in &records {
        fixture.store.rdv_append_tombstone(record).unwrap();
    }
    assert!(fixture.store.roster_entry(key(6)).unwrap().is_none());
    let mut expected = vec![
        json!({"fingerprint":key(1).fingerprint(), "removal_id":"100:permanent:7"}),
        json!({"fingerprint":key(2).fingerprint(), "removal_id":"200:9:8"}),
        json!({"fingerprint":key(3).fingerprint(), "removal_id":"300:11:10"}),
        json!({"fingerprint":key(4).fingerprint(), "removal_id":"400:13:12"}),
        json!({"fingerprint":key(6).fingerprint(), "removal_id":"500:15:14"}),
    ];
    expected.sort_by(|a, b| a["fingerprint"].as_str().cmp(&b["fingerprint"].as_str()));
    let reply = fixture.read().await;
    assert_eq!(reply["devices"], json!([]));
    assert_eq!(reply["tombstones"], json!(expected));

    fixture
        .store
        .rdv_record_supersession(key(2), 9, "equal", 1)
        .unwrap();
    assert!(fixture.store.rdv_is_tombstoned(key(2)).unwrap());
    assert_eq!(fixture.read().await["tombstones"], json!(expected));
    fixture
        .store
        .rdv_record_supersession(key(2), 10, "later", 2)
        .unwrap();
    fixture
        .store
        .rdv_record_supersession(key(1), 99, "later", 3)
        .unwrap();
    assert!(!fixture.store.rdv_is_tombstoned(key(2)).unwrap());
    assert!(fixture.store.rdv_is_tombstoned(key(1)).unwrap());
    expected.retain(|item| item["fingerprint"] != key(2).fingerprint());
    assert_eq!(fixture.read().await["tombstones"], json!(expected));
}

#[tokio::test]
async fn removal_id_uses_payload_fields_not_stored_serialization() {
    let fixture = Fixture::new();
    let record = tombstone(key(1), 41, Some(73), 101);
    fixture.store.rdv_append_tombstone(&record).unwrap();
    let before = fixture.read().await;
    assert_eq!(
        before["tombstones"],
        json!([
            {"fingerprint":key(1).fingerprint(), "removal_id":"101:73:41"}
        ])
    );
    let compact = serde_json::to_string(&record).unwrap();
    let replay = serde_json::to_string_pretty(&serde_json::to_value(&record).unwrap()).unwrap();
    assert_ne!(compact, replay);
    assert_eq!(
        serde_json::from_str::<LocalTombstoneRecord>(&replay).unwrap(),
        record
    );
    let conn = rusqlite::Connection::open(fixture.root.join("store.db")).unwrap();
    assert_eq!(
        conn.execute(
            "UPDATE rdv_tombstones SET record_json = ?1 WHERE x25519_pubkey_hex = ?2",
            rusqlite::params![replay, key(1).to_hex()],
        )
        .unwrap(),
        1
    );
    fixture.store.rdv_append_tombstone(&record).unwrap();
    assert_eq!(fixture.read().await["tombstones"], before["tombstones"]);
}

#[tokio::test]
async fn tombstone_selection_is_insertion_order_independent_and_ids_include_revoke_generation() {
    let records = [
        tombstone(key(1), 1, Some(100), 1),
        tombstone(key(1), 2, None, 20),
        tombstone(key(1), 3, None, 10),
        tombstone(key(2), 4, Some(8), 1),
        tombstone(key(2), 5, Some(9), 50),
        tombstone(key(2), 6, Some(9), 40),
        tombstone(key(2), 7, Some(9), 40),
    ];
    let forward = Fixture::new();
    let reverse = Fixture::new();
    for record in &records {
        forward.store.rdv_append_tombstone(record).unwrap();
    }
    for record in records.iter().rev() {
        reverse.store.rdv_append_tombstone(record).unwrap();
    }
    let mut expected = vec![
        json!({"fingerprint":key(1).fingerprint(), "removal_id":"10:permanent:3"}),
        json!({"fingerprint":key(2).fingerprint(), "removal_id":"40:9:6"}),
    ];
    expected.sort_by(|a, b| a["fingerprint"].as_str().cmp(&b["fingerprint"].as_str()));
    assert_eq!(forward.read().await["tombstones"], json!(expected));
    assert_eq!(reverse.read().await["tombstones"], json!(expected));

    let shared_fields = Fixture::new();
    shared_fields
        .store
        .rdv_append_tombstone(&records[6])
        .unwrap();
    assert_eq!(
        shared_fields.read().await["tombstones"],
        json!([
            {"fingerprint":key(2).fingerprint(), "removal_id":"40:9:7"}
        ])
    );
    shared_fields
        .store
        .rdv_append_tombstone(&records[5])
        .unwrap();
    assert_eq!(
        shared_fields.read().await["tombstones"],
        json!([
            {"fingerprint":key(2).fingerprint(), "removal_id":"40:9:6"}
        ])
    );
}

#[tokio::test]
async fn watch_observes_tombstone_append_and_supersession_without_roster_changes() {
    use tokio_util::sync::CancellationToken;
    let fixture = Fixture::new();
    let runtime = fixture.runtime();
    let serving = Arc::clone(&runtime);
    let keypair = Arc::clone(&fixture.keypair);
    let (send, mut received) = tokio::sync::mpsc::channel(8);
    let ended = CancellationToken::new();
    let cancel = ended.clone();
    let task = tokio::spawn(async move {
        serve_watch(
            Some(&serving),
            Some(&keypair),
            Some(&caller()),
            &watch_request(),
            |bytes| {
                std::future::ready(
                    send.try_send(serde_json::from_slice::<Value>(&bytes).unwrap())
                        .is_ok(),
                )
            },
            cancel.cancelled(),
            Duration::from_millis(25),
            crate::devices_watch::SIGNALLED_BACKSTOP,
        )
        .await
    });
    async fn next(received: &mut tokio::sync::mpsc::Receiver<Value>) -> Value {
        tokio::time::timeout(Duration::from_secs(30), received.recv())
            .await
            .unwrap()
            .unwrap()
    }
    let initial = next(&mut received).await;
    assert_eq!(initial["devices"], json!([]));
    assert_eq!(initial["tombstones"], json!([]));
    fixture
        .store
        .rdv_append_tombstone(&tombstone(key(1), 2, Some(3), 100))
        .unwrap();
    let removed = next(&mut received).await;
    assert_eq!(removed["devices"], initial["devices"]);
    assert_eq!(
        removed["tombstones"],
        json!([
            {"fingerprint":key(1).fingerprint(), "removal_id":"100:3:2"}
        ])
    );
    assert_eq!(removed, fixture.read().await);
    fixture
        .store
        .rdv_record_supersession(key(1), 4, "new-enrollment", 1)
        .unwrap();
    assert_eq!(next(&mut received).await, initial);
    assert!(!fixture.store.rdv_is_tombstoned(key(1)).unwrap());
    assert!(fixture.store.roster_entry(key(1)).unwrap().is_none());
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
}

#[tokio::test]
async fn vectors_match_production() {
    fn unchanged_response(outcome: HandlerOutcome, name: &str) -> Value {
        let published: Value = serde_json::from_str(include_str!(
            "../../../../test-vectors/paired-devices-v2/cases.json"
        ))
        .unwrap();
        let expected = &published["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap()["reply"];
        let reply = response(outcome);
        assert_eq!(
            serde_json::to_vec(&without_membership(without_attested_by(reply.clone()))).unwrap(),
            serde_json::to_vec(expected).unwrap(),
            "claustrum reply bytes changed: {name}"
        );
        reply
    }
    let fixture = Fixture::for_vectors();
    let runtime = fixture.runtime_with_sharing(vault_registry(&fixture));
    let mut cases = Vec::new();
    cases.push(json!({
        "name": "empty", "request": request(),
        "reply": unchanged_response(handle_value(Some(&runtime), Some(&fixture.keypair), Some(&caller()), &request()).await, "empty"),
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
    approve(
        &fixture,
        key(3),
        "claustrum",
        "vault",
        "federation.remote_token",
    );
    approve(&fixture, key(3), "claustrum", "stale", "old_operation");
    approve(&fixture, key(3), "other", "files", "files_read");
    cases.push(json!({
        "name": "all_classes", "request": request(), "peers": peers,
        "reply": unchanged_response(handle_value(Some(&runtime), Some(&fixture.keypair), Some(&caller()), &request()).await, "all_classes"),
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
    for (name, principal, value) in [
        ("watch_initial", Some(caller()), watch_request()),
        (
            "watch_wrong_caller",
            Some(Principal::Direct),
            watch_request(),
        ),
        ("watch_occipital", Some(occipital), watch_request()),
        ("watch_missing_caller", None, watch_request()),
        (
            "watch_nonempty_params",
            Some(caller()),
            json!({"method":PAIRED_DEVICES_WATCH_OPERATION,"params":{"extra":1}}),
        ),
        (
            "watch_missing_params",
            Some(caller()),
            json!({"method":PAIRED_DEVICES_WATCH_OPERATION}),
        ),
        (
            "watch_bad_params_before_caller",
            Some(Principal::Direct),
            json!({"method":PAIRED_DEVICES_WATCH_OPERATION,"params":null}),
        ),
    ] {
        let reply = watch_once(&fixture, Some(&runtime), principal.as_ref(), &value).await;
        let mut case = json!({"name": name, "request": value, "reply": reply});
        if let Some(principal) = principal {
            case["caller"] = match principal {
                Principal::Reserved { module_id } => json!(format!("reserved:{module_id}")),
                Principal::Direct => json!("direct"),
                _ => unreachable!(),
            };
        } else {
            case["caller"] = Value::Null;
        }
        cases.push(case);
    }
    cases.push(json!({"name":"watch_not_ready", "request":watch_request(),
        "reply":watch_once(&fixture, None, Some(&caller()), &watch_request()).await}));
    fixture.pair(key(5), Some(DeviceClass::Computer));
    fixture.store.roster_delete(key(5)).unwrap();
    let records = [
        tombstone(key(1), 2, None, 1000),
        tombstone(key(2), 3, Some(5), 2000),
        tombstone(key(5), 4, Some(7), 3000),
    ];
    for record in &records {
        fixture.store.rdv_append_tombstone(record).unwrap();
    }
    cases.push(json!({"name":"tombstones", "request":request(), "tombstone_records":records,
        "reply":unchanged_response(handle_value(Some(&runtime), Some(&fixture.keypair), Some(&caller()), &request()).await, "tombstones")}));
    cases.push(json!({"name":"watch_tombstones", "request":watch_request(),
        "reply":watch_once(&fixture, Some(&runtime), Some(&caller()), &watch_request()).await}));
    let previous: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/paired-devices-v2/cases.json"
    ))
    .unwrap();
    for old in previous["cases"].as_array().unwrap() {
        if old["reply"].get("code").is_none() {
            let current = cases
                .iter()
                .find(|case| case["name"] == old["name"])
                .unwrap();
            assert_eq!(
                serde_json::to_vec(&without_membership(without_attested_by(
                    current["reply"].clone()
                )))
                .unwrap(),
                serde_json::to_vec(&old["reply"]).unwrap(),
                "claustrum success bytes must remain unchanged: {}",
                old["name"]
            );
        }
    }
    let ckbus = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    cases.push(json!({"name":"ckbus_read", "caller":"reserved:ckbus", "request":request(),
        "reply":response(handle_value(Some(&runtime), Some(&fixture.keypair), Some(&ckbus), &request()).await)}));
    cases.push(
        json!({"name":"ckbus_watch", "caller":"reserved:ckbus", "request":watch_request(),
        "reply":watch_once(&fixture, Some(&runtime), Some(&ckbus), &watch_request()).await}),
    );
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&without_membership(without_attested_by(
            json!({"version":3, "caller":"reserved:claustrum", "cases":cases})
        )))
        .unwrap()
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/paired-devices-v3/cases.json");
    if std::env::var_os("UPDATE_PAIRED_DEVICES_VECTORS").is_some() {
        use sha2::{Digest, Sha256};
        // Build checkouts keep tracked files read-only; return generated bytes
        // from an untracked output directory instead.
        let output = std::env::var_os("PAIRED_DEVICES_VECTOR_OUTPUT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| path.parent().unwrap().to_path_buf());
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &generated).unwrap();
        let readme = std::fs::read(path.with_file_name("README.md")).unwrap();
        let sums = format!(
            "{}  README.md\n{}  cases.json\n",
            hex::encode(Sha256::digest(readme)),
            hex::encode(Sha256::digest(generated.as_bytes()))
        );
        std::fs::write(output.join("SHA256SUMS"), sums).unwrap();
        return;
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), generated,
        "regenerate with UPDATE_PAIRED_DEVICES_VECTORS=1 cargo test -p fed-runtime --lib paired_devices_read::tests::vectors_match_production -- --exact --nocapture");

    cases.extend(local_approval_key_cases().await);
    let paired_app = desktop_app_paired_devices_cases_for_key(
        crate::approval_public_key::fixture::SPKI,
        crate::approval_public_key::fixture::FINGERPRINT,
    )
    .await;
    cases.push(
        json!({"name":"paired_desktop_approval_key", "request":request(),
        "device_before":paired_app["without_key"], "device_after":paired_app["with_key"],
        "device_after_permission_removed":paired_app["without_fleet_permission"]}),
    );
    if check_approval_key_vectors(&cases, 4) {
        return;
    }

    cases.extend(phone_approval_key_cases().await);
    if check_approval_key_vectors(&cases, 5) {
        return;
    }

    cases.push(app_approval_key_watch_case().await);
    if check_approval_key_vectors(&cases, 6) {
        return;
    }

    cases.extend(phone_proof_cases().await);
    if check_approval_key_vectors(&cases, 7) {
        return;
    }

    let (removed_cases, account_cases) = removed_from_account_cases().await;
    cases.extend(removed_cases);
    if check_approval_key_vectors(&cases, 8) {
        return;
    }

    cases.extend(returned_cases().await);
    if check_approval_key_vectors(&cases, 9) {
        return;
    }
    if check_approval_key_vectors(&cases, 10) {
        return;
    }
    check_approval_key_vectors(&account_cases, 12);
}

#[tokio::test]
async fn direct_pairing_vectors_match_production() {
    let fixture = Fixture::for_vectors();
    let [direct, unproven, sim, app] = [41, 42, 43, 44].map(key);
    fixture.seed_code_pairing(&[direct, unproven, sim, app]);
    fixture.pair(unproven, Some(DeviceClass::Phone));
    let unproven_counter = fixture.counter(unproven);
    fixture.grant_code(unproven, DeviceClass::Phone, true);
    assert_eq!(fixture.counter(unproven), unproven_counter);
    fixture.grant_code(direct, DeviceClass::Phone, false);
    fixture.grant_code(sim, DeviceClass::Sim, false);
    fixture.grant_code(app, DeviceClass::App, false);
    let conn = rusqlite::Connection::open(fixture.root.join("store.db")).unwrap();
    assert_eq!(direct_pairing_count(&conn), 1);

    let reply = fixture.read().await;
    assert_eq!(device_row(&reply, direct)["direct_pairing"], true);
    assert_eq!(device_row(&reply, direct)["attested_by"], "none");
    assert_no_approval_key(device_row(&reply, direct));
    assert_eq!(device_row(&reply, unproven)["attested_by"], "app_attest");
    for peer in [unproven, sim, app] {
        assert!(device_row(&reply, peer).get("direct_pairing").is_none());
    }
    let runtime = fixture.runtime();
    let watch = watch_once(&fixture, Some(&runtime), Some(&caller()), &watch_request()).await;
    assert_eq!(watch["notices"], json!([reply]));
    let ckbus = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    let ckbus_read = response(
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&ckbus),
            &request(),
        )
        .await,
    );
    let ckbus_watch = watch_once(&fixture, Some(&runtime), Some(&ckbus), &watch_request()).await;
    assert_eq!(
        device_row(&ckbus_read, direct),
        &json!({"fingerprint": direct.fingerprint(), "class": "phone"})
    );
    assert_eq!(ckbus_watch["notices"], json!([ckbus_read]));
    let cases = [
        json!({"name":"direct_pairing_read", "request":request(), "reply":reply}),
        json!({"name":"direct_pairing_watch", "request":watch_request(), "reply":watch}),
        json!({"name":"ckbus_read", "caller":"reserved:ckbus", "request":request(), "reply":ckbus_read}),
        json!({"name":"ckbus_watch", "caller":"reserved:ckbus", "request":watch_request(), "reply":ckbus_watch}),
    ];
    check_approval_key_vectors(&cases, 11);
}

fn direct_pairing_count(conn: &rusqlite::Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM direct_phone_pairings", [], |row| {
        row.get(0)
    })
    .unwrap()
}

/// A computer is removed from the account, joins it again, is paired again and removed again.
async fn returned_cases() -> [Value; 3] {
    let fixture = Fixture::for_vectors();
    let (computer, other) = (key(1), key(2));
    for peer in [computer, other] {
        fixture.pair(peer, Some(DeviceClass::Computer));
    }
    let remove = |generation, supersession, issued_at_ms| {
        let removal = tombstone(computer, generation, Some(supersession), issued_at_ms);
        fixture.store.rdv_append_tombstone(&removal).unwrap();
        json!([{
            "fingerprint": computer.fingerprint(),
            "removal_id": format!("{issued_at_ms}:{supersession}:{generation}"),
        }])
    };
    let listed = |notice: &Value| -> Vec<String> {
        let devices = notice["devices"].as_array().unwrap();
        let mut listed: Vec<_> = devices
            .iter()
            .map(|device| device["fingerprint"].as_str().unwrap().to_owned())
            .collect();
        listed.sort();
        listed
    };
    let only_other = [other.fingerprint()];
    let mut both = [computer.fingerprint(), other.fingerprint()];
    both.sort();

    let (mut received, ended, task) = watch_approval_keys(&fixture);
    let paired = key_notice(&mut received, "starting the watch").await;
    assert_eq!(listed(&paired), both);
    assert_eq!(paired.get("returned"), None, "it was never removed");

    let first = remove(2, 10, 1_000);
    let removed = key_notice(&mut received, "the removal").await;
    assert_eq!(listed(&removed), only_other);
    assert_eq!(removed["tombstones"], first);
    assert_eq!(removed.get("returned"), None);

    let row = RegistryRow {
        x25519_pubkey_hex: computer.to_hex(),
        ed25519_pubkey_hex: "22".repeat(32),
        name: "computer".into(),
        platform: "test".into(),
        capabilities: Vec::new(),
        candidates: Vec::new(),
        last_seen_ms: DecimalString::from(1),
        online: true,
        reenrolled_after_tombstone: true,
        enrollment_id: "enrollment-again".into(),
        supersession_generation: Some(DecimalString::from(11)),
    };
    fixture.runtime().apply_registry_row(&row, 1).await.unwrap();
    let joined = key_notice(&mut received, "the new enrollment").await;
    assert_eq!(listed(&joined), only_other, "it has to be paired again");
    assert_eq!(joined["tombstones"], json!([]));
    assert_eq!(joined.get("returned"), None, "not before it's paired again");

    fixture.pair(computer, Some(DeviceClass::Computer));
    // The pairing came from another process, which can't signal this one.
    fixture.store.management_signals.pairing_changed();
    let back = key_notice(&mut received, "the new pairing").await;
    assert_eq!(listed(&back), both);
    assert_eq!(back["tombstones"], json!([]));
    assert_eq!(back["returned"], first);
    assert_eq!(back, fixture.read().await);
    let ckbus = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    let ckbus_read = response(
        handle_value(
            Some(&fixture.runtime()),
            Some(&fixture.keypair),
            Some(&ckbus),
            &request(),
        )
        .await,
    );
    assert_eq!(ckbus_read.get("returned"), None, "it's for the vault only");

    let second = remove(3, 12, 5_000);
    let removed_again = key_notice(&mut received, "the second removal").await;
    assert_eq!(listed(&removed_again), only_other);
    assert_eq!(removed_again["tombstones"], second);
    assert_eq!(removed_again.get("returned"), None);
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    [
        json!({"name":"returned_read", "request":request(), "reply":back}),
        json!({"name":"returned_ckbus_read", "caller":"reserved:ckbus", "request":request(), "reply":ckbus_read}),
        json!({"name":"returned_watch", "request":watch_request(), "notices":[paired, removed, joined, back, removed_again]}),
    ]
}

#[test]
fn a_removal_is_over_only_for_a_paired_device_and_only_for_the_vault() {
    let (paired, removed) = ("cd".repeat(16), "ef".repeat(16));
    let entry = |fingerprint: &str, removal_id: &str| json!({"fingerprint": fingerprint, "removal_id": removal_id});
    let good = entry(&paired, "1:2:3");
    for (case, caller, returned, expected) in [
        ("a paired device", "claustrum", json!([good]), Ok(())),
        ("for ck-bus", "ckbus", json!([good]), Err("returned_shape")),
        ("empty", "claustrum", json!([]), Err("returned_shape")),
        ("no list", "claustrum", json!({}), Err("returned_shape")),
        (
            "a removed device",
            "claustrum",
            json!([entry(&removed, "1:2:3")]),
            Err("returned_fingerprint"),
        ),
        (
            "an unknown device",
            "claustrum",
            json!([entry(&"ab".repeat(16), "1:2:3")]),
            Err("returned_fingerprint"),
        ),
        (
            "a permanent removal",
            "claustrum",
            json!([entry(&paired, "1:permanent:3")]),
            Err("returned_removal_id"),
        ),
        (
            "no id",
            "claustrum",
            json!([entry(&paired, "")]),
            Err("returned_removal_id"),
        ),
        (
            "twice",
            "claustrum",
            json!([good, good]),
            Err("duplicate_returned"),
        ),
    ] {
        let mut reply = contract_reply();
        if caller == "ckbus" {
            let device = reply["devices"][0].as_object_mut().unwrap();
            device.remove("pairing_id");
            device.remove("shares");
        }
        assert_eq!(validate_reply(&reply, caller), Ok(()), "{case}: without it");
        reply["returned"] = returned;
        assert_eq!(validate_reply(&reply, caller), expected, "{case}");
    }
}

async fn removed_from_account_cases() -> ([Value; 3], [Value; 3]) {
    const HOME: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const OTHER: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB1";
    let sign_in = |fixture: &Fixture, account: &str| {
        fixture
            .store
            .set_sign_in_fields(&[("account_id", json!(account))])
            .unwrap();
    };
    let fixture = Fixture::for_vectors();
    fixture.pair(key(1), Some(DeviceClass::Computer));
    let ckbus = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    let ckbus_view = || async {
        response(
            handle_value(
                Some(&fixture.runtime()),
                Some(&fixture.keypair),
                Some(&ckbus),
                &request(),
            )
            .await,
        )
    };
    let ckbus_before = ckbus_view().await;
    assert!(ckbus_before["self"].get("membership").is_none());
    let (mut received, ended, task) = watch_approval_keys(&fixture);
    let before = key_notice(&mut received, "starting the watch").await;
    assert_eq!(before["self"]["membership"], SAMPLE_MEMBERSHIP);
    let mut outside = without_membership(before.clone());
    outside["self"]["removed_from_account"] = json!(true);

    fixture.store.record_removed_computer(HOME, 1).unwrap();
    let removed = key_notice(&mut received, "the removal").await;
    assert_eq!(removed, outside);
    let ckbus_read = ckbus_view().await;
    assert_eq!(ckbus_read, ckbus_before, "it's for the vault only");

    // Neither changes anything, so the next notice is that of the way back.
    sign_in(&fixture, OTHER);
    fixture.store.management_signals.pairing_changed();
    assert_eq!(fixture.read().await, outside);
    fixture.set_membership(RETURNED_MEMBERSHIP);
    sign_in(&fixture, HOME);
    let back = key_notice(&mut received, "the same account's sign-in").await;
    let mut expected = before.clone();
    expected["self"]["membership"] = json!(RETURNED_MEMBERSHIP);
    expected["self"]["confirmed_account_id"] = json!(HOME);
    assert_eq!(back, expected);
    assert_eq!(back, fixture.read().await);
    assert_eq!(ckbus_view().await, ckbus_before);

    fixture.store.record_deleted_account(HOME, 2).unwrap();
    let signed_out = fixture.read().await;
    assert_eq!(
        signed_out, back,
        "the confirmed account is still known while signed out"
    );
    sign_in(&fixture, OTHER);
    let moved_outside = key_notice(&mut received, "the other account's sign-in").await;
    assert_eq!(moved_outside, outside);
    fixture
        .store
        .vault_answered_group(Some("group-2"), Some(OTHER))
        .unwrap();
    assert_eq!(fixture.read().await, outside);
    let asked = fixture.store.account_move(None).unwrap().unwrap();
    assert!(matches!(
        fixture.store.accept_account_move(&asked).unwrap(),
        fed_store::store::AccountMoveResult::Moved(_)
    ));
    let moved = key_notice(&mut received, "the account move was confirmed").await;
    assert_eq!(moved["self"]["confirmed_account_id"], OTHER);
    assert_ne!(moved["self"]["membership"], RETURNED_MEMBERSHIP);
    let mut sample_moved = moved.clone();
    sample_moved["self"]["membership"] = json!("33333333333333333333333333333333");
    let mut legacy_back = back.clone();
    legacy_back["self"]
        .as_object_mut()
        .unwrap()
        .remove("confirmed_account_id");
    let ckbus_after = ckbus_view().await;
    assert_eq!(ckbus_after, ckbus_before);
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    (
        [
            json!({"name":"removed_from_account_read", "request":request(), "reply":removed}),
            json!({"name":"removed_from_account_ckbus_read", "caller":"reserved:ckbus", "request":request(), "reply":ckbus_read}),
            json!({"name":"removed_from_account_watch", "request":watch_request(), "notices":[before, removed, legacy_back]}),
        ],
        [
            json!({"name":"confirmed_account_signed_out", "request":request(), "reply":signed_out}),
            json!({"name":"confirmed_account_move_watch", "request":watch_request(), "notices":[back, moved_outside, sample_moved]}),
            json!({"name":"account_move_ckbus_read", "caller":"reserved:ckbus", "request":request(), "reply":ckbus_after}),
        ],
    )
}

#[test]
fn a_removal_from_the_account_is_true_or_absent_and_only_for_the_vault() {
    for (caller, value, valid) in [
        ("claustrum", json!(true), true),
        ("claustrum", json!(false), false),
        ("claustrum", Value::Null, false),
        ("ckbus", json!(true), false),
    ] {
        let mut reply = contract_reply();
        reply["self"]["removed_from_account"] = value.clone();
        reply["devices"] = json!([]);
        assert_eq!(
            validate_reply(&reply, caller).is_ok(),
            valid,
            "{caller} {value}"
        );
    }
}

#[test]
fn membership_is_lowercase_hex_and_only_for_a_vault_that_is_not_outside() {
    let valid = json!(SAMPLE_MEMBERSHIP);
    for (caller, removed, membership, result) in [
        ("claustrum", false, valid.clone(), Ok(())),
        ("claustrum", false, Value::Null, Err("self_membership")),
        (
            "claustrum",
            false,
            json!("a".repeat(31)),
            Err("self_membership"),
        ),
        (
            "claustrum",
            false,
            json!("A".repeat(32)),
            Err("self_membership"),
        ),
        (
            "claustrum",
            false,
            json!("g".repeat(32)),
            Err("self_membership"),
        ),
        ("claustrum", true, valid.clone(), Err("self_membership")),
        ("ckbus", false, valid, Err("self_membership")),
    ] {
        let mut reply = contract_reply();
        reply["devices"] = json!([]);
        if removed {
            reply["self"]["removed_from_account"] = json!(true);
        }
        assert_eq!(validate_reply(&reply, caller), Ok(()));
        reply["self"]["membership"] = membership;
        assert_eq!(validate_reply(&reply, caller), result, "{caller}: {reply}");
    }
}

/// Older samples and ck-bus's view don't carry `self.membership`.
fn without_membership(mut value: Value) -> Value {
    fn strip(value: &mut Value) {
        match value {
            Value::Array(values) => values.iter_mut().for_each(strip),
            Value::Object(object) => {
                if let Some(identity) = object.get_mut("self").and_then(Value::as_object_mut) {
                    identity.remove("membership");
                }
                object.values_mut().for_each(strip);
            }
            _ => {}
        }
    }
    strip(&mut value);
    value
}

/// The published `test-vectors/paired-devices` sets before version 7 don't have
/// the member `attested_by`.
fn without_attested_by(mut value: Value) -> Value {
    fn strip(value: &mut Value) {
        match value {
            Value::Array(values) => values.iter_mut().for_each(strip),
            Value::Object(object) => {
                object.remove("attested_by");
                object.values_mut().for_each(strip);
            }
            _ => {}
        }
    }
    strip(&mut value);
    value
}

fn strip_public_key_for_legacy_vector(value: &mut Value) {
    match value {
        Value::Array(values) => values
            .iter_mut()
            .for_each(strip_public_key_for_legacy_vector),
        Value::Object(object) => {
            // Version 5 already carried public key bytes on phone rows.
            if object.remove("approval_key_form").is_some()
                && object.get("class").and_then(Value::as_str) != Some("phone")
            {
                object.remove("approval_public_key_b64url");
            }
            object
                .values_mut()
                .for_each(strip_public_key_for_legacy_vector);
        }
        _ => {}
    }
}

// Stop at the requested version when recording; otherwise compare every version.
fn check_approval_key_vectors(cases: &[Value], version: u8) -> bool {
    let mut vectors = json!({"version":version, "caller":"reserved:claustrum", "cases":cases});
    if version < 7 {
        vectors = without_attested_by(vectors);
    }
    if version < 6 {
        strip_public_key_for_legacy_vector(&mut vectors);
    }
    if version < 10 {
        vectors = without_membership(vectors);
    }
    let generated = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    if let Some(output) = std::env::var_os(format!("WRITE_PAIRED_DEVICES_V{version}_VECTORS")) {
        std::fs::write(output, generated).unwrap();
        true
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../test-vectors/paired-devices-v{version}/cases.json"
        ));
        assert_eq!(std::fs::read(path).unwrap(), generated.as_bytes());
        false
    }
}

async fn local_approval_key_cases() -> Vec<Value> {
    use crate::approval_public_key::{
        fixture::FINGERPRINT, fixture::SPKI, key_fingerprint, ApprovalKey,
    };
    let fixture = Fixture::for_vectors();
    let runtime = fixture.runtime();
    let (mut received, ended, task) = watch_approval_keys(&fixture);
    let initial = key_notice(&mut received, "starting the watch").await;
    assert!(initial.get("self_app").is_none());
    fixture
        .store
        .local_approval_key_register(None, ApprovalKey::parse(SPKI).unwrap(), || 10, || true)
        .unwrap()
        .unwrap();
    let registered = key_notice(&mut received, "registering the local app key").await;
    assert_eq!(
        registered["self_app"],
        json!({
            "approval_key_fingerprint": FINGERPRINT,
            "approval_key_source": "self",
            "fleet_records": true,
            "fleet_since_ms": 10,
            "approval_key_form": "rsa2048_spki",
            "approval_public_key_b64url": URL_SAFE_NO_PAD.encode(SPKI),
        })
    );
    assert_eq!(registered["devices"], json!([]));
    assert_eq!(registered["tombstones"], json!([]));
    let read = response(
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&caller()),
            &request(),
        )
        .await,
    );
    assert_eq!(registered, read);
    let ckbus = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    let ckbus_registered =
        watch_once(&fixture, Some(&runtime), Some(&ckbus), &watch_request()).await;
    let mut expected_ckbus = without_membership(registered.clone());
    strip_public_key_for_legacy_vector(&mut expected_ckbus);
    assert_eq!(ckbus_registered["notices"], json!([expected_ckbus]));

    let signer = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let point = signer.verifying_key().to_encoded_point(false);
    let old = fixture.store.local_approval_key().unwrap();
    fixture
        .store
        .local_approval_key_register(
            old,
            ApprovalKey::parse(point.as_bytes()).unwrap(),
            || 20,
            || true,
        )
        .unwrap()
        .unwrap();
    let replaced = key_notice(&mut received, "replacing the local app key").await;
    assert_eq!(
        replaced["self_app"]["approval_key_fingerprint"],
        key_fingerprint(point.as_bytes())
    );
    assert_approval_public_key(&replaced["self_app"], point.as_bytes(), "p256_sec1");
    assert_eq!(replaced["devices"], initial["devices"]);
    assert_eq!(
        fixture
            .store
            .local_approval_key_remove(None, || true)
            .unwrap(),
        Some(true)
    );
    let removed = key_notice(&mut received, "removing the local app key").await;
    assert_eq!(removed, initial);
    ended.cancel();
    assert_eq!(task.await.unwrap(), HandlerOutcome::Streamed);
    vec![
        json!({"name":"local_approval_key_read", "request":request(), "reply":read}),
        json!({"name":"local_approval_key_ckbus_watch", "caller":"reserved:ckbus", "request":watch_request(), "reply":ckbus_registered}),
        json!({"name":"local_approval_key_watch", "request":watch_request(), "notices":[initial, registered, replaced, removed]}),
    ]
}

#[test]
fn vector_checksums() {
    use sha2::{Digest, Sha256};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/paired-devices-v3");
    let sums = std::fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    let mut names = Vec::new();
    for line in sums.lines() {
        let (digest, name) = line.split_once("  ").unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(std::fs::read(root.join(name)).unwrap())),
            digest,
            "{name}"
        );
        names.push(name.to_string());
    }
    names.sort();
    let mut files: Vec<_> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "SHA256SUMS")
        .collect();
    files.sort();
    assert_eq!(names, files);
}

/// Right after a restart the vault can ask before callosum has installed a
/// catalog that lists it. An empty share list then would read as "switch off"
/// and the vault would revoke every grant it built from the switch, so the
/// read must refuse as not ready until the caller's catalog entry is known.
#[tokio::test]
async fn switches_are_unknown_until_the_installed_catalog_lists_the_caller() {
    use crate::sharing::{tests::entry, Declarations};
    let fixture = Fixture::new();
    let peer = key(20);
    fixture.pair(peer, Some(DeviceClass::Computer));
    approve(
        &fixture,
        peer,
        "claustrum",
        "vault",
        "federation.remote_token",
    );
    let sharing = crate::runtime::SharingRegistry::default();
    let runtime = fixture.runtime_with_sharing(sharing.clone());
    let (caller, request) = (caller(), request());
    let read = || {
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&caller),
            &request,
        )
    };

    assert_not_ready(read().await);

    sharing.catalog(
        &fixture.store,
        &Declarations::from_catalog(&[entry("other", &["files_read"], None, true)]),
    );
    assert_not_ready(read().await);

    sharing
        .catalog(&fixture.store, &Declarations::from_catalog(&[entry(
            "claustrum",
            &["federation.remote_token"],
            Some(json!({"shares": [
                {"id":"vault", "label":"Vault", "operations":["federation.remote_token"], "peer_classes":["computer"]}
            ]})),
            true,
        )]));
    assert_eq!(
        response(read().await)["devices"][0]["shares"],
        json!([{"share": "vault", "enabled": true}])
    );
}

fn assert_not_ready(outcome: HandlerOutcome) {
    match outcome {
        HandlerOutcome::Error { code, .. } => assert_eq!(code, "fed_not_ready"),
        other => panic!("expected fed_not_ready, got {other:?}"),
    }
}

#[tokio::test]
async fn malformed_pairing_id_refuses_read_and_watch_without_a_snapshot() {
    let fixture = Fixture::with_incarnation(Some("not\nprintable"));
    fixture.pair(key(1), Some(DeviceClass::Computer));
    let runtime = fixture.runtime();
    let read = handle_value(
        Some(&runtime),
        Some(&fixture.keypair),
        Some(&caller()),
        &request(),
    )
    .await;
    let watch = watch_once(&fixture, Some(&runtime), Some(&caller()), &watch_request()).await;
    assert!(matches!(
        read,
        HandlerOutcome::Error { code, .. } if code == "fed_not_ready"
    ));
    assert_eq!(watch["code"], "fed_not_ready");
}

#[tokio::test]
async fn ckbus_inventory_omits_pairing_and_shares_even_without_catalog() {
    let fixture = Fixture::new();
    fixture.pair(key(1), Some(DeviceClass::Computer));
    fixture.pair(key(2), Some(DeviceClass::Phone));
    fixture
        .store
        .rdv_append_tombstone(&tombstone(key(2), 1, None, 100))
        .unwrap();
    let runtime = fixture.runtime_with_sharing(Default::default());
    let ckbus = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    let reply = response(
        handle_value(
            Some(&runtime),
            Some(&fixture.keypair),
            Some(&ckbus),
            &request(),
        )
        .await,
    );
    assert_eq!(
        reply,
        json!({
            "devices": [{"fingerprint":key(1).fingerprint(), "class":"computer"}],
            "tombstones": [{"fingerprint":key(2).fingerprint(), "removal_id":"100:permanent:1"}],
            "self": {"static_public_key_hex": fixture.keypair.public().to_hex()}
        })
    );
    assert_eq!(
        watch_once(&fixture, Some(&runtime), Some(&ckbus), &watch_request()).await,
        json!({"notices":[reply]})
    );
}

fn removal_event(peer: PublicKey, record: &LocalTombstoneRecord) -> DeviceRemovedEvent {
    DeviceRemovedEvent::new(PairedTombstone::from_record(peer, record), None)
}

#[tokio::test]
async fn device_removed_outbox_preserves_pairing_box_id_and_publishes_optional_member() {
    use crate::runtime::device_removed::{drain, event_message, RemovalPublisher};
    struct Bus(Vec<(String, Vec<u8>)>);
    #[async_trait::async_trait]
    impl RemovalPublisher for Bus {
        async fn publish(
            &mut self,
            event: &DeviceRemovedEvent,
        ) -> Result<(), cortexkit_bus_client::Error> {
            self.0.push(event_message(event));
            Ok(())
        }
    }

    let mut fixture = Fixture::new();
    let box_id = "0123456789abcdef0123456789abcdef";
    let mut expected = Vec::new();
    for (byte, paired_box_id) in [(1, Some(box_id)), (2, None)] {
        let peer = key(byte);
        fixture.pair(peer, Some(DeviceClass::Computer));
        let conn = rusqlite::Connection::open(fixture.root.join("store.db")).unwrap();
        conn.execute(
            "UPDATE roster SET peer_machine_id = ?1 WHERE peer_pubkey_hex = ?2",
            rusqlite::params![paired_box_id, peer.to_hex()],
        )
        .unwrap();
        let record = tombstone(peer, 7, None, 100);
        fixture.store.rdv_append_tombstone(&record).unwrap();
        let stored_box_id: Option<String> = conn
            .query_row(
                "SELECT box_id FROM device_removed_outbox WHERE fingerprint = ?1",
                [peer.fingerprint()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored_box_id.as_deref(), paired_box_id);
        conn.execute(
            "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
            [peer.to_hex()],
        )
        .unwrap();
        let extra = paired_box_id
            .map(|id| format!(",\"box_id\":\"{id}\""))
            .unwrap_or_default();
        expected.push((
            format!("{}:100:permanent:7", peer.fingerprint()),
            format!(
                "{{\"fingerprint\":\"{}\",\"removal_id\":\"100:permanent:7\"{extra}}}",
                peer.fingerprint()
            )
            .into_bytes(),
        ));
    }
    fixture = fixture.reopen();
    let mut bus = Bus(Vec::new());
    assert_eq!(drain(&fixture.store, &mut bus).await.unwrap(), 2);
    assert_eq!(bus.0, expected);
    assert!(fixture.store.device_removed_outbox().unwrap().is_empty());
}

#[test]
fn device_removed_outbox_commits_atomically_with_known_computer_tombstone() {
    let fixture = Fixture::new();
    let mut changes = fixture.store.management_signals.device_removed_changes();
    let peer = key(1);
    fixture.pair(peer, Some(DeviceClass::Computer));
    let conn = rusqlite::Connection::open(fixture.root.join("store.db")).unwrap();
    conn.execute_batch("CREATE TRIGGER fail_removed_outbox BEFORE INSERT ON device_removed_outbox BEGIN SELECT RAISE(ABORT, 'outbox insert fault'); END").unwrap();
    let record = tombstone(peer, 1, None, 100);
    assert!(fixture.store.rdv_append_tombstone(&record).is_err());
    assert!(fixture.store.rdv_tombstones(peer).unwrap().is_empty());
    assert!(!fixture.store.rdv_is_tombstoned(peer).unwrap());
    assert!(fixture.store.device_removed_outbox().unwrap().is_empty());
    assert!(
        !changes.has_changed().unwrap(),
        "a rolled-back insert must not wake the publisher"
    );
    conn.execute_batch("DROP TRIGGER fail_removed_outbox")
        .unwrap();
    let before = fixture.store.durable_transaction_commit_count();
    fixture.store.rdv_append_tombstone(&record).unwrap();
    assert!(
        changes.has_changed().unwrap(),
        "a committed outbox insert must wake the publisher"
    );
    changes.borrow_and_update();
    assert_eq!(fixture.store.durable_transaction_commit_count(), before + 1);
    assert!(fixture.store.rdv_is_tombstoned(peer).unwrap());
    let event = removal_event(peer, &record);
    assert_eq!(
        fixture.store.device_removed_outbox().unwrap(),
        vec![event.clone()]
    );
    fixture.store.rdv_append_tombstone(&record).unwrap();
    assert!(
        !changes.has_changed().unwrap(),
        "a replay must not wake the publisher"
    );
    assert_eq!(fixture.store.durable_transaction_commit_count(), before + 1);
    assert_eq!(
        fixture.store.device_removed_outbox().unwrap(),
        vec![event.clone()]
    );
    fixture.store.device_removed_acked(&event).unwrap();
    fixture.store.rdv_append_tombstone(&record).unwrap();
    assert!(fixture.store.device_removed_outbox().unwrap().is_empty());
}

#[test]
fn device_removed_outbox_only_for_already_known_computers_regardless_of_trust() {
    let fixture = Fixture::new();
    for (byte, class) in [
        (1, Some(DeviceClass::Computer)),
        (2, Some(DeviceClass::Phone)),
        (3, Some(DeviceClass::Sim)),
        (4, None),
    ] {
        fixture.pair(key(byte), class);
    }
    let mut entry = fixture.store.roster_entry(key(1)).unwrap().unwrap();
    entry.provenance = Provenance::Local(LocalTrust::Pending);
    fixture.store.roster_commit(key(1), entry).unwrap();
    for byte in 1..=5 {
        fixture
            .store
            .rdv_append_tombstone(&tombstone(key(byte), byte as u64, None, 100))
            .unwrap();
    }
    assert_eq!(
        fixture.store.device_removed_outbox().unwrap(),
        vec![removal_event(key(1), &tombstone(key(1), 1, None, 100))]
    );
    let mut entry = RosterEntry::local(LocalTrust::Pending, 0);
    entry.device_class = Some(DeviceClass::Computer);
    fixture.store.roster_commit(key(5), entry).unwrap();
    fixture
        .store
        .rdv_append_tombstone(&tombstone(key(5), 5, None, 100))
        .unwrap();
    assert_eq!(
        fixture.store.device_removed_outbox().unwrap().len(),
        1,
        "a previously stored tombstone must not emit when its key later joins the roster"
    );
}

#[test]
fn device_removed_outbox_follows_selected_identity_and_reban() {
    let fixture = Fixture::new();
    let peer = key(1);
    fixture.pair(peer, Some(DeviceClass::Computer));
    let first = tombstone(peer, 1, Some(2), 100);
    fixture.store.rdv_append_tombstone(&first).unwrap();
    fixture
        .store
        .device_removed_acked(&removal_event(peer, &first))
        .unwrap();
    let history = tombstone(peer, 2, Some(1), 50);
    fixture.store.rdv_append_tombstone(&history).unwrap();
    assert!(fixture.store.device_removed_outbox().unwrap().is_empty());
    let selected = tombstone(peer, 3, Some(2), 90);
    fixture.store.rdv_append_tombstone(&selected).unwrap();
    fixture.store.rdv_append_tombstone(&selected).unwrap();
    assert_eq!(
        fixture.store.device_removed_outbox().unwrap(),
        vec![removal_event(peer, &selected)]
    );
    fixture
        .store
        .device_removed_acked(&removal_event(peer, &selected))
        .unwrap();
    fixture
        .store
        .rdv_record_supersession(peer, 3, "re-enrolled", 1)
        .unwrap();
    assert!(!fixture.store.rdv_is_tombstoned(peer).unwrap());
    assert!(fixture.store.device_removed_outbox().unwrap().is_empty());
    let obsolete = tombstone(peer, 4, Some(2), 80);
    fixture.store.rdv_append_tombstone(&obsolete).unwrap();
    assert!(fixture.store.device_removed_outbox().unwrap().is_empty());
    let rebanned = tombstone(peer, 5, Some(3), 200);
    fixture.store.rdv_append_tombstone(&rebanned).unwrap();
    assert!(fixture.store.rdv_is_tombstoned(peer).unwrap());
    assert_eq!(
        fixture.store.device_removed_outbox().unwrap(),
        vec![removal_event(peer, &rebanned)]
    );
}

#[tokio::test]
async fn device_removed_outbox_survives_outage_and_restart_then_publishes_once() {
    use crate::runtime::device_removed::{drain, RemovalPublisher};
    struct Bus {
        offline: bool,
        published: Vec<DeviceRemovedEvent>,
    }
    #[async_trait::async_trait]
    impl RemovalPublisher for Bus {
        async fn publish(
            &mut self,
            event: &DeviceRemovedEvent,
        ) -> Result<(), cortexkit_bus_client::Error> {
            if self.offline {
                return Err(cortexkit_bus_client::Error::Transport(
                    "bus unavailable".into(),
                ));
            }
            self.published.push(event.clone());
            Ok(())
        }
    }
    let mut fixture = Fixture::new();
    fixture.pair(key(1), Some(DeviceClass::Computer));
    let record = tombstone(key(1), 7, None, 100);
    fixture.store.rdv_append_tombstone(&record).unwrap();
    let expected = removal_event(key(1), &record);
    let mut bus = Bus {
        offline: true,
        published: Vec::new(),
    };
    assert!(drain(&fixture.store, &mut bus).await.is_err());
    assert_eq!(
        fixture.store.device_removed_outbox().unwrap(),
        vec![expected.clone()]
    );
    fixture = fixture.reopen();
    bus.offline = false;
    assert_eq!(drain(&fixture.store, &mut bus).await.unwrap(), 1);
    assert_eq!(drain(&fixture.store, &mut bus).await.unwrap(), 0);
    assert_eq!(bus.published, vec![expected]);
    assert!(fixture.store.device_removed_outbox().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn device_removed_publisher_retries_one_to_sixty_seconds_and_cancels() {
    use crate::runtime::device_removed::{run, RemovalPublisher};
    struct OfflineBus(tokio::sync::mpsc::UnboundedSender<tokio::time::Instant>);
    #[async_trait::async_trait]
    impl RemovalPublisher for OfflineBus {
        async fn publish(
            &mut self,
            _: &DeviceRemovedEvent,
        ) -> Result<(), cortexkit_bus_client::Error> {
            self.0.send(tokio::time::Instant::now()).unwrap();
            Err(cortexkit_bus_client::Error::Transport(
                "bus unavailable".into(),
            ))
        }
    }
    let fixture = Fixture::new();
    fixture.pair(key(1), Some(DeviceClass::Computer));
    fixture
        .store
        .rdv_append_tombstone(&tombstone(key(1), 1, None, 100))
        .unwrap();
    let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
    let shutdown = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(run(
        Arc::clone(&fixture.store),
        OfflineBus(send),
        shutdown.clone(),
    ));
    let mut previous = receive.recv().await.unwrap();
    for seconds in [1, 2, 4, 8, 16, 32, 60, 60] {
        let attempt = receive.recv().await.unwrap();
        assert_eq!(
            attempt.duration_since(previous),
            Duration::from_secs(seconds)
        );
        previous = attempt;
    }
    shutdown.cancel();
    task.await.unwrap();
    assert_eq!(fixture.store.device_removed_outbox().unwrap().len(), 1);
}

#[test]
fn device_removed_event_vectors_match_production() {
    use crate::runtime::device_removed::event_message;
    use sha2::{Digest, Sha256};
    let mut cases = Vec::new();
    let mut box_id_cases = Vec::new();
    for (name, record, expected) in [
        (
            "permanent",
            tombstone(key(1), 7, None, 100),
            "100:permanent:7",
        ),
        (
            "supersession",
            tombstone(key(2), 8, Some(9), 200),
            "200:9:8",
        ),
    ] {
        let key = PublicKey::from_hex(&record.x25519_pubkey_hex).unwrap();
        let event = removal_event(key, &record);
        let (msg_id, body) = event_message(&event);
        assert_eq!(event.removal_id, expected);
        assert_eq!(msg_id, format!("{}:{expected}", key.fingerprint()));
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            format!(
                "{{\"fingerprint\":\"{}\",\"removal_id\":\"{expected}\"}}",
                key.fingerprint()
            )
        );
        cases.push(
            json!({"name":name, "tombstone_record":record, "msg_id":msg_id,
            "body":serde_json::from_slice::<Value>(&body).unwrap()}),
        );
        let box_id = "0123456789abcdef0123456789abcdef";
        let event = DeviceRemovedEvent::new(
            PairedTombstone::from_record(key, &record),
            Some(box_id.into()),
        );
        let (box_msg_id, box_body) = event_message(&event);
        assert_eq!(box_msg_id, msg_id);
        let body_utf8 = std::str::from_utf8(&box_body).unwrap();
        assert_eq!(
            body_utf8,
            format!(
                "{{\"fingerprint\":\"{}\",\"removal_id\":\"{expected}\",\"box_id\":\"{box_id}\"}}",
                key.fingerprint()
            )
        );
        box_id_cases.push(json!({
            "name":format!("{name}-with-box-id"), "tombstone_record":record,
            "roster_peer_machine_id":box_id, "msg_id":box_msg_id,
            "body":serde_json::from_slice::<Value>(&box_body).unwrap(), "body_utf8":body_utf8,
        }));
    }
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version":1, "cases":cases})).unwrap()
    );
    let box_id_generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version":1, "cases":box_id_cases})).unwrap()
    );
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/device-removed-v1");
    if let Some(output) = std::env::var_os("DEVICE_REMOVED_VECTOR_OUTPUT_DIR") {
        let output = PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &generated).unwrap();
        std::fs::write(output.join("box-id-cases.json"), &box_id_generated).unwrap();
        let readme = std::fs::read(root.join("README.md")).unwrap();
        let box_id_readme = std::fs::read(root.join("box-id-README.md")).unwrap();
        std::fs::write(
            output.join("SHA256SUMS"),
            format!(
                "{}  README.md\n{}  cases.json\n{}  box-id-README.md\n{}  box-id-cases.json\n",
                hex::encode(Sha256::digest(readme)),
                hex::encode(Sha256::digest(&generated)),
                hex::encode(Sha256::digest(box_id_readme)),
                hex::encode(Sha256::digest(&box_id_generated))
            ),
        )
        .unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(root.join("cases.json")).unwrap(),
            generated
        );
        assert_eq!(
            std::fs::read_to_string(root.join("box-id-cases.json")).unwrap(),
            box_id_generated
        );
        let sums = std::fs::read_to_string(root.join("SHA256SUMS")).unwrap();
        for line in sums.lines() {
            let (digest, name) = line.split_once("  ").unwrap();
            assert_eq!(
                hex::encode(Sha256::digest(std::fs::read(root.join(name)).unwrap())),
                digest
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn device_removed_commit_wakes_publisher_before_backstop() {
    use crate::runtime::device_removed::{run, RemovalPublisher};
    struct Bus {
        published: tokio::sync::mpsc::UnboundedSender<(DeviceRemovedEvent, tokio::time::Instant)>,
        first_release: Arc<tokio::sync::Notify>,
        first: bool,
    }
    #[async_trait::async_trait]
    impl RemovalPublisher for Bus {
        async fn publish(
            &mut self,
            event: &DeviceRemovedEvent,
        ) -> Result<(), cortexkit_bus_client::Error> {
            self.published
                .send((event.clone(), tokio::time::Instant::now()))
                .unwrap();
            if self.first {
                self.first = false;
                self.first_release.notified().await;
            }
            Ok(())
        }
    }
    let fixture = Fixture::new();
    fixture.pair(key(1), Some(DeviceClass::Computer));
    fixture.pair(key(2), Some(DeviceClass::Computer));
    fixture
        .store
        .rdv_append_tombstone(&tombstone(key(1), 1, None, 100))
        .unwrap();
    let (published, mut receive) = tokio::sync::mpsc::unbounded_channel();
    let first_release = Arc::new(tokio::sync::Notify::new());
    let shutdown = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(run(
        Arc::clone(&fixture.store),
        Bus {
            published,
            first_release: Arc::clone(&first_release),
            first: true,
        },
        shutdown.clone(),
    ));
    let (first, started) = tokio::time::timeout(Duration::from_secs(30), receive.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.fingerprint, key(1).fingerprint());
    // The first page has already been read. Commit during its publish so the
    // second row needs a revision wake, not the initial scan or a full page.
    let record = tombstone(key(2), 2, None, 200);
    fixture.store.rdv_append_tombstone(&record).unwrap();
    first_release.notify_one();
    let second = tokio::time::timeout(Duration::from_secs(30), receive.recv()).await;
    shutdown.cancel();
    task.await.unwrap();
    let (second, published_at) = second
        .expect("commit must wake before the 60 s backstop")
        .unwrap();
    assert_eq!(second, removal_event(key(2), &record));
    assert_eq!(
        published_at, started,
        "a commit wake must not advance the paused clock"
    );
}
