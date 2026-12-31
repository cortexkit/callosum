use super::*;
use crate::devices_read::fixture::InventoryFixture;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_add_computer::{write_statements, StatementEntry};
use fed_core::{identity::DeviceKeypair, rdv::AccountSigningKeyPair};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use std::{path::PathBuf, sync::Arc};

const NOW: u64 = 1_798_743_414_085;
const ACCOUNT: &str = "01K00000000000000000000013";
const REQUEST: &str = "01MB6QCN9D4VMZDV001MA0JXH9";

fn device(byte: u8) -> DeviceKeypair {
    let mut bytes = [byte; 65];
    bytes[0] = 1;
    DeviceKeypair::from_secret_bytes(&bytes).unwrap()
}

struct Setup {
    fixture: InventoryFixture,
    phone: PublicKey,
    generation: u64,
    key: SigningKey,
}

impl Setup {
    fn new() -> Self {
        let phone = device(13).public();
        let root = std::env::temp_dir().join(format!("approval-store-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let db = root.join("store.db");
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: db.to_string_lossy().into_owned(),
            },
        };
        drop(crate::store::FedStore::open(&descriptor).unwrap());
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute(
                "UPDATE fed_identity SET incarnation = ?1 WHERE id = 0",
                ["9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e"],
            )
            .unwrap();
        let store = Arc::new(crate::store::FedStore::open(&descriptor).unwrap());
        let mut fixture = InventoryFixture::with_store(
            "computer-approval-fixed",
            phone,
            Arc::clone(&store),
            Arc::new(device(14)),
        );
        fixture.store_root = Some(root);
        fixture.apply_settings(json!({"devices":{"access_changes_from":"computer"}}));
        let pin = AccountSigningKeyPair::from_seed("synthetic-approval-account", [15; 32]).pin();
        store
            .set_enrollment_fields(&[
                ("account_id", json!(ACCOUNT)),
                ("account_signing_key", json!(pin)),
            ])
            .unwrap();
        store
            .record_public_key(
                fixture.shared.keypair.public(),
                fixture.shared.keypair.cloud_signing_public_hex(),
            )
            .unwrap();
        store
            .qr_select_credential(Some(&db.with_file_name("credential.json")), NOW)
            .unwrap();
        let binding = store.qr_account_binding().unwrap().unwrap();
        store
            .rdv_apply_authoritative_registry_snapshot_bound(
                &[(phone, &[], None, None, false)],
                1,
                &[(phone, "ios")],
                &[(phone, "Bluebird phone")],
                Some(&binding),
                &[],
            )
            .unwrap();
        store.migrate_profile_verified(&[(phone, true)]).unwrap();
        let row = store.roster_entry(phone).unwrap().unwrap();
        crate::store::roster_cli_set_class(&db, phone, row.roster_version, None, "phone").unwrap();
        let generation = store
            .remote_pair_verified_generation(phone, "phone")
            .unwrap()
            .unwrap();
        let key = SigningKey::from_slice(&[16; 32]).unwrap();
        Self {
            fixture,
            phone,
            generation,
            key,
        }
    }

    fn caller(&self) -> Option<(PublicKey, u64)> {
        Some((self.phone, self.generation))
    }

    fn shared(&self) -> &Shared {
        &self.fixture.shared
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.fixture.store_root.as_ref().unwrap().join("store.db"))
            .unwrap()
    }

    fn put_key(&self, key: &SigningKey) {
        self.db().execute(
            "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms, source)
             VALUES (?1, ?2, ?3, 0, 'self')
             ON CONFLICT(peer_pubkey_hex, pairing_id) DO UPDATE SET public_key = excluded.public_key",
            rusqlite::params![self.phone.to_hex(), self.pairing_id(), key.verifying_key().to_encoded_point(false).as_bytes()],
        ).unwrap();
    }

    fn pairing_id(&self) -> String {
        crate::store::pairing_id(self.shared().store.incarnation(), self.generation)
    }

    fn bundle(
        &self,
        id: u8,
        recipient: PublicKey,
        approver: PublicKey,
        key: &SigningKey,
    ) -> Vec<u8> {
        let peer = device(17);
        let text = serde_jcs::to_vec(&json!({
            "account": ACCOUNT,
            "approval_id": hex::encode([id; 16]),
            "approver": approver.to_hex(),
            "computer": {"device_key": peer.public().to_hex(), "ed25519": hex::encode(peer.require_cloud_signing_key().unwrap().public_key_bytes()),
                "machine_id": "0123456789abcdef0123456789abcdef", "machine_key": hex::encode([18; 32]), "name": "Juniper studio"},
            "effective_after_ms": 600000,
            "enrollment_id": REQUEST,
            "expires_at_ms": NOW + 60_000,
            "for": [{"device_key": recipient.to_hex(), "pairing_id": self.pairing_id()}],
            "issued_at_ms": NOW,
            "request": REQUEST,
            "run": hex::encode([19; 32]),
            "v": "ck-add-computer-statement/v1",
        })).unwrap();
        let signature: Signature = key.sign(&text);
        let signature = signature.normalize_s().unwrap_or(signature);
        let signature = URL_SAFE_NO_PAD.encode(signature.to_der());
        let statement = Statement::verify(
            &text,
            &signature,
            key.verifying_key().to_encoded_point(false).as_bytes(),
            None,
        )
        .unwrap();
        write_statements(&[StatementEntry {
            statement: &statement,
            signature: &signature,
            approval_sha256: None,
        }])
        .unwrap()
    }

    fn list_computer(&self) {
        let store = &self.shared().store;
        let peer = device(17);
        let key = peer.public();
        let ed = hex::encode(peer.require_cloud_signing_key().unwrap().public_key_bytes());
        let binding = store.qr_account_binding().unwrap().unwrap();
        store
            .rdv_apply_authoritative_registry_snapshot_bound(
                &[
                    (key, &[], None, None, false),
                    (self.phone, &[], None, None, false),
                ],
                2,
                &[],
                &[],
                Some(&binding),
                &[(key, ed.as_str())],
            )
            .unwrap();
        self.db()
            .execute(
                "INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, registry_name,
              updated_ms, enrollment_id, supersession_generation, capabilities)
              VALUES (?1, 'macos', 'Juniper studio', 0, ?2, '0', '[\"fed-serve\"]')",
                rusqlite::params![key.to_hex(), REQUEST],
            )
            .unwrap();
    }

    async fn inventory(&self) -> Value {
        use subc_client_rs::HandlerOutcome;
        use subc_protocol::Principal;
        let target = device(17).public();
        if let Some(row) = self.shared().store.roster_entry(target).unwrap() {
            self.fixture
                .runtime
                .publish_roster_entry_startup(target, row);
        }
        let request = json!({"method":crate::DEVICES_READ_OPERATION,"params":{}});
        let result = crate::devices_read::handle_value(
            Some(&self.fixture.runtime),
            Some(&Principal::Direct),
            &request,
            None,
            Some(Vec::new()),
        )
        .await;
        let HandlerOutcome::Response(reply) = result else {
            panic!("expected a device inventory");
        };
        serde_json::from_slice(&reply).unwrap()
    }
}

#[tokio::test]
async fn statement_carriers_agree_and_neither_can_replace_the_approver_or_recipient() {
    let setup = Setup::new();
    let shared = setup.shared();
    let own = shared.keypair.public();
    let other = device(20).public();
    assert_eq!(
        ready(shared, setup.phone, setup.generation).unwrap(),
        json!({"ready":false,"reason":"no_approval_key"})
    );
    setup.put_key(&setup.key);
    assert_eq!(
        ready(shared, setup.phone, setup.generation).unwrap(),
        json!({"ready":true})
    );
    assert_eq!(
        ready(shared, setup.phone, setup.generation + 1).unwrap(),
        json!({"ready":false,"reason":"pairing"})
    );
    for (id, first) in [(1, setup.caller()), (2, None)] {
        let bundle = setup.bundle(id, own, setup.phone, &setup.key);
        let receive = |caller, at| {
            receive_at(shared, &bundle, caller, || at)
                .unwrap()
                .reply()
                .unwrap()
        };
        let second = if first.is_some() {
            None
        } else {
            setup.caller()
        };
        let waiting = json!({"state":"waiting","reason":"account"});
        assert_eq!(receive(first, NOW), waiting);
        assert_eq!(receive(second, NOW + 61_000), waiting);
        let stored = shared.store.computer_approval_state([id; 16]).unwrap();
        assert_eq!(stored[0].received_ms, NOW);
        assert_eq!(stored[0].effective_ms, NOW + 600_000);
    }
    let wrong_key = SigningKey::from_slice(&[21; 32]).unwrap();
    for bundle in [
        setup.bundle(3, other, setup.phone, &setup.key),
        setup.bundle(3, own, other, &setup.key),
        setup.bundle(3, own, setup.phone, &wrong_key),
    ] {
        for caller in [setup.caller(), None] {
            assert!(matches!(
                receive_at(shared, &bundle, caller, || NOW).unwrap(),
                Delivery::NotForHere
            ));
        }
        assert!(shared
            .store
            .computer_approval_state([3; 16])
            .unwrap()
            .is_empty());
    }
    let expired = setup.bundle(3, own, setup.phone, &setup.key);
    assert_eq!(
        receive_at(shared, &expired, setup.caller(), || NOW + 60_000)
            .unwrap()
            .reply(),
        Some(json!({"state":"refused","reason":"expired"}))
    );
    assert!(shared
        .store
        .computer_approval_state([3; 16])
        .unwrap()
        .is_empty());

    let binding = shared.store.qr_account_binding().unwrap().unwrap();
    assert_eq!(
        shared
            .store
            .computer_approvals_cancel_request(&binding, REQUEST, || NOW + 1)
            .unwrap(),
        2
    );
    for caller in [setup.caller(), None] {
        let repeat = setup.bundle(1, own, setup.phone, &setup.key);
        let reply = receive_at(shared, &repeat, caller, || NOW + 2)
            .unwrap()
            .reply();
        assert_eq!(reply, Some(json!({"state":"refused","reason":"ended"})));
    }
    setup
        .db()
        .execute(
            "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
            [setup.phone.to_hex()],
        )
        .unwrap();
    let after_unpair = setup.bundle(4, own, setup.phone, &setup.key);
    assert!(matches!(
        receive_at(shared, &after_unpair, None, || NOW).unwrap(),
        Delivery::NotForHere
    ));
    assert_eq!(
        receive_at(shared, &after_unpair, setup.caller(), || NOW)
            .unwrap()
            .reply(),
        Some(json!({"state":"refused","reason":"ended"}))
    );
    assert!(shared
        .store
        .computer_approval_state([4; 16])
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn computer_approval_vectors_match_handlers() {
    let setup = Setup::new();
    let shared = setup.shared();
    let own = shared.keypair.public();
    let caller = setup.caller();
    let input = |id| setup.bundle(id, own, setup.phone, &setup.key);
    let read = |bundle: &[u8], at| {
        receive_at(shared, bundle, caller, || at)
            .unwrap()
            .reply()
            .unwrap()
    };
    let make = |name, bundle: &[u8], reply| {
        json!({"name":name,"request":{"method":DELIVER,
        "params":{"statements":std::str::from_utf8(bundle).unwrap()}},"reply":reply})
    };

    let ready_request = json!({"method": READY, "params": {}});
    let current_ready = || ready(shared, setup.phone, setup.generation).unwrap();
    let mut cases =
        vec![json!({"name":"no approval key","request":ready_request,"reply":current_ready()})];
    setup.put_key(&setup.key);
    cases.push(json!({"name":"ready","request":ready_request,"reply":current_ready()}));
    cases.push(json!({"name":"pairing changed","request":ready_request,"reply":ready(shared, setup.phone, setup.generation + 1).unwrap()}));
    setup
        .fixture
        .apply_settings(json!({"devices":{"access_changes_from":"app_only"}}));
    cases
        .push(json!({"name":"only the local app","request":ready_request,"reply":current_ready()}));
    setup
        .fixture
        .apply_settings(json!({"devices":{"access_changes_from":"computer"}}));

    let bundle = input(1);
    cases.push(make("waiting for account", &bundle, read(&bundle, NOW)));
    let expired = input(2);
    cases.push(make(
        "statement expired",
        &expired,
        read(&expired, NOW + 60_000),
    ));
    setup.list_computer();
    let db = setup.db();
    let key = device(17).public().to_hex();
    db.execute(
        "INSERT INTO introduction_marks (device_key, marked_ms) VALUES (?1, ?2)",
        rusqlite::params![key, NOW as i64],
    )
    .unwrap();
    let person = read(&bundle, NOW);
    assert_eq!(person, json!({"state":"waiting","reason":"person"}));
    cases.push(make("waiting for a person", &bundle, person));
    assert!(shared
        .store
        .computer_approval_answer([1; 16], device(17).public(), true, || NOW)
        .unwrap());
    cases.push(make("waiting for the time", &bundle, read(&bundle, NOW)));
    let inventory_request = json!({"method": crate::DEVICES_READ_OPERATION, "params": {}});
    let waiting = setup.inventory().await;
    assert_eq!(waiting["adding"][0]["reason"], "time");
    assert_eq!(waiting["adding"][0]["works_at_ms"], NOW + 600_000);
    cases.push(json!({"name":"inventory waiting","request":inventory_request,"reply":{"adding":waiting["adding"]}}));
    cases.push(make("granted", &bundle, read(&bundle, NOW + 600_000)));
    let granted = setup.inventory().await;
    let paired = granted["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["fingerprint"] == device(17).public().fingerprint())
        .unwrap();
    assert_eq!(paired["waiting_there"], true);
    assert_eq!(paired["introduced_by"]["kind"], "phone");
    assert!(granted.get("adding").is_none());
    cases.push(json!({"name":"inventory after grant","request":inventory_request,"reply":{"devices":[{"name":paired["name"],"introduced_by":paired["introduced_by"],"waiting_there":paired["waiting_there"]}]}}));

    // Exercise the handler's readback of each stored terminal reason using
    // the same signed text.
    for (name, reason) in [
        ("cancelled", "cancelled"),
        ("removed", "removed"),
        ("changed", "changed"),
        ("machine already paired", "machine_already_paired"),
    ] {
        db.execute(
            "UPDATE computer_approvals SET state = 'refused', reason = ?1, ended_ms = ?2",
            rusqlite::params![reason, NOW as i64],
        )
        .unwrap();
        cases.push(make(name, &bundle, read(&bundle, NOW)));
    }

    let rendered = serde_json::to_string_pretty(&cases).unwrap() + "\n";
    if let Some(path) = std::env::var_os("RECORD_COMPUTER_APPROVAL_VECTORS") {
        std::fs::write(path, rendered).unwrap();
    } else {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/computer-approval-v1-pretag/ops.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), rendered);
    }
}
