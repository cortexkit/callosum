//! A removal stays on the hub for good, so it must still count after the
//! computer that signed it has left, while nothing else it signs does.

use cortexkit_fleet_records::{KeyBook, Refusal};
use fed_core::identity::PublicKey;
use futures_util::FutureExt as _;
use records::Computers;

use super::{
    inventory::Inventory,
    keybook::ComputerHistory,
    membership_tests::{member, paired, reply},
    status::verify_slot,
    status_vectors_tests::{
        configure_carrier, grant, pair_computer, revoke, stage_result, Members, PAIRED_PEER,
        PAYLOAD,
    },
    *,
};

const GRANT_ID: &str = "00000000000000000000000000000001";

pub(super) fn signed_by_computer(record: &Record, key: &SigningKey) -> BucketEntry {
    let signer = Signer::Computer {
        box_id: OTHER.into(),
    };
    let signature = key.sign(&records::signing_input(record, &signer));
    let payload = (!matches!(record.kind(), Kind::Revoke | Kind::DenyLift)).then_some(PAYLOAD);
    BucketEntry {
        key: records::bucket_key(record).unwrap(),
        revision: 1,
        bytes: Some(
            records::encode_container(record, &signer, &signature.to_bytes(), payload).unwrap(),
        ),
    }
}

/// Run the carrier over a hub that already holds `entry`, and expect the guard
/// to receive it and then to hear that it has caught up.
pub(super) async fn assert_delivered_and_caught_up(
    fixture: &mut Fixture,
    record: &Record,
    entry: &BucketEntry,
) {
    let bytes = entry.bytes.clone().unwrap();
    fixture
        .bucket
        .create_or_same(FLEET, Bucket::Records, &entry.key, bytes.clone())
        .await
        .unwrap();
    let carrier = fixture.carrier.clone();
    let lease = carrier.active().unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(carrier.clone().run(stop.clone()));
    assert_eq!(
        fixture.next_call("fleet.record_deliver").await["container_b64url"],
        URL_SAFE_NO_PAD.encode(bytes)
    );
    let guard = fixture.guards.borrow()[ISSUER].clone();
    carrier
        .report(&lease, &guard, report(record, 1, State::Removed))
        .await
        .unwrap();
    let caught_up = fixture.next_call("fleet.records_caught_up").await;
    assert_eq!(caught_up["fleet_id"], lease.id);
    stop.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn fleet_carrier_departed_computers_removal_is_delivered_and_its_result_refused() {
    for unpaired in [true, false] {
        let mut fixture = Fixture::new();
        let members = Arc::new(Members::default());
        let key = SigningKey::from_bytes(&[33; 32]);
        let public = key.verifying_key().to_bytes();
        let spki = configure_carrier(&mut fixture, OTHER, public, members.clone());
        let record = revoke(2, Computers::Fleet, GRANT_ID);
        let digest = fingerprint(&record.canonical_bytes().unwrap());
        stage_result(&fixture, &key, &record, State::Removed, None);
        let slot = records::result_key(Meta::from_record(&record).unwrap().id, OTHER).unwrap();
        let result = fixture
            .bucket
            .get(FLEET, Bucket::Results, &slot)
            .await
            .unwrap()
            .unwrap();
        let carrier = fixture.carrier.clone();
        let result_counts = || {
            let book = carrier.book().unwrap();
            let bytes = result.bytes.as_ref().unwrap();
            verify_slot(&slot, bytes, &book, FLEET, ISSUER, &digest).is_some()
        };
        assert!(result_counts(), "a paired computer's result counts");

        if unpaired {
            let peer = PublicKey::try_from_bytes([PAIRED_PEER; 32]).unwrap();
            carrier.store.roster_delete(peer).unwrap();
        } else {
            let removed = member(OTHER, None, &[public], true);
            members.set(reply(Some(&spki), false, vec![removed]));
            carrier.membership.refresh().await;
        }
        let book = carrier.book().unwrap();
        assert!(book.results().computer(OTHER).is_empty());
        assert_eq!(book.records().computer(OTHER), vec![public]);
        assert_eq!(
            book.wire(false, true)["computers"],
            json!([{"box_id": OTHER, "public_keys_b64url": [URL_SAFE_NO_PAD.encode(public)]}]),
            "a guard verifies the removal for itself"
        );
        assert!(!result_counts(), "unpaired: {unpaired}");

        let entry = signed_by_computer(&record, &key);
        assert_delivered_and_caught_up(&mut fixture, &record, &entry).await;
    }
}

/// Only the hub's list says that a computer was removed while it is still paired
/// here. If the hub can't be read, there is no book, instead of one that names the
/// removed computer as paired.
#[tokio::test]
async fn a_hub_that_cannot_be_read_never_makes_a_removed_computer_paired() {
    let mut fixture = Fixture::new();
    let members = Arc::new(Members::default());
    let public = SigningKey::from_bytes(&[33; 32]).verifying_key().to_bytes();
    let spki = configure_carrier(&mut fixture, OTHER, public, members.clone());
    let removed = member(OTHER, None, &[public], true);
    members.set(reply(Some(&spki), false, vec![removed]));
    let carrier = &fixture.carrier;
    carrier.membership.refresh().await;
    let computers = || Ok::<_, String>(carrier.book()?.wire(false, true)["computers"].clone());
    let listed = computers().unwrap();
    assert_eq!(listed[0]["box_id"], OTHER);
    assert!(listed[0].get("paired").is_none());

    let conn = rusqlite::Connection::open(fixture._dir.join("store.db")).unwrap();
    conn.execute_batch("ALTER TABLE hub RENAME TO hub_elsewhere")
        .unwrap();
    let error = computers().unwrap_err();
    assert!(error.contains("hub"), "{error}");
    conn.execute_batch("ALTER TABLE hub_elsewhere RENAME TO hub")
        .unwrap();
    assert_eq!(computers().unwrap(), listed);
}

#[tokio::test]
async fn fleet_carrier_departed_computers_removal_is_delivered_after_a_restart() {
    let key = SigningKey::from_bytes(&[33; 32]);
    let dir = {
        let fixture = Fixture::new();
        let store = &fixture.carrier.store;
        let path = fixture._dir.join("store.db");
        let public = key.verifying_key().to_bytes();
        let peer = pair_computer(store, &path, OTHER, PAIRED_PEER, Some(public));
        store.roster_delete(peer).unwrap();
        fixture._dir
    };
    let mut fixture = Fixture::in_dir(dir, FLEET, SELF, ISSUER);
    let record = revoke(2, Computers::Fleet, GRANT_ID);
    let entry = signed_by_computer(&record, &key);
    assert_delivered_and_caught_up(&mut fixture, &record, &entry).await;
}

/// The delivery can end while the module's result is being looked at. The first
/// poll must have found the record already, because nothing else knows it here.
/// The store is held during that poll, so that the result can't be written
/// before the delivery has ended.
#[tokio::test]
async fn fleet_carrier_result_is_accepted_when_its_delivery_ends_meanwhile() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let guards = fixture.guards.borrow().clone();
    let key = SigningKey::from_bytes(&[33; 32]);
    let record = revoke(2, Computers::Fleet, GRANT_ID);
    let mut inventory = Inventory::default();
    inventory.load(&lease, vec![signed_by_computer(&record, &key)]);
    let mut book = FleetKeyBook::default();
    let public = key.verifying_key().to_bytes();
    book.add_departed(
        SELF,
        BTreeMap::from([(OTHER.into(), BTreeSet::from([public]))]),
    );
    let sweep = carrier
        .sweep(&lease, &guards, &mut inventory, book)
        .unwrap();
    let receipt = carrier.begin_delivery(&lease, &sweep.deliveries[0]);

    let result = carrier.report(&lease, &guards[ISSUER], report(&record, 1, State::Removed));
    tokio::pin!(result);
    let mut first_poll = None;
    carrier
        .store
        .hold_writer_for_test(|| first_poll = result.as_mut().now_or_never())
        .unwrap();
    assert!(
        first_poll.is_none(),
        "the result was written without the store"
    );
    drop(receipt);
    result.await.unwrap();
}

#[test]
fn fleet_carrier_held_removal_is_checked_again_only_when_a_departed_key_appears() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let guards = fixture.guards.borrow().clone();
    let key = SigningKey::from_bytes(&[33; 32]);
    let entry = signed_by_computer(&revoke(2, Computers::Fleet, GRANT_ID), &key);
    let mut inventory = Inventory::default();
    inventory.load(&lease, vec![entry]);
    let mut sweep = |book| {
        let sweep = carrier.sweep(&lease, &guards, &mut inventory, book);
        let checks = carrier.checks.load(std::sync::atomic::Ordering::SeqCst);
        (sweep.unwrap(), checks)
    };
    let (held, checks) = sweep(FleetKeyBook::default());
    assert!(held.deliveries.is_empty() && held.blocked.contains(ISSUER));
    assert_eq!(checks, 1);

    let mut book = FleetKeyBook::default();
    let public = key.verifying_key().to_bytes();
    book.add_departed(
        SELF,
        BTreeMap::from([(OTHER.into(), BTreeSet::from([public]))]),
    );
    let (known, checks) = sweep(book.clone());
    assert_eq!((known.deliveries.len(), checks), (1, 2));
    let (_, checks) = sweep(book);
    assert_eq!(checks, 2, "an unchanged book checks nothing again");
}

/// A computer can change its key after it left. The key kept here doesn't fit
/// its later removals, and they must be held, not dropped as forged.
#[test]
fn fleet_carrier_departed_computers_removal_with_a_later_key_is_held() {
    let fixture = Fixture::new();
    let carrier = &fixture.carrier;
    let lease = carrier.active().unwrap();
    let guards = fixture.guards.borrow().clone();
    let [kept, later] = [33, 34].map(|seed| SigningKey::from_bytes(&[seed; 32]));
    let mut inventory = Inventory::default();
    let removal = revoke(2, Computers::Fleet, GRANT_ID);
    inventory.load(&lease, vec![signed_by_computer(&removal, &later)]);
    let mut book = FleetKeyBook::default();
    let public = kept.verifying_key().to_bytes();
    book.add_departed(
        SELF,
        BTreeMap::from([(OTHER.into(), BTreeSet::from([public]))]),
    );
    let sweep = carrier
        .sweep(&lease, &guards, &mut inventory, book.clone())
        .unwrap();
    assert!(sweep.deliveries.is_empty() && sweep.blocked.contains(ISSUER));

    // Paired again with the old key, the same bytes are a wrong signature.
    book.computers = std::mem::take(&mut book.departed);
    let sweep = carrier
        .sweep(&lease, &guards, &mut inventory, book)
        .unwrap();
    assert!(sweep.deliveries.is_empty() && !sweep.blocked.contains(ISSUER));
}

#[test]
fn departed_keys_never_verify_a_grant_or_a_setting() {
    let key = SigningKey::from_bytes(&[33; 32]);
    let mut book = FleetKeyBook::default();
    let public = key.verifying_key().to_bytes();
    book.add_departed(
        SELF,
        BTreeMap::from([(OTHER.into(), BTreeSet::from([public]))]),
    );
    let setting = Record::Setting(records::Setting {
        id: format!("{:032x}", 3),
        fleet_id: FLEET.into(),
        issuer: ISSUER.into(),
        subject: records::SettingSubject {
            guard: ISSUER.into(),
            key: "fixture-setting".into(),
        },
        value_digest: fingerprint(PAYLOAD),
        supersedes: None,
        generation: 1,
        issued_at_ms: 1,
    });
    let decide = |record: &Record| {
        let context = Context {
            expected_kinds: PERMISSIONS,
            fleet_id: FLEET,
            machine_id: SELF,
            now_ms: fed_core::time::now_ms(),
            keys: &book.records(),
            first_apply: false,
        };
        let entry = signed_by_computer(record, &key);
        prefilter(entry.bytes.as_ref().unwrap(), context).0
    };
    for record in [grant(1, &[SELF], ISSUER), setting] {
        assert_eq!(decide(&record), Decision::Drop(Refusal::SignerFormRefused));
    }
    let removal = revoke(2, Computers::Fleet, GRANT_ID);
    assert_eq!(decide(&removal), Decision::Deliver(removal.clone()));
}

#[test]
fn keybook_keeps_an_earlier_pairings_key_for_removals_only() {
    let (old, new, own) = ([11; 32], [22; 32], [33; 32]);
    let mut history = ComputerHistory::default();
    let mut build = |peers| {
        let mut book = history.build(SELF, peers, Some(own), None);
        book.add_departed(
            SELF,
            BTreeMap::from([
                (OTHER.into(), BTreeSet::from([old, new])),
                (SELF.into(), BTreeSet::from([[44; 32]])),
            ]),
        );
        book
    };
    // The same machine id, paired again with another device.
    let book = build(vec![paired(OTHER, 6, Some((new, 1)))]);
    assert_eq!(book.results().computer(OTHER), vec![new]);
    assert_eq!(book.records().computer(OTHER), vec![old, new]);
    assert_eq!(book.records().computer(SELF), vec![own]);
    assert_eq!(
        book.wire(false, true)["computers"],
        json!([
            {"box_id": SELF, "public_keys_b64url": [URL_SAFE_NO_PAD.encode(own)]},
            {"box_id": OTHER, "public_keys_b64url":
                [URL_SAFE_NO_PAD.encode(old), URL_SAFE_NO_PAD.encode(new)], "paired": true},
        ])
    );
    // Paired, but its new installation has announced no key yet.
    let book = build(vec![paired(OTHER, 6, None)]);
    assert_eq!(book.wire(false, true)["computers"][1]["paired"], true);
    let book = build(vec![]);
    assert!(book.wire(false, true)["computers"][1]
        .get("paired")
        .is_none());
    assert!(book.results().computer(OTHER).is_empty());
    assert_eq!(book.records().computer(OTHER), vec![old, new]);
}

/// A guard names "all my computers" by the rows with `paired`. The member goes in
/// every way in which a computer leaves, while the row stays for its old
/// removals, and comes back with the computer. The watch tells of each change.
#[tokio::test]
async fn only_a_computer_that_is_paired_now_is_marked_in_the_key_book() {
    use super::status_vectors_tests::Client;
    use fed_core::rdv::{DecimalString, LocalTombstoneRecord, RegistryRow};

    for way in ["unpaired", "removed from the account", "gone from the list"] {
        let mut fixture = Fixture::new();
        let public = SigningKey::from_bytes(&[33; 32]).verifying_key().to_bytes();
        configure_carrier(&mut fixture, OTHER, public, Arc::new(Members::default()));
        let store = fixture.carrier.store.clone();
        let runtime = fixture.carrier.runtime.clone().unwrap();
        let peer = PublicKey::try_from_bytes([PAIRED_PEER; 32]).unwrap();
        let account = "account-1";
        let pin = fed_core::rdv::AccountSigningKeyPair::from_seed(account, [7; 32]).pin();
        store
            .set_sign_in_fields(&[
                ("account_signing_key", json!(pin)),
                ("account_id", json!(account)),
            ])
            .unwrap();
        store
            .qr_select_vault_credential(true, fed_core::time::now_ms())
            .unwrap();
        let binding = store.qr_account_binding().unwrap();
        let listed = RegistryRow {
            x25519_pubkey_hex: peer.to_hex(),
            ed25519_pubkey_hex: "22".repeat(32),
            name: "peer".into(),
            platform: "test".into(),
            capabilities: Vec::new(),
            candidates: Vec::new(),
            last_seen_ms: DecimalString::from(1),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: "enrollment".into(),
            supersession_generation: Some(DecimalString::from(1)),
        };
        assert!(
            runtime
                .apply_registry_snapshot_bound(std::slice::from_ref(&listed), 1, binding.clone())
                .await
        );

        let mut client = Client::new(&fixture, "reserved:test-guard").await;
        let corr = client
            .send(&json!({"method": KEYBOOK_WATCH, "params": {}}))
            .await;
        let row = json!({"box_id": OTHER, "public_keys_b64url": [URL_SAFE_NO_PAD.encode(public)]});
        let mut marked = row.clone();
        marked["paired"] = json!(true);
        let first = client.notice(corr).await;
        assert_eq!(first["computers"], json!([marked]), "{way}");

        match way {
            "unpaired" => {
                store.roster_delete(peer).unwrap();
            }
            "removed from the account" => {
                let record = LocalTombstoneRecord {
                    x25519_pubkey_hex: peer.to_hex(),
                    enrollment_id: "enrollment".into(),
                    generation: DecimalString::from(1),
                    supersession_generation: Some(DecimalString::from(1)),
                    issued_at_ms: DecimalString::from(1),
                };
                let removal = runtime.apply_tombstone_bound(&record, binding.clone());
                assert!(removal.await);
            }
            _ => {
                let list = runtime.apply_registry_snapshot_bound(&[], 2, binding.clone());
                assert!(list.await);
            }
        }
        let mut expected = first.clone();
        expected["computers"] = json!([row]);
        assert_eq!(client.notice(corr).await, expected, "{way}");

        if way == "gone from the list" {
            let rows = [listed];
            let list = runtime.apply_registry_snapshot_bound(&rows, 3, binding);
            assert!(list.await);
            assert_eq!(client.notice(corr).await, first, "it is back");
        }
    }
}

/// A phone's removal of a permission also stays on the hub for good. It must
/// still verify in whatever way the phone leaves: unpaired on this computer,
/// removed from the account, or both.
#[test]
fn fleet_carrier_departed_phones_removal_is_delivered_however_the_phone_left() {
    use crate::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        RdvPairingConfirmationOutcome,
    };
    use fed_core::rdv::{DecimalString, LocalTombstoneRecord};

    let mut lost = Vec::new();
    for (left, from_account, unpaired) in [
        ("still paired", false, false),
        ("unpaired here", false, true),
        ("removed from the account", true, false),
        ("removed from the account, then unpaired here", true, true),
    ] {
        let fixture = Fixture::new();
        let store = &fixture.carrier.store;
        let path = fixture._dir.join("store.db");
        let phone = PublicKey::try_from_bytes([PAIRED_PEER; 32]).unwrap();
        rdv_cli_begin_pairing_ceremony_for_machine(&path, phone, i64::MAX as u64, None).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(&path, phone, None, "phone").unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
        let (entry, _, _) = record_vector("revoke_device");
        let container: Value = serde_json::from_slice(entry.bytes.as_ref().unwrap()).unwrap();
        let signer = container["signer"]["fingerprint"].as_str().unwrap();
        let key = vector_book(&vectors(), &json!({})).devices[signer]
            .public_key
            .clone()
            .try_into()
            .unwrap();
        let counter = store.roster_ceremony_counter(phone).unwrap().unwrap();
        store
            .consent_key_register(phone, counter as u64, &key, || 500_000)
            .unwrap()
            .unwrap();
        if from_account {
            store
                .rdv_append_tombstone(&LocalTombstoneRecord {
                    x25519_pubkey_hex: phone.to_hex(),
                    enrollment_id: "enrollment".into(),
                    generation: DecimalString::from(1),
                    supersession_generation: None,
                    issued_at_ms: DecimalString::from(1_000),
                })
                .unwrap();
        }
        if unpaired {
            store.roster_delete(phone).unwrap();
        }
        let guards = fixture.guards.borrow().clone();
        let lease = fixture.carrier.active().unwrap();
        let sweep = fixture
            .carrier
            .scan(&lease, &guards, &[entry], &[])
            .unwrap();
        if sweep.deliveries.is_empty() {
            lost.push(left);
        }
    }
    assert!(lost.is_empty(), "the removal never arrives: {lost:?}");
}
