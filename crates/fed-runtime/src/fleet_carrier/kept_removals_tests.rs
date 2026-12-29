//! Revokes, denies and lifts that this computer keeps for its whole group.

use super::{
    catch_up_tests::{Computer, HOME, OTHER_KEY},
    lanes_tests::{id, until},
    status_vectors_tests::{grant, list, revoke, PAYLOAD},
    *,
};
use p256::ecdsa::Signature;

/// A container whose signer says `named`, made with `key`.
pub(super) fn signed(
    record: &Record,
    named: &p256::ecdsa::SigningKey,
    key: &p256::ecdsa::SigningKey,
) -> Vec<u8> {
    let point = named.verifying_key().to_encoded_point(false);
    let signer = Signer::Device {
        fingerprint: fingerprint(point.as_bytes()),
    };
    let signature: Signature = key.sign(&records::signing_input(record, &signer));
    let payload = matches!(record, Record::Deny(_)).then_some(PAYLOAD);
    records::encode_container(record, &signer, signature.to_der().as_bytes(), payload).unwrap()
}

fn key_of(record: &Record) -> String {
    records::bucket_key(record).unwrap()
}

impl Computer {
    fn put(&self, record: &Record, container: Vec<u8>) {
        self.fixture
            .bucket
            .write(FLEET, Bucket::Records, &key_of(record), container, None)
            .unwrap();
    }

    fn on_hub(&self, record: &Record) -> Option<Vec<u8>> {
        let key = (FLEET.to_owned(), Bucket::Records, key_of(record));
        let entries = self.fixture.bucket.entries.lock().unwrap();
        entries.get(&key)?.bytes.clone()
    }

    fn kept(&self) -> Vec<String> {
        let kept = self.store().fleet_removals(FLEET).unwrap();
        kept.into_iter().map(|(key, ..)| key).collect()
    }

    /// Another computer becomes the hub, and its bucket has nothing yet.
    fn change_hub(&self) {
        self.fixture.bucket.entries.lock().unwrap().clear();
        self.use_others_hub();
    }
}

#[tokio::test(start_paused = true)]
async fn a_removal_that_names_only_another_computer_is_put_on_the_next_hub() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    let known = computer.device.clone();
    let stranger = p256::ecdsa::SigningKey::from_slice(&[43; 32]).unwrap();
    let permission = "9".repeat(32);
    let third = |n| revoke(n, list(&[THIRD]), &permission);
    let genuine = third(1);
    let denied = deny_tests::deny(2, list(&[THIRD]), ISSUER);
    let unknown = third(3);
    let forged = third(4);
    let given = grant(5, &[THIRD], ISSUER);
    let mut foreign = third(6);
    if let Record::Revoke(revoke) = &mut foreign {
        revoke.fleet_id = "another-fleet".into();
    }
    for record in [&genuine, &denied, &given, &foreign] {
        if matches!(record, Record::Grant(_)) {
            computer.stage(record);
        } else {
            computer.put(record, signed(record, &known, &known));
        }
    }
    computer.put(&unknown, signed(&unknown, &stranger, &stranger));
    computer.put(&forged, signed(&forged, &known, &stranger));
    computer.start();
    computer.told_again("the hub is read", 0).await;
    assert_eq!(
        computer.kept(),
        [key_of(&denied), key_of(&genuine), key_of(&unknown)],
        "verified ones first"
    );

    // The other computer is off all the time, and this one restarts, before
    // the person makes another computer the main one.
    let computer = computer.restart().await;
    computer.change_hub();
    until("the new hub has them", || {
        [&genuine, &denied, &unknown]
            .iter()
            .all(|record| computer.on_hub(record).is_some())
    })
    .await;
    assert_eq!(
        computer.on_hub(&genuine),
        Some(signed(&genuine, &known, &known))
    );
    tokio::time::sleep(Duration::from_secs(3600)).await;
    for record in [&forged, &foreign, &given] {
        assert_eq!(computer.on_hub(record), None, "{}", id(record));
    }
}

#[tokio::test(start_paused = true)]
async fn a_forgery_neither_replaces_a_record_nor_takes_its_place() {
    let mut computer = Computer::new();
    computer.use_own_hub();
    let known = computer.device.clone();
    let stranger = p256::ecdsa::SigningKey::from_slice(&[43; 32]).unwrap();
    let record = revoke(1, list(&[THIRD]), &"9".repeat(32));
    // Signed in the name of a device that this computer doesn't know yet.
    computer.put(&record, signed(&record, &stranger, &known));
    let present = revoke(2, list(&[THIRD]), &"9".repeat(32));
    computer.put(&present, signed(&present, &known, &known));
    computer.start();
    computer.told_again("the hub is read", 0).await;
    assert_eq!(computer.kept().len(), 2);

    let point = stranger.verifying_key().to_encoded_point(false);
    let key = crate::approval_public_key::ApprovalKey::parse(point.as_bytes()).unwrap();
    // It takes the place of the first key, whose old removals still count.
    let first = computer.store().local_approval_key().unwrap();
    computer
        .store()
        .local_approval_key_register(first, key, || 37, || true)
        .unwrap()
        .unwrap();
    computer.fixture.bucket.entries.lock().unwrap().clear();
    let others = signed(&present, &stranger, &stranger);
    computer.put(&present, others.clone());
    computer.use_others_hub();
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(
        computer.on_hub(&record),
        None,
        "now it's known as a forgery"
    );
    assert_eq!(
        computer.on_hub(&present),
        Some(others),
        "it was there first"
    );
    computer.stop().await;
}

/// The hub never gets it, so a returned computer must not wait for it.
#[tokio::test(start_paused = true)]
async fn a_kept_forgery_doesnt_hold_up_caught_up_after_a_return() {
    let mut computer = Computer::new();
    computer.use_others_hub();
    computer.list(&[OTHER_KEY], &[]);
    computer.remove(HOME);
    computer.sign_in(HOME);
    computer.list(&[OTHER_KEY], &[]);
    let stranger = p256::ecdsa::SigningKey::from_slice(&[43; 32]).unwrap();
    let genuine = revoke(1, list(&[THIRD]), &"9".repeat(32));
    let forged = revoke(2, list(&[THIRD]), &"9".repeat(32));
    for (record, signer) in [(&genuine, &computer.device), (&forged, &stranger)] {
        let container = signed(record, &computer.device, signer);
        computer
            .store()
            .fleet_keep_removals(
                FLEET,
                &[crate::store::FleetRemoval {
                    key: &key_of(record),
                    hash: &fingerprint(&container),
                    record_digest: None,
                    container: &container,
                    is_checked: false,
                }],
                &[],
            )
            .unwrap();
    }
    computer.start();
    computer.never_told("nobody has answered", 0).await;
    computer.others_answer();
    computer
        .told_again("the hub has what it must have", 0)
        .await;
    computer.is_done().await;
    assert!(computer.on_hub(&genuine).is_some());
    assert_eq!(computer.on_hub(&forged), None);
    computer.stop().await;
}

#[test]
fn removals_are_kept_for_one_group_and_the_unverified_ones_have_a_limit() {
    let fixture = Fixture::new();
    let store = &fixture.carrier.store;
    let keep = |n: usize, verified| {
        let (key, hash) = (format!("revoke.{n}"), format!("{n}"));
        store
            .fleet_keep_removals(
                FLEET,
                &[crate::store::FleetRemoval {
                    key: &key,
                    hash: &hash,
                    record_digest: None,
                    container: b"container",
                    is_checked: verified,
                }],
                &[],
            )
            .unwrap();
    };
    let counts = || {
        let rows = store.fleet_removals(FLEET).unwrap();
        let verified = rows.iter().filter(|(.., verified)| *verified).count();
        (rows.len(), verified)
    };
    (0..512).for_each(|n| keep(n, false));
    assert_eq!(counts(), (256, 0));
    let skips = || store.permission_recovery_skipped_removals(FLEET).unwrap();
    keep(255, false);
    keep(511, false);
    assert_eq!(skips().bucket_keys.len(), 256);
    assert!(
        !skips().overflow,
        "replaying a kept row or a skip uses no room"
    );
    keep(512, false);
    assert_eq!(skips().bucket_keys.len(), 256);
    assert!(skips().overflow);
    keep(300, true);
    keep(0, true);
    assert_eq!(counts(), (257, 2));
    // One that is verified stays so, and its place is free for another one.
    keep(0, false);
    keep(299, false);
    assert_eq!(counts(), (258, 2));

    fixture.carrier.set_fleet(Ok(Some(FLEET.into())));
    assert_eq!(counts().0, 258);
    fixture.carrier.set_fleet(Ok(Some("another-fleet".into())));
    assert_eq!(counts().0, 0);

    drop(fixture.carrier);
    let fixture = Fixture::in_dir(fixture._dir, FLEET, SELF, ISSUER);
    let blockers = fixture
        .carrier
        .store
        .permission_recovery_skipped_removals(FLEET)
        .unwrap();
    assert!(
        blockers.overflow,
        "changing fleets and restarting cannot clear overflow"
    );
    assert!(blockers.blocks_recovery());
    let known_skips: Vec<_> = (256..512)
        .map(|n| (format!("revoke.{n}"), n.to_string()))
        .collect();
    let rejected: Vec<_> = known_skips
        .iter()
        .map(|(key, hash)| (key.as_str(), hash.as_str()))
        .collect();
    fixture
        .carrier
        .store
        .fleet_keep_removals(FLEET, &[], &rejected)
        .unwrap();
    let blockers = fixture
        .carrier
        .store
        .permission_recovery_skipped_removals(FLEET)
        .unwrap();
    assert!(blockers.bucket_keys.is_empty());
    assert!(
        blockers.blocks_recovery(),
        "the unknown overflow entry has no proof"
    );
}

#[test]
fn skipped_removal_survives_a_restart_and_a_clean_cut() {
    let computer = Computer::in_dir(TestDir::new("skipped-removal"), SELF, Default::default());
    computer.know_the_device();
    let entry = |n: u16, scope, signer| {
        let Record::Revoke(mut removal) = revoke(0, scope, &"9".repeat(32)) else {
            unreachable!()
        };
        removal.id = format!("{n:032x}");
        let record = Record::Revoke(removal);
        BucketEntry {
            key: key_of(&record),
            revision: u64::from(n),
            bytes: Some(signed(&record, &computer.device, signer)),
        }
    };
    let mut entries: Vec<_> = (1..=257)
        .map(|n| entry(n, list(&[THIRD]), &computer.device))
        .collect();
    let forger = p256::ecdsa::SigningKey::from_slice(&[43; 32]).unwrap();
    let forged = entry(258, list(&[THIRD]), &forger);
    let scan = |computer: &Computer, entries: &[BucketEntry], book: &keybook::FleetKeyBook| {
        let carrier = &computer.fixture.carrier;
        carrier
            .scan_with_book(
                &carrier.active().unwrap(),
                &Guards::default(),
                entries,
                &[],
                book,
            )
            .unwrap();
    };
    let pending = |computer: &Computer| {
        computer
            .store()
            .permission_recovery_skipped_removals(FLEET)
            .unwrap()
    };

    entries.push(forged.clone());
    scan(&computer, &entries, &Default::default());
    assert_eq!(computer.store().fleet_removals(FLEET).unwrap().len(), 256);
    entries.pop();
    let skipped = entries.pop().unwrap();
    assert_eq!(
        pending(&computer).bucket_keys,
        [skipped.key.clone(), forged.key.clone()]
    );

    let book = computer.fixture.carrier.book().unwrap();
    entries.push(forged);
    scan(&computer, &entries, &book);
    let kept = computer.store().fleet_removals(FLEET).unwrap();
    assert_eq!(kept.len(), 256);
    assert!(kept.iter().all(|(_, _, verified)| *verified));

    let Computer { fixture, .. } = computer;
    let Fixture {
        carrier, _dir: dir, ..
    } = fixture;
    drop(carrier);
    let computer = Computer::in_dir(dir, SELF, Default::default());
    entries.pop();
    scan(&computer, &entries, &book);
    assert!(pending(&computer).blocks_recovery());
    assert_eq!(
        pending(&computer).bucket_keys.as_slice(),
        std::slice::from_ref(&skipped.key)
    );

    entries.push(skipped);
    scan(&computer, &entries, &book);
    assert!(!pending(&computer).blocks_recovery());
}
