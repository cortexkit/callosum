use super::{
    catch_up_tests::{Computer, HOME},
    lanes_tests::until,
    *,
};
use cortexkit_fleet_records::{Setting, SettingSubject};

fn setting(
    device: &p256::ecdsa::SigningKey,
    subject: u32,
    generation: u64,
    id: u32,
    clear: bool,
) -> BucketEntry {
    let payload: &[u8] = if clear {
        br#"{"clear":true}"#
    } else {
        br#"{"set":9}"#
    };
    let record = Record::Setting(Setting {
        id: format!("{id:032x}"),
        fleet_id: FLEET.into(),
        issuer: "subc".into(),
        subject: SettingSubject {
            guard: "fixture-module".into(),
            key: format!("/setting-{subject}"),
        },
        value_digest: fingerprint(payload),
        supersedes: (generation > 1).then(|| "a".repeat(32)),
        generation,
        // The larger ID has an older time, which never decides the winner.
        issued_at_ms: 1000 - u64::from(id),
    });
    let signer = Signer::Device {
        fingerprint: fingerprint(device.verifying_key().to_encoded_point(false).as_bytes()),
    };
    let signature: p256::ecdsa::Signature = device.sign(&records::signing_input(&record, &signer));
    BucketEntry {
        key: records::bucket_key(&record).unwrap(),
        revision: 1,
        bytes: Some(
            records::encode_container(
                &record,
                &signer,
                signature.to_der().as_bytes(),
                Some(payload),
            )
            .unwrap(),
        ),
    }
}

fn bytes(entry: &BucketEntry) -> &[u8] {
    entry.bytes.as_deref().unwrap()
}

fn slot(computer: &Computer, entry: &BucketEntry) -> Option<BucketEntry> {
    computer
        .fixture
        .bucket
        .entries
        .lock()
        .unwrap()
        .get(&(FLEET.into(), Bucket::Records, entry.key.clone()))
        .cloned()
}

fn stage(computer: &Computer, entry: &BucketEntry) {
    computer
        .fixture
        .bucket
        .write(
            FLEET,
            Bucket::Records,
            &entry.key,
            bytes(entry).to_vec(),
            slot(computer, entry).map(|old| old.revision),
        )
        .unwrap();
}

fn on_hub(computer: &Computer, entry: &BucketEntry) -> bool {
    slot(computer, entry).is_some_and(|got| got.bytes == entry.bytes)
}

fn kept(computer: &Computer, entry: &BucketEntry, verified: bool) -> bool {
    computer
        .store()
        .fleet_kept_settings(FLEET, false)
        .unwrap()
        .iter()
        .any(|row| {
            row.key == entry.key
                && row.signature_verified == verified
                && row.container == bytes(entry)
        })
}

fn remember(computer: &Computer, entries: &[&BucketEntry]) {
    let carrier = &computer.fixture.carrier;
    carrier
        .remember_settings(
            &carrier.active().unwrap(),
            &carrier.book().unwrap(),
            false,
            entries
                .iter()
                .map(|entry| (entry.key.as_str(), bytes(entry))),
        )
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn kept_settings_restore_after_restart_and_the_two_computers_agree() {
    let mut older_computer = Computer::new();
    let mut newer_computer = Computer::new();
    let old = setting(&older_computer.device, 1, 1, 10, false);
    let clear = setting(&newer_computer.device, 1, 2, 1, true);
    let low_id = setting(&older_computer.device, 2, 4, 10, false);
    let high_id = setting(&newer_computer.device, 2, 4, 11, false);
    stage(&older_computer, &old);
    stage(&older_computer, &low_id);
    older_computer.start();
    until("the first hub's settings are kept", || {
        kept(&older_computer, &old, true) && kept(&older_computer, &low_id, true)
    })
    .await;
    let mut older_computer = older_computer.restart().await;
    until(
        "the older computer fills a new empty hub after restart",
        || on_hub(&older_computer, &old) && on_hub(&older_computer, &low_id),
    )
    .await;

    remember(&newer_computer, &[&clear, &high_id]);
    newer_computer.fixture.bucket = older_computer.fixture.bucket.clone();
    Arc::get_mut(&mut newer_computer.fixture.carrier)
        .unwrap()
        .bucket = Some(newer_computer.fixture.bucket.clone());
    newer_computer.start();
    until("both computers keep the removal and the higher ID", || {
        on_hub(&older_computer, &clear)
            && on_hub(&older_computer, &high_id)
            && kept(&older_computer, &clear, true)
            && kept(&older_computer, &high_id, true)
    })
    .await;
    assert!(kept(&newer_computer, &clear, true));
    assert!(kept(&newer_computer, &high_id, true));
    older_computer.stop().await;
    newer_computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn kept_settings_cas_does_not_overwrite_a_newer_hub_revision() {
    let mut computer = Computer::new();
    let old = setting(&computer.device, 1, 1, 1, false);
    let kept_before = setting(&computer.device, 1, 2, 1, false);
    let winner = setting(&computer.device, 1, 3, 1, false);
    remember(&computer, &[&kept_before]);
    stage(&computer, &old);
    *computer.fixture.bucket.race.lock().unwrap() = Some(bytes(&winner).to_vec());

    computer.start();
    until(
        "the revision that won the race stays and is kept locally",
        || on_hub(&computer, &winner) && kept(&computer, &winner, true),
    )
    .await;
    assert_eq!(slot(&computer, &winner).unwrap().revision, 2);
    computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn kept_settings_recheck_unknown_keys_without_delaying_caught_up() {
    let mut computer = Computer::new();
    let stranger = p256::ecdsa::SigningKey::from_slice(&[43; 32]).unwrap();
    let unknown = setting(&stranger, 1, 2, 1, false);
    let unknown_missing = setting(&stranger, 2, 2, 1, false);
    let unknown_on_hub = setting(&stranger, 3, 2, 1, false);
    let lower = setting(&stranger, 1, 1, 1, false);
    let verified = setting(&computer.device, 3, 1, 1, false);
    remember(&computer, &[&unknown, &unknown_missing, &verified]);
    assert!(kept(&computer, &unknown, false));
    stage(&computer, &lower);
    stage(&computer, &unknown_on_hub);

    computer.start();
    computer
        .told_again("an unknown setting is not removal evidence", 0)
        .await;
    until("an unknown container can fill an empty key", || {
        on_hub(&computer, &unknown_missing)
    })
    .await;
    assert!(on_hub(&computer, &lower));
    assert!(kept(&computer, &unknown, false));
    assert!(on_hub(&computer, &unknown_on_hub));
    assert!(kept(&computer, &verified, true));

    // Learning the key lets the better copy replace the one on the hub and
    // makes the higher-ranked hub entry eligible to keep on disk.
    let old_key = computer.store().local_approval_key().unwrap();
    let point = stranger.verifying_key().to_encoded_point(false);
    computer
        .store()
        .local_approval_key_register(
            old_key,
            crate::approval_public_key::ApprovalKey::parse(point.as_bytes()).unwrap(),
            || 37,
            || true,
        )
        .unwrap()
        .unwrap();
    until("the three containers are now verified", || {
        on_hub(&computer, &unknown)
            && kept(&computer, &unknown, true)
            && kept(&computer, &unknown_missing, true)
            && kept(&computer, &unknown_on_hub, true)
    })
    .await;
    computer.stop().await;
}

#[tokio::test(start_paused = true)]
async fn kept_settings_stay_local_while_outside_and_are_cleared_on_leaving_the_group() {
    let mut computer = Computer::new();
    let prior = setting(&computer.device, 1, 1, 1, false);
    let elsewhere = setting(&computer.device, 2, 1, 1, false);
    remember(&computer, &[&prior]);
    computer.remove(HOME);
    assert!(computer.store().outside_shared_permissions().unwrap());
    stage(&computer, &elsewhere);
    computer.start();
    until("the outside computer has read the bucket", || {
        computer
            .fixture
            .carrier
            .hub_keys
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|held| held.settings_checked)
    })
    .await;
    let carrier = &computer.fixture.carrier;
    carrier
        .put_back_settings(&carrier.active().unwrap(), computer.fixture.bucket.as_ref())
        .await
        .unwrap();
    assert!(!on_hub(&computer, &prior));
    assert!(kept(&computer, &prior, true));
    assert!(!kept(&computer, &elsewhere, true));
    computer.stop().await;
    assert!(computer.fixture.carrier.set_fleet(Ok(None)));
    assert!(computer
        .store()
        .fleet_kept_settings(FLEET, false)
        .unwrap()
        .is_empty());
}
