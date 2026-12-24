// What the peer-key accessor and the two device inventories read from the
// store: the registry-platform hint is read only for a peer the gate already
// serves, and tombstone state for many devices is read in one store checkout.
// Push-target discovery withholds only a phone whose lookup fails, while
// `devices_read` still fails as a whole when any lookup fails.

use super::*;

/// A node whose `phones` are paired as verified phones and whose `others`
/// are paired as verified devices of no recorded class.
fn node_with_phones(tag: &str, phones: &[PublicKey], others: &[PublicKey]) -> Node {
    let root = temp_root(tag);
    drop(open_store(&root));
    for peer in phones.iter().chain(others) {
        pair(&root, *peer, None);
    }
    for phone in phones {
        let store = open_store(&root);
        let version = store.roster_entry(*phone).unwrap().unwrap().roster_version;
        drop(store);
        crate::store::roster_cli_set_class(&store_path(&root), *phone, version, None, "phone")
            .unwrap();
    }
    let keys: Vec<PublicKey> = phones.iter().chain(others).copied().collect();
    Node::start(&root, Arc::new(DeviceKeypair::generate().unwrap()), &keys)
}

/// Serve `peer` through the accessor, counting registry-platform reads and
/// running `during_read` inside the read.
fn serve_counting(
    node: &Node,
    peer: PublicKey,
    during_read: impl FnOnce(),
) -> (Option<PeerKeys>, usize) {
    let reads = std::cell::Cell::new(0);
    let admission = node.admission(peer);
    let served = serve_peer_keys_with(&node.shared.store, peer, &admission, || {
        reads.set(reads.get() + 1);
        during_read();
        node.shared.store.rdv_registry_platform(peer)
    });
    (served, reads.get())
}

#[tokio::test]
async fn registry_platform_is_read_only_for_a_peer_the_gate_serves() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let node = node("platform-read-gate", None, &[(peer, None)]);
    node.shared
        .store
        .rdv_upsert_registry_platform(peer, "ios")
        .unwrap();

    let (served, reads) = serve_counting(&node, peer, || {});
    assert_eq!(
        served.and_then(|keys| keys.registry_platform).as_deref(),
        Some("ios")
    );
    assert_eq!(reads, 1, "a served peer reads its platform hint once");

    transition(&node, peer, RosterEntry::local(LocalTrust::Pending, 0));
    let (served, reads) = serve_counting(&node, peer, || {});
    assert_eq!(served, None);
    assert_eq!(
        reads, 0,
        "an unverified row is refused before the platform read"
    );

    transition(&node, peer, RosterEntry::local(LocalTrust::Verified, 0));
    assert!(serve_counting(&node, peer, || {}).0.is_some());
    node.admission(peer).publish_tombstone();
    let (served, reads) = serve_counting(&node, peer, || {});
    assert_eq!(served, None);
    assert_eq!(
        reads, 0,
        "a gated-out peer is refused before the platform read"
    );
    node.stop();
}

#[tokio::test]
async fn a_downgrade_during_the_platform_read_still_serves_nothing() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let node = node("platform-read-downgrade", None, &[(peer, None)]);
    node.shared
        .store
        .rdv_upsert_registry_platform(peer, "ios")
        .unwrap();
    let admission = node.admission(peer);
    let (served, reads) = serve_counting(&node, peer, || admission.publish_tombstone());
    assert_eq!(reads, 1);
    assert_eq!(
        served, None,
        "the gate decision that is acted on follows every durable read"
    );
    node.stop();
}

#[test]
fn registry_platform_warnings_are_rate_limited_not_latched() {
    let start = std::time::Instant::now();
    let mut limit = WarningRateLimit {
        last_logged_at: None,
        suppressed: 0,
    };
    assert_eq!(limit.decide(start), Some(0), "the first failure is logged");
    assert_eq!(limit.decide(start + Duration::from_secs(1)), None);
    assert_eq!(
        limit.decide(start + REGISTRY_PLATFORM_WARN_INTERVAL - Duration::from_millis(1)),
        None
    );
    assert_eq!(
        limit.decide(start + REGISTRY_PLATFORM_WARN_INTERVAL),
        Some(2),
        "a failure that persists is logged again, with the count it stood in for"
    );
    assert_eq!(
        limit.decide(start + REGISTRY_PLATFORM_WARN_INTERVAL + Duration::from_secs(1)),
        None
    );
}

#[tokio::test]
async fn push_targets_read_checks_tombstones_in_one_checkout_and_fails_closed_per_phone() {
    let phones: Vec<PublicKey> = (0..3)
        .map(|_| DeviceKeypair::generate().unwrap().public())
        .collect();
    let computer = DeviceKeypair::generate().unwrap().public();
    let node = node_with_phones("push-targets-batched", &phones, &[computer]);

    let before = FedStore::rdv_tombstone_checkouts_for_test();
    let PushTargetRoster { targets, complete } = node.runtime.push_targets_read().unwrap();
    assert!(complete);
    assert_eq!(
        FedStore::rdv_tombstone_checkouts_for_test() - before,
        1,
        "three phones share one tombstone checkout"
    );
    let mut expected = phones.clone();
    expected.sort_by_key(PublicKey::fingerprint);
    assert_eq!(
        targets
            .iter()
            .map(|target| target.public_key)
            .collect::<Vec<_>>(),
        expected
    );

    let broken = phones[1];
    node.shared.store.corrupt_rdv_supersession_for_test(broken);
    assert!(node.shared.store.rdv_is_tombstoned(broken).is_err());
    let PushTargetRoster { targets, complete } = node.runtime.push_targets_read().unwrap();
    assert!(!complete, "a withheld phone is not necessarily removed");
    expected.retain(|key| *key != broken);
    assert_eq!(
        targets
            .iter()
            .map(|target| target.public_key)
            .collect::<Vec<_>>(),
        expected,
        "only the phone whose tombstone state cannot be read is withheld"
    );
    node.stop();
}

#[tokio::test]
async fn push_targets_read_is_incomplete_when_no_phone_can_be_cleared() {
    let phones: Vec<PublicKey> = (0..2)
        .map(|_| DeviceKeypair::generate().unwrap().public())
        .collect();
    let node = node_with_phones("push-targets-all-unreadable", &phones, &[]);
    for phone in phones {
        node.shared.store.corrupt_rdv_supersession_for_test(phone);
    }
    let roster = node.runtime.push_targets_read().unwrap();
    assert!(!roster.complete);
    assert!(roster.targets.is_empty());
    node.stop();
}

/// A phone restored from a backup and not yet confirmed by the account gets
/// no pushes, as it gets no sessions.
#[tokio::test]
async fn push_targets_read_skips_restored_devices_still_held() {
    let phones: Vec<PublicKey> = (0..2)
        .map(|_| DeviceKeypair::generate().unwrap().public())
        .collect();
    let node = node_with_phones("push-targets-restore-hold", &phones, &[]);
    node.shared
        .roster
        .set_restore_unconfirmed(std::collections::HashSet::from([phones[0]]));
    node.shared
        .store
        .corrupt_rdv_supersession_for_test(phones[0]);
    let PushTargetRoster { targets, complete } = node.runtime.push_targets_read().unwrap();
    assert!(complete, "a phone already held is not a candidate");
    assert_eq!(
        targets
            .iter()
            .map(|target| target.public_key)
            .collect::<Vec<_>>(),
        vec![phones[1]]
    );
    node.stop();
}

#[tokio::test]
async fn devices_read_checks_tombstones_in_one_checkout() {
    let peers: Vec<PublicKey> = (0..3)
        .map(|_| DeviceKeypair::generate().unwrap().public())
        .collect();
    let node = node_with_phones("devices-read-batched", &[], &peers);
    for peer in &peers {
        node.shared
            .roster
            .publish(*peer, RosterEntry::local(LocalTrust::Verified, 1));
    }

    let before = FedStore::rdv_tombstone_checkouts_for_test();
    let reply = node.runtime.devices_read().unwrap();
    assert_eq!(
        FedStore::rdv_tombstone_checkouts_for_test() - before,
        1,
        "three devices share one tombstone checkout"
    );
    let devices = reply["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 3);
    assert!(devices.iter().all(|device| device["trust"] == "verified"));

    node.shared
        .store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: peers[0].to_hex(),
            enrollment_id: "retired".to_string(),
            generation: fed_core::rdv::DecimalString::from(1),
            supersession_generation: None,
            issued_at_ms: fed_core::rdv::DecimalString::from(1_000),
        })
        .unwrap();
    let reply = node.runtime.devices_read().unwrap();
    let retired = reply["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|device| device["fingerprint"] == peers[0].fingerprint())
        .unwrap();
    assert_eq!(retired["trust"], "tombstoned");

    node.shared
        .store
        .corrupt_rdv_supersession_for_test(peers[1]);
    assert!(
        node.runtime.devices_read().is_err(),
        "an unreadable tombstone state still fails the whole inventory"
    );
    node.stop();
}
