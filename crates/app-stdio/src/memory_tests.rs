use super::*;
use crate::test_rows::{delta, key, row, snapshot, tombstone, ACCOUNT};

fn address(store: &MemoryStore, peer: PublicKey) -> Option<String> {
    store
        .registry_row(ACCOUNT, peer)
        .unwrap()
        .map(|row| row.candidates[0].addr.clone().unwrap())
}

#[test]
fn a_snapshot_replaces_the_list_except_for_retained_rows() {
    let store = MemoryStore::new();
    let (kept, dropped, added) = (key(), key(), key());
    assert!(matches!(store.listing(ACCOUNT, kept), Listing::NotReceived));
    store
        .apply_registry_view(
            ACCOUNT,
            snapshot(vec![
                row(kept, &["192.0.2.1:9444"], false),
                row(dropped, &["192.0.2.2:9444"], false),
            ]),
        )
        .unwrap();
    store
        .apply_registry_view(
            ACCOUNT,
            RegistryUpdateView::Snapshot {
                server_seq: 1,
                rows: vec![row(added, &["192.0.2.3:9444"], false)],
                retained: HashSet::from([kept]),
            },
        )
        .unwrap();
    assert_eq!(address(&store, kept).as_deref(), Some("192.0.2.1:9444"));
    assert_eq!(address(&store, added).as_deref(), Some("192.0.2.3:9444"));
    assert!(matches!(store.listing(ACCOUNT, dropped), Listing::Absent));
    // One account's list says nothing about another account.
    assert!(matches!(
        store.listing("another-account", kept),
        Listing::NotReceived
    ));
}

#[test]
fn a_change_updates_or_withdraws_one_row_and_keeps_the_pin() {
    let store = MemoryStore::new();
    let peer = key();
    store.pin_peer(peer).unwrap();
    store
        .apply_registry_view(ACCOUNT, snapshot(vec![row(peer, &["192.0.2.1:1"], false)]))
        .unwrap();
    store
        .apply_registry_view(
            ACCOUNT,
            delta(RegistryChange::Updated, row(peer, &["192.0.2.9:9"], false)),
        )
        .unwrap();
    assert_eq!(address(&store, peer).as_deref(), Some("192.0.2.9:9"));
    store
        .apply_registry_view(
            ACCOUNT,
            delta(RegistryChange::Removed, row(peer, &[], false)),
        )
        .unwrap();
    assert!(matches!(store.listing(ACCOUNT, peer), Listing::Absent));
    assert!(store.is_pinned(peer).unwrap());
    assert!(!store.is_tombstoned(peer).unwrap());
}

#[test]
fn a_tombstone_removes_the_computer_for_good() {
    let store = MemoryStore::new();
    let peer = key();
    let listed = || row(peer, &["192.0.2.1:9444"], false);
    store.pin_peer(peer).unwrap();
    store
        .apply_registry_view(ACCOUNT, snapshot(vec![listed()]))
        .unwrap();
    store.apply_registry_view(ACCOUNT, tombstone(peer)).unwrap();
    for replay in [
        snapshot(vec![listed()]),
        delta(RegistryChange::Added, listed()),
    ] {
        store.apply_registry_view(ACCOUNT, replay).unwrap();
        assert!(store.registry_row(ACCOUNT, peer).unwrap().is_none());
    }
    assert!(store.is_tombstoned(peer).unwrap());
    assert!(!store.is_pinned(peer).unwrap());
    assert!(store.pin_peer(peer).is_err());
}
