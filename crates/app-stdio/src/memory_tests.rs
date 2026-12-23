use std::sync::Arc;

use super::*;
use crate::test_rows::{delta, key, row, snapshot, tombstone, ACCOUNT};
use cortexkit_fed_client::{store_rules::StoreFiles, store_tests};

/// This store lives only as long as its process and saves nothing. So a reopen
/// gives the same store back, and these tests show every rule except that
/// something is saved.
struct OneProcess(Arc<MemoryStore>);

impl StoreFiles for OneProcess {
    type Store = MemoryStore;

    fn open(&self) -> Arc<MemoryStore> {
        Arc::clone(&self.0)
    }
}

fn new_store() -> OneProcess {
    OneProcess(Arc::new(MemoryStore::new()))
}

store_tests!(ClientStore, new_store());
store_tests!(RegistryStore, new_store());
store_tests!(RemotePairingStore, new_store());
store_tests!(CredentialStore, new_store());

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

#[test]
fn a_new_enrollment_lifts_a_removal_but_not_the_ended_pairing() {
    let store = MemoryStore::new();
    let peer = key();
    let rejoined = |lineage: u64| {
        let mut row = row(peer, &["192.0.2.1:9444"], false);
        row.reenrolled_after_tombstone = true;
        row.supersession_generation = Some(lineage.into());
        delta(RegistryChange::Added, row)
    };
    let removed = |generation: u64, lineage: u64| {
        let RegistryUpdateView::Tombstone(mut record) = tombstone(peer) else {
            unreachable!()
        };
        record.generation = generation.into();
        record.supersession_generation = Some(lineage.into());
        RegistryUpdateView::Tombstone(record)
    };
    let apply = |update| store.apply_registry_view(ACCOUNT, update).unwrap();
    let state = || {
        (
            store.is_tombstoned(peer).unwrap(),
            store.is_pinned(peer).unwrap(),
        )
    };

    store.pin_peer(peer).unwrap();
    apply(removed(1, 2));
    apply(rejoined(2));
    assert_eq!(state(), (true, false), "a row of the removed enrollment");
    apply(rejoined(3));
    assert_eq!(state(), (false, false));
    assert!(address(&store, peer).is_some());

    // The person paired again, and the old removal is delivered once more.
    store.pin_peer(peer).unwrap();
    apply(removed(1, 2));
    assert_eq!(state(), (false, true));

    // The next removal arrives after the row of the enrollment that followed it.
    apply(rejoined(5));
    apply(removed(2, 4));
    assert_eq!(state(), (false, false));
    assert!(address(&store, peer).is_some());
}
