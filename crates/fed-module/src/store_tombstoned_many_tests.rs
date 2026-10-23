// `rdv_tombstoned_many` answers exactly what `rdv_is_tombstoned` answers for
// each key, under one connection checkout, and keeps a lookup error confined
// to the key that caused it.

use super::*;

#[test]
fn batched_tombstone_lookup_matches_single_lookups_in_one_checkout() {
    let dir = temp_dir("rdv-tombstoned-many");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let clean = DeviceKeypair::generate().unwrap().public();
    let tombstoned = DeviceKeypair::generate().unwrap().public();
    let corrupt = DeviceKeypair::generate().unwrap().public();
    store
        .rdv_append_tombstone(&supersession_tombstone(tombstoned, 1, None, "retired"))
        .unwrap();
    store.corrupt_rdv_supersession_for_test(corrupt);

    let before = FedStore::rdv_tombstone_checkouts_for_test();
    assert!(store.rdv_tombstoned_many(&[]).unwrap().is_empty());
    assert_eq!(
        FedStore::rdv_tombstone_checkouts_for_test(),
        before,
        "an empty batch takes no checkout"
    );

    let batch = store
        .rdv_tombstoned_many(&[clean, tombstoned, corrupt])
        .unwrap();
    assert_eq!(
        FedStore::rdv_tombstone_checkouts_for_test(),
        before + 1,
        "three keys share one checkout"
    );
    let keys: Vec<_> = batch.iter().map(|(key, _)| *key).collect();
    assert_eq!(
        keys,
        vec![clean, tombstoned, corrupt],
        "input order is kept"
    );
    assert!(!*batch[0].1.as_ref().unwrap());
    assert!(*batch[1].1.as_ref().unwrap());
    assert!(
        batch[2].1.is_err(),
        "the corrupt key reports its own error instead of an answer"
    );
    for (key, batched) in &batch {
        let single = store.rdv_is_tombstoned(*key);
        assert_eq!(
            batched.as_ref().ok(),
            single.as_ref().ok(),
            "batched and single lookups agree for {}",
            key.fingerprint()
        );
    }
    assert_eq!(
        FedStore::rdv_tombstone_checkouts_for_test(),
        before + 4,
        "each single lookup takes its own checkout"
    );
    drop(store);
    std::fs::remove_dir_all(&dir).ok();
}
