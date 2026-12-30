use super::*;

#[test]
fn acknowledgement_needs_a_matching_row_and_a_retained_copy() {
    let dir = TestDir::new("fleet-acknowledgement");
    let store = FedStore::open(&StorageDescriptor {
        module_id: TRUST_STORE_MODULE_ID.into(),
        storage_namespace: TRUST_STORE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    assert_eq!(
        store
            .fleet_queue_deny(FleetDenyWrite {
                fleet: "fleet",
                id: "1",
                digest: "digest",
                issuer: "guard",
                record: b"record",
                payload: b"payload",
                lost_by_hub: false,
            })
            .unwrap(),
        QueuedDeny::Added
    );
    let pending = store.fleet_publications("fleet").unwrap().remove(0);
    let ack = |row| store.fleet_record_published("fleet", row, "deny.1", "hash", b"container");
    let status = || {
        store
            .fleet_record_from_bucket("fleet", "1", "digest")
            .unwrap()
    };
    let retained = || store.fleet_removals("fleet").unwrap();
    let assert_unacknowledged = || {
        let rows = store.fleet_publications("fleet").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].value, pending.value);
        assert_eq!(rows[0].payload, pending.payload);
        assert!(status().is_none());
        assert!(retained().is_empty());
    };

    let mut stale = pending.clone();
    stale.value = b"different record".to_vec();
    assert!(!ack(&stale).unwrap());
    assert_unacknowledged();
    let mut stale = pending.clone();
    stale.payload = None;
    assert!(!ack(&stale).unwrap());
    assert_unacknowledged();

    let database = rusqlite::Connection::open(dir.join("store.db")).unwrap();
    database
        .execute_batch(
            "CREATE TRIGGER refuse_copy BEFORE INSERT ON fleet_removals BEGIN
                SELECT RAISE(ABORT, 'kept removal rejected');
             END;",
        )
        .unwrap();
    let error = ack(&pending).unwrap_err();
    assert!(
        error.to_string().contains("kept removal rejected"),
        "{error}"
    );
    assert_unacknowledged();

    database.execute_batch("DROP TRIGGER refuse_copy").unwrap();
    assert!(ack(&pending).unwrap());
    assert!(store.fleet_publications("fleet").unwrap().is_empty());
    assert_eq!(
        status(),
        Some(SeenFleetRecord {
            record: pending.value.clone(),
            outcome: "published_local".into(),
            signer_fingerprint: None,
        })
    );
    assert_eq!(retained(), [("deny.1".into(), "hash".into(), true)]);
    assert_eq!(
        store
            .fleet_removal_container("fleet", "deny.1", "hash")
            .unwrap()
            .as_deref(),
        Some(b"container".as_slice()),
    );
    assert!(!store
        .fleet_record_published(
            "fleet",
            &pending,
            "deny.1",
            "other hash",
            b"another container"
        )
        .unwrap());
    assert_eq!(retained().len(), 1);

    let signer = "42".repeat(32);
    let seen = SeenFleetContainer {
        hash: "hash",
        key: "deny.1",
        outcome: "published_local",
        record: Some(("1", "digest", "guard", &pending.value)),
        signer_fingerprint: Some(&signer),
    };
    assert!(store.fleet_seen("fleet", &[seen]).unwrap());
    // This is the update an older writer can make to the exact same container.
    database
        .execute(
            "UPDATE fleet_containers_seen SET outcome = 'deliver' WHERE container_hash = 'hash'",
            [],
        )
        .unwrap();
    let row = status().unwrap();
    assert_eq!(row.outcome, "deliver");
    assert_eq!(row.signer_fingerprint, Some(signer));
}
