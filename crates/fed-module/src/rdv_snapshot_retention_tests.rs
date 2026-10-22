use super::*;

/// A registry snapshot whose row for a device exceeds this build's candidate
/// caps still lists that device, so the device must not be treated as absent.
/// Treating it as absent sends `SnapshotWithdrawn`, which closes live sessions
/// to a healthy peer on every snapshot until the row shrinks.
#[tokio::test]
async fn over_cap_snapshot_row_keeps_the_listed_peer() {
    let (root, shared, runtime) = test_runtime("over-cap-row-retention");
    let account_key = AccountSigningKeyPair::from_seed("over-cap-row-retention", [36; 32]);
    let peer = DeviceKeypair::generate().unwrap().public();
    let accepted = registry_row(
        peer,
        vec![registry_candidate(
            CandidateKind::Public,
            Some("203.0.113.20:7841"),
            1,
        )],
    );
    let over_cap = registry_row(
        peer,
        (1..=MAX_PUBLIC_CANDIDATES + 1)
            .map(|octet| {
                registry_candidate(
                    CandidateKind::Public,
                    Some(&format!("203.0.113.{octet}:7841")),
                    octet as u64,
                )
            })
            .collect(),
    );
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();

    for (seq, row) in [(1, accepted), (2, over_cap)] {
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut state,
            &mut sink,
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: DecimalString::from(seq),
                devices: vec![row],
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            runtime.peer_count(),
            1,
            "a device whose snapshot row exceeds the candidate caps was withdrawn as absent \
             (snapshot {seq})"
        );
    }
    assert!(
        state.dropped_snapshot_peers.is_empty(),
        "dropped keys must be consumed by the snapshot they came with"
    );

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}
