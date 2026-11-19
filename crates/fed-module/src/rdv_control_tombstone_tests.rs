// The control session must acknowledge a tombstone the store refuses
// permanently. An unacknowledged tombstone is redelivered on every reconnect,
// so failing the session over a record that can never be stored would wedge
// rendezvous for every peer.

use super::*;

fn signed_tombstone_issued_at(
    account_key: &AccountSigningKeyPair,
    peer: PublicKey,
    server_seq: u64,
    issued_at_ms: u64,
) -> ServerMessage {
    let payload = SignedPayload::Tombstone(Tombstone {
        server_seq: DecimalString::from(server_seq),
        x25519_pubkey_hex: peer.to_hex(),
        enrollment_id: "enrollment-test".to_string(),
        generation: DecimalString::new("3").unwrap(),
        supersession_generation: Some(DecimalString::new("3").unwrap()),
        issued_at_ms: DecimalString::from(issued_at_ms),
    });
    ServerMessage::Signed(
        SignedEnvelope::sign(payload, account_key)
            .unwrap()
            .to_raw()
            .unwrap(),
    )
}

async fn deliver(
    runtime: &Arc<RendezvousRuntime>,
    shared: &Arc<Shared>,
    account_key: &AccountSigningKeyPair,
    message: ServerMessage,
) -> (Result<(), ControlError>, Vec<ClientMessage>) {
    let credential = RendezvousCredential {
        device_token: "unused-test-token".to_string(),
        account_signing_key: account_key.pin(),
        device_joined: Vec::new(),
        acked_device_fingerprints: Vec::new(),
        tombstones: Vec::new(),
    };
    let claims = DeviceTokenClaims {
        account_id: "account-test".to_string(),
        x25519_pubkey_hex: shared.keypair.public().to_hex(),
        token_id: "token-test".to_string(),
        token_version: "1".to_string(),
        expires_at_ms: DecimalString::new("4102444800000").unwrap(),
    };
    let config = fed_core::profile::RendezvousConfig {
        account: true,
        control_url: "wss://control.example/v1/ws".to_string(),
        relay_base_url: "wss://relay.example".to_string(),
        allow_insecure_relay: false,
        allow_insecure_enrollment: false,
        device_token_path: PathBuf::from("/tmp/fed-rdv-control.token"),
    };
    let context = ControlSessionContext {
        shared,
        runtime,
        config: &config,
        credential: &credential,
        claims: &claims,
    };
    let mut sink = RecordingSink::default();
    let mut state = SessionState::new();
    seed_cursor_before_first_frame(&mut state, &message);
    let result = handle_server_message(
        &mut sink,
        context,
        &mut state,
        &mut PendingRelayGrants::new(),
        message,
        &[],
    )
    .await;
    let sent = sink
        .sent
        .into_iter()
        .map(|frame| parse_client_message(&message_bytes(frame).unwrap()).unwrap())
        .collect();
    (result, sent)
}

fn assert_single_ack(case: &str, outcome: (Result<(), ControlError>, Vec<ClientMessage>)) {
    let (result, sent) = outcome;
    assert!(
        result.is_ok(),
        "{case}: the control session must survive: {result:?}"
    );
    assert!(
        matches!(sent.as_slice(), [ClientMessage::TombstoneAck(ack)] if ack.generation.as_str() == "3"),
        "{case}: exactly one tombstone_ack for generation 3 must be sent: {sent:?}"
    );
}

async fn reissued_tombstone_is_acked_and_keeps_the_first(target_is_local: bool) {
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [9; 32]);
    let (root, shared, runtime) = test_runtime(if target_is_local {
        "tombstone-reissue-local"
    } else {
        "tombstone-reissue-peer"
    });
    let target = if target_is_local {
        shared.keypair.public()
    } else {
        DeviceKeypair::generate().unwrap().public()
    };

    assert_single_ack(
        "first delivery",
        deliver(
            &runtime,
            &shared,
            &account_key,
            signed_tombstone_issued_at(&account_key, target, 7, 1_700_000_000_000),
        )
        .await,
    );
    let first = shared.store.rdv_tombstones(target).unwrap();
    assert_eq!(first.len(), 1);

    // The same generation re-minted with a different issue time conflicts
    // with the stored record. It must be acknowledged, not fail the session.
    assert_single_ack(
        "conflicting re-issue",
        deliver(
            &runtime,
            &shared,
            &account_key,
            signed_tombstone_issued_at(&account_key, target, 8, 1_700_000_000_001),
        )
        .await,
    );
    assert_eq!(
        shared.store.rdv_tombstones(target).unwrap(),
        first,
        "the first stored tombstone must be kept"
    );
    assert!(shared.store.rdv_is_tombstoned(target).unwrap());
    if target_is_local {
        assert!(
            shared.local_membership.snapshot().hard_fenced,
            "the local device must stay fenced"
        );
    }

    // The original payload redelivered in a new envelope (new server_seq) is
    // an idempotent replay.
    assert_single_ack(
        "replay in a new envelope",
        deliver(
            &runtime,
            &shared,
            &account_key,
            signed_tombstone_issued_at(&account_key, target, 9, 1_700_000_000_000),
        )
        .await,
    );
    assert_eq!(shared.store.rdv_tombstones(target).unwrap(), first);

    shared.shutdown.cancel();
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn reissued_peer_tombstone_is_acked_and_keeps_the_first_record() {
    reissued_tombstone_is_acked_and_keeps_the_first(false).await;
}

#[tokio::test]
async fn reissued_local_tombstone_is_acked_and_keeps_the_first_record() {
    reissued_tombstone_is_acked_and_keeps_the_first(true).await;
}
