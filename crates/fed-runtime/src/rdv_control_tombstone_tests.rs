// The control session must acknowledge a tombstone the store refuses
// permanently. An unacknowledged tombstone is redelivered on every reconnect,
// so failing the session over a record that can never be stored would wedge
// rendezvous for every peer.

use super::*;

const CLOUD_TOMBSTONES: &str = include_str!("../../../test-vectors/tombstone-self-v1/frames.json");

/// Replay the service's exact signed text through the same parser, cursor,
/// verifier, durable registry update and acknowledgement as a control socket.
pub(crate) async fn tombstone_self_cases() -> Vec<serde_json::Value> {
    use crate::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        RdvPairingConfirmationOutcome,
    };
    use serde_json::{json, Value};
    use subc_protocol::MachineId;

    let vectors: Value = serde_json::from_str(CLOUD_TOMBSTONES).unwrap();
    let source = vectors["cases"].as_array().unwrap();
    let pin: AccountSigningKeyPin =
        serde_json::from_value(vectors["account_signing_key"].clone()).unwrap();
    let local = Arc::new(
        DeviceKeypair::from_secret_bytes(&[vec![1], vec![0xa5; 32], vec![0x5a; 32]].concat())
            .unwrap(),
    );
    let mut cases = Vec::new();
    // Each group is one actual removal delivered to different observers.
    for (known_pairing, group) in [
        (true, &[(1, None), (2, Some(true)), (0, Some(true))][..]),
        (
            true,
            &[(3, Some(false)), (5, Some(false)), (4, Some(false))][..],
        ),
        (true, &[(7, None), (6, Some(true))][..]),
        (true, &[(9, None), (8, Some(false))][..]),
        (true, &[(10, None)][..]),
        (false, &[(3, Some(false))][..]),
    ] {
        let (root, shared, runtime) =
            test_runtime_with_identity("tombstone-self", None, None, Arc::clone(&local));
        let store = &shared.store;
        let machine_id = MachineId::from_bytes([0x22; 16]);
        store
            .record_machine_id(&MachineId::from_bytes([0x11; 16]))
            .unwrap();
        let account = cloud_claims(&source[group[0].0]).account_id;
        let credential =
            seed_control_test_credential_for_pin(&root, &shared, pin.clone(), &account);
        store.qr_select_vault_credential(true, 0).unwrap();
        let binding = store.qr_account_binding().unwrap().unwrap();
        let target =
            PublicKey::from_hex("e5cde2019dc0b3e464d3d8e12952426e0acca21beabd1e499fb0265bd1e9614d")
                .unwrap();
        let engram = subc_protocol::Principal::Reserved {
            module_id: "engram".into(),
        };
        let peer_id = machine_id.to_string();
        let request =
            json!({"method":crate::computers_read::OPERATION,"params":{"machine_ids":[peer_id]}});
        let db_path = root.join("store.db");
        assert!(
            read_computers(store, &local, &engram, &request).await["removed"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        if known_pairing {
            rdv_cli_begin_pairing_ceremony_for_machine(
                &db_path,
                target,
                i64::MAX as u64,
                Some(&machine_id),
            )
            .unwrap();
            assert_eq!(
                rdv_cli_confirm_pairing_ceremony_for_device(
                    &db_path,
                    target,
                    Some(&machine_id),
                    "computer"
                )
                .unwrap(),
                RdvPairingConfirmationOutcome::Granted
            );
        }
        // The list can withdraw a device independently of the signed removal.
        store
            .rdv_apply_authoritative_registry_snapshot_bound(
                &[(target, &[][..], None, None, false)],
                1,
                &[],
                &[],
                Some(&binding),
                &[],
            )
            .unwrap();
        store
            .rdv_apply_authoritative_registry_snapshot_bound(&[], 2, &[], &[], Some(&binding), &[])
            .unwrap();
        assert_eq!(
            read_computers(store, &local, &engram, &request).await["removed"],
            json!([])
        );

        for &(index, expected) in group {
            let case = &source[index];
            let bytes = case["frame"].as_str().unwrap().as_bytes();
            let claims = cloud_claims(case);
            let (result, sent) =
                deliver_bytes(&runtime, &shared, &credential, &claims, bytes).await;
            let name = case["name"].as_str().unwrap();
            assert!(result.is_ok(), "{name}: {result:?}");
            assert!(
                matches!(sent.as_slice(), [ClientMessage::TombstoneAck(ack)] if ack.generation.as_str() == "1" && ack.x25519_pubkey_hex == target.to_hex()),
                "{name}: {sent:?}"
            );
            assert!(store.rdv_is_tombstoned(target).unwrap(), "{name}");
            let reply = read_computers(store, &local, &engram, &request).await;
            let mut rows = vec![];
            if known_pairing {
                let signed: Value = serde_json::from_slice(bytes).unwrap();
                let mut row = json!({"machine_id":peer_id,"fingerprint":target.fingerprint(),"removal_id":"1924779600000:2:1","removed_at_ms":1924779600000u64,"enrollment_id":signed["payload"]["enrollment_id"].as_str().unwrap()});
                if let Some(expected) = expected {
                    row["self"] = json!(expected);
                }
                rows.push(row);
            }
            assert_eq!(reply["removed"], json!(rows), "{name}");
            let name = if known_pairing {
                name.to_owned()
            } else {
                format!("{name}-unbound")
            };
            cases.push(
                json!({"name":name,"caller":"reserved:engram","request":request,"reply":reply}),
            );
        }

        let direct =
            read_computers(store, &local, &subc_protocol::Principal::Direct, &request).await;
        assert!(direct.get("removed").is_none());
        let last = cases.last().unwrap()["reply"]["removed"].clone();
        shared.shutdown.cancel();
        drop(runtime);
        drop(shared);
        let reopened = Arc::new(
            FedStore::open(&StorageDescriptor {
                module_id: "fed-rdv-control-test".into(),
                storage_namespace: "tombstone-self".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: db_path.to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        assert_eq!(
            read_computers(&reopened, &local, &engram, &request).await["removed"],
            last
        );
        assert!(reopened
            .rdv_record_supersession(target, 3, "reenrolled", 20)
            .unwrap());
        assert_eq!(
            read_computers(&reopened, &local, &engram, &request).await["removed"],
            json!([])
        );
        drop(reopened);
        std::fs::remove_dir_all(root).unwrap();
    }
    assert_eq!(source.len(), 11);
    assert_eq!(cases.len(), source.len() + 1);
    cases
}

fn cloud_claims(case: &serde_json::Value) -> DeviceTokenClaims {
    let token = case["request"]["headers"]["authorization"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    let (claims, _) = token.split_once('.').unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap()
}

async fn read_computers(
    store: &Arc<FedStore>,
    key: &DeviceKeypair,
    caller: &subc_protocol::Principal,
    request: &serde_json::Value,
) -> serde_json::Value {
    let outcome = crate::computers_read::handle_value(
        Arc::clone(store),
        Some(key),
        Some(caller),
        request,
        |_| None,
        None,
    )
    .await;
    let subc_client_rs::HandlerOutcome::Response(bytes) = outcome else {
        panic!("expected a computers_read reply: {outcome:?}");
    };
    serde_json::from_slice(&bytes).unwrap()
}

async fn deliver_bytes(
    runtime: &Arc<RendezvousRuntime>,
    shared: &Arc<Shared>,
    credential: &RendezvousCredential,
    claims: &DeviceTokenClaims,
    bytes: &[u8],
) -> (Result<(), ControlError>, Vec<ClientMessage>) {
    let config = fed_core::profile::RendezvousConfig {
        control_url: "wss://control.example/v1/ws".into(),
        relay_base_url: "wss://relay.example".into(),
        allow_insecure_relay: false,
        allow_insecure_enrollment: false,
    };
    let context = ControlSessionContext {
        shared,
        runtime,
        config: &config,
        credential,
        claims,
    };
    let mut sink = RecordingSink::default();
    let mut state = SessionState::new();
    let message = parse_server_message(bytes).unwrap();
    seed_cursor_before_first_frame(&mut state, &message);
    let result = handle_server_message(
        &mut sink,
        context,
        &mut state,
        &mut PendingRelayGrants::new(),
        message,
        bytes,
    )
    .await;
    let sent = sink
        .sent
        .into_iter()
        .map(|frame| parse_client_message(&message_bytes(frame).unwrap()).unwrap())
        .collect();
    (result, sent)
}

#[test]
fn tombstone_self_verifies_the_boolean_and_keeps_strict_fields() {
    let vectors: Value = serde_json::from_str(CLOUD_TOMBSTONES).unwrap();
    let pin = serde_json::from_value(vectors["account_signing_key"].clone()).unwrap();
    let bytes = vectors["cases"][3]["frame"].as_str().unwrap().as_bytes();
    let ServerMessage::Signed(raw) = parse_server_message(bytes).unwrap() else {
        panic!("expected a signed tombstone");
    };
    let verify = |pin: &AccountSigningKeyPin, raw: RawSignedEnvelope, bytes: &[u8], accepts| {
        let mut state = SessionState::new();
        seed_cursor_before_first_frame(&mut state, &ServerMessage::Signed(raw.clone()));
        authenticate_signed_payload(
            pin,
            &mut state,
            raw,
            bytes,
            accepts,
            parse_control_signed_payload,
        )
    };
    assert_eq!(
        verify(&pin, raw.clone(), bytes, true)
            .unwrap()
            .unwrap()
            .removal_self,
        Some(false)
    );
    assert!(matches!(
        verify(&pin, raw.clone(), bytes, false),
        Err(ControlError::SignedPayloadParse(MessageError::Serde(_)))
    ));
    let mut tampered = raw.clone();
    tampered.payload["self"] = serde_json::json!(true);
    let tampered_bytes = serde_json::to_vec(&ServerMessage::Signed(tampered.clone())).unwrap();
    assert!(matches!(
        verify(&pin, tampered, &tampered_bytes, true),
        Err(ControlError::BadSignature(_))
    ));
    let duplicate = std::str::from_utf8(bytes)
        .unwrap()
        .replace("\"self\":false", "\"self\":true,\"self\":false");
    assert!(matches!(
        parse_server_message(duplicate.as_bytes()),
        Err(MessageError::Json(_))
    ));
    // Number literals cannot be signed by the control protocol at all.
    let numeric = std::str::from_utf8(bytes)
        .unwrap()
        .replace("\"self\":false", "\"self\":0");
    assert!(matches!(
        parse_server_message(numeric.as_bytes()),
        Err(MessageError::Json(_))
    ));

    let account = AccountSigningKeyPair::from_seed("tombstone-test", [47; 32]);
    let payload = raw.payload;
    let (good, bytes) = signed_raw(&account, payload.clone());
    assert!(verify(&account.pin(), good, &bytes, true).is_ok());
    for (field, invalid) in [
        ("self", Value::Null),
        ("self", serde_json::json!("false")),
        ("extra", serde_json::json!(true)),
    ] {
        let mut payload = payload.clone();
        payload[field] = invalid;
        let (signed, bytes) = signed_raw(&account, payload);
        assert!(
            matches!(
                verify(&account.pin(), signed, &bytes, true),
                Err(ControlError::SignedPayloadParse(_))
            ),
            "accepted invalid {field}"
        );
    }
}

#[tokio::test]
async fn tombstone_self_conflict_only_applies_to_the_exact_account_removal() {
    use crate::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
    };
    use serde_json::json;
    use subc_protocol::{MachineId, Principal};

    let (root, shared, runtime) = test_runtime("tombstone-self-conflict");
    let key = AccountSigningKeyPair::from_seed("tombstone-conflict", [44; 32]);
    let target = DeviceKeypair::generate().unwrap().public();
    let account = "tombstone-conflict-account";
    let credential = seed_control_test_credential(&root, &shared, &key, account);
    let claims = DeviceTokenClaims {
        account_id: account.into(),
        x25519_pubkey_hex: shared.keypair.public().to_hex(),
        token_id: "token-test".into(),
        token_version: "1".into(),
        expires_at_ms: DecimalString::from(4_102_444_800_000),
    };
    let store = &shared.store;
    store.qr_select_vault_credential(true, 0).unwrap();
    let id = MachineId::from_bytes([0x22; 16]);
    store
        .record_machine_id(&MachineId::from_bytes([0x11; 16]))
        .unwrap();
    let db = root.join("store.db");
    rdv_cli_begin_pairing_ceremony_for_machine(&db, target, i64::MAX as u64, Some(&id)).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&db, target, Some(&id), "computer").unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    let engram = Principal::Reserved {
        module_id: "engram".into(),
    };
    let request = json!({"method":crate::computers_read::OPERATION,"params":{}});
    let (_, receipt) = signed_raw(
        &key,
        json!({
            "type":"device_removal_resolved", "server_seq":"2", "state":"removed", "state_version":"2",
            "notice_id":"01ARZ3NDEKTSV4RRFFQ69G5FAZ", "removal_id":"01ARZ3NDEKTSV4RRFFQ69G5FAW",
        }),
    );
    let (result, sent) = deliver_bytes(&runtime, &shared, &credential, &claims, &receipt).await;
    assert!(
        result.is_ok() && matches!(sent.as_slice(), [ClientMessage::DeviceRemovalAck(_)]),
        "{result:?} {sent:?}"
    );
    assert_eq!(
        read_computers(store, &shared.keypair, &engram, &request).await["removed"],
        json!([])
    );
    for (seq, enrollment, origin, expected) in [
        (3, "first", Some(false), Some(false)),
        (4, "different", Some(true), Some(false)),
        (5, "first", Some(true), None),
        (6, "first", None, None),
        (7, "first", Some(false), None),
    ] {
        let mut payload = json!({"type":"tombstone","server_seq":seq.to_string(),"x25519_pubkey_hex":target.to_hex(),"enrollment_id":enrollment,"generation":"1","supersession_generation":"2","issued_at_ms":"123"});
        if let Some(origin) = origin {
            payload["self"] = json!(origin);
        }
        let (_, bytes) = signed_raw(&key, payload);
        let (result, sent) = deliver_bytes(&runtime, &shared, &credential, &claims, &bytes).await;
        assert!(
            result.is_ok() && matches!(sent.as_slice(), [ClientMessage::TombstoneAck(_)]),
            "sequence {seq}: {result:?} {sent:?}"
        );
        let reply = read_computers(store, &shared.keypair, &engram, &request).await;
        let rows = reply["removed"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["removal_id"], "123:2:1");
        assert_eq!(
            rows[0].get("self"),
            expected.map(Value::Bool).as_ref(),
            "sequence {seq}"
        );
        if seq == 3 {
            seed_control_test_credential(&root, &shared, &key, "another-account");
            let reply = read_computers(store, &shared.keypair, &engram, &request).await;
            assert!(reply["removed"][0].get("self").is_none());
            seed_control_test_credential(&root, &shared, &key, account);
        }
    }
    shared.shutdown.cancel();
    drop((runtime, shared));
    std::fs::remove_dir_all(root).unwrap();
}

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
        control_url: "wss://control.example/v1/ws".to_string(),
        relay_base_url: "wss://relay.example".to_string(),
        allow_insecure_relay: false,
        allow_insecure_enrollment: false,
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
