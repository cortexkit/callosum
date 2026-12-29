use super::*;
use crate::store::removal_other::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::rdv::{approval_wire::RemovalChallenge, AccountSigningKeyPair};
use std::{sync::mpsc, thread, time::Duration};

const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const OTHER: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const WAIT: Duration = Duration::from_secs(30);

fn pin() -> AccountSigningKeyPin {
    AccountSigningKeyPair::from_seed("account", [7; 32]).pin()
}

fn bearer(claims: Value) -> String {
    format!("{}.seal", URL_SAFE_NO_PAD.encode(claims.to_string()))
}

fn complete(id: &str, version: &str, nonce: u64) -> String {
    bearer(json!({"account_id": ACCOUNT, "token_id": id, "token_version": version, "nonce": nonce}))
}

fn sql(h: &Harness) -> rusqlite::Connection {
    rusqlite::Connection::open(h.root.join("store.db")).unwrap()
}

fn claim(source: &SecretSource, id: &str, key: u8) -> RemovalOtherClaim {
    RemovalOtherClaim {
        id: id.into(),
        attempt_id: format!("attempt-{id}"),
        app: "alfonso-desktop".into(),
        method: "passkey".into(),
        actor: source.removal_other_actor().unwrap(),
        target: RemovalOtherTarget {
            keys: RemovalOtherKeys {
                x25519_pubkey_hex: hex::encode([key; 32]),
                ed25519_pubkey_hex: "22".repeat(32),
            },
            enrollment_id: ACCOUNT.into(),
            kind: RemovalOtherKind::Computer,
        },
    }
}

fn list(h: &Harness, claims: &[&RemovalOtherClaim]) -> String {
    let binding = h.store.qr_account_binding().unwrap().unwrap();
    let conn = sql(h);
    conn.execute(
        "INSERT OR REPLACE INTO qr_account_snapshot VALUES (1, ?1)",
        [&binding],
    )
    .unwrap();
    for claim in claims {
        let key = &claim.target.keys.x25519_pubkey_hex;
        conn.execute(
            "INSERT INTO qr_account_devices VALUES (?1, 'Target')",
            [key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rdv_registry_approval_keys VALUES (?1, ?2, ?3)",
            rusqlite::params![key, claim.target.keys.ed25519_pubkey_hex, binding],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms, enrollment_id)
             VALUES (?1, 'linux', 0, ?2)",
            rusqlite::params![key, claim.target.enrollment_id],
        ).unwrap();
    }
    h.store
        .set_enrollment_field("device_list_is_whole", &json!(true))
        .unwrap();
    binding
}

fn clock(at: u64) -> RemovalOtherTime {
    RemovalOtherTime {
        service_time_ms: at,
        correction_ms: 0,
    }
}

fn set(claim: &RemovalOtherClaim) -> RemovalOtherSet {
    RemovalOtherSet {
        scope: RemovalOtherScope::Entry,
        entries: vec![RemovalOtherEntry {
            roster: RemovalOtherRoster::Rendezvous,
            device_id: claim.target.keys.x25519_pubkey_hex.clone(),
            kind: RemovalOtherEntryKind::Computer,
            name: Some("Target".into()),
        }],
    }
}

fn accept(
    source: &SecretSource,
    snapshot: &RemovalOtherCredentialSnapshot,
    claim: RemovalOtherClaim,
    binding: &str,
    marker: impl FnOnce() -> Option<()>,
) -> Result<RemovalOtherWriteResult, RemovalOtherCredentialError> {
    let set = set(&claim);
    source.removal_other_accept(
        snapshot,
        claim,
        RemovalOtherStartReply {
            set,
            comparison_phrase: "blue tree".into(),
            expires_at_ms: 30_000,
            last_approver_warning: false,
        },
        clock(100),
        binding,
        marker,
    )
}

fn applied(result: RemovalOtherWriteResult) -> RemovalOtherOperation {
    match result {
        RemovalOtherWriteResult::Applied(operation) => *operation,
        other => panic!("expected a stored transition, got {other:?}"),
    }
}

fn assert_left(store: &FedStore, id: &str) {
    let operation = store.removal_other_get(id).unwrap().unwrap();
    assert!(operation.account_left);
    assert!(matches!(
        operation.step,
        RemovalOtherStep::Finished(RemovalOtherFinished::Refused {
            reason: RemovalOtherRefusal::AccountChanged,
            retry_at_ms: None,
        })
    ));
}

fn proof_saved(store: &FedStore, mut observed: RemovalOtherOperation) -> RemovalOtherOperation {
    for change in [
        RemovalOtherChange::SaveCallback {
            expires_at_ms: 20_000,
        },
        RemovalOtherChange::MarkCompletion,
        RemovalOtherChange::SaveProof {
            expires_at_ms: 25_000,
        },
    ] {
        observed = applied(
            store
                .removal_other_write(&observed, 100, |_| change.into())
                .unwrap(),
        );
    }
    observed
}

fn install(observed: &RemovalOtherOperation) -> RemovalOtherWrite {
    let target = &observed.claim.target.keys;
    RemovalOtherChange::InstallChallenge {
        review: Box::new(RemovalOtherReview {
            challenge: RemovalChallenge {
                challenge_id: "challenge".into(),
                nonce: "nonce".into(),
                expires_at_ms: "24000".into(),
                account: ACCOUNT.into(),
                lifecycle_generation: "1".into(),
                removal_id: OTHER.into(),
                removal_version: "1".into(),
                action: "authorize".into(),
                kind: "revoke".into(),
                target_roster: "rendezvous".into(),
                target_device_id: target.x25519_pubkey_hex.clone(),
                target_approval_generation: "1".into(),
                target_approval_fingerprint: "fingerprint".into(),
                ed25519_pubkey_hex: target.ed25519_pubkey_hex.clone(),
                x25519_pubkey_hex: Some(target.x25519_pubkey_hex.clone()),
                actor_roster: "rendezvous".into(),
                actor_device_id: observed.claim.actor.x25519_pubkey_hex.clone(),
                actor_approval_generation: "1".into(),
                actor_key_id: "-".into(),
                transcript: "transcript".into(),
            },
            value: "review".into(),
            expires_at_ms: 24_000,
            set: set(&observed.claim),
        }),
        last_approver_warning: false,
    }
    .into()
}

fn reserve() -> RemovalOtherWrite {
    RemovalOtherChange::Reserve {
        challenge_id: "challenge".into(),
        review: "review".into(),
    }
    .into()
}

fn first_mark() -> RemovalOtherWrite {
    RemovalOtherWrite {
        change: RemovalOtherChange::OpenFirstAttempt {
            body_sha256: [17; 32],
            time: RemovalOtherSendTime {
                first_local_ms: 100,
                last_local_ms: 100,
                first_service_ms: Some(100),
                elapsed_ms: 0,
            },
        },
        time: Some(clock(100)),
        schedule: Some((
            RemovalOtherRequest::FinalPost,
            RemovalOtherSchedule {
                step: 1,
                next_at_ms: 5_100,
            },
        )),
    }
}

#[tokio::test]
async fn removal_other_publication_fences_changed_sign_ins_but_not_partial_or_renewed_tokens() {
    use crate::secret_ops::{handle, Context, LOGIN};
    use subc_client_rs::HandlerOutcome;

    let h = Harness::new();
    let source = Arc::new(h.start().unwrap());
    let original = complete("first", "1", 0);
    source.publish_sign_in(original.clone(), pin()).unwrap();
    let before = source.removal_other_credential_snapshot().unwrap();
    let op = claim(&source, "op", 19);
    let binding = list(&h, &[&op]);
    let accepted = applied(accept(&source, &before, op, &binding, || Some(())).unwrap());

    let renewed = complete("first", "1", 1);
    assert!(source.renew_token(&original, renewed.clone()).unwrap());
    assert_eq!(source.removal_other_credential_snapshot().unwrap(), before);
    source.publish_sign_in(renewed, pin()).unwrap();
    assert_eq!(source.removal_other_credential_snapshot().unwrap(), before);
    let context = Arc::new(
        Context::new(
            source.clone(),
            h.key.clone(),
            "https://rdv.example/",
            false,
            h.root.join("store.db"),
            Arc::new(crate::rdv_renew::production(
                source.clone(),
                "https://rdv.example/",
            )),
        )
        .unwrap(),
    );
    let login = |mut claims: Value| {
        claims["x25519_pubkey_hex"] = json!(source.keypair().public().to_hex());
        handle(
            Some(context.clone()),
            LOGIN,
            Some(&subc_protocol::Principal::Direct),
            json!({"params": {"device_token": bearer(claims), "account_signing_key": pin()}}),
        )
    };
    for partial in [
        json!({"account_id": ACCOUNT, "token_version": "2"}),
        json!({"account_id": ACCOUNT, "token_id": "new"}),
    ] {
        assert!(matches!(login(partial).await, HandlerOutcome::Response(_)));
        assert!(matches!(
            source.removal_other_credential_snapshot(),
            Err(RemovalOtherCredentialError::Unavailable)
        ));
        assert_eq!(
            h.store.removal_other_get("op").unwrap().unwrap().revision,
            accepted.revision
        );
        source.publish_sign_in(original.clone(), pin()).unwrap();
        assert_eq!(source.removal_other_credential_snapshot().unwrap(), before);
    }

    let no_account = json!({"token_id": "new"});
    assert!(matches!(
        login(no_account.clone()).await,
        HandlerOutcome::Error { .. }
    ));
    assert_eq!(source.removal_other_credential_snapshot().unwrap(), before);
    source.publish_sign_in(bearer(no_account), pin()).unwrap();
    assert!(matches!(
        source.removal_other_credential_snapshot(),
        Err(RemovalOtherCredentialError::Unavailable)
    ));
    assert_eq!(
        h.store.removal_other_get("op").unwrap().unwrap().revision,
        accepted.revision
    );
    source.publish_sign_in(original.clone(), pin()).unwrap();
    assert_eq!(source.removal_other_credential_snapshot().unwrap(), before);

    assert!(matches!(
        login(json!({"account_id": OTHER})).await,
        HandlerOutcome::Response(_)
    ));
    assert!(matches!(
        source.removal_other_credential_snapshot(),
        Err(RemovalOtherCredentialError::Unavailable)
    ));
    assert_left(&h.store, "op");
    source.publish_sign_in(original, pin()).unwrap();
    assert_ne!(source.removal_other_credential_snapshot().unwrap(), before);
    assert_left(&h.store, "op");
}

#[test]
fn removal_other_repeat_sign_in_fences_the_previous_token_even_without_public_fields() {
    let h = Harness::new();
    let source = h.start().unwrap();
    source
        .publish_sign_in(complete("first", "1", 0), pin())
        .unwrap();
    let before = source.removal_other_credential_snapshot().unwrap();
    let op = claim(&source, "op", 19);
    let binding = list(&h, &[&op]);
    let _accepted = applied(accept(&source, &before, op, &binding, || Some(())).unwrap());

    // Reopen a store copy with an old sign-out and a vault that still has the
    // newer bearer. The old record does not carry its account signing key.
    let newer = complete("second", "1", 0);
    h.vault.insert(
        DEVICE_TOKEN,
        VaultToken::encode(&newer, None).unwrap(),
        false,
    );
    sql(&h)
        .execute(
            "DELETE FROM fed_enrollment_state WHERE name IN ('account_id', 'account_signing_key')",
            [],
        )
        .unwrap();
    h.store.set_enrollment_field(crate::store::REMOVED_FROM_ACCOUNT,
        &json!({"account_id": ACCOUNT, "sign_in": {"account_id": ACCOUNT, "token_id": "first", "token_version": "1"}})).unwrap();
    let restarted = h.start().unwrap();
    assert_eq!(restarted.token().unwrap(), newer);
    assert!(matches!(
        restarted.removal_other_credential_snapshot(),
        Err(RemovalOtherCredentialError::Unavailable)
    ));
    assert_left(&h.store, "op");
}

#[test]
fn removal_other_provisional_sign_out_is_unreadable_and_does_not_end_the_operation() {
    let h = Harness::new();
    let source = h.start().unwrap();
    assert!(matches!(
        source.removal_other_credential_snapshot(),
        Err(RemovalOtherCredentialError::SignedOut)
    ));
    let token = complete("first", "1", 0);
    source.publish_sign_in(token.clone(), pin()).unwrap();
    let snapshot = source.removal_other_credential_snapshot().unwrap();
    let op = claim(&source, "op", 19);
    let binding = list(&h, &[&op]);
    let accepted = applied(accept(&source, &snapshot, op, &binding, || Some(())).unwrap());

    let db = sql(&h);
    db.execute_batch(
        "CREATE TRIGGER interrupt_sign_out BEFORE DELETE ON fed_enrollment_state
        WHEN OLD.name = 'account_id' BEGIN SELECT RAISE(ABORT, 'interrupted sign-out'); END;",
    )
    .unwrap();
    assert!(source.sign_out_removed_computer(&token, None));
    assert!(source
        .optional_authentication_credential()
        .unwrap()
        .is_none());
    assert!(matches!(
        source.removal_other_reconcile_startup(200),
        Err(RemovalOtherCredentialError::Unavailable)
    ));
    assert!(matches!(
        source.removal_other_credential_snapshot(),
        Err(RemovalOtherCredentialError::Unavailable)
    ));
    let restarted = h.start().unwrap();
    restarted.removal_other_reconcile_startup(200).unwrap();
    assert_eq!(
        restarted
            .removal_other_credential_snapshot()
            .unwrap()
            .sign_in(),
        snapshot.sign_in()
    );
    let current = h.store.removal_other_get("op").unwrap().unwrap();
    assert_eq!(current.revision, accepted.revision);
    assert!(!current.account_left);

    db.execute_batch("DROP TRIGGER interrupt_sign_out").unwrap();
    assert!(restarted.sign_out_removed_computer(&token, None));
    assert_left(&h.store, "op");
    assert!(matches!(
        h.start().unwrap().removal_other_credential_snapshot(),
        Err(RemovalOtherCredentialError::SignedOut)
    ));
}

#[test]
fn removal_other_return_to_the_same_sign_in_cannot_accept_an_old_claim() {
    let h = Harness::new();
    let source = h.start().unwrap();
    let token = complete("first", "1", 0);
    source.publish_sign_in(token.clone(), pin()).unwrap();
    let before = source.removal_other_credential_snapshot().unwrap();
    for changed in [Some(complete("first", "2", 0)), None] {
        if let Some(changed) = changed {
            source.publish_sign_in(changed, pin()).unwrap();
        } else {
            assert!(source.sign_out_removed_computer(&token, None));
        }
        source.publish_sign_in(token.clone(), pin()).unwrap();
        let current = source.removal_other_credential_snapshot().unwrap();
        assert_eq!(current.sign_in(), before.sign_in());
        assert_ne!(current, before);
        let result = accept(&source, &before, claim(&source, "op", 19), "unused", || {
            panic!("stale start reached SQLite")
        });
        assert!(matches!(result, Err(RemovalOtherCredentialError::Changed)));
        assert!(h.store.removal_other_get("op").unwrap().is_none());
    }
    let claim = claim(&source, "op", 19);
    let binding = list(&h, &[&claim]);
    let current = source.removal_other_credential_snapshot().unwrap();
    let _accepted = applied(accept(&source, &current, claim, &binding, || Some(())).unwrap());
}

#[test]
fn removal_other_startup_records_each_actor_key_change_even_if_the_actor_returns() {
    let h = Harness::new();
    let source = h.start().unwrap();
    source
        .publish_sign_in(complete("first", "1", 0), pin())
        .unwrap();
    let snapshot = source.removal_other_credential_snapshot().unwrap();
    let original_actor = source.removal_other_actor().unwrap();
    let another = DeviceKeypair::generate().unwrap().secret_bytes().unwrap();
    let boot_as = |keypair: &DeviceKeypair| {
        // The host can only boot with a changed identity if the vault and the
        // store agree on it. Keep the saved credential and operations intact.
        h.vault
            .insert(IDENTITY, keypair.secret_bytes().unwrap().to_vec(), true);
        h.store
            .record_public_key(keypair.public(), keypair.cloud_signing_public_hex())
            .unwrap();
        h.start().unwrap()
    };
    for (id, range, changed_x25519) in [("x25519", 1..33, true), ("ed25519", 33..65, false)] {
        let op = claim(&source, id, if changed_x25519 { 19 } else { 23 });
        let binding = list(&h, &[&op]);
        let accepted = applied(accept(&source, &snapshot, op, &binding, || Some(())).unwrap());
        h.start()
            .unwrap()
            .removal_other_reconcile_startup(200)
            .unwrap();
        assert_eq!(
            h.store.removal_other_get(id).unwrap().unwrap().revision,
            accepted.revision
        );
        let mut bytes = source.keypair().secret_bytes().unwrap();
        bytes[range.clone()].copy_from_slice(&another[range]);
        let new_actor_source = boot_as(&DeviceKeypair::from_secret_bytes(&bytes).unwrap());
        let actor = new_actor_source.removal_other_actor().unwrap();
        assert_eq!(
            actor.x25519_pubkey_hex != original_actor.x25519_pubkey_hex,
            changed_x25519
        );
        assert_eq!(
            actor.ed25519_pubkey_hex != original_actor.ed25519_pubkey_hex,
            !changed_x25519
        );
        new_actor_source
            .removal_other_reconcile_startup(200)
            .unwrap();
        assert_left(&h.store, id);
        boot_as(&source.keypair())
            .removal_other_reconcile_startup(200)
            .unwrap();
        assert_left(&h.store, id);
    }
}

#[test]
fn removal_other_credential_lock_orders_publication_against_each_guarded_commit() {
    for (stage, write) in [
        None,
        Some(install as fn(&RemovalOtherOperation) -> RemovalOtherWrite),
        Some(|_| reserve()),
        Some(|_| first_mark()),
    ]
    .into_iter()
    .enumerate()
    {
        for sign_out in [false, true] {
            for departure_first in [false, true] {
                let h = Harness::new();
                let source = h.start().unwrap();
                let token = complete("first", "1", 0);
                let new_token = complete("second", "1", 0);
                source.publish_sign_in(token.clone(), pin()).unwrap();
                let snapshot = source.removal_other_credential_snapshot().unwrap();
                let op = claim(&source, "op", 19);
                let binding = list(&h, &[&op]);
                let observed = (stage != 0).then(|| {
                    let mut row = proof_saved(
                        &h.store,
                        applied(
                            accept(&source, &snapshot, op.clone(), &binding, || Some(())).unwrap(),
                        ),
                    );
                    if stage >= 2 {
                        row = applied(
                            source
                                .removal_other_write_with_snapshot(
                                    &row,
                                    &binding,
                                    100,
                                    || Some(()),
                                    |row, _| install(row),
                                )
                                .unwrap(),
                        );
                    }
                    if stage >= 3 {
                        row = applied(
                            source
                                .removal_other_write_with_snapshot(
                                    &row,
                                    &binding,
                                    100,
                                    || Some(()),
                                    |_, _| reserve(),
                                )
                                .unwrap(),
                        );
                    }
                    row
                });
                let depart = || {
                    if sign_out {
                        assert!(source.sign_out_removed_computer(&token, None));
                    } else {
                        source.publish_sign_in(new_token.clone(), pin()).unwrap();
                    }
                };
                let result = thread::scope(|scope| {
                    let (ordered, wait_order) = mpsc::sync_channel(0);
                    let (ready, wait_ready) = mpsc::sync_channel(0);
                    let source = &source;
                    let change = scope.spawn(move || {
                        wait_order.recv_timeout(WAIT).unwrap();
                        if departure_first {
                            depart();
                        } else {
                            assert!(matches!(
                                source.token.try_lock(),
                                Err(std::sync::TryLockError::WouldBlock)
                            ));
                        }
                        ready.send(()).unwrap();
                        if !departure_first {
                            depart();
                        }
                    });
                    if departure_first {
                        ordered.send(()).unwrap();
                        wait_ready.recv_timeout(WAIT).unwrap();
                    }
                    let marker = || {
                        assert!(!departure_first, "departure did not fence stage {stage}");
                        ordered.send(()).unwrap();
                        wait_ready.recv_timeout(WAIT).unwrap();
                        Some(())
                    };
                    let result = if let (Some(row), Some(write)) = (&observed, write) {
                        source.removal_other_write_with_snapshot(
                            row,
                            &binding,
                            100,
                            marker,
                            |row, _| write(row),
                        )
                    } else {
                        accept(source, &snapshot, op, &binding, marker)
                    };
                    drop(ordered);
                    change.join().unwrap();
                    result
                });
                if departure_first {
                    assert!(matches!(
                        (sign_out, result),
                        (true, Err(RemovalOtherCredentialError::SignedOut))
                            | (false, Err(RemovalOtherCredentialError::Changed))
                    ));
                } else {
                    let _committed = applied(result.unwrap());
                }
                if stage == 0 && departure_first {
                    assert!(h.store.removal_other_get("op").unwrap().is_none());
                } else if stage == 3 && !departure_first {
                    let row = h.store.removal_other_get("op").unwrap().unwrap();
                    assert!(row.account_left);
                    let RemovalOtherStep::Removing { send, .. } = &row.step else {
                        panic!("lost the send mark")
                    };
                    assert!(send.open);
                    assert_eq!(send.body_sha256, [17; 32]);
                    let closed = applied(
                        h.store
                            .removal_other_write(&row, 100, |_| {
                                RemovalOtherChange::CloseAttempt(RemovalOtherOutcome::Unknown)
                                    .into()
                            })
                            .unwrap(),
                    );
                    let next_send = RemovalOtherSendTime {
                        last_local_ms: 5_100,
                        elapsed_ms: 5_000,
                        ..send.time
                    };
                    let retry = || {
                        source.removal_other_open_later_attempt(
                            &closed,
                            5_100,
                            clock(5_100),
                            next_send,
                            RemovalOtherSchedule {
                                step: 2,
                                next_at_ms: 15_100,
                            },
                        )
                    };
                    source.publish_sign_in(bearer(json!({"account_id": OTHER, "token_id": "other", "token_version": "1"})), pin()).unwrap();
                    assert!(matches!(retry(), Err(RemovalOtherCredentialError::Changed)));
                    source.publish_sign_in(new_token, pin()).unwrap();
                    let open = applied(retry().unwrap());
                    assert!(open.account_left);
                    assert_eq!(open.sign_in.token_id, "second");
                } else {
                    assert_left(&h.store, "op");
                }
            }
        }
    }
}
