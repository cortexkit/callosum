use super::*;
use serde_json::json;

const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const REMOVAL: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const APP: &str = "alfonso-desktop";

fn sign_in() -> RemovalOtherSignIn {
    RemovalOtherSignIn {
        account_id: ACCOUNT.into(),
        token_id: "token-id".into(),
        token_version: "1".into(),
    }
}

fn claim(id: &str, key: u8) -> RemovalOtherClaim {
    RemovalOtherClaim {
        id: id.into(),
        attempt_id: format!("attempt-{id}"),
        app: APP.into(),
        method: "passkey".into(),
        actor: RemovalOtherKeys {
            x25519_pubkey_hex: "77".repeat(32),
            ed25519_pubkey_hex: "11".repeat(32),
        },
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

fn clock(at: u64) -> RemovalOtherTime {
    RemovalOtherTime {
        service_time_ms: at,
        correction_ms: -28,
    }
}

fn select_account(store: &FedStore) -> String {
    let fields = [
        ("account_id", json!(ACCOUNT)),
        (
            "account_signing_key",
            json!({"key_id": "test", "ed25519_pubkey_hex": "aa".repeat(32)}),
        ),
    ];
    store
        .set_sign_in_fields_with_removal_identity(&fields, Some(&sign_in()))
        .unwrap();
    let binding = store.qr_account_binding().unwrap().unwrap();
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO qr_credential_selector (id, vault) VALUES (1, 1)
                      ON CONFLICT(id) DO UPDATE SET vault = 1",
                [],
            )?;
            conn.execute("INSERT INTO qr_account_snapshot VALUES (1, ?1)", [&binding])?;
            shared_permissions::note_device_list(conn, true)
        })
        .unwrap();
    binding
}

fn list_device(store: &FedStore, binding: &str, target: &RemovalOtherTarget) {
    let key = &target.keys.x25519_pubkey_hex;
    store.store.with_conn(|conn| {
        conn.execute("INSERT INTO qr_account_devices VALUES (?1, 'Work laptop')", [key])?;
        conn.execute("INSERT INTO rdv_registry_approval_keys VALUES (?1, ?2, ?3)",
            rusqlite::params![key, target.keys.ed25519_pubkey_hex, binding])?;
        conn.execute("INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms, enrollment_id)
                      VALUES (?1, 'linux', 0, ?2)", rusqlite::params![key, target.enrollment_id])?;
        Ok(())
    }).unwrap();
}

fn set(claim: &RemovalOtherClaim) -> RemovalOtherSet {
    RemovalOtherSet {
        scope: RemovalOtherScope::Entry,
        entries: vec![RemovalOtherEntry {
            roster: RemovalOtherRoster::Rendezvous,
            device_id: claim.target.keys.x25519_pubkey_hex.clone(),
            kind: RemovalOtherEntryKind::Computer,
            name: Some("Work laptop".into()),
        }],
    }
}

fn accept(store: &FedStore, binding: &str, claim: RemovalOtherClaim) -> RemovalOtherWriteResult {
    accept_with_guard(store, binding, claim, || Some(()))
}

fn accept_with_guard<G>(
    store: &FedStore,
    binding: &str,
    claim: RemovalOtherClaim,
    lock_current: impl FnOnce() -> Option<G>,
) -> RemovalOtherWriteResult {
    let set = set(&claim);
    store
        .removal_other_accept(
            claim,
            sign_in(),
            RemovalOtherStartReply {
                comparison_phrase: "blue tree".into(),
                expires_at_ms: 2_000,
                set,
                last_approver_warning: true,
            },
            clock(100),
            binding,
            lock_current,
        )
        .unwrap()
}

fn applied(result: RemovalOtherWriteResult) -> RemovalOtherOperation {
    if let RemovalOtherWriteResult::Applied(operation) = result {
        *operation
    } else {
        panic!("expected a stored transition: {result:?}");
    }
}

fn write(
    store: &FedStore,
    operation: &RemovalOtherOperation,
    binding: Option<&str>,
    change: RemovalOtherChange,
) -> RemovalOtherWriteResult {
    match binding {
        Some(binding) => store.removal_other_write_with_snapshot(
            operation,
            binding,
            100,
            || Some(()),
            |_, _| change.into(),
        ),
        None => store.removal_other_write(operation, 100, |_| change.into()),
    }
    .unwrap()
}

fn proof_saved(store: &FedStore, mut operation: RemovalOtherOperation) -> RemovalOtherOperation {
    for change in [
        RemovalOtherChange::SaveCallback {
            expires_at_ms: 1_800,
        },
        RemovalOtherChange::ShortenCompletion {
            expires_at_ms: 1_400,
        },
        RemovalOtherChange::MarkCompletion,
        RemovalOtherChange::SaveProof {
            expires_at_ms: 3_000,
        },
    ] {
        operation = applied(write(store, &operation, None, change));
    }
    operation
}

fn review(operation: &RemovalOtherOperation) -> RemovalOtherReview {
    use fed_core::rdv::device_approval::ApprovalFingerprint;

    let target = &operation.claim.target.keys;
    let fingerprint = ApprovalFingerprint {
        x25519: target.x25519_pubkey_hex.parse().unwrap(),
        ed25519: target.ed25519_pubkey_hex.parse().unwrap(),
    }
    .approval_fingerprint_hex();
    RemovalOtherReview {
        challenge: RemovalChallenge {
            challenge_id: "challenge".into(),
            nonce: "public-nonce".into(),
            expires_at_ms: "2500".into(),
            account: ACCOUNT.into(),
            lifecycle_generation: "1".into(),
            removal_id: REMOVAL.into(),
            removal_version: "1".into(),
            action: "authorize".into(),
            kind: "revoke".into(),
            target_roster: "rendezvous".into(),
            target_device_id: target.x25519_pubkey_hex.clone(),
            target_approval_generation: "1".into(),
            target_approval_fingerprint: fingerprint,
            ed25519_pubkey_hex: target.ed25519_pubkey_hex.clone(),
            x25519_pubkey_hex: Some(target.x25519_pubkey_hex.clone()),
            actor_roster: "rendezvous".into(),
            actor_device_id: operation.claim.actor.x25519_pubkey_hex.clone(),
            actor_approval_generation: "1".into(),
            actor_key_id: "-".into(),
            transcript: "public transcript".into(),
        },
        value: "ab".repeat(32),
        expires_at_ms: 2_500,
        set: set(&operation.claim),
    }
}

fn install(operation: &RemovalOtherOperation) -> RemovalOtherChange {
    RemovalOtherChange::InstallChallenge {
        review: Box::new(review(operation)),
        last_approver_warning: false,
    }
}

fn reserve(operation: &RemovalOtherOperation) -> RemovalOtherChange {
    let review = review(operation);
    RemovalOtherChange::Reserve {
        challenge_id: review.challenge.challenge_id,
        review: review.value,
    }
}

fn mark(
    store: &FedStore,
    operation: &RemovalOtherOperation,
    binding: &str,
) -> RemovalOtherWriteResult {
    store
        .removal_other_write_with_snapshot(
            operation,
            binding,
            300,
            || Some(()),
            |_, _| RemovalOtherWrite {
                change: RemovalOtherChange::OpenFirstAttempt {
                    body_sha256: [17; 32],
                    time: RemovalOtherSendTime {
                        first_local_ms: 300,
                        last_local_ms: 300,
                        first_service_ms: None,
                        elapsed_ms: 0,
                    },
                },
                time: Some(clock(328)),
                schedule: Some((
                    RemovalOtherRequest::FinalPost,
                    RemovalOtherSchedule {
                        step: 1,
                        next_at_ms: 5_328,
                    },
                )),
            },
        )
        .unwrap()
}

#[test]
fn removal_other_upgrades_an_older_store_and_recovers_unfinished_operation() {
    let dir = TestDir::new("removal-other-upgrade");
    let descriptor = trust_store_descriptor(&dir.join("store.db"));
    let prior = migrations::chain_before(REMOVAL_OTHER_SCHEMA);
    let sqlite = open_sqlite(&descriptor).unwrap();
    sqlite.migrate_marked("fed", prior).unwrap();
    sqlite
        .with_conn(|conn| {
            enrollment::write_fields(conn, &[("test_prior_field", json!("old data"))])?;
            assert!(prior.check(conn, "fed").unwrap().can_serve());
            Ok(())
        })
        .unwrap();
    drop(sqlite);
    let store = FedStore::open(&descriptor).unwrap();
    assert_eq!(
        store.enrollment_field("test_prior_field").unwrap(),
        Some(json!("old data"))
    );
    store
        .store
        .with_conn(|conn| {
            // An older program ignores the table and goes on with the store.
            assert!(prior.check(conn, "fed").unwrap().can_serve());
            Ok(())
        })
        .unwrap();
    let binding = select_account(&store);
    let claim = claim("restart", 0x55);
    list_device(&store, &binding, &claim.target);
    let browser = applied(accept(&store, &binding, claim));
    let saved = applied(write(
        &store,
        &browser,
        None,
        RemovalOtherChange::SaveCallback {
            expires_at_ms: 1_800,
        },
    ));
    let shortened = applied(
        store
            .removal_other_write(&saved, 300, |_| RemovalOtherWrite {
                change: RemovalOtherChange::ShortenCompletion {
                    expires_at_ms: 1_400,
                },
                time: Some(clock(328)),
                schedule: Some((
                    RemovalOtherRequest::CompletionChallenge,
                    RemovalOtherSchedule {
                        step: 1,
                        next_at_ms: 5_328,
                    },
                )),
            })
            .unwrap(),
    );
    drop(store);
    let store = FedStore::open(&descriptor).unwrap();
    assert!(store
        .removal_other_for_owner("restart", "other-account", APP)
        .unwrap()
        .is_none());
    assert!(store
        .removal_other_for_owner("restart", ACCOUNT, "another-app")
        .unwrap()
        .is_none());
    let recovered = store
        .removal_other_for_owner("restart", ACCOUNT, APP)
        .unwrap()
        .unwrap();
    assert_eq!(recovered.revision, shortened.revision);
    assert_eq!(recovered.time, clock(328));
    assert_eq!(recovered.sign_in, sign_in());
    assert_eq!(recovered.claim.target, shortened.claim.target);
    assert_eq!(
        recovered.schedules[&RemovalOtherRequest::CompletionChallenge].next_at_ms,
        5_328
    );
    assert!(matches!(
        recovered.step,
        RemovalOtherStep::Browser {
            phase: RemovalOtherBrowser::CodeSaved,
            expires_at_ms: 1_400,
            ..
        }
    ));
}

#[test]
fn removal_other_list_keeps_incomplete_members_and_checks_numeric_generations() {
    let dir = TestDir::new("removal-other-list");
    let store = FedStore::open(&trust_store_descriptor(&dir.join("store.db"))).unwrap();
    let binding = select_account(&store);
    let keys: Vec<_> = (0x51..=0x57).map(|key| claim("", key).target).collect();
    for (index, target) in keys.iter().enumerate() {
        list_device(
            &store,
            if index == 1 {
                "foreign-binding"
            } else {
                &binding
            },
            target,
        );
    }
    store.store.with_conn(|conn| {
        let key = |i: usize| &keys[i].keys.x25519_pubkey_hex;
        conn.execute("UPDATE rdv_registry_platform SET enrollment_id = NULL WHERE peer_pubkey_hex = ?1", [key(2)])?;
        conn.execute("DELETE FROM qr_account_devices WHERE peer_pubkey_hex = ?1", [key(3)])?;
        for i in [4, 5] {
            conn.execute("INSERT INTO rdv_supersession VALUES (?1, '10', 'enrollment', '1')", [key(i)])?;
        }
        conn.execute("UPDATE rdv_registry_platform SET supersession_generation = '9' WHERE peer_pubkey_hex = ?1", [key(4)])?;
        Ok(())
    }).unwrap();
    let tombstoned = &keys[6];
    store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: tombstoned.keys.x25519_pubkey_hex.clone(),
            enrollment_id: ACCOUNT.into(),
            generation: 1u64.into(),
            supersession_generation: None,
            issued_at_ms: 500u64.into(),
        })
        .unwrap();
    let list = store.removal_other_device_list().unwrap();
    assert!(list.usable_for(&binding));
    assert!(!list.usable_for("foreign-binding"));
    assert_eq!(
        store
            .removal_other_device_list_for(ACCOUNT, &binding)
            .unwrap(),
        Some(list.clone())
    );
    assert!(store
        .removal_other_device_list_for(ACCOUNT, "foreign-binding")
        .unwrap()
        .is_none());
    assert!(store
        .removal_other_device_list_for("another-account", &binding)
        .unwrap()
        .is_none());
    assert_eq!(list.rows.len(), 6);
    assert_eq!(list.rows[0].target().as_ref(), Some(&keys[0]));
    assert_eq!(list.rows[1].ed25519_pubkey_hex, None);
    assert_eq!(list.rows[2].enrollment_id, None);
    assert!(list.rows[1..3]
        .iter()
        .all(|row| !row.complete && !row.superseded));
    assert!(list.rows[3..]
        .iter()
        .all(|row| !row.complete && row.superseded));
    assert_eq!(list.rows[5].name.as_deref(), Some("Work laptop"));
    assert!(matches!(
        accept(&store, &binding, claim("platform-only", 0x54)),
        RemovalOtherWriteResult::TargetMissing
    ));
    assert!(matches!(
        accept(&store, &binding, claim("tombstoned", 0x57)),
        RemovalOtherWriteResult::TargetChanged
    ));
    assert!(store.removal_other_operations().unwrap().is_empty());

    store.store.with_conn(|conn| {
        conn.execute("UPDATE rdv_registry_platform SET supersession_generation = '10' WHERE peer_pubkey_hex = ?1", [&keys[4].keys.x25519_pubkey_hex])?;
        shared_permissions::note_device_list(conn, false)
    }).unwrap();
    let list = store.removal_other_device_list().unwrap();
    assert!(!list.whole);
    assert!(store
        .removal_other_device_list_for(ACCOUNT, &binding)
        .unwrap()
        .is_none());
    assert_eq!(list.rows[3].target().as_ref(), Some(&keys[4]));
    assert!(matches!(
        accept(&store, &binding, claim("unreadable-list", 0x51)),
        RemovalOtherWriteResult::ListUnavailable
    ));
}

#[test]
fn removal_other_reservation_fences_cancel_target_and_old_review() {
    let dir = TestDir::new("removal-other-reservation");
    let descriptor = trust_store_descriptor(&dir.join("store.db"));
    let store = FedStore::open(&descriptor).unwrap();
    let binding = select_account(&store);
    let original_claim = claim("race", 0x55);
    list_device(&store, &binding, &original_claim.target);
    let key = original_claim.target.keys.x25519_pubkey_hex.clone();
    let set_enrollment = |id| {
        store.store.with_conn(|conn| {
            conn.execute("UPDATE rdv_registry_platform SET enrollment_id = ?1 WHERE peer_pubkey_hex = ?2", rusqlite::params![id, key])?;
            Ok(())
        }).unwrap();
    };
    let proof = proof_saved(&store, applied(accept(&store, &binding, original_claim)));
    let check = |operation, change| write(&store, operation, Some(&binding), change);
    assert!(matches!(
        write(&store, &proof, None, install(&proof)),
        RemovalOtherWriteResult::ListUnavailable
    ));
    set_enrollment("different");
    assert!(matches!(
        check(&proof, install(&proof)),
        RemovalOtherWriteResult::TargetChanged
    ));
    set_enrollment(ACCOUNT);
    let installed = applied(check(&proof, install(&proof)));
    let current = review(&installed);
    assert!(matches!(
        check(
            &installed,
            RemovalOtherChange::Reserve {
                challenge_id: current.challenge.challenge_id,
                review: "old review".into(),
            }
        ),
        RemovalOtherWriteResult::ReviewChanged
    ));
    set_enrollment("different");
    assert!(matches!(
        check(&installed, reserve(&installed)),
        RemovalOtherWriteResult::TargetChanged
    ));
    set_enrollment(ACCOUNT);
    let reserved = applied(check(&installed, reserve(&installed)));
    assert!(matches!(
        check(&installed, reserve(&installed)),
        RemovalOtherWriteResult::Stale
    ));
    assert!(matches!(
        write(&store, &installed, None, RemovalOtherChange::Cancel),
        RemovalOtherWriteResult::Stale
    ));
    assert!(matches!(
        write(&store, &reserved, None, RemovalOtherChange::Cancel),
        RemovalOtherWriteResult::InvalidTransition
    ));
    set_enrollment("different");
    assert!(matches!(
        mark(&store, &reserved, &binding),
        RemovalOtherWriteResult::TargetChanged
    ));
    set_enrollment(ACCOUNT);
    let marked = applied(mark(&store, &reserved, &binding));
    let revised = applied(write(
        &store,
        &marked,
        None,
        RemovalOtherChange::RemovalChanged,
    ));
    assert!(matches!(
        revised.step,
        RemovalOtherStep::Review {
            current: None,
            proof_expires_at_ms: 3_000
        }
    ));
    assert!(revised.last_approver_warning);
    assert_eq!(revised.approval_generation.as_deref(), Some("1"));
    assert!(matches!(
        check(&revised, reserve(&revised)),
        RemovalOtherWriteResult::ReviewChanged
    ));
    assert!(matches!(
        write(
            &store,
            &marked,
            None,
            RemovalOtherChange::Decide(RemovalOtherDecision::Removed)
        ),
        RemovalOtherWriteResult::Stale
    ));
    let cancelled = applied(write(&store, &revised, None, RemovalOtherChange::Cancel));
    assert!(matches!(
        check(&revised, reserve(&revised)),
        RemovalOtherWriteResult::Stale
    ));
    assert!(matches!(
        cancelled.step,
        RemovalOtherStep::Finished(RemovalOtherFinished::Cancelled)
    ));

    let raced = proof_saved(
        &store,
        applied(accept(&store, &binding, claim("snapshot-race", 0x55))),
    );
    set_enrollment("different");
    let refuse_target = || RemovalOtherChange::Refuse {
        reason: RemovalOtherRefusal::TargetChanged,
        retry_at_ms: None,
    };
    let write_after_read =
        |operation: &RemovalOtherOperation, list: Option<&RemovalOtherDeviceList>| match list {
            Some(list) => {
                assert!(matches!(
                    list.check(&operation.claim.target),
                    Err(RemovalOtherWriteResult::TargetChanged)
                ));
                refuse_target().into()
            }
            None => RemovalOtherChange::RememberChallenge {
                approval_generation: "1".into(),
                last_approver_warning: true,
            }
            .into(),
        };
    // A reconnect observed after the SQLite read must hide its old target
    // from the callback. Challenge metadata does not depend on the list.
    let raced = applied(
        store
            .removal_other_write_with_snapshot(
                &raced,
                &binding,
                1_300,
                || None::<()>,
                write_after_read,
            )
            .unwrap(),
    );
    assert!(
        matches!(
            raced.step,
            RemovalOtherStep::Browser {
                phase: RemovalOtherBrowser::ProofSaved,
                ..
            }
        ),
        "a reconnect must not let stale target data end the operation"
    );
    assert!(raced.last_approver_warning);
    assert!(matches!(
        store
            .removal_other_write_with_snapshot(
                &raced,
                &binding,
                1_301,
                || None::<()>,
                |_, _| refuse_target().into(),
            )
            .unwrap(),
        RemovalOtherWriteResult::ListUnavailable
    ));
    let refused = applied(
        store
            .removal_other_write_with_snapshot(
                &raced,
                &binding,
                1_301,
                || Some(()),
                write_after_read,
            )
            .unwrap(),
    );
    assert!(matches!(
        refused.step,
        RemovalOtherStep::Finished(RemovalOtherFinished::Refused {
            reason: RemovalOtherRefusal::TargetChanged,
            ..
        })
    ));
}

#[test]
fn removal_other_sign_in_and_sign_out_fence_unfinished_operations() {
    let dir = TestDir::new("removal-other-sign-in");
    let store = FedStore::open(&trust_store_descriptor(&dir.join("store.db"))).unwrap();
    let binding = select_account(&store);
    let early = claim("early", 0x55);
    let late = claim("late", 0x56);
    list_device(&store, &binding, &early.target);
    list_device(&store, &binding, &late.target);
    let early = applied(accept(&store, &binding, early));
    let late = proof_saved(&store, applied(accept(&store, &binding, late)));
    let late = applied(write(&store, &late, Some(&binding), install(&late)));
    let late = applied(write(&store, &late, Some(&binding), reserve(&late)));
    let late = applied(mark(&store, &late, &binding));
    // Same sign-in, and publication with only the same account, change neither row.
    store
        .set_sign_in_fields_with_removal_identity(&[], Some(&sign_in()))
        .unwrap();
    store
        .set_sign_in_fields(&[("account_id", json!(ACCOUNT))])
        .unwrap();
    assert_eq!(
        store.removal_other_get("early").unwrap().unwrap().revision,
        early.revision
    );
    assert_eq!(
        store.removal_other_get("late").unwrap().unwrap().revision,
        late.revision
    );

    let changed = RemovalOtherSignIn {
        token_version: "2".into(),
        ..sign_in()
    };
    store
        .set_sign_in_fields_with_removal_identity(&[], Some(&changed))
        .unwrap();
    store
        .set_sign_in_fields_with_removal_identity(&[], Some(&sign_in()))
        .unwrap();
    assert!(matches!(
        store.removal_other_get("early").unwrap().unwrap().step,
        RemovalOtherStep::Finished(RemovalOtherFinished::Refused {
            reason: RemovalOtherRefusal::AccountChanged,
            ..
        })
    ));
    let left = store.removal_other_get("late").unwrap().unwrap();
    assert!(left.account_left);
    assert!(
        matches!(&left.step, RemovalOtherStep::Removing { send, .. } if send.open && send.body_sha256 == [17; 32])
    );
    assert!(matches!(
        write(&store, &late, None, RemovalOtherChange::RemovalChanged),
        RemovalOtherWriteResult::Stale
    ));
    // Publishing a sign-in makes the old device list unfit for new removals.
    // Simulate receiving a fresh, complete snapshot before accepting one.
    store
        .store
        .with_conn(|conn| shared_permissions::note_device_list(conn, true))
        .unwrap();
    let new = applied(accept(&store, &binding, claim("new", 0x55)));
    store
        .record_sign_out_of_deleted_account(ACCOUNT, &json!(sign_in()), 600)
        .unwrap();
    let ended = store.removal_other_get(&new.claim.id).unwrap().unwrap();
    assert!(matches!(
        ended.step,
        RemovalOtherStep::Finished(RemovalOtherFinished::Refused {
            reason: RemovalOtherRefusal::AccountChanged,
            ..
        })
    ));
    let final_reply = applied(write(
        &store,
        &left,
        None,
        RemovalOtherChange::RemovalChanged,
    ));
    assert!(matches!(
        final_reply.step,
        RemovalOtherStep::Finished(RemovalOtherFinished::Refused {
            reason: RemovalOtherRefusal::AccountChanged,
            ..
        })
    ));
}

#[test]
fn removal_other_keeps_unknown_and_retains_retiring_from_the_decision() {
    let dir = TestDir::new("removal-other-retention");
    let descriptor = trust_store_descriptor(&dir.join("store.db"));
    let store = FedStore::open(&descriptor).unwrap();
    let binding = select_account(&store);
    let claim = claim("retiring", 0x55);
    list_device(&store, &binding, &claim.target);
    let proof = proof_saved(&store, applied(accept(&store, &binding, claim)));
    let installed = applied(write(&store, &proof, Some(&binding), install(&proof)));
    let reserved = applied(write(
        &store,
        &installed,
        Some(&binding),
        reserve(&installed),
    ));
    let marked = applied(mark(&store, &reserved, &binding));
    let RemovalOtherStep::Removing { send, .. } = marked.step.clone() else {
        panic!("expected a send mark")
    };
    drop(store);
    let store = FedStore::open(&descriptor).unwrap();
    let recovered = store.removal_other_get("retiring").unwrap().unwrap();
    assert!(
        matches!(&recovered.step, RemovalOtherStep::Removing { send, .. } if send.open && send.attempt == 1)
    );
    let dated = applied(write(
        &store,
        &recovered,
        None,
        RemovalOtherChange::RecordSendTime(RemovalOtherSendTime {
            first_service_ms: Some(328),
            ..send.time
        }),
    ));
    let unknown = applied(write(
        &store,
        &dated,
        None,
        RemovalOtherChange::CloseAttempt(RemovalOtherOutcome::Unknown),
    ));
    let resend = |service_now| {
        store
            .removal_other_write(&unknown, 6_000, |_| RemovalOtherWrite {
                change: RemovalOtherChange::OpenLaterAttempt {
                    sign_in: sign_in(),
                    time: RemovalOtherSendTime {
                        first_service_ms: Some(328),
                        last_local_ms: 6_000,
                        elapsed_ms: 5_700,
                        ..send.time
                    },
                },
                time: Some(clock(service_now)),
                schedule: Some((
                    RemovalOtherRequest::FinalPost,
                    RemovalOtherSchedule {
                        step: 2,
                        next_at_ms: 16_000,
                    },
                )),
            })
            .unwrap()
    };
    assert!(matches!(
        resend(5_327),
        RemovalOtherWriteResult::InvalidTransition
    ));
    // Unknown can be sent after the review deadline and without a device list.
    let open = applied(resend(6_028));
    assert!(matches!(
        write(&store, &open, None, RemovalOtherChange::RemovalChanged),
        RemovalOtherWriteResult::InvalidTransition
    ));
    assert!(matches!(
        write(
            &store,
            &open,
            None,
            RemovalOtherChange::CloseAttempt(RemovalOtherOutcome::NotDecided)
        ),
        RemovalOtherWriteResult::InvalidTransition
    ));
    let retiring = applied(
        store
            .removal_other_write(&open, 6_100, |_| {
                RemovalOtherChange::Decide(RemovalOtherDecision::Retiring).into()
            })
            .unwrap(),
    );
    let challenge = review(&retiring).challenge;
    let view = RemovalView {
        removal_id: challenge.removal_id,
        account: challenge.account,
        target_roster: challenge.target_roster,
        target_device_id: challenge.target_device_id,
        target_approval_generation: challenge.target_approval_generation,
        target_approval_fingerprint: challenge.target_approval_fingerprint,
        ed25519_pubkey_hex: challenge.ed25519_pubkey_hex,
        x25519_pubkey_hex: challenge.x25519_pubkey_hex,
        kind: "revoke".into(),
        device_name: "Work laptop".into(),
        platform: "linux".into(),
        signin_method: "passkey".into(),
        created_at_ms: "1".into(),
        execute_after_ms: "2".into(),
        state: "removed".into(),
        state_version: "2".into(),
        automatic_hold: None,
        owner_fenced: false,
        external_cleanup_pending: false,
    };
    assert!(view.validate().is_ok());
    let foreign = RemovalView {
        removal_id: ACCOUNT.into(),
        ..view.clone()
    };
    assert!(matches!(
        write(
            &store,
            &retiring,
            None,
            RemovalOtherChange::PromoteRemoved(Box::new(foreign))
        ),
        RemovalOtherWriteResult::InvalidTransition
    ));
    let removed = applied(
        store
            .removal_other_write(&retiring, 7_000, |_| {
                RemovalOtherChange::PromoteRemoved(Box::new(view)).into()
            })
            .unwrap(),
    );
    assert!(matches!(
        removed.step,
        RemovalOtherStep::Finished(RemovalOtherFinished::Decided {
            decision: RemovalOtherDecision::Removed,
            ..
        })
    ));
    assert_eq!(removed.finished_at_ms, Some(6_100));
    let new = RemovalOtherClaim {
        id: "cancelled".into(),
        attempt_id: "attempt-cancelled".into(),
        ..removed.claim
    };
    let cancelled = applied(
        store
            .removal_other_cancel_start(new.clone(), sign_in(), clock(7_500), 7_500)
            .unwrap(),
    );
    assert!(matches!(
        accept(&store, &binding, new),
        RemovalOtherWriteResult::IdAlreadyStored
    ));
    assert!(matches!(
        cancelled.step,
        RemovalOtherStep::Finished(RemovalOtherFinished::Cancelled)
    ));
    assert_eq!(
        store
            .removal_other_purge(FINISHED_RETENTION_MS + 6_099)
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .removal_other_purge(FINISHED_RETENTION_MS + 6_100)
            .unwrap(),
        1
    );
    assert!(store.removal_other_get("retiring").unwrap().is_none());
    assert!(store.removal_other_get("cancelled").unwrap().is_some());
}

#[test]
fn removal_other_acceptance_rechecks_live_generation_after_reading_target() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use std::sync::atomic::{AtomicU64, Ordering};

    let dir = TestDir::new("removal-other-reconnect");
    let store = FedStore::open(&trust_store_descriptor(&dir.join("store.db"))).unwrap();
    let binding = select_account(&store);
    let claim = claim("reconnect", 0x55);
    list_device(&store, &binding, &claim.target);
    let generation = Arc::new(AtomicU64::new(1));
    let reconnect = generation.clone();
    // The verified connection changes while SQLite is reading membership,
    // but its account binding and the rows in SQLite do not change yet.
    store
        .store
        .with_conn_mut(|conn| {
            conn.authorizer(Some(move |context: AuthContext<'_>| {
                if matches!(
                    context.action,
                    AuthAction::Read {
                        table_name: "qr_account_devices",
                        ..
                    }
                ) {
                    reconnect.store(2, Ordering::SeqCst);
                }
                Authorization::Allow
            }))
        })
        .unwrap();
    let observed = accept_with_guard(&store, &binding, claim.clone(), || {
        (generation.load(Ordering::SeqCst) == 1).then_some(())
    });
    assert!(matches!(observed, RemovalOtherWriteResult::ListUnavailable));
    assert_eq!(generation.load(Ordering::SeqCst), 2);
    assert!(store.removal_other_get(&claim.id).unwrap().is_none());
    store
        .store
        .with_conn_mut(|conn| conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>))
        .unwrap();
    let accepted = accept_with_guard(&store, &binding, claim, || {
        (generation.load(Ordering::SeqCst) == 2).then_some(())
    });
    assert!(matches!(accepted, RemovalOtherWriteResult::Applied(_)));
}
