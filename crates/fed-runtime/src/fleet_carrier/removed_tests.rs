//! The key book and the signing queue of a computer that was removed from its account.

use super::{
    deny_tests::{deny, queue},
    lanes_tests::{id, until},
    status_vectors_tests::{configure_carrier, revoke, Client, PAYLOAD},
    tap_devices_tests::{forget_the_vaults_answer, set_fleet, with_second_keys},
    *,
};
use crate::store::AccountMoveResult;
use crate::subc::LocalManagementCall;
use cortexkit_fleet_records::Computers;
use subc_protocol::FrameType;
use subc_protocol::Principal;
use tokio::time::Instant;

const HOME: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const OTHER_ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB1";

fn remove(fixture: &Fixture) {
    let store = &fixture.carrier.store;
    store.record_removed_computer(HOME, 1).unwrap();
}

fn sign_in(fixture: &Fixture, account: &str) {
    let store = &fixture.carrier.store;
    store
        .set_sign_in_fields(&[("account_id", json!(account))])
        .unwrap();
}

fn read() -> Value {
    json!({"method": KEYBOOK_READ, "params": {}})
}

/// Compare each version's production samples, or write the requested version.
#[tokio::test]
async fn key_book_removed_vectors_match_production() {
    let legacy = key_book_removed_cases(FLEET, false).await;
    for (version, folder, env) in [
        (1, "key-book-removed-v1", "WRITE_KEY_BOOK_REMOVED_VECTORS"),
        (
            2,
            "key-book-removed-v2",
            "WRITE_KEY_BOOK_REMOVED_V2_VECTORS",
        ),
        (
            3,
            "key-book-removed-v3",
            "WRITE_KEY_BOOK_REMOVED_V3_VECTORS",
        ),
    ] {
        let cases = if version == 3 {
            key_book_removed_cases("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true).await
        } else {
            let mut cases = legacy.clone();
            if version == 1 {
                for case in &mut cases {
                    case["reply"].as_object_mut().unwrap().remove("membership");
                }
            }
            cases
        };
        let generated = json!({"version": version, "caller": "a guard", "cases": cases});
        let generated = serde_json::to_string_pretty(&generated).unwrap() + "\n";
        if let Some(output) = std::env::var_os(env) {
            std::fs::write(output, generated).unwrap();
            return;
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../test-vectors/{folder}/cases.json"));
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            generated,
            "{folder}"
        );
    }
}

async fn key_book_removed_cases(fleet: &str, include_move: bool) -> Vec<Value> {
    const BEFORE: &str = "11111111111111111111111111111111";
    const BACK: &str = "22222222222222222222222222222222";
    let mut fixture = with_second_keys();
    assert!(set_fleet(&fixture, Ok(Some(fleet.into()))).await);
    let peer_key = SigningKey::from_bytes(&[33; 32]).verifying_key().to_bytes();
    configure_carrier(&mut fixture, OTHER, peer_key, Arc::default());
    let store = &fixture.carrier.store;
    store.set_shared_membership_for_test(BEFORE).unwrap();
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let mut cases = Vec::new();
    for name in ["before_the_removal", "removed", "back_in_the_account"] {
        match name {
            "removed" => remove(&fixture),
            "back_in_the_account" => {
                store.set_shared_membership_for_test(BACK).unwrap();
                sign_in(&fixture, HOME);
            }
            _ => {}
        }
        let reply = guard.reply(&read(), FrameType::Response).await;
        cases.push(json!({"name": name, "request": read(), "reply": reply}));
    }
    let before = &cases[0]["reply"];
    assert_eq!(before["fleet_id"], fleet);
    assert_eq!(before["membership"], BEFORE);
    for rows in ["devices", "computers"] {
        assert!(!before[rows].as_array().unwrap().is_empty(), "{rows}");
    }
    let mut outside = before.clone();
    outside["fleet_id"] = Value::Null;
    outside.as_object_mut().unwrap().remove("membership");
    assert_eq!(cases[1]["reply"], outside, "everything else stays");
    let mut back = before.clone();
    back["membership"] = json!(BACK);
    assert_eq!(cases[2]["reply"], back);

    if include_move {
        sign_in(&fixture, OTHER_ACCOUNT);
        let reply = guard.reply(&read(), FrameType::Response).await;
        assert_eq!(reply, outside);
        cases.push(json!({"name":"account_move_before_yes","request":read(),"reply":reply}));
        let asked = store.account_move(None).unwrap().unwrap();
        assert!(matches!(
            store.accept_account_move(&asked).unwrap(),
            AccountMoveResult::Moved(_)
        ));
        let mut reply = guard.reply(&read(), FrameType::Response).await;
        assert_ne!(reply["membership"], BACK);
        assert_eq!(reply["fleet_id"], fleet);
        reply["membership"] = json!("33333333333333333333333333333333");
        cases.push(json!({"name":"account_move_after_yes","request":read(),"reply":reply}));
    }
    cases
}

/// The vault gives a new group its name with its first key, so the first computer's book must
/// answer before there is a group, and in a way that differs from a computer outside.
#[tokio::test]
async fn key_book_first_computer_vectors_match_production() {
    const MEMBERSHIP: &str = "11111111111111111111111111111111";
    const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let fixture = with_second_keys();
    let store = &fixture.carrier.store;
    store.set_shared_membership_for_test(MEMBERSHIP).unwrap();
    forget_the_vaults_answer(&fixture);
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let mut cases = Vec::new();
    for (name, group) in [
        ("before_the_vault_answers", None),
        ("no_group_yet", Some(Value::Null)),
        ("group_named_by_the_first_key", Some(json!(GROUP))),
    ] {
        if let Some(group) = &group {
            assert!(set_fleet(&fixture, Ok(group.as_str().map(str::to_owned))).await);
        }
        let reply = guard.reply(&read(), FrameType::Response).await;
        assert_eq!(reply.get("fleet_id"), group.as_ref(), "{name}");
        assert_eq!(reply["membership"], MEMBERSHIP, "{name}");
        assert_eq!(reply["computers"], json!([]), "{name}");
        cases.push(json!({"name": name, "request": read(), "reply": reply}));
    }
    let generated = json!({"version": 1, "caller": "a guard", "cases": cases});
    let generated = serde_json::to_string_pretty(&generated).unwrap() + "\n";
    if let Some(output) = std::env::var_os("WRITE_KEY_BOOK_FIRST_COMPUTER_VECTORS") {
        std::fs::write(output, generated).unwrap();
        return;
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/key-book-first-computer-v1/cases.json");
    assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
}

/// Fonsos and Projects lets the Fonsos of a shared list rest when another device removed this
/// computer, so it has to hear that and nothing that only looks like it.
#[tokio::test]
async fn key_book_own_removal_vectors_match_production() {
    const AT: u64 = 1_798_836_408_848;
    let fixture = with_second_keys();
    let store = &fixture.carrier.store;
    store
        .set_shared_membership_for_test("11111111111111111111111111111111")
        .unwrap();
    assert!(set_fleet(&fixture, Ok(Some(FLEET.into()))).await);
    sign_in(&fixture, HOME);
    let mut agents = Client::new(&fixture, "reserved:entorhinal").await;
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let mut cases = Vec::new();
    for (name, expected) in [
        ("in_the_account", None),
        (
            "removed_by_another_device",
            Some(json!({"by": "other_device", "at_ms": AT})),
        ),
        ("in_another_account_whose_work_is_not_confirmed", None),
        (
            "left_by_itself",
            Some(json!({"by": "this_computer", "at_ms": AT + 1000})),
        ),
        (
            "removal_written_down_by_an_older_version",
            Some(json!({"at_ms": AT + 1000})),
        ),
        ("back_in_the_account", None),
        (
            "removed_by_another_device_after_an_own_leave_that_never_went_out",
            Some(json!({"by": "other_device", "at_ms": AT + 2000})),
        ),
    ] {
        match name {
            "removed_by_another_device" => store.record_removed_computer(HOME, AT).unwrap(),
            "in_another_account_whose_work_is_not_confirmed" => {
                sign_in(&fixture, OTHER_ACCOUNT);
                assert!(store.work_not_confirmed().unwrap());
            }
            "left_by_itself" => {
                store.note_own_removal(OTHER_ACCOUNT, &Value::Null).unwrap();
                store
                    .record_removed_computer(OTHER_ACCOUNT, AT + 1000)
                    .unwrap();
            }
            "removal_written_down_by_an_older_version" => {
                let field = crate::store::REMOVED_FROM_ACCOUNT;
                let mut record = store.enrollment_field(field).unwrap().unwrap();
                record.as_object_mut().unwrap().remove("asked_here");
                store.set_enrollment_field(field, &record).unwrap();
            }
            "back_in_the_account" => {
                sign_in(&fixture, HOME);
                store
                    .set_shared_membership_for_test("22222222222222222222222222222222")
                    .unwrap();
            }
            "removed_by_another_device_after_an_own_leave_that_never_went_out" => {
                // The leave was noted for an earlier sign-in, so it says nothing about this one.
                store
                    .note_own_removal(HOME, &json!({"token": "an earlier sign-in"}))
                    .unwrap();
                store.record_removed_computer(HOME, AT + 2000).unwrap();
            }
            _ => {}
        }
        let reply = agents.reply(&read(), FrameType::Response).await;
        assert_eq!(
            reply.get("removed_from_account"),
            expected.as_ref(),
            "{name}"
        );
        assert!(
            guard
                .reply(&read(), FrameType::Response)
                .await
                .get("removed_from_account")
                .is_none(),
            "{name}: for Fonsos and Projects only"
        );
        cases.push(json!({"name": name, "request": read(), "reply": reply}));
    }
    let generated = json!({"version": 1, "caller": "Fonsos and Projects", "cases": cases});
    let generated = serde_json::to_string_pretty(&generated).unwrap() + "\n";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/key-book-own-removal-v1-pretag/cases.json");
    if std::env::var_os("WRITE_KEY_BOOK_OWN_REMOVAL_VECTORS").is_some() {
        std::fs::write(path, generated).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }
}

/// What `ck account` asks before a join and after it. Both tell it whether a question is open.
#[tokio::test]
async fn shared_permissions_check_vectors_match_production() {
    use subc_client_rs::HandlerOutcome;

    let fixture = Fixture::new();
    let store = &fixture.carrier.store;
    let mut cases = Vec::new();
    let mut state = async |name: &str, this_account: &str, other_account: &str| {
        for (named, account) in [
            ("none", None),
            ("the_account_to_join_or_in", Some(this_account)),
            ("another", Some(other_account)),
        ] {
            let mut params = json!({"check": true});
            if let Some(account) = account {
                params["account"] = json!(account);
            }
            let request =
                json!({"method": crate::SHARED_PERMISSIONS_USE_OPERATION, "params": params});
            let outcome = returned_card::serve_use(
                Some(&fixture.carrier),
                Some(&Principal::Direct),
                &request,
                true,
                |_| async { panic!("a check asks nothing") },
                std::future::pending(),
            )
            .await;
            let HandlerOutcome::Response(body) = outcome else {
                panic!("expected a reply")
            };
            cases.push(json!({
                "state": name,
                "account": named,
                "request": request,
                "reply": serde_json::from_slice::<Value>(&body).unwrap(),
            }));
        }
    };
    remove(&fixture);
    state("signed_out_before_a_join", OTHER_ACCOUNT, HOME).await;
    sign_in(&fixture, OTHER_ACCOUNT);
    state(
        "in_an_account_with_the_work_of_another",
        OTHER_ACCOUNT,
        HOME,
    )
    .await;
    let asked = store.account_move(Some(OTHER_ACCOUNT)).unwrap().unwrap();
    assert!(matches!(
        store.accept_account_move(&asked).unwrap(),
        crate::store::AccountMoveResult::Moved(_)
    ));
    state("in_an_account_after_the_yes", OTHER_ACCOUNT, HOME).await;
    let waiting = store.shared_standing(None).unwrap().catching_up.unwrap();
    store.finish_catching_up(&waiting.nonce).unwrap();
    state("in_an_account_with_its_own_work", OTHER_ACCOUNT, HOME).await;

    let answers: Vec<_> = cases
        .iter()
        .map(|case| &case["reply"]["will_ask"])
        .collect();
    assert_eq!(
        json!(answers),
        json!([false, true, false, true, true, false, true, false, false, false, false, false])
    );
    let output = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version": 1, "cases": cases})).unwrap()
    );
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/shared-permissions-check-v1-pretag/cases.json"
    );
    if std::env::var_os("WRITE_SHARED_PERMISSIONS_CHECK_VECTORS").is_some() {
        std::fs::write(path, output).unwrap();
    } else {
        assert_eq!(output, std::fs::read_to_string(path).unwrap());
    }
}

#[tokio::test]
async fn shared_permissions_use_account_move_vectors_match_production() {
    use subc_client_rs::{HandlerOutcome, OperatorConfirmError};

    let fixture = Fixture::new();
    let store = &fixture.carrier.store;
    let body = |params| json!({"method":crate::SHARED_PERMISSIONS_USE_OPERATION,"params":params});
    let run = |body, answer| {
        let carrier = &fixture.carrier;
        async move {
            returned_card::serve_use(
                Some(carrier),
                Some(&Principal::Direct),
                &body,
                true,
                move |question| async move {
                    assert_eq!(
                        question.english(),
                        returned_card::account_move_question().english()
                    );
                    answer
                },
                std::future::pending(),
            )
            .await
        }
    };
    let plain = body(json!({"use":true}));
    let advance = body(json!({"use":true,"account":OTHER_ACCOUNT}));
    let mut cases = Vec::new();
    let reply = |outcome| match outcome {
        HandlerOutcome::Response(bytes) => serde_json::from_slice::<Value>(&bytes).unwrap(),
        _ => panic!("expected a reply"),
    };
    let will_ask = |params| {
        let request = body(params);
        let carrier = &fixture.carrier;
        async move {
            let outcome = returned_card::serve_use(
                Some(carrier),
                Some(&Principal::Direct),
                &request,
                true,
                |_| async { panic!("a check asks nothing") },
                std::future::pending(),
            )
            .await;
            match outcome {
                HandlerOutcome::Response(bytes) => {
                    serde_json::from_slice::<Value>(&bytes).unwrap()["will_ask"].clone()
                }
                HandlerOutcome::Error { code, .. } => json!(code),
                _ => panic!("expected an answer to the check"),
            }
        }
    };
    remove(&fixture);
    for (params, answer) in [
        (json!({"check":true}), json!(false)),
        (json!({"check":true,"account":HOME}), json!(false)),
        (json!({"check":true,"account":OTHER_ACCOUNT}), json!(true)),
        (json!({"check":true,"use":true}), json!("fed_bad_request")),
        (json!({"check":false}), json!("fed_bad_request")),
    ] {
        assert_eq!(will_ask(params.clone()).await, answer, "{params}");
    }
    let before_join = reply(run(advance.clone(), Ok(())).await);
    assert_eq!(before_join, json!({"changed":true,"pair_again":[]}));
    cases.push(json!({"name":"yes_before_join","request":advance,"reply":before_join}));
    sign_in(&fixture, OTHER_ACCOUNT);
    assert!(!store.work_not_confirmed().unwrap());
    remove_from(&fixture, OTHER_ACCOUNT);
    sign_in(&fixture, HOME);
    let refusal = run(plain.clone(), Err(OperatorConfirmError::OperationInvalid)).await;
    let HandlerOutcome::ErrorWithDetail {
        code,
        detail,
        message,
    } = refusal
    else {
        panic!("expected a refusal")
    };
    assert_eq!(code, crate::trust_confirmation::REFUSED);
    assert!(store.work_not_confirmed().unwrap());
    cases.push(json!({"name":"no_answer","request":plain,"error":{"code":code,"detail":detail,"message":message}}));
    let changed = reply(run(plain.clone(), Ok(())).await);
    assert_eq!(changed, json!({"changed":true,"pair_again":[]}));
    cases.push(json!({"name":"yes_after_join","request":plain,"reply":changed}));

    let path = fixture._dir.join("store.db");
    let [named, unnamed] = [41, 42]
        .map(|byte| fed_core::identity::PublicKey::from_hex(&hex::encode([byte; 32])).unwrap());
    let peers = [named, unnamed];
    for peer in peers {
        crate::store::rdv_cli_begin_pairing_ceremony(&path, peer, i64::MAX as u64).unwrap();
        assert_eq!(
            crate::store::rdv_cli_confirm_pairing_ceremony_for_device(
                &path, peer, None, "computer"
            )
            .unwrap(),
            crate::store::RdvPairingConfirmationOutcome::Granted
        );
    }
    store
        .edit_device_configuration(|config| {
            config
                .devices
                .retain(|entry| !peers.contains(&entry.public_key));
            config.devices.push(crate::store::PairedDevice {
                public_key: named,
                name: "Pocket".into(),
                address: None,
                bind_session: "sample-session".into(),
                permission_group: None,
            });
            Ok(())
        })
        .unwrap();
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed(HOME, [7; 32]).pin();
    store
        .set_sign_in_fields(&[
            ("account_id", json!(HOME)),
            ("account_signing_key", json!(pin)),
        ])
        .unwrap();
    store.qr_select_vault_credential(true, 1).unwrap();
    let binding = store.qr_account_binding().unwrap().unwrap();
    let registry = peers.map(|peer| (peer, &[][..], Some(1), Some("sample-enrollment"), false));
    store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &registry,
            1,
            &[],
            &[],
            Some(&binding),
            &[],
        )
        .unwrap();
    sign_in(&fixture, OTHER_ACCOUNT);
    let trusted = || {
        peers.map(|peer| {
            store
                .roster_entry(peer)
                .unwrap()
                .unwrap()
                .effective_verified()
        })
    };
    assert_eq!(trusted(), [true, true]);

    let HandlerOutcome::ErrorWithDetail {
        code,
        detail,
        message,
    } = run(plain.clone(), Err(OperatorConfirmError::Declined)).await
    else {
        panic!("expected a refusal");
    };
    assert_eq!(code, crate::trust_confirmation::REFUSED);
    assert_eq!(detail["reason"], "declined");
    assert!(store.work_not_confirmed().unwrap());
    assert_eq!(trusted(), [true, true]);
    cases.push(json!({"name":"person_declined","request":plain,"error":{"code":code,"detail":detail,"message":message}}));

    let changed = reply(run(plain.clone(), Ok(())).await);
    assert_eq!(
        changed,
        json!({"changed":true,"pair_again":["Pocket","Unnamed device"]})
    );
    assert_eq!(trusted(), [false, false]);
    cases.push(
        json!({"name":"yes_after_join_devices_to_pair_again","request":plain,"reply":changed}),
    );

    // An explicit account id before a first sign-in needs no question.
    let fresh = Fixture::new();
    let request = body(json!({"use":true,"account":HOME}));
    let no_change = reply(
        returned_card::serve_use(
            Some(&fresh.carrier),
            Some(&Principal::Direct),
            &request,
            true,
            |_| async { panic!("there is nothing to confirm") },
            std::future::pending(),
        )
        .await,
    );
    assert_eq!(no_change, json!({"changed":false}));
    cases.push(json!({"name":"nothing_to_confirm","request":request,"reply":no_change}));

    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version":1,"caller":"direct","cases":cases}))
            .unwrap()
    );
    if let Some(output) = std::env::var_os("WRITE_SHARED_PERMISSIONS_USE_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/shared-permissions-use-v1/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }
}

fn remove_from(fixture: &Fixture, account: &str) {
    fixture
        .carrier
        .store
        .record_removed_computer(account, 1)
        .unwrap();
}

#[tokio::test]
async fn a_key_book_watch_tells_a_removal_and_its_end_once_each() {
    let fixture = with_second_keys();
    let mut client = Client::new(&fixture, "reserved:test-guard").await;
    let corr = client
        .send(&json!({"method": KEYBOOK_WATCH, "params": {}}))
        .await;
    let before = client.notice(corr).await;
    assert_eq!(before["fleet_id"], FLEET);
    assert_eq!(before["membership"].as_str().unwrap().len(), 32);
    let mut outside = before.clone();
    outside["fleet_id"] = Value::Null;
    outside.as_object_mut().unwrap().remove("membership");

    remove(&fixture);
    assert_eq!(client.notice(corr).await, outside);
    // None of these ends it, so the next notice is that of the way back.
    sign_in(&fixture, OTHER_ACCOUNT);
    remove(&fixture);
    assert!(set_fleet(&fixture, Ok(Some(FLEET.into()))).await);
    fixture.carrier.signal();
    let reply = client.reply(&read(), FrameType::Response).await;
    assert_eq!(reply, outside);
    sign_in(&fixture, HOME);
    let back = client.notice(corr).await;
    assert_eq!(back["membership"].as_str().unwrap().len(), 32);
    assert_ne!(back["membership"], before["membership"]);
    let mut expected = before;
    expected["membership"] = back["membership"].clone();
    assert_eq!(back, expected);

    remove(&fixture);
    assert_eq!(client.notice(corr).await, outside);
    // The vault names no group, and then another one.
    set_fleet(&fixture, Ok(None)).await;
    let reply = client.reply(&read(), FrameType::Response).await;
    assert_eq!(reply, outside);
    // Time for the watch to repeat the unchanged book, which it must not.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    set_fleet(&fixture, Ok(Some("another-fleet".into()))).await;
    assert_eq!(client.reply(&read(), FrameType::Response).await, outside);
    sign_in(&fixture, OTHER_ACCOUNT);
    let asked = fixture.carrier.store.account_move(None).unwrap().unwrap();
    assert!(matches!(
        fixture.carrier.store.accept_account_move(&asked).unwrap(),
        AccountMoveResult::Moved(_)
    ));
    assert_eq!(client.notice(corr).await["fleet_id"], "another-fleet");
}

/// A guard ends its shared permissions on `null` and keeps them while the
/// member is missing, so a removed computer mustn't wait for the vault.
#[tokio::test]
async fn a_removed_computer_is_in_no_group_before_the_vault_answers_after_a_restart() {
    let fixture = Fixture::new();
    remove(&fixture);
    let dir = fixture._dir;
    drop((
        fixture.carrier,
        fixture.bucket,
        fixture.guards,
        fixture.calls,
    ));
    let fixture = Fixture::in_dir(dir, FLEET, SELF, ISSUER);
    forget_the_vaults_answer(&fixture);
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let book = guard.reply(&read(), FrameType::Response).await;
    assert_eq!(book.get("fleet_id"), Some(&Value::Null));
    assert!(book.get("membership").is_none());

    assert!(!set_fleet(&fixture, Err("the vault is away".into())).await);
    let book = guard.reply(&read(), FrameType::Response).await;
    assert_eq!(book.get("fleet_id"), Some(&Value::Null));

    // Back in the account, only the vault can tell the group.
    sign_in(&fixture, HOME);
    let book = guard.reply(&read(), FrameType::Response).await;
    assert_eq!(book.get("fleet_id"), None);
    assert_eq!(book["membership"].as_str().unwrap().len(), 32);
    let membership = book["membership"].clone();
    set_fleet(&fixture, Ok(Some(FLEET.into()))).await;
    let book = guard.reply(&read(), FrameType::Response).await;
    assert_eq!(book["fleet_id"], FLEET);
    assert_eq!(book["membership"], membership);
}

#[tokio::test]
async fn a_removed_computer_still_queues_revokes_and_denies_for_its_group() {
    let fixture = Fixture::new();
    remove(&fixture);
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let revoke = revoke(1, Computers::Fleet, &"9".repeat(32));
    let deny = deny(2, Computers::Fleet, ISSUER);
    for (method, record, params) in [
        (REVOKE_SIGN, &revoke, json!({"record": revoke})),
        (
            DENY_SIGN,
            &deny,
            json!({"record": deny, "payload_b64url": URL_SAFE_NO_PAD.encode(PAYLOAD)}),
        ),
    ] {
        let request = json!({"method": method, "params": params});
        let reply = guard.reply(&request, FrameType::Response).await;
        assert_eq!(reply, json!({"queued": true, "record_id": id(record)}));
    }
    let queued = fixture.carrier.store.fleet_publications(FLEET).unwrap();
    assert_eq!(queued.len(), 2);
}

/// The vault's answer to a signing request while this computer is removed from its account.
struct RemovedAnswer;

#[async_trait::async_trait]
impl LocalManagementCall for RemovedAnswer {
    async fn call_management(&self, _: &str, _: Vec<u8>, _: Duration) -> Result<Vec<u8>, String> {
        let refusal = json!({"code": "computer_removed", "class": "permanent"});
        Ok(json!({"result": {"error": refusal}})
            .to_string()
            .into_bytes())
    }
}

/// A vault that refuses while this computer is removed from its account, and lists what
/// it was asked to sign.
struct Vault {
    inner: MemorySigner,
    removed: Mutex<bool>,
    asked: Mutex<Vec<&'static str>>,
}

#[async_trait::async_trait]
impl FleetSigner for Vault {
    async fn sign(&self, record: &[u8]) -> Result<FleetSignature, SignError> {
        self.asked
            .lock()
            .unwrap()
            .push(match Record::decode(record).unwrap() {
                Record::Revoke(_) => "revoke",
                Record::Deny(_) => "deny",
                _ => "another",
            });
        let removed = *self.removed.lock().unwrap();
        if removed {
            publish::sign_via_vault(&RemovedAnswer, record).await
        } else {
            self.inner.sign(record).await
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_removed_computers_queue_waits_by_the_hour_and_goes_out_when_it_is_back() {
    let mut fixture = Fixture::new();
    let vault = Arc::new(Vault {
        inner: MemorySigner(SigningKey::from_bytes(&[40; 32])),
        removed: Mutex::new(true),
        asked: Mutex::default(),
    });
    install_self_key(&fixture.carrier, &vault.inner.0);
    Arc::get_mut(&mut fixture.carrier).unwrap().signer = Some(vault.clone());
    remove(&fixture);
    let revoke = revoke(1, Computers::Fleet, &"9".repeat(32));
    let canonical = revoke.canonical_bytes().unwrap();
    let store = &fixture.carrier.store;
    store
        .fleet_queue_revoke(
            FLEET,
            &id(&revoke),
            &fingerprint(&canonical),
            ISSUER,
            &canonical,
        )
        .unwrap();
    queue(&fixture.carrier, &deny(2, Computers::Fleet, ISSUER), false);
    let waiting = || store.fleet_publications(FLEET).unwrap().len();
    let asked = || vault.asked.lock().unwrap().clone();

    let carrier = fixture.carrier.clone();
    let publishing = tokio::spawn(async move { carrier.drive_outbox().await });
    until("the vault refuses both", || asked().len() == 2).await;
    assert_eq!(asked(), ["revoke", "deny"]);
    tokio::time::sleep(Duration::from_secs(59 * 60)).await;
    assert_eq!(asked().len(), 2, "a refusal waits for an hour");
    tokio::time::sleep(Duration::from_secs(2 * 60)).await;
    assert_eq!(asked().len(), 4);
    assert_eq!(waiting(), 2, "both stay queued");

    // The vault learns from the list of paired devices that the computer is
    // back, and the first requests can be faster than that.
    let back = Instant::now();
    sign_in(&fixture, HOME);
    until("both are tried again", || asked().len() == 6).await;
    assert!(back.elapsed() < Duration::from_millis(500));
    *vault.removed.lock().unwrap() = false;
    until("both are published", || waiting() == 0).await;
    assert!(back.elapsed() < Duration::from_secs(10));
    publishing.abort();
}
