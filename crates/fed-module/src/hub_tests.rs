use super::*;
use crate::devices_read::fixture::InventoryFixture;
use crate::roster::{DeviceClass, LocalTrust, RosterEntry};
use fed_core::{
    frame::{HelloAnnouncement, HubChoice, HubPin},
    identity::PublicKey,
};

const A: &str = "11111111111111111111111111111111";
const B: &str = "22222222222222222222222222222222";

fn announcement(fingerprint: &str, generation: u64, set_by: &str) -> HubAnnouncement {
    HubAnnouncement {
        choice: HubChoice {
            kind: "computer".into(),
            fingerprint: Some(fingerprint.into()),
            generation,
            set_by: set_by.into(),
        },
        pin: None,
    }
}

fn pin() -> HubPin {
    HubPin {
        spki_sha256: "ab".repeat(32),
        leaf_port: 7422,
    }
}

fn peer() -> PublicKey {
    PublicKey::from_hex(&"42".repeat(32)).unwrap()
}

fn receive(
    f: &InventoryFixture,
    peer: PublicKey,
    hub: HubAnnouncement,
) -> crate::store::SessionFactsOutcome {
    let captured = f
        .shared
        .store
        .roster_ceremony_counter(peer)
        .unwrap()
        .unwrap();
    f.shared
        .store
        .record_session_facts(
            peer,
            captured,
            &HelloAnnouncement {
                hub: Some(hub),
                ..Default::default()
            },
            fed_core::time::now_ms(),
        )
        .unwrap()
}

fn code(outcome: HandlerOutcome) -> String {
    match outcome {
        HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => code,
        other => panic!("expected refusal: {other:?}"),
    }
}

#[test]
fn hub_generation_tie_break_and_late_lower_generation_converge() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let choice = announcement(A, 7, B);
    receive(&f, peer, choice.clone());
    receive(&f, peer, announcement(B, 6, A));
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap(), choice);
    let winner = announcement(B, 7, A);
    receive(&f, peer, winner.clone());
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap(), winner);
    receive(&f, peer, choice.clone());
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap(), winner);
    let higher = announcement(A, 8, B);
    receive(&f, peer, higher.clone());
    receive(&f, peer, winner);
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap(), higher);
    let mut hosted = choice;
    hosted.choice.kind = "hosted".into();
    hosted.choice.fingerprint = None;
    hosted.choice.generation = 100;
    receive(&f, peer, hosted);
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap(), higher);
}

#[test]
fn hub_is_learned_state_and_is_not_restored_by_trust_import() {
    let peer = peer();
    let mut f = crate::sharing::tests::setup(peer);
    f.shared
        .store
        .hub_set(Some(&peer.fingerprint()), A, Some(peer))
        .unwrap();
    let root = f.store_root.take().unwrap();
    drop(f);
    let artifact = crate::store::export_trust_document(&root.join("store.db")).unwrap();
    let restored = root.join("restored");
    crate::store::import_trust_document(&artifact.bytes, &restored, None).unwrap();
    let store = crate::store::FedStore::open(&cortexkit_store::StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: restored.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    assert!(store
        .roster_entry(peer)
        .unwrap()
        .unwrap()
        .effective_verified());
    assert!(store.hub_read().unwrap().is_none());
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn hub_pin_requires_the_winning_hub_computers_session() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let mut wrong = announcement(A, 1, B);
    wrong.pin = Some(pin());
    receive(&f, peer, wrong);
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap().pin, None);
    let mut right = announcement(&peer.fingerprint(), 2, B);
    receive(&f, peer, right.clone());
    right.pin = Some(pin());
    receive(&f, peer, right.clone());
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap(), right);
    let forwarder = PublicKey::from_hex(&"43".repeat(32)).unwrap();
    let mut forwarded = right.clone();
    forwarded.pin = None;
    // A second verified computer can gossip a choice but not withdraw its pin.
    let entry = f
        .shared
        .store
        .roster_upsert(forwarder, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    crate::store::roster_cli_set_class(
        &f.store_root.as_ref().unwrap().join("store.db"),
        forwarder,
        entry.roster_version,
        None,
        "computer",
    )
    .unwrap();
    receive(&f, forwarder, forwarded.clone());
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap(), right);
    receive(&f, peer, forwarded);
    assert_eq!(
        f.shared.store.hub_read().unwrap().unwrap().pin,
        None,
        "the hub's own omission withdraws the pin"
    );
    receive(&f, peer, right.clone());
    let other = announcement(A, 3, B);
    receive(&f, peer, other.clone());
    receive(&f, peer, right);
    assert_eq!(
        f.shared.store.hub_read().unwrap().unwrap(),
        other,
        "old hub's late pin cannot attach to a new choice"
    );
}

#[test]
fn hub_hello_is_accepted_only_from_verified_computers() {
    let peer = peer();
    let f = crate::devices_read::fixture::InventoryFixture::new("hub-phone", peer);
    let mut phone = RosterEntry::local(LocalTrust::Verified, 1);
    phone.device_class = Some(DeviceClass::Phone);
    let phone = f.shared.store.roster_upsert(peer, phone).unwrap();
    crate::store::roster_cli_set_class(
        &f.store_root.as_ref().unwrap().join("store.db"),
        peer,
        phone.roster_version,
        None,
        "phone",
    )
    .unwrap();
    receive(&f, peer, announcement(A, 1, B));
    assert!(f.shared.store.hub_read().unwrap().is_none());
    f.shared
        .store
        .roster_upsert(peer, RosterEntry::local(LocalTrust::Pending, 2))
        .unwrap();
    let result = receive(&f, peer, announcement(A, 1, B));
    assert!(matches!(
        result,
        crate::store::SessionFactsOutcome::Skipped(_)
    ));
    assert!(f.shared.store.hub_read().unwrap().is_none());
}

#[test]
fn hub_read_none_self_peer_unpaired_and_tombstoned() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    assert_eq!(f.runtime.hub_read().unwrap(), json!({"hub": null}));
    f.shared.store.hub_set(Some(A), B, None).unwrap();
    assert_eq!(f.runtime.hub_read().unwrap(), json!({"hub": null}));
    f.shared.store.hub_update_local_pin(A, Some(pin())).unwrap();
    assert_eq!(
        f.runtime.hub_read().unwrap(),
        json!({"hub": null}),
        "unpaired hub is not served even with a pin"
    );
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    f.shared
        .store
        .hub_update_local_pin(&own, Some(pin()))
        .unwrap();
    let self_body = f.runtime.hub_read().unwrap();
    assert_eq!(self_body["hub"]["source"], "self");
    assert_eq!(self_body["hub"]["candidates"], json!([]));
    assert_eq!(f.runtime.devices_read().unwrap()["hub"], self_body["hub"]);
    let mut remote = announcement(&peer.fingerprint(), 9, B);
    remote.pin = Some(pin());
    receive(&f, peer, remote);
    assert_eq!(f.runtime.hub_read().unwrap()["hub"]["source"], "peer");
    f.shared
        .store
        .rdv_append_tombstone(&fed_core::rdv::LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: "enrollment".into(),
            generation: 1.into(),
            supersession_generation: None,
            issued_at_ms: 1.into(),
        })
        .unwrap();
    assert_eq!(f.runtime.hub_read().unwrap(), json!({"hub": null}));
    f.shared.store.hub_set(None, &own, None).unwrap();
    assert_eq!(f.runtime.hub_read().unwrap(), json!({"hub": null}));
}

#[tokio::test]
async fn hub_new_ops_refuse_other_callers_before_params_or_state_access() {
    for caller in [
        None,
        Some(Principal::Direct),
        Some(Principal::Unverified),
        Some(Principal::Reserved {
            module_id: "claustrum".into(),
        }),
        Some(Principal::Reserved {
            module_id: "reserved:ckbus".into(),
        }),
    ] {
        let request = json!({"params": "invalid"});
        assert_eq!(
            code(read(None, caller.as_ref(), &request).await),
            "fed_not_authorized"
        );
        assert_eq!(
            code(account_pin_read(None, caller.as_ref(), &request).await),
            "fed_not_authorized"
        );
        assert_eq!(
            code(
                serve(
                    None,
                    caller.as_ref(),
                    &request,
                    |_| async { panic!("must not emit") },
                    std::future::pending()
                )
                .await
            ),
            "fed_not_authorized"
        );
    }
    for caller in [
        None,
        Some(Principal::Unverified),
        Some(Principal::Reserved {
            module_id: "ckbus".into(),
        }),
    ] {
        assert_eq!(
            code(
                set_with(None, caller.as_ref(), &json!({}), |_| async {
                    panic!("must not prompt")
                })
                .await
            ),
            "fed_not_authorized"
        );
    }
    let caller = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    assert_eq!(
        code(account_pin_read(None, Some(&caller), &json!({"params": {}})).await),
        "fed_not_ready"
    );
    assert_eq!(
        code(read(None, Some(&caller), &json!({"params": {"extra": true}})).await),
        "fed_bad_request"
    );
}

#[tokio::test]
async fn hub_lone_computer_sets_initial_self_without_confirmation() {
    let f = InventoryFixture::new("hub-lone-computer", peer());
    let own = f.runtime.own_fingerprint();
    let request = json!({"params": {"self": true}});
    let other_caller = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    let unauthorized = set_with(
        Some(f.runtime.clone()),
        Some(&other_caller),
        &request,
        |_| async { panic!("non-direct caller must not reach confirmation") },
    )
    .await;
    assert_eq!(code(unauthorized), "fed_not_authorized");

    for selector in [json!({"fingerprint": own}), json!({"clear": true})] {
        let refused = set_with(
            Some(f.runtime.clone()),
            Some(&Principal::Direct),
            &json!({"params": selector}),
            |_| async { Err(OperatorConfirmError::OperationInvalid) },
        )
        .await;
        assert_eq!(code(refused), "fed_operator_confirmation_refused");
        assert!(f.shared.store.hub_read().unwrap().is_none());
    }

    assert_self_without_confirmation(&f, "first self choice on a lone computer").await;
    let initial = announcement(&own, 1, &own);
    assert_eq!(f.shared.store.hub_read().unwrap().as_ref(), Some(&initial));

    // Replacing another hub or a cleared choice is not first-time setup.
    for fingerprint in [Some(A), None] {
        assert!(f.shared.store.hub_set(fingerprint, &own, None).unwrap());
        assert_hub_self_requires_confirmation(&f).await;
    }
}

#[tokio::test]
async fn hub_repeated_self_skips_confirmation_and_does_not_write() {
    let f = InventoryFixture::new("hub-repeated-self", peer());
    let own = f.runtime.own_fingerprint();
    let mut revision = f.shared.store.management_signals.subscribe_hub();
    for (attempt, scenario) in [
        "first self choice",
        "repeated self choice",
        "self after pairing",
    ]
    .into_iter()
    .enumerate()
    {
        if attempt == 2 {
            add_hub_test_roster_row(&f, DeviceClass::Computer, LocalTrust::Verified);
        }
        assert_self_without_confirmation(&f, scenario).await;
        assert_eq!(
            f.shared.store.hub_read().unwrap(),
            Some(announcement(&own, 1, &own))
        );
        assert_eq!(revision.has_changed().unwrap(), attempt == 0);
        assert_eq!(*revision.borrow_and_update(), 1);
    }

    let mut confirmed = false;
    let rewritten = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params": {"fingerprint": own}}),
        |_| {
            confirmed = true;
            async { Ok(()) }
        },
    )
    .await;
    assert_hub_set_succeeded(rewritten);
    assert!(confirmed, "an explicit fingerprint must still prompt");
    assert_eq!(
        f.shared.store.hub_read().unwrap(),
        Some(announcement(&own, 2, &own))
    );
    assert_eq!(*revision.borrow_and_update(), 2);
}

fn assert_hub_set_succeeded(outcome: HandlerOutcome) {
    assert!(
        matches!(&outcome, HandlerOutcome::Response(body) if body == b"{}"),
        "{outcome:?}"
    );
}

async fn assert_self_without_confirmation(f: &InventoryFixture, scenario: &str) {
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params": {"self": true}}),
        |_| async { panic!("{scenario} must not prompt") },
    )
    .await;
    assert_hub_set_succeeded(outcome);
}

async fn assert_hub_self_requires_confirmation(f: &InventoryFixture) {
    let before = f.shared.store.hub_read().unwrap();
    let refused = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params": {"self": true}}),
        |_| async { Err(OperatorConfirmError::OperationInvalid) },
    )
    .await;
    assert_eq!(code(refused), "fed_operator_confirmation_refused");
    assert_eq!(f.shared.store.hub_read().unwrap(), before);
}

fn add_hub_test_roster_row(f: &InventoryFixture, class: DeviceClass, trust: LocalTrust) {
    let row = f
        .shared
        .store
        .roster_upsert(peer(), RosterEntry::local(trust, 1))
        .unwrap();
    crate::store::roster_cli_set_class(
        &f.store_root.as_ref().unwrap().join("store.db"),
        peer(),
        row.roster_version,
        None,
        class.as_str(),
    )
    .unwrap();
}

#[tokio::test]
async fn hub_initial_self_confirmation_depends_on_roster_class_not_trust() {
    for (trust, tombstoned) in [
        (LocalTrust::Pending, false),
        (LocalTrust::Verified, false),
        (LocalTrust::Verified, true),
    ] {
        let f = InventoryFixture::new("hub-computer-roster", peer());
        add_hub_test_roster_row(&f, DeviceClass::Computer, trust);
        if tombstoned {
            f.shared
                .store
                .rdv_append_tombstone(&fed_core::rdv::LocalTombstoneRecord {
                    x25519_pubkey_hex: peer().to_hex(),
                    enrollment_id: "enrollment".into(),
                    generation: 1.into(),
                    supersession_generation: None,
                    issued_at_ms: 1.into(),
                })
                .unwrap();
        }
        assert_hub_self_requires_confirmation(&f).await;
    }

    for class in [DeviceClass::Phone, DeviceClass::Sim, DeviceClass::App] {
        let f = InventoryFixture::new("hub-other-device-roster", peer());
        add_hub_test_roster_row(&f, class, LocalTrust::Verified);
        assert_self_without_confirmation(&f, &format!("first self choice with a {class:?} peer"))
            .await;
        let own = f.runtime.own_fingerprint();
        assert_eq!(
            f.shared.store.hub_read().unwrap(),
            Some(announcement(&own, 1, &own))
        );
    }
}

#[tokio::test]
async fn hub_initial_self_rechecks_roster_and_choice_before_commit() {
    for choice_appeared in [false, true] {
        let f = InventoryFixture::new("hub-initial-race", peer());
        assert!(f.runtime.hub_can_set_self_unconfirmed().unwrap());
        let before = if choice_appeared {
            assert!(f.shared.store.hub_set(Some(A), B, None).unwrap());
            Some(announcement(A, 1, B))
        } else {
            add_hub_test_roster_row(&f, DeviceClass::Computer, LocalTrust::Verified);
            None
        };
        let refused = f.runtime.hub_set_self_unconfirmed().await;
        assert!(
            matches!(
                &refused,
                HandlerOutcome::Error { code, message }
                    if code == "fed_hub_confirmation_required" && message == "a computer was paired; confirm the hub choice"
            ),
            "{refused:?}"
        );
        assert_eq!(f.shared.store.hub_read().unwrap(), before);
        assert_hub_self_requires_confirmation(&f).await;
    }
}

#[tokio::test]
async fn hub_initial_self_accepts_concurrent_self_choice_without_writing() {
    let f = InventoryFixture::new("hub-concurrent-self", peer());
    let own = f.runtime.own_fingerprint();
    let mut revision = f.shared.store.management_signals.subscribe_hub();
    assert!(f.runtime.hub_can_set_self_unconfirmed().unwrap());
    assert!(f.shared.store.hub_set(Some(&own), &own, None).unwrap());
    assert_eq!(*revision.borrow_and_update(), 1);

    assert_hub_set_succeeded(f.runtime.hub_set_self_unconfirmed().await);
    assert_eq!(
        f.shared.store.hub_read().unwrap(),
        Some(announcement(&own, 1, &own))
    );
    assert!(!revision.has_changed().unwrap());
}

#[tokio::test]
async fn hub_ceremony_refuses_without_confirmation_and_increments_on_accept() {
    let f = crate::sharing::tests::setup(peer());
    let request = json!({"params": {"fingerprint": peer().fingerprint()}});
    let result = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request,
        |summary| async move {
            assert_eq!(summary, "Make \"phone\" the hub for all your computers?");
            Err(OperatorConfirmError::OperationInvalid)
        },
    )
    .await;
    assert_eq!(code(result), "fed_operator_confirmation_refused");
    assert!(f.shared.store.hub_read().unwrap().is_none());
    let accepted = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request,
        |_| async { Ok(()) },
    )
    .await;
    assert!(matches!(accepted, HandlerOutcome::Response(_)));
    let first = f.shared.store.hub_read().unwrap().unwrap();
    assert_eq!(first.choice.generation, 1);
    assert_eq!(first.choice.set_by, f.shared.keypair.public().fingerprint());
    let clear = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params": {"clear": true}}),
        |summary| async move {
            assert_eq!(summary, "Stop using a hub for your computers?");
            Ok(())
        },
    )
    .await;
    assert!(matches!(clear, HandlerOutcome::Response(_)));
    assert_eq!(
        f.shared
            .store
            .hub_read()
            .unwrap()
            .unwrap()
            .choice
            .generation,
        2
    );
    assert_eq!(f.runtime.hub_read().unwrap(), json!({"hub": null}));
}

#[tokio::test]
async fn hub_peer_candidates_use_leaf_port_and_unpair_is_immediate() {
    use fed_core::rdv::{Candidate, CandidateKind, CandidateProvenance};
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let mut hub = announcement(&peer.fingerprint(), 1, B);
    hub.pin = Some(pin());
    receive(&f, peer, hub);
    f.shared
        .store
        .rdv_upsert_candidates(
            peer,
            &[Candidate {
                kind: CandidateKind::Public,
                provenance: CandidateProvenance::Observed,
                addr: Some("8.8.8.8:7841".into()),
                generation: 1.into(),
                observed_at_ms: 100.into(),
                expires_at_ms: 600100.into(),
            }],
        )
        .unwrap();
    assert_eq!(
        f.runtime.hub_read().unwrap()["hub"]["candidates"],
        json!([{"host": "8.8.8.8", "port": 7422, "kind": "public"}])
    );
    f.runtime
        .apply_live_candidates(
            peer,
            vec![Candidate {
                kind: CandidateKind::Public,
                provenance: CandidateProvenance::Observed,
                addr: Some("1.1.1.1:7841".into()),
                generation: 1.into(),
                observed_at_ms: 100.into(),
                expires_at_ms: 600100.into(),
            }],
        )
        .await;
    let addresses = f.runtime.hub_read().unwrap()["hub"]["candidates"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(addresses.len(), 2);
    assert!(addresses.contains(&json!({"host": "1.1.1.1", "port": 7422, "kind": "public"})));
    f.shared.store.roster_delete(peer).unwrap();
    assert_eq!(
        f.runtime.hub_read().unwrap(),
        json!({"hub": null}),
        "a stale runtime roster cannot keep an unpaired hub visible"
    );
}

#[tokio::test]
async fn hub_account_pin_read_returns_the_enrollment_pins_and_follows_reenrollment() {
    let f = crate::runtime::qr_pairing_tests::Fixture::new();
    let caller = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    for (account, byte) in [("account-a", "11"), ("account-b", "22")] {
        f.change_account(account, byte);
        let result = account_pin_read(
            Some(f.secrets.clone()),
            Some(&caller),
            &json!({"params": {}}),
        )
        .await;
        let HandlerOutcome::Response(body) = result else {
            panic!("{result:?}")
        };
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"account_id": account,
            "account_signing_key": {"key_id": account, "ed25519_pubkey_hex": byte.repeat(32)}})
        );
    }
    f.secrets
        .publish_sign_in(
            String::new(),
            fed_core::rdv::AccountSigningKeyPin {
                key_id: "account-b".into(),
                ed25519_pubkey_hex: "22".repeat(32),
            },
        )
        .unwrap();
    assert_eq!(
        code(
            account_pin_read(
                Some(f.secrets.clone()),
                Some(&caller),
                &json!({"params": {}})
            )
            .await
        ),
        "fed_not_ready"
    );
}

#[tokio::test]
async fn hub_watch_opens_with_the_read_body_and_emits_a_changed_pin() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    let caller = Principal::Reserved {
        module_id: "ckbus".into(),
    };
    let mut notices = Vec::new();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        serve(
            Some(f.runtime.clone()),
            Some(&caller),
            &json!({"params": {}}),
            |body| {
                notices.push(serde_json::from_slice::<Value>(&body).unwrap());
                f.shared
                    .store
                    .hub_update_local_pin(&own, Some(pin()))
                    .unwrap();
                let keep = notices.len() < 2;
                async move { keep }
            },
            std::future::pending(),
        ),
    )
    .await
    .expect("hub watch did not emit the changed pin");
    assert!(matches!(result, HandlerOutcome::Streamed));
    assert_eq!(notices.len(), 2);
    // The unpinned self choice is visible at once, so ck-bus can set up the hub
    // that will publish the pin; the pin then arrives as a change.
    assert_eq!(notices[0]["hub"]["source"], "self");
    assert_eq!(notices[0]["hub"]["fingerprint"], json!(own));
    assert!(notices[0]["hub"].get("spki_sha256").is_none());
    assert_eq!(notices[1], f.runtime.hub_read().unwrap());
    assert!(notices[1]["hub"]["spki_sha256"].is_string());
}

struct CkbusFake(Result<Value, String>);

struct CkbusProbe {
    calls: tokio::sync::mpsc::UnboundedSender<tokio::time::Instant>,
    reply: Value,
}

#[async_trait::async_trait]
impl crate::subc::LocalManagementCall for CkbusProbe {
    async fn call_management(
        &self,
        module: &str,
        body: Vec<u8>,
        deadline: std::time::Duration,
    ) -> Result<Vec<u8>, String> {
        self.calls.send(tokio::time::Instant::now()).unwrap();
        crate::subc::LocalManagementCall::call_management(
            &CkbusFake(Ok(self.reply.clone())),
            module,
            body,
            deadline,
        )
        .await
    }
}

fn start_hub_refresh(
    f: &crate::devices_read::fixture::InventoryFixture,
    reply: Value,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::UnboundedReceiver<tokio::time::Instant>,
    tokio::sync::mpsc::UnboundedReceiver<()>,
) {
    let (calls, reads) = tokio::sync::mpsc::unbounded_channel();
    let (idle, waits) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(crate::runtime::run_hub_pin_refresh_with_idle(
        Arc::clone(&f.shared),
        Arc::new(CkbusProbe { calls, reply }),
        move || {
            let _ = idle.send(());
        },
    ));
    (task, reads, waits)
}

async fn next_hub_event<T>(receiver: &mut tokio::sync::mpsc::UnboundedReceiver<T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(30), receiver.recv())
        .await
        .expect("hub refresh did not make progress")
        .expect("hub refresh ended")
}

#[tokio::test(start_paused = true)]
async fn hub_peer_hello_assignment_wakes_identity_refresh_without_polling() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let (task, mut reads, mut waits) = start_hub_refresh(&f, pin().to_wire());
    // Startup has read an empty hub row and is now waiting. Committing the
    // hello afterwards proves the read was triggered by its revision wake.
    next_hub_event(&mut waits).await;
    let started = tokio::time::Instant::now();
    let own = f.shared.keypair.public().fingerprint();
    let outcome = receive(&f, peer, announcement(&own, 1, B));
    assert!(matches!(
        outcome,
        crate::store::SessionFactsOutcome::Applied {
            hub_changed: true,
            ..
        }
    ));
    assert_eq!(
        next_hub_event(&mut reads).await,
        started,
        "a learned self assignment must not wait for a polling timer"
    );
    next_hub_event(&mut waits).await;
    f.shared.shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn hub_missing_self_pin_retries_at_sixty_seconds_and_on_ckbus_restart() {
    let f = crate::sharing::tests::setup(peer());
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    let (task, mut reads, mut waits) = start_hub_refresh(&f, json!({"hub": null}));
    let started = next_hub_event(&mut reads).await;
    next_hub_event(&mut waits).await;
    tokio::time::advance(std::time::Duration::from_secs(59)).await;
    assert!(matches!(
        reads.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    assert_eq!(
        next_hub_event(&mut reads).await,
        started + std::time::Duration::from_secs(60)
    );
    next_hub_event(&mut waits).await;
    let mut catalog = (**f
        .shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap())
    .clone();
    Arc::make_mut(&mut catalog.phone_declarations).insert(
        "ckbus".into(),
        crate::subc::ModulePhoneDeclaration {
            operations: Default::default(),
            first_party: true,
            incarnation: Some("daemon".into()),
            spawn: Some(2),
            approved_digest: None,
        },
    );
    let restart = tokio::time::Instant::now();
    f.shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(catalog))));
    assert_eq!(next_hub_event(&mut reads).await, restart);
    next_hub_event(&mut waits).await;
    f.shared.shutdown.cancel();
    task.await.unwrap();
}

#[test]
fn hub_revision_follows_commits_and_ignores_failed_or_unchanged_writes() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let mut revision = f.shared.store.management_signals.subscribe_hub();
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    assert_eq!(*revision.borrow_and_update(), 1);
    assert_eq!(
        f.shared
            .store
            .hub_read()
            .unwrap()
            .unwrap()
            .choice
            .fingerprint
            .as_deref(),
        Some(own.as_str())
    );
    f.shared
        .store
        .hub_update_local_pin(&own, Some(pin()))
        .unwrap();
    assert_eq!(*revision.borrow_and_update(), 2);
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap().pin, Some(pin()));
    assert!(!f
        .shared
        .store
        .hub_update_local_pin(&own, Some(pin()))
        .unwrap());
    assert!(!revision.has_changed().unwrap());
    assert!(f
        .shared
        .store
        .hub_set(Some("invalid fingerprint"), &own, None)
        .is_err());
    assert!(!revision.has_changed().unwrap());
    receive(&f, peer, announcement(A, 2, B));
    assert_eq!(*revision.borrow_and_update(), 3);
    assert_eq!(
        f.shared
            .store
            .hub_read()
            .unwrap()
            .unwrap()
            .choice
            .fingerprint
            .as_deref(),
        Some(A)
    );
    receive(&f, peer, announcement(B, 1, A));
    assert!(!revision.has_changed().unwrap());
}

#[async_trait::async_trait]
impl crate::subc::LocalManagementCall for CkbusFake {
    async fn call_management(
        &self,
        module: &str,
        body: Vec<u8>,
        deadline: std::time::Duration,
    ) -> Result<Vec<u8>, String> {
        assert_eq!(module, "ckbus");
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"method": "ckbus.hub_identity_read", "params": {}})
        );
        assert_eq!(deadline, std::time::Duration::from_secs(10));
        self.0
            .clone()
            .map(|value| serde_json::to_vec(&value).unwrap())
    }
}

#[tokio::test]
async fn hub_identity_read_uses_ckbus_contract_and_tolerates_absence() {
    assert_eq!(
        crate::runtime::read_hub_identity(&CkbusFake(Ok(pin().to_wire())))
            .await
            .unwrap(),
        Some(pin())
    );
    assert_eq!(
        crate::runtime::read_hub_identity(&CkbusFake(Ok(json!({"hub": null}))))
            .await
            .unwrap(),
        None
    );
    // ckbus's real replies carry the `{"result": ...}` envelope its handler
    // adds to every management answer.
    assert_eq!(
        crate::runtime::read_hub_identity(&CkbusFake(Ok(json!({"result": pin().to_wire()}))))
            .await
            .unwrap(),
        Some(pin())
    );
    assert_eq!(
        crate::runtime::read_hub_identity(&CkbusFake(Ok(json!({"result": {"hub": null}}))))
            .await
            .unwrap(),
        None
    );
    assert!(crate::runtime::read_hub_identity(&CkbusFake(
        Err("module or operation absent".into())
    ))
    .await
    .is_err());
    assert!(crate::runtime::read_hub_identity(&CkbusFake(Ok(
        json!({"spki_sha256": "invalid", "leaf_port": 0})
    )))
    .await
    .is_err());
}

#[tokio::test]
async fn hub_failed_identity_read_keeps_pin_but_explicit_null_withdraws_and_rotates() {
    let f = crate::sharing::tests::setup(peer());
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    f.shared
        .store
        .hub_update_local_pin(&own, Some(pin()))
        .unwrap();
    let generation = f.shared.health.own_record_sessions().generation();
    assert!(
        crate::runtime::refresh_hub_identity(&f.shared, &CkbusFake(Err("restarting".into())))
            .await
            .is_err()
    );
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap().pin, Some(pin()));
    assert_eq!(
        f.shared.health.own_record_sessions().generation(),
        generation
    );
    crate::runtime::refresh_hub_identity(&f.shared, &CkbusFake(Ok(json!({"hub": null}))))
        .await
        .unwrap();
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap().pin, None);
    assert_eq!(
        f.shared.health.own_record_sessions().generation(),
        generation + 1
    );
    crate::runtime::refresh_hub_identity(&f.shared, &CkbusFake(Ok(pin().to_wire())))
        .await
        .unwrap();
    assert_eq!(f.shared.store.hub_read().unwrap().unwrap().pin, Some(pin()));
    assert_eq!(
        f.shared.health.own_record_sessions().generation(),
        generation + 2
    );
}

#[test]
fn self_choice_without_pin_is_projected_but_a_peer_choice_is_not() {
    // ck-bus sets up the hub only after it reads `source: "self"`, and its pin
    // exists only after that setup, so hiding an unpinned self choice deadlocks.
    let unpinned = announcement(A, 3, B);
    assert!(unpinned.pin.is_none());
    assert_eq!(
        read_body(&unpinned, true, vec![]),
        json!({"hub": {"source": "self", "fingerprint": A, "generation": "3", "candidates": []}})
    );
    assert_eq!(
        read_body(
            &unpinned,
            false,
            vec![json!({"host": "192.168.1.46", "port": 7422, "kind": "lan"})]
        ),
        json!({"hub": null})
    );
}

fn hub_vectors() -> Value {
    let mut computer = announcement(A, 3, B);
    computer.pin = Some(pin());
    let none = HubAnnouncement {
        choice: HubChoice {
            kind: "none".into(),
            fingerprint: None,
            generation: 4,
            set_by: A.into(),
        },
        pin: None,
    };
    let mut hosted = none.clone();
    hosted.choice.kind = "hosted".into();
    let mut cases: Vec<Value> = [computer.to_wire(), none.to_wire(), hosted.to_wire()].into_iter()
        .map(|input| json!({"input": input, "accepted": HubAnnouncement::from_wire(&input).is_some()})).collect();
    for (pointer, bad_value) in [
        ("/choice/generation", json!("01")),
        ("/choice/generation", json!(3)),
        ("/choice/generation", json!("9223372036854775808")),
        ("/choice/fingerprint", json!("AA".repeat(16))),
        ("/choice/set_by", json!("short")),
        ("/choice/kind", json!("peer")),
        ("/pin/leaf_port", json!(0)),
        ("/pin/leaf_port", json!(65536)),
        ("/pin/spki_sha256", json!("AB".repeat(32))),
    ] {
        let mut input = computer.to_wire();
        *input.pointer_mut(pointer).unwrap() = bad_value;
        let accepted = HubAnnouncement::from_wire(&input).is_some();
        assert!(!accepted, "{pointer} must be refused");
        cases.push(json!({"input": input, "accepted": accepted, "bye": "fed_limits_unsupported"}));
    }
    let tied = announcement(B, 3, A);
    let winner = if tied.choice.supersedes(&computer.choice) {
        &tied
    } else {
        &computer
    };
    json!({"version": "hub-v1", "hello_hub": cases,
        "tie_break": {"choices": [computer.choice.to_wire(), tied.choice.to_wire()], "winner": winner.choice.to_wire()},
        "hub_read": {"none": read_body(&none, false, vec![]),
            "self": read_body(&computer, true, vec![]),
            "peer": read_body(&computer, false, vec![json!({"host": "192.168.1.46", "port": 7422, "kind": "lan"})])}})
}

#[test]
fn hub_vectors_production_matches_published_samples() {
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&hub_vectors()).unwrap()
    );
    if let Some(output) = std::env::var_os("HUB_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &bytes).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/hub-v1/cases.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}
