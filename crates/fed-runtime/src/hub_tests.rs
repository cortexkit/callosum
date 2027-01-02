use super::*;
use crate::devices_read::fixture::InventoryFixture;
use crate::roster::{DeviceClass, LocalTrust, RosterEntry};
use fed_core::{
    frame::{HelloAnnouncement, HubChoice, HubPin},
    identity::PublicKey,
};

const A: &str = "11111111111111111111111111111111";
const B: &str = "22222222222222222222222222222222";

async fn set_with<F, Fut>(
    runtime: Option<Arc<RendezvousRuntime>>,
    caller: Option<&Principal>,
    value: &Value,
    confirm: F,
) -> HandlerOutcome
where
    F: FnOnce(crate::trust_confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    set_with_admission(
        runtime,
        caller,
        value,
        HubLeaveActivation::for_test(false),
        None,
        confirm,
    )
    .await
}

#[test]
fn hub_leave_activation_has_explicit_test_inputs() {
    assert_eq!(
        [false, true].map(|enabled| HubLeaveActivation::for_test(enabled).enabled()),
        [false, true]
    );
}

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
    hub: impl Into<Option<HubAnnouncement>>,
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
            fed_store::store::HubHelloAttempt {
                role_revision: 0,
                pairing: Some(captured),
            },
            &HelloAnnouncement {
                hub: hub.into(),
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

/// At the Locked safety level the daemon refuses without prompting; clearing
/// the hub reports where to approve instead of a generic refusal. Any other
/// prompt failure keeps its code and changes nothing.
#[tokio::test]
async fn hub_set_reports_app_only_without_prompting() {
    let f = crate::sharing::tests::setup(peer());
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params": {"clear": true}}),
        |_| async { Err(OperatorConfirmError::PresenceAppOnly) },
    )
    .await;
    match outcome {
        HandlerOutcome::Error { code, message } => {
            assert_eq!(code, "fed_operator_app_only");
            assert_eq!(
                message,
                "This computer's safety level allows this change only from the Alfonso app."
            );
        }
        other => panic!("unexpected hub_set outcome: {other:?}"),
    }
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params": {"clear": true}}),
        |_| async { Err(OperatorConfirmError::Declined) },
    )
    .await;
    assert_eq!(code(outcome), "fed_operator_confirmation_refused");
}

#[tokio::test]
async fn hub_set_says_when_this_computer_is_not_set_up_to_ask() {
    let f = crate::sharing::tests::setup(peer());
    let before = f.shared.store.hub_read().unwrap();
    let outcome = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params": {"clear": true}}),
        |_| async { Err(OperatorConfirmError::PresenceSetupRequired) },
    )
    .await;
    crate::trust_confirmation::test_support::assert_setup_required(
        &outcome,
        "Nothing has changed.",
    );
    assert_eq!(f.shared.store.hub_read().unwrap(), before);

    assert_hub_set_succeeded(
        set_with(
            Some(f.runtime.clone()),
            Some(&Principal::Direct),
            &json!({"params": {"clear": true}}),
            |_| async { Err(OperatorConfirmError::PresenceUnsupportedPlatform) },
        )
        .await,
    );
    let cleared = f.shared.store.hub_read().unwrap().unwrap();
    assert_eq!(cleared.choice.kind, "none");
}

#[tokio::test]
async fn hub_questions_distinguish_a_daemon_yes_from_the_direct_fallback() {
    use OperatorConfirmError::{Declined, PresenceUnsupportedPlatform};

    for (leaving, paired_name, name_withheld, choice, english) in [
        (
            false,
            Some("Studio"),
            false,
            "rejoin",
            "Keep this computer in sync with \"Studio\" from now on? Your other computers don't change.",
        ),
        (
            false,
            Some("Studio"),
            true,
            "rejoin_unnamed",
            "Keep this computer in sync with the other computer from now on? Your other computers don't change.",
        ),
        (
            true,
            Some("Studio"),
            false,
            "leave",
            "Don't sync this computer with \"Studio\" after all? It goes on with what it had before. Your other computers don't change.",
        ),
        (
            true,
            None,
            false,
            "leave_unnamed",
            "Don't sync this computer with the other computer after all? It goes on with what it had before. Your other computers don't change.",
        ),
    ] {
        let ask = || {
            if leaving {
                HubQuestion::Leave { paired_name, name_withheld }
            } else {
                HubQuestion::Rejoin { paired_name, name_withheld }
            }
        };
        let yes = ask()
            .confirm(
                |question| async move {
                    assert_eq!(question.english(), english);
                    use cortexkit_causes::{Text, Value as Word};
                    let Some(Text::Phrase(phrase)) = question.words() else {
                        panic!("expected a phrase for {question:?}");
                    };
                    assert_eq!(phrase.code, "choose_computer_hub");
                    assert_eq!(phrase.values.get("choice"), Some(&Word::choice(choice)));
                    let expected_target = paired_name.filter(|_| !name_withheld).map(Word::name);
                    assert_eq!(phrase.values.get("target"), expected_target.as_ref());
                    Ok(())
                },
                "Nothing has changed.",
            )
            .await
            .unwrap();
        assert_eq!(yes, HubConfirmation::AnsweredYes);

        for (error, reason) in [(PresenceUnsupportedPlatform, "unavailable"), (Declined, "declined")] {
            let refusal = ask()
                .confirm(|_| async { Err(error) }, "Nothing has changed.")
                .await
                .unwrap_err();
            assert!(matches!(refusal, HandlerOutcome::ErrorWithDetail { code, detail, .. }
                if code == "fed_operator_confirmation_refused" && detail == json!({"reason":reason})));
        }
    }

    for (ask, answer, expected) in [
        (true, Ok(()), HubConfirmation::AnsweredYes),
        (
            true,
            Err(PresenceUnsupportedPlatform),
            HubConfirmation::WithoutAnswer,
        ),
        (false, Err(Declined), HubConfirmation::WithoutAnswer),
    ] {
        let question = HubQuestion::Ordinary { ask, name: None };
        let mut asked = false;
        let confirmed = question
            .confirm(
                |_| {
                    asked = true;
                    async { answer }
                },
                "Nothing has changed.",
            )
            .await
            .unwrap();
        assert_eq!(asked, ask);
        assert_eq!(confirmed, expected);
    }
}

#[tokio::test]
async fn hub_set_distinguishes_an_unreadable_removal_from_an_unpaired_target() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let before = f.shared.store.hub_read().unwrap();
    let params = json!({"params": {"fingerprint": peer.fingerprint()}});
    f.shared.store.corrupt_rdv_supersession_for_test(peer);
    let refused = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &params,
        |_| async { panic!("a list that could not be read must not open a confirmation") },
    )
    .await;
    assert!(
        matches!(refused, HandlerOutcome::Error { code, message } if code == "fed_target_unavailable" && message == "Couldn't check the list of removed devices. Try again.")
    );
    assert_eq!(f.shared.store.hub_read().unwrap(), before);

    rusqlite::Connection::open(f.shared.store.data_dir().join("store.db")).unwrap()
        .execute("UPDATE rdv_supersession SET superseded_through_generation = '9' WHERE peer_pubkey_hex = ?1", [peer.to_hex()]).unwrap();
    assert!(!f.shared.store.rdv_is_tombstoned(peer).unwrap());
    assert_hub_set_succeeded(
        set_with(
            Some(f.runtime.clone()),
            Some(&Principal::Direct),
            &params,
            |_| async { Ok(()) },
        )
        .await,
    );
}

fn joined(f: &InventoryFixture, peer: PublicKey) -> bool {
    rusqlite::Connection::open(f.store_root.as_ref().unwrap().join("store.db"))
        .unwrap()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM hub_joined WHERE peer_key_hex = ?1)",
            [peer.to_hex()],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn hub_join_only_after_an_unjoined_peer_names_a_hub_we_can_adopt_or_already_share() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let store = &f.shared.store;
    let cleared = HubAnnouncement {
        choice: HubChoice {
            kind: "none".into(),
            fingerprint: None,
            generation: 90,
            set_by: B.into(),
        },
        pin: None,
    };
    receive(&f, peer, cleared.clone());
    assert!(
        store.hub_read().unwrap().is_none(),
        "an unjoined clear is not adopted"
    );
    assert!(!joined(&f, peer));

    let mut theirs = announcement(&peer.fingerprint(), 1, B);
    theirs.pin = Some(pin());
    assert!(matches!(
        receive(&f, peer, theirs.clone()),
        crate::store::SessionFactsOutcome::Applied {
            hub_changed: true,
            remote_hub_change: None,
            ..
        }
    ));
    assert_eq!(store.hub_read().unwrap(), Some(theirs));
    assert!(joined(&f, peer));
    assert!(matches!(
        receive(&f, peer, cleared.clone()),
        crate::store::SessionFactsOutcome::Applied {
            remote_hub_change: Some(choice),
            ..
        } if choice == cleared.choice
    ));
    assert_eq!(store.hub_read().unwrap(), Some(cleared.clone()));

    let f = crate::sharing::tests::setup(peer);
    let store = &f.shared.store;
    let own = f.shared.keypair.public().fingerprint();
    store.hub_set(Some(&own), &own, None).unwrap();
    receive(&f, peer, None);
    receive(&f, peer, cleared);
    assert_eq!(
        store
            .hub_read()
            .unwrap()
            .unwrap()
            .choice
            .fingerprint
            .as_deref(),
        Some(own.as_str())
    );
    assert!(!joined(&f, peer));

    store.hub_set(None, &own, None).unwrap();
    let old = store.hub_read().unwrap();
    receive(&f, peer, announcement(&peer.fingerprint(), 100, B));
    assert_eq!(
        store.hub_read().unwrap(),
        old,
        "a locally confirmed clear is not an empty store"
    );
    assert!(f.runtime.devices_read().unwrap()["devices"][0]
        .get("hub_conflict")
        .is_none());
    assert!(!joined(&f, peer));

    store.hub_set(Some(&own), &own, None).unwrap();
    let agrees = announcement(&own, 10, B);
    receive(&f, peer, agrees.clone());
    assert_eq!(store.hub_read().unwrap(), Some(agrees));
    assert!(joined(&f, peer));
    let moved = announcement(&peer.fingerprint(), 11, B);
    receive(&f, peer, moved.clone());
    assert_eq!(store.hub_read().unwrap(), Some(moved));
}

#[tokio::test]
async fn hub_conflict_devices_watch_reports_hold_and_confirmed_switch() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let store = &f.shared.store;
    let own = f.shared.keypair.public().fingerprint();
    store.hub_set(Some(&own), &own, None).unwrap();
    store.hub_update_local_pin(&own, Some(pin())).unwrap();

    let (send, mut notices) = tokio::sync::mpsc::unbounded_channel::<Value>();
    let runtime = f.runtime.clone();
    let watch = tokio::spawn(async move {
        crate::devices_watch::serve(
            Some(&runtime),
            Some(&Principal::Direct),
            &json!({"method": "callosum.devices_watch", "params": {}}),
            None,
            || Some(vec![]),
            |bytes| std::future::ready(send.send(serde_json::from_slice(&bytes).unwrap()).is_ok()),
            std::future::pending(),
            std::time::Duration::from_millis(10),
        )
        .await
    });
    let first = next_hub_event(&mut notices).await;
    assert!(first.get("unpaired_hub").is_none());
    assert!(first["devices"][0].get("hub_conflict").is_none());

    let old = store.hub_read().unwrap();
    let mut theirs = announcement(&peer.fingerprint(), 9, B);
    theirs.pin = Some(HubPin {
        spki_sha256: "ef".repeat(32),
        leaf_port: 7423,
    });
    assert!(matches!(
        receive(&f, peer, theirs.clone()),
        crate::store::SessionFactsOutcome::Applied {
            hub_changed: false,
            ..
        }
    ));
    assert_eq!(
        store.hub_read().unwrap(),
        old,
        "neither the choice nor the conflicting pin was taken"
    );
    assert!(!joined(&f, peer));
    let held = next_hub_event(&mut notices).await;
    assert_eq!(
        held["devices"][0]["hub_conflict"],
        json!({"their_hub_fingerprint": peer.fingerprint(), "their_hub_name": "phone"})
    );
    assert_eq!(held["devices"][0]["shares"], first["devices"][0]["shares"]);
    assert_eq!(held["hub"], first["hub"]);
    assert_eq!(f.runtime.hub_read().unwrap(), json!({"hub": first["hub"]}));

    receive(&f, peer, None);
    let omitted = next_hub_event(&mut notices).await;
    assert!(omitted["devices"][0].get("hub_conflict").is_none());
    receive(&f, peer, theirs.clone());
    assert!(next_hub_event(&mut notices).await["devices"][0]
        .get("hub_conflict")
        .is_some());
    assert_hub_set_succeeded(
        set_with(
            Some(f.runtime.clone()),
            Some(&Principal::Direct),
            &json!({"params": {"fingerprint": peer.fingerprint()}}),
            |_| async { Ok(()) },
        )
        .await,
    );
    let clear = next_hub_event(&mut notices).await;
    assert!(clear["devices"][0].get("hub_conflict").is_none());
    assert!(
        clear.get("unpaired_hub").is_none(),
        "a paired hub without a pin is not unpaired"
    );
    assert!(
        !joined(&f, peer),
        "join only after the next agreement on a session"
    );
    receive(&f, peer, theirs.clone());
    assert!(joined(&f, peer));
    assert_eq!(store.hub_read().unwrap(), Some(theirs));
    watch.abort();
    assert!(watch.await.unwrap_err().is_cancelled());
}

#[test]
fn hub_conflict_unpair_drops_the_joined_row_and_forgets_the_latest_choice() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let store_path = f.store_root.as_ref().unwrap().join("store.db");
    f.shared
        .store
        .record_public_key(f.shared.keypair.public(), None)
        .unwrap();
    receive(&f, peer, announcement(&peer.fingerprint(), 1, B));
    assert!(joined(&f, peer));
    crate::cli::unpair::unpair(&store_path, &peer.fingerprint()).unwrap();
    assert!(!joined(&f, peer));
    assert!(f.shared.store.roster_entry(peer).unwrap().is_none());

    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Computer);
    let entry = f.shared.store.roster_upsert(peer, entry).unwrap();
    crate::store::roster_cli_set_class(&store_path, peer, entry.roster_version, None, "computer")
        .unwrap();
    let own = f.shared.keypair.public().fingerprint();
    let choice = announcement(&own, 3, B);
    receive(&f, peer, choice);
    assert_eq!(
        f.runtime.devices_read().unwrap()["devices"][0]["hub_conflict"],
        json!({"their_hub_fingerprint": own})
    );
    crate::cli::unpair::unpair(&store_path, &peer.fingerprint()).unwrap();
    assert!(f.runtime.devices_read().unwrap()["devices"][0]
        .get("hub_conflict")
        .is_none());
    let rows: i64 = rusqlite::Connection::open(store_path)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM hub_peer_choices", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(rows, 0);
}

#[test]
fn hub_conflict_hold_starts_over_after_in_place_repair() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let store = &f.shared.store;
    let path = f.store_root.as_ref().unwrap().join("store.db");
    let own = f.shared.keypair.public().fingerprint();
    store.hub_set(Some(&own), &own, None).unwrap();
    let agreed = store.hub_read().unwrap().unwrap();
    receive(&f, peer, agreed.clone());
    assert!(joined(&f, peer));

    let repair = || {
        let version = store.roster_entry(peer).unwrap().unwrap().roster_version;
        let ceremony = store.roster_ceremony_counter(peer).unwrap().unwrap();
        assert!(
            crate::store::roster_cli_compare_and_grant(&path, &peer.to_hex(), None, version)
                .unwrap()
        );
        assert!(store.roster_ceremony_counter(peer).unwrap().unwrap() > ceremony);
    };
    repair();
    let theirs = peer.fingerprint();
    receive(
        &f,
        peer,
        announcement(&theirs, agreed.choice.generation + 1, &theirs),
    );
    assert_eq!(
        store.hub_read().unwrap(),
        Some(agreed),
        "the new pairing must hold a different hub choice"
    );
    assert!(!joined(&f, peer));
    assert_eq!(
        f.runtime.devices_read().unwrap()["devices"][0]["hub_conflict"]["their_hub_fingerprint"],
        theirs
    );

    repair();
    assert!(f.runtime.devices_read().unwrap()["devices"][0]
        .get("hub_conflict")
        .is_none());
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

const RESTARTED: u64 = 1_000_000_000;
const USED_UP: u64 = i64::MAX as u64;

/// A paired computer sent the largest number, and nobody could choose any more. The
/// person chooses here again, while another computer still sends the old choice.
#[test]
fn hub_can_be_chosen_again_after_the_count_is_used_up() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    receive(&f, peer, announcement(A, 7, B));
    let used_up = announcement(A, USED_UP, A);
    receive(&f, peer, used_up.clone());
    assert_eq!(f.shared.store.hub_read().unwrap(), Some(used_up.clone()));

    assert!(f.shared.store.hub_set(Some(B), B, None).unwrap());
    let chosen = announcement(B, RESTARTED, B);
    assert_eq!(f.shared.store.hub_read().unwrap(), Some(chosen.clone()));

    let mut hub_watch = f.shared.store.management_signals.subscribe_hub();
    hub_watch.mark_unchanged();
    receive(&f, peer, used_up);
    receive(&f, peer, announcement(A, RESTARTED + 1_000_001, A));
    assert_eq!(f.shared.store.hub_read().unwrap(), Some(chosen));
    assert!(!hub_watch.has_changed().unwrap());

    // Choices go on from there, on this computer and on the other one.
    assert!(f.shared.store.hub_set(Some(A), B, None).unwrap());
    assert_eq!(
        f.shared.store.hub_read().unwrap(),
        Some(announcement(A, RESTARTED + 1, B))
    );
    let later = announcement(B, RESTARTED + 2, A);
    receive(&f, peer, later.clone());
    assert_eq!(f.shared.store.hub_read().unwrap(), Some(later));
}

/// Whatever the number is, a computer that is behind follows the others. It would
/// otherwise never use the same main computer as they do.
#[test]
fn hub_choice_reaches_computers_that_are_far_behind() {
    let peer = peer();
    for known in [0, 5] {
        for number in [1_000_006, RESTARTED, USED_UP] {
            let f = crate::sharing::tests::setup(peer);
            if known != 0 {
                receive(&f, peer, announcement(A, known, B));
            }
            // A new computer takes the first main computer that it hears of. One with a
            // choice has agreed on a main computer with the others before.
            let choice = announcement(B, number, A);
            receive(&f, peer, choice.clone());
            assert_eq!(
                f.shared.store.hub_read().unwrap(),
                Some(choice),
                "{known} {number}"
            );
            assert!(joined(&f, peer));
        }
    }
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
    std::fs::remove_dir_all(root).ok();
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
    assert!(matches!(
        receive(&f, peer, right.clone()),
        crate::store::SessionFactsOutcome::Applied {
            hub_changed: true,
            hub_announcement_changed: false,
            remote_hub_change: None,
            ..
        }
    ));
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

fn add_verified_computer(f: &InventoryFixture, key: PublicKey) {
    let entry = f
        .shared
        .store
        .roster_upsert(key, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    crate::store::roster_cli_set_class(
        &f.store_root.as_ref().unwrap().join("store.db"),
        key,
        entry.roster_version,
        None,
        "computer",
    )
    .unwrap();
}

#[test]
fn hub_same_hub_at_a_higher_generation_keeps_the_hubs_pin() {
    let hub = peer();
    let f = crate::sharing::tests::setup(hub);
    let store = &f.shared.store;
    let hub_fp = hub.fingerprint();
    let mut from_hub = announcement(&hub_fp, 1, &hub_fp);
    from_hub.pin = Some(pin());
    receive(&f, hub, from_hub);
    let forwarder = PublicKey::from_hex(&"43".repeat(32)).unwrap();
    add_verified_computer(&f, forwarder);

    // Another computer re-confirmed the same hub. Its hello carries no pin,
    // because only the hub vouches for its own TLS identity.
    let reconfirmed = announcement(&hub_fp, 2, &forwarder.fingerprint());
    assert!(matches!(
        receive(&f, forwarder, reconfirmed.clone()),
        crate::store::SessionFactsOutcome::Applied {
            hub_announcement_changed: true,
            remote_hub_change: None,
            ..
        }
    ));
    let mut expected = reconfirmed;
    expected.pin = Some(pin());
    assert_eq!(store.hub_read().unwrap(), Some(expected));
    assert_eq!(
        f.runtime.hub_read().unwrap()["hub"]["spki_sha256"],
        pin().spki_sha256,
        "the leaf keeps a usable hub"
    );

    let moved = announcement(A, 3, &forwarder.fingerprint());
    assert!(matches!(
        receive(&f, forwarder, moved.clone()),
        crate::store::SessionFactsOutcome::Applied {
            remote_hub_change: Some(choice),
            ..
        } if choice == moved.choice
    ));
    assert_eq!(
        store.hub_read().unwrap(),
        Some(moved),
        "a choice of a different hub still drops the pin"
    );
}

#[test]
fn hub_peer_reconfirming_this_hub_keeps_its_own_pin() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let store = &f.shared.store;
    let own = f.shared.keypair.public().fingerprint();
    store.hub_set(Some(&own), &own, None).unwrap();
    store.hub_update_local_pin(&own, Some(pin())).unwrap();

    let reconfirmed = announcement(&own, 2, &peer.fingerprint());
    receive(&f, peer, reconfirmed.clone());
    let mut expected = reconfirmed;
    expected.pin = Some(pin());
    assert_eq!(
        store.hub_read().unwrap(),
        Some(expected),
        "a peer's choice of this hub cannot withdraw the pin ck-bus gave it"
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
    receive(&f, peer, f.shared.store.hub_read().unwrap().unwrap());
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
                    std::future::pending(),
                    crate::devices_watch::SIGNALLED_BACKSTOP,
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
    for request in [
        json!({}),
        json!({"params":null}),
        json!({"params":[]}),
        json!({"params":{"extra":true}}),
        json!({"params":{"resume_hub":true,"extra":false}}),
        json!({"params":{"resume_hub":false}}),
        json!({"params":{"resume_hub":null}}),
        json!({"params":{"resume_hub":"true"}}),
        json!({"params":{"resume_hub":1}}),
    ] {
        assert_eq!(
            code(read(None, Some(&caller), &request).await),
            "fed_bad_request",
            "{request}"
        );
        assert_eq!(
            code(
                serve(
                    None,
                    Some(&caller),
                    &request,
                    |_| async { panic!("must not emit") },
                    std::future::pending(),
                    crate::devices_watch::SIGNALLED_BACKSTOP
                )
                .await
            ),
            "fed_bad_request",
            "{request}"
        );
    }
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
async fn hub_live_setting_skips_prompt_for_choice_and_clear_but_not_setup_checks() {
    let f = InventoryFixture::new("hub-live-setting", peer());
    let own = f.runtime.own_fingerprint();
    let mut changes = f.shared.store.management_signals.subscribe_hub();
    let refused = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params":{"fingerprint":own}}),
        |_| async {
            f.apply_settings(json!({"devices":{"confirm_hub_change":false}}));
            Err(OperatorConfirmError::Declined)
        },
    )
    .await;
    assert_eq!(code(refused), "fed_operator_confirmation_refused");
    assert!(!changes.has_changed().unwrap());

    for (selector, fingerprint) in [
        (json!({"fingerprint":own}), Some(own.as_str())),
        (json!({"clear":true}), None),
    ] {
        assert_hub_set_succeeded(
            set_with(
                Some(f.runtime.clone()),
                Some(&Principal::Direct),
                &json!({"params":selector}),
                |_| async { panic!("hub confirmation is disabled") },
            )
            .await,
        );
        assert_eq!(
            f.shared
                .store
                .hub_read()
                .unwrap()
                .unwrap()
                .choice
                .fingerprint
                .as_deref(),
            fingerprint,
        );
        assert!(changes.has_changed().unwrap());
        changes.borrow_and_update();
    }
    assert_eq!(
        code(set_self_only_if_lone(&f).await),
        "fed_hub_confirmation_required"
    );
    assert!(!changes.has_changed().unwrap());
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

async fn set_self_only_if_lone(f: &InventoryFixture) -> HandlerOutcome {
    set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params": {"self": true, "only_if_lone": true}}),
        |_| async { panic!("a guarded self choice must never call confirmation") },
    )
    .await
}

#[tokio::test]
async fn hub_only_if_lone_sets_an_initial_self_choice() {
    let f = InventoryFixture::new("hub-only-if-lone", peer());
    let own = f.runtime.own_fingerprint();
    assert_hub_set_succeeded(set_self_only_if_lone(&f).await);
    assert_eq!(
        f.shared.store.hub_read().unwrap(),
        Some(announcement(&own, 1, &own))
    );
}

#[tokio::test]
async fn hub_only_if_lone_is_idempotent_even_after_pairing() {
    let f = crate::sharing::tests::setup(peer());
    let own = f.runtime.own_fingerprint();
    let store = &f.shared.store;
    store.hub_set(Some(&own), &own, None).unwrap();
    let before = store.hub_read().unwrap();
    let revision = store.management_signals.subscribe_hub();
    assert_hub_set_succeeded(set_self_only_if_lone(&f).await);
    assert_eq!(store.hub_read().unwrap(), before);
    assert!(!revision.has_changed().unwrap());
}

#[tokio::test]
async fn hub_only_if_lone_refuses_a_hub_choice_computer_or_move_without_prompting() {
    let f = InventoryFixture::new("hub-only-if-lone-existing-choice", peer());
    for fingerprint in [Some(A), None] {
        f.shared.store.hub_set(fingerprint, B, None).unwrap();
        let before = f.shared.store.hub_read().unwrap();
        assert_eq!(
            code(set_self_only_if_lone(&f).await),
            "fed_hub_confirmation_required"
        );
        assert_eq!(f.shared.store.hub_read().unwrap(), before);
    }
    let f = crate::sharing::tests::setup(peer());
    assert_eq!(
        code(set_self_only_if_lone(&f).await),
        "fed_hub_confirmation_required"
    );
    assert!(f.shared.store.hub_read().unwrap().is_none());

    let f = InventoryFixture::new("hub-only-if-lone-pending-move", peer());
    let store = &f.shared.store;
    let plan = store
        .hub_move_plan(f.shared.keypair.public(), None)
        .unwrap();
    let key = "1234567890abcdef1234567890abcdef";
    assert_eq!(
        store.hub_move_begin(&plan, key).unwrap(),
        crate::store::HubMoveWrite::Done
    );
    assert_eq!(
        code(set_self_only_if_lone(&f).await),
        "fed_hub_confirmation_required"
    );
    assert_hub_self_requires_confirmation(&f).await;
    assert_eq!(store.hub_move_pending().unwrap().as_deref(), Some(key));
    store.hub_move_forget(key).unwrap();
    assert_hub_set_succeeded(set_self_only_if_lone(&f).await);
}

#[tokio::test]
async fn hub_only_if_lone_refuses_a_computer_that_appears_after_a_lone_check() {
    let f = InventoryFixture::new("hub-only-if-lone-race", peer());
    assert!(f.runtime.hub_can_set_self_unconfirmed().unwrap());
    add_hub_test_roster_row(&f, DeviceClass::Computer, LocalTrust::Pending);
    assert_eq!(
        code(set_self_only_if_lone(&f).await),
        "fed_hub_confirmation_required"
    );
    assert!(f.shared.store.hub_read().unwrap().is_none());
}

async fn set_after_pairing(f: &InventoryFixture, selector: Value) -> HandlerOutcome {
    let mut params = selector;
    params["after_pairing"] = json!(true);
    set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params": params}),
        |_| async { panic!("a choice after a pairing must not reach confirmation") },
    )
    .await
}

/// The answer about this computer's safety level.
struct Level(Result<subc_client_rs::ConfigSafetyLevelsResponse, String>);

#[async_trait::async_trait]
impl crate::kept_yes::SafetyLevels for Level {
    async fn read(&self) -> Result<subc_client_rs::ConfigSafetyLevelsResponse, String> {
        self.0.clone()
    }
}

/// The settings match `matches` exactly, or none of the levels, and then
/// `nearest` the most.
fn level(
    matches: Option<subc_client_rs::SafetyLevel>,
    nearest: Option<subc_client_rs::SafetyLevel>,
) -> Arc<Level> {
    Arc::new(Level(Ok(subc_client_rs::ConfigSafetyLevelsResponse::new(
        Vec::new(),
        true,
        matches,
        nearest,
        Vec::new(),
    ))))
}

fn balanced() -> Arc<Level> {
    level(Some(subc_client_rs::SafetyLevel::Balanced), None)
}

/// The pairing with `computer` that a person here confirmed `ago_ms` ago.
fn confirmed_pairing(f: &InventoryFixture, computer: PublicKey, ago_ms: i64, end_detail: &str) {
    let ended = i64::try_from(fed_core::time::now_ms()).unwrap() - ago_ms;
    let conn = rusqlite::Connection::open(f.store_root.as_ref().unwrap().join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO cpair_windows (generation, target_pubkey_hex, role, pinned_roster_version,
                 opened_at_ms, expires_at_ms, state, end_detail, ended_at_ms)
             VALUES ((SELECT COALESCE(MAX(generation), 0) + 1 FROM cpair_windows), ?1, 'dialer', 0,
                 1, 2, 'granted', ?2, ?3)",
        rusqlite::params![computer.to_hex(), end_detail, ended],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO cpair_peer_evidence (peer_pubkey_hex, window_id, generation, attempt,
             roster_version)
         SELECT peer_pubkey_hex, ?2, 1, 'attempt', roster_version FROM roster
         WHERE peer_pubkey_hex = ?1",
        rusqlite::params![computer.to_hex(), conn.last_insert_rowid()],
    )
    .unwrap();
}

/// `peer()` says that it is its own hub.
fn peer_names_itself(f: &InventoryFixture) {
    let own = peer().fingerprint();
    receive(f, peer(), announcement(&own, 1, &own));
}

/// This computer and `peer()` are paired, and each is its own hub since its
/// setup. The safety level is Balanced.
fn paired_with_own_hub(name: &str) -> InventoryFixture {
    paired_at_level(name, balanced())
}

fn paired_at_level(name: &str, level: Arc<Level>) -> InventoryFixture {
    let f = InventoryFixture::new(name, peer());
    f.shared.store.install_safety_levels(level);
    let own = f.runtime.own_fingerprint();
    f.shared.store.hub_set_self_unconfirmed(&own).unwrap();
    add_hub_test_roster_row(&f, DeviceClass::Computer, LocalTrust::Verified);
    f.runtime.publish_roster_entry_startup(
        peer(),
        f.shared.store.roster_entry(peer()).unwrap().unwrap(),
    );
    peer_names_itself(&f);
    f
}

#[tokio::test]
async fn hub_after_pairing_joins_the_computer_just_paired_without_a_question() {
    let f = paired_with_own_hub("hub-after-pairing");
    confirmed_pairing(&f, peer(), 1_000, "typed");
    let own = f.runtime.own_fingerprint();
    let to_peer = json!({"fingerprint": peer().fingerprint()});

    assert_hub_set_succeeded(set_after_pairing(&f, to_peer.clone()).await);
    let chosen = f.shared.store.hub_read().unwrap().unwrap();
    assert_eq!(chosen, announcement(&peer().fingerprint(), 2, &own));
    // The same call after a lost answer changes nothing more.
    assert_hub_set_succeeded(set_after_pairing(&f, to_peer).await);
    assert_eq!(f.shared.store.hub_read().unwrap(), Some(chosen.clone()));

    // Back to itself only when the other computer names this one.
    let back = json!({"self": true});
    assert_eq!(
        code(set_after_pairing(&f, back.clone()).await),
        "fed_hub_confirmation_required"
    );
    receive(&f, peer(), announcement(&own, 2, &peer().fingerprint()));
    assert_eq!(f.shared.store.hub_read().unwrap(), Some(chosen));
    assert_hub_set_succeeded(set_after_pairing(&f, back.clone()).await);
    assert_eq!(
        f.shared.store.hub_read().unwrap(),
        Some(announcement(&own, 3, &own))
    );
    // Once settled, every further change asks.
    let to_peer = json!({"fingerprint": peer().fingerprint()});
    assert_eq!(
        code(set_after_pairing(&f, to_peer).await),
        "fed_hub_confirmation_required"
    );
}

#[tokio::test]
async fn hub_after_pairing_asks_when_the_yes_to_the_pairing_does_not_cover_it() {
    let other = PublicKey::from_hex(&"43".repeat(32)).unwrap();
    let five_minutes = i64::try_from(fed_base::hub::AFTER_PAIRING_LIFETIME.as_millis()).unwrap();
    type Prepare = Box<dyn Fn(&InventoryFixture)>;
    let cases: [(&str, Prepare); 9] = [
        ("no-pairing-by-code", Box::new(|_| {})),
        (
            "too-long-ago",
            Box::new(move |f| confirmed_pairing(f, peer(), five_minutes, "prompt")),
        ),
        (
            "clock-set-back",
            Box::new(|f| confirmed_pairing(f, peer(), -60_000, "prompt")),
        ),
        (
            "withdrawn",
            Box::new(|f| confirmed_pairing(f, peer(), 1_000, crate::store::GRANT_WITHDRAWN)),
        ),
        (
            "another-computer",
            Box::new(move |f| confirmed_pairing(f, other, 1_000, "prompt")),
        ),
        (
            "chosen-by-a-person-before",
            Box::new(|f| {
                confirmed_pairing(f, peer(), 1_000, "prompt");
                let own = f.runtime.own_fingerprint();
                f.shared.store.hub_set(Some(&own), &own, None).unwrap();
            }),
        ),
        (
            "the-other-one-has-announced-nothing",
            Box::new(|f| {
                confirmed_pairing(f, peer(), 1_000, "prompt");
                receive(f, peer(), None);
            }),
        ),
        (
            "the-other-one-uses-a-third-one",
            Box::new(|f| {
                confirmed_pairing(f, peer(), 1_000, "prompt");
                let third = announcement(&"c".repeat(32), 2, &peer().fingerprint());
                receive(f, peer(), third);
            }),
        ),
        (
            "another-computer-has-joined",
            Box::new(move |f| {
                confirmed_pairing(f, peer(), 1_000, "prompt");
                f.shared
                    .store
                    .roster_upsert(other, RosterEntry::local(LocalTrust::Verified, 1))
                    .unwrap();
                rusqlite::Connection::open(f.store_root.as_ref().unwrap().join("store.db"))
                    .unwrap()
                    .execute(
                        "INSERT INTO hub_joined (peer_key_hex) VALUES (?1)",
                        [other.to_hex()],
                    )
                    .unwrap();
            }),
        ),
    ];
    for (name, prepare) in cases {
        let f = paired_with_own_hub(&format!("hub-after-pairing-{name}"));
        prepare(&f);
        let before = f.shared.store.hub_read().unwrap();
        let refused = set_after_pairing(&f, json!({"fingerprint": peer().fingerprint()})).await;
        assert_eq!(code(refused), "fed_hub_confirmation_required", "{name}");
        assert_eq!(f.shared.store.hub_read().unwrap(), before, "{name}");
    }
}

/// A choice that a person confirmed looks the same as one made after a pairing:
/// the second one, made on this computer. Only the latter may be taken back
/// without a question.
#[tokio::test]
async fn hub_after_pairing_never_takes_back_a_choice_that_a_person_confirmed() {
    let f = paired_with_own_hub("hub-after-pairing-confirmed");
    confirmed_pairing(&f, peer(), 1_000, "prompt");
    let own = f.runtime.own_fingerprint();
    let confirmed = set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params": {"fingerprint": peer().fingerprint()}}),
        |_| async { Ok(()) },
    )
    .await;
    assert_hub_set_succeeded(confirmed);
    receive(&f, peer(), announcement(&own, 2, &peer().fingerprint()));
    let before = f.shared.store.hub_read().unwrap();
    assert_eq!(
        code(set_after_pairing(&f, json!({"self": true})).await),
        "fed_hub_confirmation_required"
    );
    assert_eq!(f.shared.store.hub_read().unwrap(), before);
}

#[tokio::test]
async fn hub_after_pairing_always_asks_at_the_locked_level_or_without_a_known_one() {
    use subc_client_rs::SafetyLevel::{Careful, Locked};
    let unreadable = Arc::new(Level(Err("the daemon doesn't answer".into())));
    for (name, level, asks) in [
        ("locked", level(Some(Locked), None), true),
        ("nearly-locked", level(None, Some(Locked)), true),
        ("no-level", level(None, None), true),
        ("unreadable", unreadable, true),
        ("careful", level(Some(Careful), None), false),
        ("nearly-careful", level(None, Some(Careful)), false),
    ] {
        let f = paired_at_level(&format!("hub-after-pairing-{name}"), level);
        confirmed_pairing(&f, peer(), 1_000, "prompt");
        let before = f.shared.store.hub_read().unwrap();
        // The first one is in place already.
        for selector in [
            json!({"self": true}),
            json!({"fingerprint": peer().fingerprint()}),
        ] {
            let answer = set_after_pairing(&f, selector).await;
            if asks {
                assert_eq!(code(answer), "fed_hub_confirmation_required", "{name}");
                assert_eq!(f.shared.store.hub_read().unwrap(), before, "{name}");
            } else {
                assert_hub_set_succeeded(answer);
            }
        }
    }
}

#[tokio::test]
async fn hub_after_pairing_takes_only_one_computer_as_its_selector() {
    for params in [
        json!({"after_pairing": true}),
        json!({"clear": true, "after_pairing": true}),
        json!({"self": false, "after_pairing": true}),
        json!({"self": true, "after_pairing": false}),
        json!({"fingerprint": A, "after_pairing": "true"}),
        json!({"self": true, "only_if_lone": true, "after_pairing": true}),
        json!({"fingerprint": A, "self": true, "after_pairing": true}),
    ] {
        let answer = set_with(
            None,
            Some(&Principal::Direct),
            &json!({"params": params}),
            |_| async { panic!("validation must not reach confirmation") },
        )
        .await;
        assert_eq!(code(answer), "fed_bad_request", "params: {params}");
    }
}

#[tokio::test]
async fn hub_only_if_lone_accepts_only_the_exact_self_selector() {
    for params in [
        json!({"only_if_lone": true}),
        json!({"self": false, "only_if_lone": true}),
        json!({"self": true, "only_if_lone": false}),
        json!({"self": true, "only_if_lone": "true"}),
        json!({"self": true, "only_if_lone": null}),
        json!({"fingerprint": A, "only_if_lone": true}),
        json!({"clear": true, "only_if_lone": true}),
        json!({"clear": true, "self": true, "only_if_lone": true}),
        json!({"self": true, "only_if_lone": true, "extra": true}),
    ] {
        let answer = set_with(
            None,
            Some(&Principal::Direct),
            &json!({"params": params}),
            |_| async { panic!("validation must not reach confirmation") },
        )
        .await;
        assert_eq!(code(answer), "fed_bad_request", "params: {params}");
    }
    // Without a runtime only the valid selector reaches the readiness check.
    let valid = set_with(
        None,
        Some(&Principal::Direct),
        &json!({"params": {"self": true, "only_if_lone": true}}),
        |_| async { panic!("validation must not reach confirmation") },
    )
    .await;
    assert_eq!(code(valid), "fed_not_ready");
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
        let refused = f.runtime.hub_set_self_unconfirmed(false).await;
        assert!(
            matches!(
                &refused,
                HandlerOutcome::Error { code, message }
                    if code == "fed_hub_confirmation_required" && message == "A computer was paired. Confirm which one should be the main computer."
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

    assert_hub_set_succeeded(f.runtime.hub_set_self_unconfirmed(false).await);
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
            assert_eq!(
                summary.english(),
                "Make \"phone\" the main computer for all your computers?"
            );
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
            assert_eq!(
                summary.english(),
                "Go on without a main computer? Your computers then don't stay in sync."
            );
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
async fn hub_read_lists_no_address_of_a_peer_hub_and_unpair_is_immediate() {
    use fed_core::rdv::{Candidate, CandidateKind, CandidateProvenance};
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let mut hub = announcement(&peer.fingerprint(), 1, B);
    hub.pin = Some(pin());
    receive(&f, peer, hub);
    let address = |addr: &str| Candidate {
        kind: CandidateKind::Public,
        provenance: CandidateProvenance::Observed,
        addr: Some(addr.into()),
        generation: 1.into(),
        observed_at_ms: 100.into(),
        expires_at_ms: 9999999999999.into(),
    };
    f.shared
        .store
        .rdv_upsert_candidates(peer, &[address("8.8.8.8:7841")])
        .unwrap();
    f.runtime
        .apply_live_candidates(peer, vec![address("1.1.1.1:7841")])
        .await;
    let body = f.runtime.hub_read().unwrap();
    assert_eq!(body["hub"]["source"], "peer");
    assert_eq!(body["hub"]["candidates"], json!([]));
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
    let ordinary = f.runtime.hub_read().unwrap();
    for params in [json!({}), json!({"resume_hub":true})] {
        let value = json!({"params":params});
        assert!(
            matches!(read(Some(f.runtime.clone()), Some(&caller), &value).await,
            HandlerOutcome::Response(body) if serde_json::from_slice::<Value>(&body).unwrap() == ordinary)
        );
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            serve(
                Some(f.runtime.clone()),
                Some(&caller),
                &value,
                |bytes| {
                    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), ordinary);
                    async { false }
                },
                std::future::pending(),
                crate::devices_watch::SIGNALLED_BACKSTOP,
            ),
        )
        .await
        .unwrap();
        assert!(matches!(result, HandlerOutcome::Streamed));
    }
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
            // No backstop within the test: the pin must arrive on its change signal.
            std::time::Duration::from_secs(3600),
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

/// The hub watch re-reads when the hub may have changed, not once a second.
#[tokio::test]
async fn hub_watch_does_not_reread_while_nothing_changes() {
    let peer = peer();
    let f = crate::sharing::tests::setup(peer);
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let ended = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn({
        let runtime = f.runtime.clone();
        let ended = ended.clone();
        async move {
            let caller = Principal::Reserved {
                module_id: "ckbus".into(),
            };
            serve(
                Some(runtime),
                Some(&caller),
                &json!({"params": {}}),
                move |body| {
                    let sent = tx.send(body).is_ok();
                    async move { sent }
                },
                ended.cancelled_owned(),
                crate::devices_watch::SIGNALLED_BACKSTOP,
            )
            .await
        }
    });
    next_hub_event(&mut rx).await;
    let after_first = f.runtime.inventory_read_count();
    tokio::time::sleep(std::time::Duration::from_millis(2600)).await;
    let reads = f.runtime.inventory_read_count() - after_first;
    assert!(reads <= 1, "an idle hub watch read {reads} times in 2.6 s");
    ended.cancel();
    assert!(matches!(task.await.unwrap(), HandlerOutcome::Streamed));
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
async fn hub_refresh_retries_failed_store_read_without_a_new_revision() {
    let f = crate::sharing::tests::setup(peer());
    let store = &f.shared.store;
    let own = f.shared.keypair.public().fingerprint();
    store.hub_set(Some(&own), &own, None).unwrap();

    // Hide the row from the reader without changing its choice or publishing
    // a hub revision when the store becomes readable again.
    let conn = rusqlite::Connection::open(f.store_root.as_ref().unwrap().join("store.db")).unwrap();
    conn.execute_batch("ALTER TABLE hub RENAME TO hub_unavailable")
        .unwrap();
    assert!(store.hub_read().is_err());
    let (task, mut reads, mut waits) = start_hub_refresh(&f, pin().to_wire());
    next_hub_event(&mut waits).await;
    assert!(reads.try_recv().is_err());
    conn.execute_batch("ALTER TABLE hub_unavailable RENAME TO hub")
        .unwrap();
    assert!(store.hub_read().unwrap().unwrap().pin.is_none());

    let failed_at = tokio::time::Instant::now();
    tokio::time::advance(std::time::Duration::from_secs(59)).await;
    assert!(reads.try_recv().is_err());
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    assert_eq!(
        next_hub_event(&mut reads).await,
        failed_at + std::time::Duration::from_secs(60),
        "retry without needing a new hub revision"
    );
    next_hub_event(&mut waits).await;
    assert_eq!(store.hub_read().unwrap().unwrap().pin, Some(pin()));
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
            management_descriptions: Default::default(),
            unread: false,
            operations: Default::default(),
            module_name: "ckbus".into(),
            incarnation: Some("daemon".into()),
            spawn: Some(2),
            effective_digest: None,
        }
        .into(),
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

/// A ck-bus that answers each `hub_identity_read` with the next scripted
/// reply, repeating the last one, and reports when each call arrived.
struct CkbusScript {
    calls: tokio::sync::mpsc::UnboundedSender<tokio::time::Instant>,
    replies: std::sync::Mutex<std::collections::VecDeque<Value>>,
}

#[async_trait::async_trait]
impl crate::subc::LocalManagementCall for CkbusScript {
    async fn call_management(
        &self,
        module: &str,
        body: Vec<u8>,
        deadline: std::time::Duration,
    ) -> Result<Vec<u8>, String> {
        self.calls.send(tokio::time::Instant::now()).unwrap();
        let reply = {
            let mut replies = self.replies.lock().unwrap();
            if replies.len() > 1 {
                replies.pop_front().unwrap()
            } else {
                replies.front().cloned().unwrap()
            }
        };
        crate::subc::LocalManagementCall::call_management(
            &CkbusFake(Ok(reply)),
            module,
            body,
            deadline,
        )
        .await
    }
}

fn start_scripted_hub_refresh(
    f: &crate::devices_read::fixture::InventoryFixture,
    replies: Vec<Value>,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::UnboundedReceiver<tokio::time::Instant>,
    tokio::sync::mpsc::UnboundedReceiver<()>,
) {
    let (calls, reads) = tokio::sync::mpsc::unbounded_channel();
    let (idle, waits) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(crate::runtime::run_hub_pin_refresh_with_idle(
        Arc::clone(&f.shared),
        Arc::new(CkbusScript {
            calls,
            replies: std::sync::Mutex::new(replies.into()),
        }),
        move || {
            let _ = idle.send(());
        },
    ));
    (task, reads, waits)
}

/// Publish a new ck-bus registration, as a ck-bus restart does.
fn reregister_ckbus(f: &crate::devices_read::fixture::InventoryFixture, spawn: u64) {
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
            management_descriptions: Default::default(),
            unread: false,
            operations: Default::default(),
            module_name: "ckbus".into(),
            incarnation: Some("daemon".into()),
            spawn: Some(spawn),
            effective_digest: None,
        }
        .into(),
    );
    f.shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(catalog))));
}

/// The next ck-bus read on a paused clock. The hang guard outlasts the
/// 60 s cadence, so the clock advances to the refresh's own timer first.
async fn next_ckbus_read(
    reads: &mut tokio::sync::mpsc::UnboundedReceiver<tokio::time::Instant>,
) -> tokio::time::Instant {
    tokio::time::timeout(std::time::Duration::from_secs(120), reads.recv())
        .await
        .expect("hub refresh did not read ck-bus")
        .expect("hub refresh ended")
}

/// Wait until the stored hub row carries `pin()`, waking on hub revisions.
async fn stored_pin_returns(
    f: &crate::devices_read::fixture::InventoryFixture,
    revision: &mut tokio::sync::watch::Receiver<u64>,
) {
    while f.shared.store.hub_read().unwrap().unwrap().pin != Some(pin()) {
        tokio::time::timeout(std::time::Duration::from_secs(30), revision.changed())
            .await
            .expect("the pin was stored")
            .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn hub_ckbus_restart_brings_the_pin_back_within_seconds() {
    let f = crate::sharing::tests::setup(peer());
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    f.shared
        .store
        .hub_update_local_pin(&own, Some(pin()))
        .unwrap();
    // ck-bus still starting answers that it has no hub, twice, then its pin.
    let (task, mut reads, mut waits) = start_scripted_hub_refresh(
        &f,
        vec![
            pin().to_wire(),
            json!({"hub": null}),
            json!({"hub": null}),
            pin().to_wire(),
        ],
    );
    next_ckbus_read(&mut reads).await;
    next_hub_event(&mut waits).await;
    let mut revision = f.shared.store.management_signals.subscribe_hub();
    revision.borrow_and_update();

    reregister_ckbus(&f, 2);
    let restart = next_ckbus_read(&mut reads).await;
    assert_eq!(
        next_ckbus_read(&mut reads).await,
        restart + std::time::Duration::from_secs(1)
    );
    assert_eq!(
        next_ckbus_read(&mut reads).await,
        restart + std::time::Duration::from_secs(3),
        "a missing pin after a ck-bus restart is retried within seconds"
    );
    stored_pin_returns(&f, &mut revision).await;
    f.shared.shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn hub_missing_pin_backoff_runs_from_one_to_thirty_two_seconds_then_sixty() {
    let f = crate::sharing::tests::setup(peer());
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    let (task, mut reads, mut waits) = start_scripted_hub_refresh(&f, vec![json!({"hub": null})]);
    next_ckbus_read(&mut reads).await;
    next_hub_event(&mut waits).await;

    reregister_ckbus(&f, 2);
    let mut expected = next_ckbus_read(&mut reads).await;
    for delay in [1, 2, 4, 8, 16, 32, 60, 60] {
        expected += std::time::Duration::from_secs(delay);
        assert_eq!(
            next_ckbus_read(&mut reads).await,
            expected,
            "the retry after {delay} s"
        );
    }
    f.shared.shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn hub_becoming_the_hub_retries_a_missing_pin_on_a_short_backoff() {
    let f = crate::sharing::tests::setup(peer());
    let own = f.shared.keypair.public().fingerprint();
    let (task, mut reads, mut waits) = start_scripted_hub_refresh(
        &f,
        vec![json!({"hub": null}), json!({"hub": null}), pin().to_wire()],
    );
    // Startup read the empty hub row and is waiting.
    next_hub_event(&mut waits).await;
    let mut revision = f.shared.store.management_signals.subscribe_hub();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    revision.borrow_and_update();

    let chosen = next_ckbus_read(&mut reads).await;
    assert_eq!(
        next_ckbus_read(&mut reads).await,
        chosen + std::time::Duration::from_secs(1)
    );
    assert_eq!(
        next_ckbus_read(&mut reads).await,
        chosen + std::time::Duration::from_secs(3),
        "a new hub's missing pin is retried within seconds"
    );
    stored_pin_returns(&f, &mut revision).await;
    f.shared.shutdown.cancel();
    task.await.unwrap();
}

/// A hub that is chosen once more can get a new key. Until ck-bus is ready to name
/// it, the stored one mustn't pass for the answer.
#[tokio::test(start_paused = true)]
async fn hub_chosen_again_asks_for_its_new_pin_until_ckbus_answers() {
    let f = crate::sharing::tests::setup(peer());
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    let new_pin = HubPin {
        spki_sha256: "e".repeat(64),
        ..pin()
    };
    let not_ready = json!("not ready");
    let (task, mut reads, mut waits) = start_scripted_hub_refresh(
        &f,
        vec![
            pin().to_wire(),
            not_ready.clone(),
            not_ready,
            new_pin.to_wire(),
        ],
    );
    next_ckbus_read(&mut reads).await;
    next_hub_event(&mut waits).await;
    let mut revision = f.shared.store.management_signals.subscribe_hub();
    let stored = |f: &crate::devices_read::fixture::InventoryFixture| {
        f.shared.store.hub_read().unwrap().unwrap().pin
    };
    assert_eq!(stored(&f), Some(pin()));

    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    revision.borrow_and_update();
    let chosen = next_ckbus_read(&mut reads).await;
    for after in [1, 3] {
        assert_eq!(
            next_ckbus_read(&mut reads).await,
            chosen + std::time::Duration::from_secs(after)
        );
    }
    revision.changed().await.unwrap();
    assert_eq!(stored(&f), Some(new_pin));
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
    receive(&f, peer, f.shared.store.hub_read().unwrap().unwrap());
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

#[tokio::test]
async fn hub_detached_readers_and_pin_refresh_use_the_private_role() {
    use crate::store::{
        ConnectedHub, HubMoveHold, HubMoveRefinement, HubMoveTarget, HubMoveWrite, HubOwner,
    };
    use tokio::sync::Notify;

    #[derive(Default)]
    struct PausedPin {
        sent: Notify,
        reply: Notify,
    }
    #[async_trait::async_trait]
    impl crate::subc::LocalManagementCall for PausedPin {
        async fn call_management(
            &self,
            module: &str,
            body: Vec<u8>,
            deadline: std::time::Duration,
        ) -> Result<Vec<u8>, String> {
            self.sent.notify_one();
            self.reply.notified().await;
            crate::subc::LocalManagementCall::call_management(
                &CkbusFake(Ok(pin().to_wire())),
                module,
                body,
                deadline,
            )
            .await
        }
    }

    let remote = peer();
    let f = crate::sharing::tests::setup(remote);
    let own_key = f.shared.keypair.public();
    let own = own_key.fingerprint();
    let remote_fp = remote.fingerprint();
    let store = &f.shared.store;
    let mut hub = announcement(&remote_fp, 3, &remote_fp);
    let remote_pin = HubPin {
        spki_sha256: "cd".repeat(32),
        ..pin()
    };
    hub.pin = Some(remote_pin.clone());
    receive(&f, remote, hub);
    let retained = store.hub_read().unwrap();
    assert_eq!(f.runtime.hub_read().unwrap()["hub"]["source"], "peer");
    let db = f.store_root.as_ref().unwrap().join("store.db");
    let sql = rusqlite::Connection::open(&db).unwrap();
    sql.execute(
        "UPDATE fed_identity SET public_key_hex = ?1",
        [own_key.to_hex()],
    )
    .unwrap();
    sql.execute(
        "INSERT INTO hub_peer_choices (peer_key_hex, fingerprint) VALUES (?1, ?2)",
        [remote.to_hex(), remote_fp.clone()],
    )
    .unwrap();
    assert!(f.runtime.devices_read().unwrap()["devices"][0]
        .get("hub_conflict")
        .is_none());
    assert_eq!(
        store.hub_for_shared_permissions().unwrap(),
        Some(HubOwner::Another(remote))
    );
    assert_eq!(
        store
            .shared_standing(Some(&remote_pin.spki_sha256))
            .unwrap()
            .hub,
        ConnectedHub::Another
    );

    let detach = "INSERT INTO hub_detachment (singleton, previous_generation, finalized)
                  VALUES (1, '007', 1)";
    sql.execute(detach, []).unwrap();
    let unpinned = json!({"hub": {"source": "self", "fingerprint": own, "generation": "007", "candidates": []}});
    assert_eq!(f.runtime.hub_read().unwrap(), unpinned);
    assert_eq!(
        f.runtime.devices_read().unwrap()["devices"][0]["hub_conflict"]["their_hub_fingerprint"],
        remote_fp
    );
    assert_eq!(
        store.hub_for_shared_permissions().unwrap(),
        Some(HubOwner::ThisComputer)
    );
    assert_eq!(
        store
            .shared_standing(Some(&remote_pin.spki_sha256))
            .unwrap()
            .hub,
        ConnectedHub::Unknown
    );

    reregister_ckbus(&f, 1);
    for replace_bus in [true, false] {
        let client = Arc::new(PausedPin::default());
        let refresh = tokio::spawn({
            let (shared, client) = (f.shared.clone(), client.clone());
            async move { crate::runtime::refresh_hub_identity(&shared, client.as_ref()).await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(30), client.sent.notified())
            .await
            .unwrap();
        if replace_bus {
            reregister_ckbus(&f, 2);
        } else {
            sql.execute("DELETE FROM hub_detachment", []).unwrap();
            sql.execute(detach, []).unwrap();
        }
        client.reply.notify_one();
        refresh.await.unwrap().unwrap();
        assert_eq!(
            f.runtime.hub_read().unwrap(),
            unpinned,
            "stale read: replace_bus = {replace_bus}"
        );
    }

    let (events, mut rows) = tokio::sync::mpsc::unbounded_channel();
    let ended = tokio_util::sync::CancellationToken::new();
    let watch = tokio::spawn({
        let (runtime, ended) = (f.runtime.clone(), ended.clone());
        async move {
            serve(
                Some(runtime),
                Some(&Principal::Reserved {
                    module_id: "ckbus".into(),
                }),
                &json!({"params": {}}),
                move |body| {
                    let sent = events
                        .send(serde_json::from_slice::<Value>(&body).unwrap())
                        .is_ok();
                    async move { sent }
                },
                ended.cancelled_owned(),
                crate::devices_watch::SIGNALLED_BACKSTOP,
            )
            .await
        }
    });
    assert_eq!(next_hub_event(&mut rows).await, unpinned);
    crate::runtime::refresh_hub_identity(&f.shared, &CkbusFake(Ok(pin().to_wire())))
        .await
        .unwrap();
    let mut pinned = unpinned;
    pinned["hub"]["spki_sha256"] = json!(pin().spki_sha256);
    assert_eq!(next_hub_event(&mut rows).await, pinned);
    assert_eq!(f.runtime.devices_read().unwrap()["hub"], pinned["hub"]);
    assert_eq!(
        store.shared_standing(Some(&pin().spki_sha256)).unwrap().hub,
        ConnectedHub::Own
    );
    assert_eq!(store.hub_read().unwrap(), retained);
    ended.cancel();
    assert!(matches!(watch.await.unwrap(), HandlerOutcome::Streamed));

    sql.execute("DELETE FROM hub_detachment", []).unwrap();
    let choose_self = |key| {
        let plan = store
            .hub_targeted_move_plan(own_key, HubMoveTarget::Own)
            .unwrap();
        assert_eq!(
            store.hub_move_begin(&plan, key).unwrap(),
            HubMoveWrite::Done
        );
        assert_eq!(
            store
                .hub_move_commit_hold(&plan, key, HubMoveHold::Persistent, |_, _| None::<(
                    (),
                    HubAnnouncement
                )>)
                .unwrap(),
            HubMoveWrite::Done
        );
        let sent = store.hub_move_recovery().unwrap().notification.unwrap();
        assert_eq!(sent.target_hub_id, None);
        store.hub_move_acknowledge(&sent).unwrap();
    };
    let first = "11".repeat(16);
    let second = "22".repeat(16);
    choose_self(&first);
    for replace_bus in [true, false] {
        let client = Arc::new(PausedPin::default());
        let refresh = tokio::spawn({
            let (shared, client) = (f.shared.clone(), client.clone());
            async move { crate::runtime::refresh_hub_identity(&shared, client.as_ref()).await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(30), client.sent.notified())
            .await
            .unwrap();
        let key = if replace_bus {
            reregister_ckbus(&f, 3);
            &first
        } else {
            store.hub_set(Some(&remote_fp), &own, None).unwrap();
            choose_self(&second);
            &second
        };
        client.reply.notify_one();
        refresh.await.unwrap().unwrap();
        assert_eq!(f.runtime.hub_read().unwrap()["hub"]["source"], "self");
        assert!(f.runtime.hub_read().unwrap()["hub"]
            .get("spki_sha256")
            .is_none());
        assert_eq!(
            store.hub_move_refinement().unwrap(),
            Some(HubMoveRefinement::WaitingForPin {
                request_key: key.clone(),
                target_fingerprint: own.clone(),
            })
        );
    }
    crate::runtime::refresh_hub_identity(&f.shared, &CkbusFake(Ok(pin().to_wire())))
        .await
        .unwrap();
    let Some(HubMoveRefinement::Saved(sent)) = store.hub_move_refinement().unwrap() else {
        panic!("a fresh read under the current self role must refine its binding");
    };
    assert_eq!(
        (sent.request_key, sent.target_hub_id),
        (second, Some(pin().spki_sha256))
    );
}

#[test]
fn self_choice_without_pin_is_projected_but_a_peer_choice_is_not() {
    // ck-bus sets up the hub only after it reads `source: "self"`, and its pin
    // exists only after that setup, so hiding an unpinned self choice deadlocks.
    let unpinned = announcement(A, 3, B);
    assert!(unpinned.pin.is_none());
    assert_eq!(
        read_body(&unpinned, true),
        json!({"hub": {"source": "self", "fingerprint": A, "generation": "3", "candidates": []}})
    );
    assert_eq!(read_body(&unpinned, false), json!({"hub": null}));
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
    json!({"version": "hub-v1.1", "hello_hub": cases,
        "tie_break": {"choices": [computer.choice.to_wire(), tied.choice.to_wire()], "winner": winner.choice.to_wire()},
        "hub_read": {"none": read_body(&none, false),
            "self": read_body(&computer, true),
            "peer": read_body(&computer, false)}})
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
        std::fs::write(output.join("cases-v1.1.json"), &bytes).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/hub-v1/cases-v1.1.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}

#[tokio::test]
async fn hub_conflict_vectors_production_matches_published_samples() {
    fn fixed_fixture(peer: PublicKey) -> InventoryFixture {
        let mut seed = crate::sharing::tests::setup(peer);
        let mut key_bytes = [0x21; 65];
        key_bytes[0] = 1;
        let keypair = fed_core::identity::DeviceKeypair::from_secret_bytes(&key_bytes).unwrap();
        let mut fixture = InventoryFixture::with_named_peer(
            "hub-conflict-vectors",
            peer,
            "Studio",
            seed.shared.store.clone(),
            Arc::new(keypair),
        );
        fixture.store_root = seed.store_root.take();
        fixture.runtime.publish_roster_entry_startup(
            peer,
            fixture.shared.store.roster_entry(peer).unwrap().unwrap(),
        );
        fixture
    }

    async fn read(f: &InventoryFixture) -> Value {
        let mut reply = crate::devices_read::read_reply(Some(&f.runtime), None, Some(vec![]))
            .await
            .unwrap();
        // Startup records the real time. Keep the published examples fixed.
        reply["devices"][0]["since_unix_ms"] = json!(1795876000000_i64);
        reply["devices"][0]["away_since_ms"] = json!(1795876000000_i64);
        reply
    }

    let peer = peer();
    let f = fixed_fixture(peer);
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    let no_conflict = read(&f).await;
    assert!(no_conflict.get("unpaired_hub").is_none());
    assert!(no_conflict["devices"][0].get("hub_conflict").is_none());
    receive(
        &f,
        peer,
        announcement(&peer.fingerprint(), 2, &peer.fingerprint()),
    );
    let conflict = read(&f).await;
    assert_eq!(conflict["hub"], no_conflict["hub"]);
    // The other hub is the paired computer itself, so the card shows its
    // devices[] name rather than only the fingerprint.
    assert_eq!(
        conflict["devices"][0]["hub_conflict"],
        json!({"their_hub_fingerprint": peer.fingerprint(), "their_hub_name": "Studio"})
    );

    let f = fixed_fixture(peer);
    let hub = PublicKey::from_hex(&"43".repeat(32)).unwrap();
    receive(
        &f,
        peer,
        announcement(&hub.fingerprint(), 4, &peer.fingerprint()),
    );
    let unnamed = read(&f).await;
    assert_eq!(
        unnamed["unpaired_hub"],
        json!({"fingerprint": hub.fingerprint(), "name": hub.fingerprint(), "reason": "never_paired"})
    );
    f.shared
        .store
        .rdv_apply_authoritative_registry_row_with_name(
            (hub, &[], None, None, false),
            1,
            Some("linux"),
            Some("Workshop"),
        )
        .unwrap();
    let never_paired = read(&f).await;
    assert_eq!(never_paired["hub"], Value::Null);
    assert_eq!(
        never_paired["unpaired_hub"],
        json!({"fingerprint": hub.fingerprint(), "name": "Workshop", "reason": "never_paired"})
    );
    assert!(never_paired["devices"][0].get("hub_conflict").is_none());

    // Keep checking every member the older version published.
    let mut legacy = never_paired.clone();
    legacy["unpaired_hub"]
        .as_object_mut()
        .unwrap()
        .remove("reason");
    let v1_1 = json!({"conflict": conflict, "unpaired_hub": legacy, "no_conflict": no_conflict});

    let store = &f.shared.store;
    store
        .roster_upsert(hub, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    // A pairing also records the machine ID and the class, which
    // `roster_upsert` leaves alone. Deleting such a row leaves the same record
    // as when a person unpairs a computer.
    let path = f.store_root.as_ref().unwrap().join("store.db");
    let updated = rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE roster SET peer_machine_id = ?1, device_class = 'computer' WHERE peer_pubkey_hex = ?2",
            [&"36".repeat(16), &hub.to_hex()],
        )
        .unwrap();
    assert_eq!(updated, 1);
    store.roster_delete(hub).unwrap();
    store
        .rdv_apply_authoritative_registry_row_with_name(
            (hub, &[], None, None, false),
            2,
            Some("linux"),
            Some("Workshop"),
        )
        .unwrap();
    let unpaired = read(&f).await;
    assert_eq!(unpaired["unpaired_hub"]["reason"], "unpaired");

    store
        .rdv_append_tombstone(&fed_core::rdv::LocalTombstoneRecord {
            x25519_pubkey_hex: hub.to_hex(),
            enrollment_id: "old".into(),
            generation: 1.into(),
            supersession_generation: Some(2.into()),
            issued_at_ms: 1.into(),
        })
        .unwrap();
    let removed = read(&f).await;
    assert_eq!(removed["unpaired_hub"]["reason"], "removed");
    store.rdv_record_supersession(hub, 3, "new", 3).unwrap();
    assert_eq!(read(&f).await["unpaired_hub"]["reason"], "unpaired");

    let v1_3 = json!({"never_paired": never_paired, "unpaired": unpaired, "removed": removed});
    let bytes = |cases: &Value| format!("{}\n", serde_json::to_string_pretty(cases).unwrap());
    if let Some(output) = std::env::var_os("HUB_CONFLICT_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases-v1.1.json"), bytes(&v1_1)).unwrap();
        std::fs::write(output.join("cases-v1.3.json"), bytes(&v1_3)).unwrap();
    } else {
        let vectors = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors");
        for (path, cases) in [
            ("hub-conflicts-v1/cases-v1.1.json", v1_1),
            ("hub-conflicts-v1.3/cases-v1.3.json", v1_3),
        ] {
            assert_eq!(
                std::fs::read_to_string(vectors.join(path)).unwrap(),
                bytes(&cases),
                "{path}"
            );
        }
    }
}

#[tokio::test]
async fn hub_join_time_vectors_production_matches_published_samples() {
    use fed_core::rdv::{DecimalString, RegistryRow};

    fn fixed_fixture(peer: PublicKey) -> InventoryFixture {
        let mut seed = crate::sharing::tests::setup(peer);
        let mut key_bytes = [0x21; 65];
        key_bytes[0] = 1;
        let keypair = fed_core::identity::DeviceKeypair::from_secret_bytes(&key_bytes).unwrap();
        let mut fixture = InventoryFixture::with_named_peer(
            "hub-join-time-vectors",
            peer,
            "Studio",
            seed.shared.store.clone(),
            Arc::new(keypair),
        );
        fixture.store_root = seed.store_root.take();
        fixture.runtime.publish_roster_entry_startup(
            peer,
            fixture.shared.store.roster_entry(peer).unwrap().unwrap(),
        );
        fixture
    }

    fn row(key: PublicKey, name: &str, platform: &str, enrollment_id: &str) -> RegistryRow {
        RegistryRow {
            x25519_pubkey_hex: key.to_hex(),
            ed25519_pubkey_hex: "22".repeat(32),
            name: name.to_owned(),
            platform: platform.to_owned(),
            capabilities: Vec::new(),
            candidates: Vec::new(),
            last_seen_ms: DecimalString::from(1),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: enrollment_id.to_owned(),
            supersession_generation: (!enrollment_id.is_empty()).then(|| DecimalString::from(1)),
        }
    }

    let peer_a = peer();
    let peer_b = PublicKey::from_hex(&"43".repeat(32)).unwrap();
    let f = fixed_fixture(peer_a);
    let own_key = f.shared.keypair.public();
    let own = own_key.fingerprint();

    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("hub-conflicts", [7; 32]).pin();
    f.shared
        .store
        .set_sign_in_fields(&[
            ("account_signing_key", json!(pin)),
            ("account_id", json!("hub-conflict-vectors")),
        ])
        .unwrap();
    f.shared
        .store
        .qr_select_vault_credential(true, 1_795_876_000_000)
        .unwrap();
    let binding = f.shared.store.qr_account_binding().unwrap().unwrap();

    let extra_roster = RosterEntry::local(LocalTrust::Verified, 1);
    let extra_roster = f.shared.store.roster_upsert(peer_b, extra_roster).unwrap();
    crate::store::roster_cli_set_class(
        &f.store_root.as_ref().unwrap().join("store.db"),
        peer_b,
        extra_roster.roster_version,
        None,
        "computer",
    )
    .unwrap();
    f.runtime.publish_roster_entry_startup(
        peer_b,
        f.shared.store.roster_entry(peer_b).unwrap().unwrap(),
    );

    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    receive(
        &f,
        peer_a,
        announcement(&peer_a.fingerprint(), 2, &peer_a.fingerprint()),
    );

    // This computer and Studio each chose itself as hub and disagree; Studio
    // joined the account later. Workshop has a legacy list row with no
    // enrollment id, so its join time is omitted.
    let rows = [
        row(own_key, "Desk", "macos", "01JGFJJZ00AAAAAAAAAAAAAAAA"),
        row(peer_a, "Studio", "macos", "01JGFJK3W8AAAAAAAAAAAAAAAA"),
        row(peer_b, "Workshop", "linux", ""),
    ];
    assert!(
        f.runtime
            .apply_registry_snapshot_bound(&rows, 1, Some(binding))
            .await
    );

    let mut conflict = crate::devices_read::read_reply(Some(&f.runtime), None, Some(vec![]))
        .await
        .unwrap();
    // Startup records the real time. Keep the published example fixed.
    for device in conflict["devices"].as_array_mut().unwrap() {
        device["since_unix_ms"] = json!(1_795_876_000_000_i64);
        if !device["away_since_ms"].is_null() {
            device["away_since_ms"] = json!(1_795_876_000_000_i64);
        }
    }

    assert_eq!(
        conflict["self"]["account_joined_ms"],
        json!(1_735_689_600_000_i64)
    );
    assert_eq!(conflict["self"]["account_name"], json!("Desk"));
    assert_eq!(conflict["hub"]["fingerprint"], json!(own));
    let rows = conflict["devices"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let studio = rows
        .iter()
        .find(|device| device["fingerprint"] == peer_a.fingerprint())
        .unwrap();
    assert_eq!(studio["account_joined_ms"], json!(1_735_689_605_000_i64));
    assert_eq!(
        studio["hub_conflict"],
        json!({"their_hub_fingerprint": peer_a.fingerprint(), "their_hub_name": "Studio"})
    );
    let workshop = rows
        .iter()
        .find(|device| device["fingerprint"] == peer_b.fingerprint())
        .unwrap();
    assert_eq!(workshop["device_class"], json!("computer"));
    assert!(workshop.get("account_joined_ms").is_none());
    assert!(workshop.get("hub_conflict").is_none());

    let cases = json!({"conflict": conflict});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
    if let Some(output) = std::env::var_os("HUB_CONFLICT_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases-v1.2.json"), bytes).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/hub-conflicts-v1/cases-v1.2.json");
        assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
    }
}

#[tokio::test]
async fn hub_set_vectors_production_matches_published_samples() {
    async fn sample<Fut>(
        fixture: Option<&InventoryFixture>,
        params: Value,
        confirm: impl FnOnce() -> Fut,
    ) -> Value
    where
        Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
    {
        let request = json!({"params": params});
        let mut prompt = None;
        let outcome = set_with(
            fixture.map(|f| f.runtime.clone()),
            Some(&Principal::Direct),
            &request,
            |summary| {
                prompt = Some(summary.english().to_owned());
                confirm()
            },
        )
        .await;
        let mut sample = request;
        if let Some(prompt) = prompt {
            sample["prompt"] = json!(prompt);
        }
        match outcome {
            HandlerOutcome::Response(body) => {
                sample["reply"] = serde_json::from_slice(&body).unwrap();
            }
            HandlerOutcome::Error { code, message } => {
                sample["error"] =
                    serde_json::to_value(subc_protocol::ErrorBody::new(code, message)).unwrap();
            }
            HandlerOutcome::ErrorWithDetail {
                code,
                message,
                detail,
            } => {
                sample["error"] = json!({"code": code, "message": message, "detail": detail});
            }
            other => panic!("expected a unary hub_set outcome, got {other:?}"),
        }
        sample
    }

    async fn no_prompt() -> Result<(), OperatorConfirmError> {
        panic!("hub_set must not request confirmation for this case")
    }

    let peer = peer();
    let account = crate::runtime::qr_pairing_tests::Fixture::new();
    let binding = account.store.qr_account_binding().unwrap().unwrap();
    account
        .store
        .rdv_apply_own_registry_name_bound(account.local.public(), "Workshop", Some(&binding))
        .unwrap();
    let f = InventoryFixture::with_named_peer(
        "hub-set-vectors",
        peer,
        "Studio",
        account.store.clone(),
        account.local.clone(),
    );
    let setup = json!({"self": true, "only_if_lone": true});
    let self_selector = json!({"self": true});
    let clear = json!({"clear": true});
    let choose_peer = json!({"fingerprint": peer.fingerprint()});

    let mut cases = serde_json::Map::new();
    let lone = InventoryFixture::new("hub-set-vectors-lone", peer);
    lone.shared.store.install_safety_levels(balanced());
    cases.insert(
        "setup_self".into(),
        sample(Some(&lone), setup.clone(), no_prompt).await,
    );

    // The same computer pairs with another one.
    let lone_own = lone.runtime.own_fingerprint();
    let join = json!({"fingerprint": peer.fingerprint(), "after_pairing": true});
    add_hub_test_roster_row(&lone, DeviceClass::Computer, LocalTrust::Verified);
    lone.runtime
        .publish_roster_entry_startup(peer, lone.shared.store.roster_entry(peer).unwrap().unwrap());
    cases.insert(
        "after_pairing_not_covered".into(),
        sample(Some(&lone), join.clone(), no_prompt).await,
    );
    confirmed_pairing(&lone, peer, 1_000, "prompt");
    peer_names_itself(&lone);
    cases.insert(
        "after_pairing_joins".into(),
        sample(Some(&lone), join, no_prompt).await,
    );
    receive(&lone, peer, announcement(&lone_own, 2, &peer.fingerprint()));
    cases.insert(
        "after_pairing_steps_back".into(),
        sample(
            Some(&lone),
            json!({"self": true, "after_pairing": true}),
            no_prompt,
        )
        .await,
    );

    let row = f
        .shared
        .store
        .roster_upsert(peer, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    crate::store::roster_cli_set_class(
        &account.path,
        peer,
        row.roster_version,
        None,
        DeviceClass::Computer.as_str(),
    )
    .unwrap();
    f.runtime
        .publish_roster_entry_startup(peer, f.shared.store.roster_entry(peer).unwrap().unwrap());
    cases.insert(
        "setup_after_pairing".into(),
        sample(Some(&f), setup, no_prompt).await,
    );

    for (name, fixture, params) in [
        ("not_paired", Some(&f), json!({"fingerprint": A})),
        (
            "two_selectors",
            Some(&f),
            json!({"self": true, "clear": true}),
        ),
        (
            "invalid_fingerprint",
            Some(&f),
            json!({"fingerprint": "not-a-fingerprint"}),
        ),
        (
            "misused_only_if_lone",
            Some(&f),
            json!({"clear": true, "only_if_lone": true}),
        ),
        (
            "misused_after_pairing",
            Some(&f),
            json!({"clear": true, "after_pairing": true}),
        ),
        ("not_ready", None, clear.clone()),
    ] {
        cases.insert(name.into(), sample(fixture, params, no_prompt).await);
    }

    for (name, error) in [
        ("confirmation_declined", OperatorConfirmError::Declined),
        (
            "confirmation_timed_out",
            OperatorConfirmError::PresenceTimedOut,
        ),
        ("confirmation_busy", OperatorConfirmError::PresenceBusy),
        (
            "confirmation_backoff_with_retry_after",
            OperatorConfirmError::Backoff {
                retry_after_ms: Some(5_000),
            },
        ),
        (
            "confirmation_backoff_without_retry_after",
            OperatorConfirmError::Backoff {
                retry_after_ms: None,
            },
        ),
    ] {
        cases.insert(
            name.into(),
            sample(Some(&f), choose_peer.clone(), || async { Err(error) }).await,
        );
    }

    for (name, params) in [
        ("choose_paired_computer", choose_peer.clone()),
        ("choose_self", self_selector),
        ("clear_hub", clear),
    ] {
        cases.insert(
            name.into(),
            sample(Some(&f), params, || async { Ok(()) }).await,
        );
    }

    let before = f.shared.store.hub_read().unwrap();
    cases.insert(
        "pairing_changed_during_confirmation".into(),
        sample(Some(&f), choose_peer, || async {
            f.shared.store.roster_delete(peer).unwrap();
            f.runtime.refresh_roster_from_store().await;
            Ok(())
        })
        .await,
    );
    assert_eq!(f.shared.store.hub_read().unwrap(), before);

    let vectors =
        json!({"version": "hub-set-v4", "operation": crate::HUB_SET_OPERATION, "cases": cases});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    if let Some(output) = std::env::var_os("HUB_SET_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &bytes).unwrap();
    } else {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/hub-set-v4/cases.json");
        assert_eq!(
            current_sample_wording(std::fs::read_to_string(path).unwrap()),
            bytes
        );
    }
}

pub(crate) fn current_sample_wording(mut published: String) -> String {
    // Keep the published samples intact and compare all their fields after
    // translating just the older wording.
    for name in ["Studio", "Workshop", "Attic"] {
        published = published.replace(
            &format!(r#"Make \"{name}\" the hub for all your computers?"#),
            &format!(r#"Make \"{name}\" the main computer for all your computers?"#),
        );
    }
    for name in ["Studio", "Attic"] {
        published = published.replace(
            &format!(r#"Stop joining \"{name}\" and use this computer's own hub again? Your other computers don't change."#),
            &format!(r#"Don't sync this computer with \"{name}\" after all? It goes on with what it had before. Your other computers don't change."#),
        );
    }
    for (old, new) in [
        ("Stop using a hub for your computers?", "Go on without a main computer? Your computers then don't stay in sync."),
        ("Make this computer use the other computer as its hub? Your other computers don't change.", "Keep this computer in sync with the other computer from now on? Your other computers don't change."),
        ("The hub is unchanged.", "Nothing has changed."),
        ("This computer's hub is unchanged.", "Nothing has changed."),
        ("the pairing doesn't cover this hub choice; confirm it", "The pairing doesn't cover this choice of the main computer. Confirm it."),
        ("a computer was paired; confirm the hub choice", "A computer was paired. Confirm which one should be the main computer."),
        ("hub choice is not ready", "This computer isn't ready to choose a main computer. Try again."),
        ("hub must be a paired computer", "The main computer must be a paired computer."),
        ("Update Connected Devices before using another computer's hub.", "Update Connected Devices before you sync with another computer."),
        ("The other computer uses its own hub alone, so others can't join it. Choose another computer.", "The other computer doesn't sync with other computers. Choose another one."),
        ("The other computer doesn't say which hub it uses. On that computer, set the hub again by its fingerprint and confirm it, then try again.", "The other computer doesn't say which one is its main computer. Choose its main computer again there, by its fingerprint, and confirm it. Then try again."),
        ("This computer uses its own hub alone.", "This computer is its own main computer."),
        ("The hubs needed to cancel this join are not ready. Try again.", "This computer isn't ready to cancel the join. Try again."),
        ("CortexKit could not report the hubs needed to cancel this join.", "CortexKit couldn't say whether this join can be cancelled. Try again."),
        ("This computer could not confirm the same join and hubs. Try again.", "This computer couldn't confirm what would change if it stopped syncing. Try again."),
        ("Other computers still use this computer's own hub.", "Other computers still sync through this computer. To make it the main computer again, run ck hub move with this computer's name."),
        ("CortexKit could not read this computer's own hub.", "CortexKit couldn't read what this computer had before."),
    ] {
        published = published.replace(old, new);
    }
    published
}

#[test]
fn hub_conflict_names_paired_computer_hub() {
    // The announcing computer chose itself as the hub. The card shows the
    // same name as the devices[] row beside it, not only the fingerprint.
    let peer_key = peer();
    let f = crate::sharing::tests::setup(peer_key);
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    receive(
        &f,
        peer_key,
        announcement(&peer_key.fingerprint(), 2, &peer_key.fingerprint()),
    );
    let inventory = f.runtime.devices_read().unwrap();
    let row = &inventory["devices"][0];
    let paired_name = row["name"].as_str().unwrap().to_owned();
    assert_ne!(paired_name, peer_key.fingerprint());
    assert_eq!(
        row["hub_conflict"],
        json!({
            "their_hub_fingerprint": peer_key.fingerprint(),
            "their_hub_name": paired_name,
        })
    );
}

#[test]
fn hub_conflict_names_hub_known_only_from_account_device_list() {
    // Their hub is a third computer this computer is not paired with. The
    // account device list names it Workshop, so the card shows Workshop.
    let peer_key = peer();
    let f = crate::sharing::tests::setup(peer_key);
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    let hub = PublicKey::from_hex(&"43".repeat(32)).unwrap();
    receive(
        &f,
        peer_key,
        announcement(&hub.fingerprint(), 4, &peer_key.fingerprint()),
    );
    f.shared
        .store
        .rdv_apply_authoritative_registry_row_with_name(
            (hub, &[], None, None, false),
            1,
            Some("linux"),
            Some("Workshop"),
        )
        .unwrap();
    let inventory = f.runtime.devices_read().unwrap();
    assert_eq!(
        inventory["devices"][0]["hub_conflict"],
        json!({
            "their_hub_fingerprint": hub.fingerprint(),
            "their_hub_name": "Workshop",
        })
    );
}

#[test]
fn hub_conflict_omits_name_when_hub_unknown() {
    // Their hub is neither a paired computer nor in the account device list.
    // The conflict keeps only the fingerprint; the fingerprint is never used
    // as a name.
    let peer_key = peer();
    let f = crate::sharing::tests::setup(peer_key);
    let own = f.shared.keypair.public().fingerprint();
    f.shared.store.hub_set(Some(&own), &own, None).unwrap();
    let hub = PublicKey::from_hex(&"43".repeat(32)).unwrap();
    receive(
        &f,
        peer_key,
        announcement(&hub.fingerprint(), 4, &peer_key.fingerprint()),
    );
    let inventory = f.runtime.devices_read().unwrap();
    let conflict = &inventory["devices"][0]["hub_conflict"];
    assert_eq!(
        conflict,
        &json!({"their_hub_fingerprint": hub.fingerprint()})
    );
    assert!(conflict.get("their_hub_name").is_none());
}

#[tokio::test]
async fn hub_conflict_name_change_sends_watch_notice() {
    // Adding only the account device list name for their hub sends a fresh
    // devices_watch snapshot carrying that name.
    let peer_key = peer();
    let f = crate::sharing::tests::setup(peer_key);
    let store = &f.shared.store;
    let own = f.shared.keypair.public().fingerprint();
    store.hub_set(Some(&own), &own, None).unwrap();
    let hub = PublicKey::from_hex(&"43".repeat(32)).unwrap();
    let (send, mut notices) = tokio::sync::mpsc::unbounded_channel::<Value>();
    let runtime = f.runtime.clone();
    let watch = tokio::spawn(async move {
        crate::devices_watch::serve(
            Some(&runtime),
            Some(&Principal::Direct),
            &json!({"method": "callosum.devices_watch", "params": {}}),
            None,
            || Some(vec![]),
            |bytes| std::future::ready(send.send(serde_json::from_slice(&bytes).unwrap()).is_ok()),
            std::future::pending(),
            std::time::Duration::from_millis(10),
        )
        .await
    });
    let first = next_hub_event(&mut notices).await;
    assert!(first["devices"][0].get("hub_conflict").is_none());
    receive(
        &f,
        peer_key,
        announcement(&hub.fingerprint(), 4, &peer_key.fingerprint()),
    );
    let unnamed = next_hub_event(&mut notices).await;
    assert_eq!(
        unnamed["devices"][0]["hub_conflict"],
        json!({"their_hub_fingerprint": hub.fingerprint()})
    );
    store
        .rdv_apply_authoritative_registry_row_with_name(
            (hub, &[], None, None, false),
            1,
            Some("linux"),
            Some("Workshop"),
        )
        .unwrap();
    let named = next_hub_event(&mut notices).await;
    assert_eq!(
        named["devices"][0]["hub_conflict"],
        json!({
            "their_hub_fingerprint": hub.fingerprint(),
            "their_hub_name": "Workshop",
        })
    );
    assert_eq!(named["hub"], unnamed["hub"]);
    watch.abort();
    assert!(watch.await.unwrap_err().is_cancelled());
}
