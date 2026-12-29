use super::*;
use fed_core::frame::{HubAnnouncement, HubChoice, HubPin};
use serde_json::{json, Value};

#[cfg(test)]
mod released_hello {
    include!("released_hub_hello_tests.rs");
}

#[tokio::test]
async fn conflicting_hub_hello_does_not_rotate_sessions_or_latch_the_peer_pin() {
    let remote_keys = DeviceKeypair::generate().unwrap();
    let remote = remote_keys.public();
    let mut node = node("held-hub-announcement", Some(ID_LOCAL), &[(remote, None)]);
    node.set_class(remote, DeviceClass::Computer);
    let manager = node.manager_for(remote);
    let store = &node.shared.store;
    node.runtime
        .publish_roster_entry_startup(remote, store.roster_entry(remote).unwrap().unwrap());
    let own = node.keypair.public().fingerprint();
    store.hub_set(Some(&own), &own, None).unwrap();
    let old = store.hub_read().unwrap();
    let sessions = node.shared.health.own_record_sessions();
    let generation = sessions.generation();
    let their_hub = remote.fingerprint();
    SessionPreparation::record_peer_announcement_blocking(
        &node.shared,
        node.shared.profile.peer_by_key(&remote).unwrap(),
        &node.admission(remote),
        store.roster_ceremony_counter(remote).unwrap(),
        store.hub_hello_attempt(remote).unwrap(),
        &HelloAnnouncement {
            hub: Some(HubAnnouncement {
                choice: HubChoice {
                    kind: "computer".into(),
                    fingerprint: Some(their_hub.clone()),
                    generation: 12,
                    set_by: their_hub.clone(),
                },
                pin: Some(HubPin {
                    spki_sha256: "ee".repeat(32),
                    leaf_port: 7422,
                }),
            }),
            ..Default::default()
        },
    );
    assert_eq!(
        sessions.generation(),
        generation,
        "only an effective hub change rotates sessions"
    );
    assert_eq!(store.hub_read().unwrap(), old);
    assert_eq!(
        node.runtime.devices_read().unwrap()["devices"][0]["hub_conflict"],
        serde_json::json!({"their_hub_fingerprint": their_hub, "their_hub_name": "p0"})
    );

    let mut header: Value = serde_json::from_slice(&fed_core::session::encode_hello(
        &remote_params(),
        &HelloAnnouncement::default(),
    ))
    .unwrap();
    header["hub"] = json!({"choice": "malformed"});
    let (prepared, _) = session(
        &manager,
        &node.keypair,
        &remote_keys,
        RemoteHello::Raw(serde_json::to_vec(&header).unwrap()),
    )
    .await;
    assert!(!prepared);
    assert!(node.runtime.devices_read().unwrap()["devices"][0]
        .get("hub_conflict")
        .is_some());

    header["hub_detached"] = json!(true);
    let (prepared, _) = session(
        &manager,
        &node.keypair,
        &remote_keys,
        RemoteHello::Raw(serde_json::to_vec(&header).unwrap()),
    )
    .await;
    assert!(prepared);
    assert!(node.runtime.devices_read().unwrap()["devices"][0]
        .get("hub_conflict")
        .is_none());
    assert_eq!(store.hub_read().unwrap(), old);
    assert_eq!(sessions.generation(), generation);
    drop(manager);
    node.stop();
}

#[tokio::test]
async fn a_pin_only_change_on_a_non_hub_wakes_the_watch_without_rotating_sessions() {
    let remote = DeviceKeypair::generate().unwrap().public();
    let node = node("pin-only-hub-change", Some(ID_LOCAL), &[(remote, None)]);
    node.set_class(remote, DeviceClass::Computer);
    let store = &node.shared.store;
    node.runtime
        .publish_roster_entry_startup(remote, store.roster_entry(remote).unwrap().unwrap());
    let hub = remote.fingerprint();
    let from_hub = |spki: &str| HelloAnnouncement {
        hub: Some(HubAnnouncement {
            choice: HubChoice {
                kind: "computer".into(),
                fingerprint: Some(hub.clone()),
                generation: 1,
                set_by: hub.clone(),
            },
            pin: Some(HubPin {
                spki_sha256: spki.repeat(32),
                leaf_port: 7422,
            }),
        }),
        ..Default::default()
    };
    let record = |announced: &HelloAnnouncement| {
        SessionPreparation::record_peer_announcement_blocking(
            &node.shared,
            node.shared.profile.peer_by_key(&remote).unwrap(),
            &node.admission(remote),
            store.roster_ceremony_counter(remote).unwrap(),
            store.hub_hello_attempt(remote).unwrap(),
            announced,
        )
    };
    let sessions = node.shared.health.own_record_sessions();
    let generation = sessions.generation();
    record(&from_hub("ab"));
    assert_eq!(
        sessions.generation(),
        generation + 1,
        "a new hub choice changes this computer's hello, so sessions rotate"
    );

    let mut revision = store.management_signals.subscribe_hub();
    revision.borrow_and_update();
    record(&from_hub("cd"));
    assert_eq!(
        store.hub_read().unwrap().unwrap().pin.unwrap().spki_sha256,
        "cd".repeat(32)
    );
    assert!(
        revision.has_changed().unwrap(),
        "the hub watch still wakes for the new pin"
    );
    assert_eq!(
        sessions.generation(),
        generation + 1,
        "a computer that is not the hub never announces the pin, so a pin change rotates nothing"
    );
    node.stop();
}

#[tokio::test]
async fn emitted_hello_hub_is_computer_only_and_failed_identity_reads_keep_the_announced_pin() {
    struct Restarting;
    #[async_trait::async_trait]
    impl crate::subc::LocalManagementCall for Restarting {
        async fn call_management(
            &self,
            _: &str,
            _: Vec<u8>,
            _: Duration,
        ) -> Result<Vec<u8>, String> {
            Err("ckbus is restarting".into())
        }
    }
    for class in [
        None,
        Some(DeviceClass::Phone),
        Some(DeviceClass::Sim),
        Some(DeviceClass::App),
        Some(DeviceClass::Computer),
    ] {
        let remote = DeviceKeypair::generate().unwrap();
        let mut node = node(
            &format!("emit-hub-{class:?}"),
            Some(ID_LOCAL),
            &[(remote.public(), None)],
        );
        if let Some(class) = class {
            node.set_class(remote.public(), class);
        }
        let own = node.keypair.public().fingerprint();
        node.shared.store.hub_set(Some(&own), &own, None).unwrap();
        node.shared
            .store
            .hub_update_local_pin(
                &own,
                Some(fed_core::frame::HubPin {
                    spki_sha256: "ab".repeat(32),
                    leaf_port: 7422,
                }),
            )
            .unwrap();
        assert!(refresh_hub_identity(&node.shared, &Restarting)
            .await
            .is_err());
        let manager = node.manager_for(remote.public());
        let announce = manager
            .preparation_context()
            .local_announcement()
            .await
            .unwrap();
        assert!(!announce.hub_detached);
        if class == Some(DeviceClass::Computer) {
            assert_eq!(announce.hub, node.shared.store.hub_read().unwrap());
            assert!(announce.hub.unwrap().pin.is_some());
            node.shared
                .store
                .hub_set(Some(&remote.public().fingerprint()), &own, None)
                .unwrap();
            node.shared
                .store
                .hub_update_local_pin(
                    &remote.public().fingerprint(),
                    Some(fed_core::frame::HubPin {
                        spki_sha256: "cd".repeat(32),
                        leaf_port: 7422,
                    }),
                )
                .unwrap();
            assert!(
                manager
                    .preparation_context()
                    .local_announcement()
                    .await
                    .unwrap()
                    .hub
                    .unwrap()
                    .pin
                    .is_none(),
                "a computer never vouches for another hub's pin"
            );
        } else {
            assert!(
                announce.hub.is_none(),
                "noncomputer class {class:?} must not receive hub state"
            );
        }
        let retained = node.shared.store.hub_read().unwrap();
        detach_for_hello_test(&node);
        let announce = manager
            .preparation_context()
            .local_announcement()
            .await
            .unwrap();
        assert!(announce.hub.is_none(), "detachment announces no hub or pin");
        assert_eq!(announce.hub_detached, class == Some(DeviceClass::Computer));
        assert_eq!(node.shared.store.hub_read().unwrap(), retained);
        drop(manager);
        node.stop();
    }
}

fn detach_for_hello_test(node: &Node) {
    rusqlite::Connection::open(store_path(&node.root))
        .unwrap()
        .execute_batch(
            "INSERT INTO hub_detachment (singleton, previous_generation, finalized)
             VALUES (1, '007', 1)",
        )
        .unwrap();
    assert!(node
        .shared
        .store
        .hub_update_local_pin(
            &node.keypair.public().fingerprint(),
            Some(HubPin {
                spki_sha256: "cd".repeat(32),
                leaf_port: 7422,
            }),
        )
        .unwrap());
}

#[tokio::test]
async fn released_peer_keeps_its_choice_when_it_reads_the_detached_hello() {
    let remote_keypair = DeviceKeypair::generate().unwrap();
    let remote = remote_keypair.public();
    let mut sender = node("detached-hello-sender", Some(ID_LOCAL), &[(remote, None)]);
    sender.set_class(remote, DeviceClass::Computer);
    let sender_keypair = Arc::clone(&sender.keypair);
    let sender_key = sender_keypair.public();
    let own = sender_key.fingerprint();
    let peer = node(
        "detached-hello-released-peer",
        Some(ID_X),
        &[(sender_key, None)],
    );
    peer.set_class(sender_key, DeviceClass::Computer);
    let mut peer_db = rusqlite::Connection::open(store_path(&peer.root)).unwrap();
    let mut merge = |bytes: &[u8]| {
        let incoming = released_hello::announcement(bytes).unwrap();
        let tx = peer_db.transaction().unwrap();
        released_hello::merge(&tx, sender_key, incoming.as_ref()).unwrap();
        tx.commit().unwrap();
        incoming
    };
    let manager = sender.manager_for(remote);
    let capture = || async {
        let (send, read) = tokio::sync::oneshot::channel();
        let (prepared, _) = session(
            &manager,
            &sender_keypair,
            &remote_keypair,
            RemoteHello::Capture(send),
        )
        .await;
        assert!(prepared);
        read.await.unwrap()
    };
    let local_store = &sender.shared.store;
    local_store.hub_set(Some(&own), &own, None).unwrap();
    let ordinary = capture().await;
    let mut nested: Value = serde_json::from_slice(&ordinary).unwrap();
    assert!(nested.get("hub_detached").is_none());
    nested["hub"]["hub_detached"] = json!(true);
    assert_eq!(
        released_hello::announcement(&serde_json::to_vec(&nested).unwrap()),
        Err("fed_limits_unsupported"),
        "the released reader would refuse a marker inside hub"
    );
    let before = merge(&ordinary).unwrap();
    assert_eq!(peer.shared.store.hub_read().unwrap(), Some(before.clone()));
    assert_eq!(peer.shared.store.hub_joined().unwrap(), vec![sender_key]);

    local_store
        .hub_set(Some(&remote.fingerprint()), &own, None)
        .unwrap();
    let retained = local_store.hub_read().unwrap().unwrap();
    let would_move_peer = capture().await;
    detach_for_hello_test(&sender);

    let detached = capture().await;
    let doc: Value = serde_json::from_slice(&detached).unwrap();
    assert_eq!(doc.get("hub_detached"), Some(&json!(true)));
    assert!(doc.get("hub").is_none());
    assert!(merge(&detached).is_none());
    assert_eq!(peer.shared.store.hub_read().unwrap(), Some(before));
    assert_eq!(peer.shared.store.hub_joined().unwrap(), vec![sender_key]);

    // The same peer would follow the retained choice had that hello been sent.
    merge(&would_move_peer).unwrap();
    assert_eq!(peer.shared.store.hub_read().unwrap(), Some(retained));
    drop(manager);
    sender.stop();
    peer.stop();
}

fn name_hub_computers(node: &Node, computers: &[(PublicKey, &str)]) {
    crate::store::device_configuration_cli_write(&store_path(&node.root), |config| {
        for &(key, name) in computers {
            if let Some(device) = config.devices.iter_mut().find(|row| row.public_key == key) {
                device.name = name.into();
            } else {
                config.devices.push(crate::store::PairedDevice {
                    public_key: key,
                    name: name.into(),
                    address: None,
                    bind_session: "personal".into(),
                    permission_group: None,
                });
            }
        }
        Ok(())
    })
    .unwrap();
    for &(key, _) in computers {
        node.set_class(key, DeviceClass::Computer);
    }
}

fn hub_choice(fingerprint: Option<&str>, generation: u64, set_by: &str) -> HubChoice {
    HubChoice {
        kind: if fingerprint.is_some() {
            "computer"
        } else {
            "none"
        }
        .into(),
        fingerprint: fingerprint.map(str::to_owned),
        generation,
        set_by: set_by.into(),
    }
}

#[tokio::test]
async fn hub_notice_names_the_computers_without_taking_the_senders_word_as_proof() {
    let [studio, den, laptop, workshop, unknown] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    let node = node(
        "hub-notice-text",
        Some(ID_LOCAL),
        &[(studio, None), (den, None), (laptop, None)],
    );
    name_hub_computers(
        &node,
        &[(studio, "studio"), (den, "den"), (laptop, "laptop")],
    );
    let store = &node.shared.store;
    for (key, name) in [(laptop, "account laptop name"), (workshop, "workshop")] {
        store
            .rdv_apply_authoritative_registry_row_with_name(
                (key, &[], None, None, false),
                1,
                Some("linux"),
                Some(name),
            )
            .unwrap();
    }
    let own = node.keypair.public().fingerprint();
    let studio = studio.fingerprint();
    let den = den.fingerprint();
    let laptop = laptop.fingerprint();
    let workshop = workshop.fingerprint();
    let unknown = unknown.fingerprint();
    let advice = "If that wasn't you, change it back under Computers in Alfonso or with `ck hub move`, and unpair";
    let from_studio = format!("{advice} “studio”.");
    let from_den = format!("“den” told this computer. {advice} “den”.");
    let unknown_hub =
        format!("“studio” made “{unknown}” the main computer for all your computers.");

    for (story, hub, sender, setter, title, body) in [
        (
            "studio chooses laptop",
            Some(laptop.as_str()),
            &studio,
            &studio,
            "“studio” made “laptop” the main computer for all your computers.",
            &from_studio,
        ),
        (
            "den forwards studio's choice",
            Some(laptop.as_str()),
            &den,
            &studio,
            "“studio” made “laptop” the main computer for all your computers.",
            &from_den,
        ),
        (
            "den says this computer chose",
            Some(laptop.as_str()),
            &den,
            &own,
            "“laptop” is now the main computer for all your computers.",
            &from_den,
        ),
        (
            "den names an unknown setter",
            Some(laptop.as_str()),
            &den,
            &unknown,
            "“laptop” is now the main computer for all your computers.",
            &from_den,
        ),
        (
            "studio clears the choice",
            None,
            &studio,
            &studio,
            "“studio” chose that your computers have no main computer.",
            &from_studio,
        ),
        (
            "den forwards a clear without a known setter",
            None,
            &den,
            &unknown,
            "Your computers have no main computer any more.",
            &from_den,
        ),
        (
            "studio chooses this computer",
            Some(own.as_str()),
            &studio,
            &studio,
            "“studio” made this computer the main computer for all your computers.",
            &from_studio,
        ),
        (
            "den forwards a choice of this computer with no known setter",
            Some(own.as_str()),
            &den,
            &unknown,
            "This computer is now the main computer for all your computers.",
            &from_den,
        ),
        (
            "studio chooses a computer only named in the account",
            Some(workshop.as_str()),
            &studio,
            &studio,
            "“studio” made “workshop” the main computer for all your computers.",
            &from_studio,
        ),
        (
            "studio chooses a computer that has no name here",
            Some(unknown.as_str()),
            &studio,
            &studio,
            &unknown_hub,
            &from_studio,
        ),
    ] {
        let choice = hub_choice(hub, 2, setter);
        let notice =
            crate::runtime::hub_notice::parameters(store, &own, sender, "profile name", &choice);
        assert_eq!(notice["title"], title, "{story}");
        assert_eq!(notice["body"], body.as_str(), "{story}");
        assert_eq!(notice["key"], "hub-chosen", "{story}");
        assert_eq!(notice["severity"], "attention", "{story}");
    }
    node.stop();
}

struct HubNoticeRecipient(mpsc::UnboundedSender<Value>);

#[async_trait::async_trait]
impl crate::subc::LocalManagementCall for HubNoticeRecipient {
    async fn call_management(
        &self,
        module: &str,
        body: Vec<u8>,
        _: Duration,
    ) -> Result<Vec<u8>, String> {
        assert_eq!(module, "prefrontal");
        self.0.send(serde_json::from_slice(&body).unwrap()).unwrap();
        Ok(br#"{"result":{}}"#.to_vec())
    }
}

async fn waiting_hub_notice(store: &FedStore, title: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let waiting = store.waiting_notices().unwrap();
            if let [notice] = &waiting[..] {
                if notice["title"] == title {
                    return notice.clone();
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the hub-change notice did not reach the waiting queue")
}

#[tokio::test]
async fn hub_notice_from_a_peer_hello_reaches_agent_coordination_after_it_starts() {
    let remote = DeviceKeypair::generate().unwrap();
    let studio = remote.public();
    let laptop = DeviceKeypair::generate().unwrap().public();
    let mut node = node(
        "hub-notice-session",
        Some(ID_LOCAL),
        &[(studio, None), (laptop, None)],
    );
    name_hub_computers(&node, &[(studio, "studio"), (laptop, "laptop")]);
    let manager = node.manager_for(studio);
    let store = &node.shared.store;
    let studio = studio.fingerprint();
    let laptop = laptop.fingerprint();
    let own = node.keypair.public().fingerprint();

    for (fingerprint, generation) in [
        (Some(studio.as_str()), 1),
        (Some(laptop.as_str()), 3),
        (None, 4),
    ] {
        let choice = hub_choice(fingerprint, generation, &studio);
        let (prepared, remote_view) = session(
            &manager,
            &node.keypair,
            &remote,
            RemoteHello::Announce(HelloAnnouncement {
                hub: Some(HubAnnouncement {
                    choice: choice.clone(),
                    pin: None,
                }),
                ..Default::default()
            }),
        )
        .await;
        assert!(prepared && remote_view.unwrap().is_ok());
        assert_eq!(store.hub_read().unwrap().unwrap().choice, choice);
        match generation {
            1 => {
                // First this computer learns the hub, then the person clears it here.
                // Neither is a move made by a peer from a choice already stored here.
                assert!(store.hub_set(None, &own, None).unwrap());
                assert!(store
                    .hub_read()
                    .unwrap()
                    .unwrap()
                    .choice
                    .fingerprint
                    .is_none());
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert!(store.waiting_notices().unwrap().is_empty());
            }
            3 => {
                // Agent Coordination is down. The session prepared anyway and the
                // notice that Studio chose a hub from "none" waits in the store.
                let waiting = waiting_hub_notice(
                    store,
                    "“studio” made “laptop” the main computer for all your computers.",
                )
                .await;
                assert_eq!(waiting["key"], "hub-chosen");
            }
            _ => {}
        }
    }

    // Studio clears the hub before the first notice was taken. Only the newer
    // notice is sent when Agent Coordination comes up.
    let latest = waiting_hub_notice(
        store,
        "“studio” chose that your computers have no main computer.",
    )
    .await;
    let (_modules, registration) = watch::channel(None);
    let (posts, mut received) = mpsc::unbounded_channel();
    let delivery = tokio::spawn(crate::notice::deliver_waiting(
        store.clone(),
        Arc::new(HubNoticeRecipient(posts)),
        registration,
        node.shared.shutdown.clone(),
    ));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(30), received.recv())
            .await
            .unwrap()
            .unwrap(),
        json!({"method": "notice.post", "params": latest}),
    );
    assert_eq!(latest["severity"], "attention");
    assert_eq!(latest["key"], "hub-chosen");
    assert_eq!(latest["body"], "If that wasn't you, change it back under Computers in Alfonso or with `ck hub move`, and unpair “studio”.");
    assert!(latest["client_id"]
        .as_str()
        .is_some_and(|id| !id.is_empty()));
    tokio::time::timeout(Duration::from_secs(30), async {
        while !store.waiting_notices().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the notice was taken but was not removed from the waiting queue");
    node.stop();
    delivery.await.unwrap();
}
