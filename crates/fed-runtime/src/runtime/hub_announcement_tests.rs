use super::*;

#[tokio::test]
async fn conflicting_hub_hello_does_not_rotate_sessions_or_latch_the_peer_pin() {
    use fed_core::frame::{HelloAnnouncement, HubAnnouncement, HubChoice, HubPin};

    let remote = DeviceKeypair::generate().unwrap().public();
    let node = node("held-hub-announcement", Some(ID_LOCAL), &[(remote, None)]);
    node.set_class(remote, DeviceClass::Computer);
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
    node.stop();
}

#[tokio::test]
async fn a_pin_only_change_on_a_non_hub_wakes_the_watch_without_rotating_sessions() {
    use fed_core::frame::{HelloAnnouncement, HubAnnouncement, HubChoice, HubPin};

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
        drop(manager);
        node.stop();
    }
}
