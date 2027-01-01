use super::*;
use fed_core::frame::{HubAnnouncement, HubChoice, HubPin, LetsYouAdd};
use serde_json::{json, Value};
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};

#[cfg(test)]
mod released_hello {
    include!("released_hub_hello_tests.rs");
}

#[cfg(test)]
mod activation {
    include!("hub_activation_tests.rs");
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
        let store = Arc::clone(&node.shared.store);
        let remote_key = remote.public();
        if let Some((generation, expected)) = store.remote_pair_permission(remote_key).unwrap() {
            assert!(store
                .remote_pair_permission_set(
                    remote_key,
                    generation,
                    expected,
                    crate::store::RemotePairPermission {
                        phone: true,
                        app: true,
                        computer: true,
                        one_app: false,
                    }
                )
                .unwrap());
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
            .unwrap()
            .unwrap()
            .announcement;
        assert!(!announce.hub_detached);
        assert_eq!(
            announce.lets_you_add.map(LetsYouAdd::classes),
            (class == Some(DeviceClass::Computer)).then_some(vec!["app", "computer", "phone"]),
            "outgoing claim for {class:?}",
        );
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
                    .unwrap()
                    .announcement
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
            .unwrap()
            .unwrap()
            .announcement;
        assert!(announce.hub.is_none(), "detachment announces no hub or pin");
        assert_eq!(announce.hub_detached, class == Some(DeviceClass::Computer));
        assert_eq!(node.shared.store.hub_read().unwrap(), retained);

        if matches!(
            class,
            Some(DeviceClass::Computer | DeviceClass::Phone | DeviceClass::App)
        ) {
            let attempt = store.hub_hello_attempt(remote_key).unwrap();
            let (raw, wire, _) = stage_hub_hello(
                &manager,
                &remote,
                &HelloAnnouncement {
                    lets_you_add: Some(LetsYouAdd {
                        phone: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                attempt,
                true,
                CarrierKind::Tcp,
            )
            .await;
            let prepared =
                tokio::time::timeout(Duration::from_secs(30), manager.prepare_session(raw))
                    .await
                    .unwrap()
                    .expect("claim never refuses a hello");
            assert_eq!(
                prepared
                    .negotiated
                    .peer_announcement
                    .lets_you_add
                    .map(LetsYouAdd::classes),
                (class == Some(DeviceClass::Computer)).then_some(vec!["phone"])
            );
            drop((prepared, wire));
        }

        if class == Some(DeviceClass::Computer) {
            let db = rusqlite::Connection::open(store_path(&node.root)).unwrap();
            let set_trust = |provenance, resync_required| {
                assert_eq!(db.execute(
                    "UPDATE roster SET provenance = ?2, resync_required = ?3 WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![remote_key.to_hex(), provenance, resync_required],
                ).unwrap(), 1);
            };
            for (provenance, held, expected) in [
                ("local_verified", true, None),
                ("org_member", false, None),
                ("local_verified", false, Some(LetsYouAdd::default())),
            ] {
                set_trust(provenance, held);
                // The session may still have the older computer roster entry.
                let prepared = manager
                    .preparation_context()
                    .local_announcement()
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    prepared.announcement.lets_you_add, expected,
                    "{provenance}, held={held}"
                );
            }
            store
                .observe_sql_for_test(|ctx| {
                    use rusqlite::hooks::{AuthAction, Authorization};
                    if matches!(
                        ctx.action,
                        AuthAction::Read {
                            table_name: "remote_pair_permissions",
                            ..
                        }
                    ) {
                        Authorization::Deny
                    } else {
                        Authorization::Allow
                    }
                })
                .unwrap();
            let unreadable = manager
                .preparation_context()
                .local_announcement()
                .await
                .unwrap()
                .unwrap();
            assert!(unreadable.announcement.lets_you_add.is_none());
            assert!(unreadable.announcement.hub_detached);
        }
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

/// Gate a post-Noise stream at its first hello write (or immediately after
/// accepting one byte). A read notice lets the remote withhold its own hello.
struct HelloGate {
    stream: DuplexStream,
    reading: Option<oneshot::Sender<()>>,
    writing: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    release: Option<oneshot::Receiver<()>>,
    send_first_byte: bool,
}

impl AsyncRead for HelloGate {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(reading) = self.reading.take() {
            reading.send(()).unwrap();
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for HelloGate {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.send_first_byte {
            self.send_first_byte = false;
            let result = Pin::new(&mut self.stream).poll_write(cx, &buf[..1]);
            assert!(matches!(result, Poll::Ready(Ok(1))));
            return result;
        }
        if let Some((writing, release)) = self.writing.take() {
            writing.send(()).unwrap();
            self.release = Some(release);
        }
        if let Some(release) = &mut self.release {
            if Pin::new(release).poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.release = None;
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, Debug)]
enum HelloPause {
    DialReading,
    DialWriting,
    AcceptWriting,
    AcceptAfterFirstByte,
}

fn commit_test_leave(sender: &Node) {
    use crate::store::{
        HubLeaveBegin, HubLeaveCommit, HubLeaveIntent, HubLeaveStatus, HubLeaveTargetRead,
    };

    let store = &sender.shared.store;
    let own = sender.keypair.public().fingerprint();
    let HubLeaveTargetRead::Remote(target) = store.hub_leave_target(&own).unwrap() else {
        panic!("a leave needs a paired hub with a pin");
    };
    let intent = HubLeaveIntent {
        request_key: "ab".repeat(16),
        join_id: "bc".repeat(16),
        fleet_id: "cd".repeat(16),
        own_hub_id: "de".repeat(32),
        own_generation: Some("007".into()),
        target,
    };
    assert_eq!(
        store.hub_leave_begin(&own, &intent).unwrap(),
        HubLeaveBegin::Saved
    );
    assert_eq!(
        store
            .hub_leave_commit(&own, &intent, &"ef".repeat(16), "007")
            .unwrap(),
        HubLeaveCommit::Saved
    );
    let HubLeaveStatus::Pending {
        role_revision,
        leave,
    } = store.hub_leave_status().unwrap()
    else {
        panic!("the committed leave must await finalization");
    };
    assert!(store.hub_leave_finish(role_revision, &leave).unwrap());
}

#[derive(Clone, Copy, Debug)]
enum DuringHello {
    Unchanged,
    MergeClear,
    SelectAnother,
    PairAgain,
    Leave,
    LeaveAndRejoin,
}

#[tokio::test]
async fn hello_send_fence_never_delivers_a_stale_choice_before_the_first_byte() {
    use DuringHello::*;
    use HelloPause::*;

    let cases = [DialReading, DialWriting, AcceptWriting]
        .into_iter()
        .flat_map(|pause| {
            [
                Unchanged,
                MergeClear,
                SelectAnother,
                PairAgain,
                Leave,
                LeaveAndRejoin,
            ]
            .map(|change| (pause, change))
        })
        .chain([(AcceptAfterFirstByte, Leave)]);
    for (pause, change) in cases {
        let context = (pause, change);
        let remote_keys = DeviceKeypair::generate().unwrap();
        let remote_key = remote_keys.public();
        let hub_keys = DeviceKeypair::generate().unwrap();
        let hub_key = hub_keys.public();
        let hub_fp = hub_key.fingerprint();
        let other_keys = DeviceKeypair::generate().unwrap();
        let other_key = other_keys.public();
        let other_fp = other_key.fingerprint();
        let mut sender = node(
            &format!("send-hello-{context:?}"),
            Some(ID_LOCAL),
            &[
                (remote_key, Some(ID_X)),
                (hub_key, Some(ID_Y)),
                (other_key, Some(ID_Z)),
            ],
        );
        name_hub_computers(
            &sender,
            &[(remote_key, "Quay"), (hub_key, "Hub"), (other_key, "Other")],
        );
        let own_key = sender.keypair.public();
        let own = own_key.fingerprint();
        let peer = node(
            &format!("receive-hello-{context:?}"),
            Some(ID_X),
            &[(own_key, None)],
        );
        peer.set_class(own_key, DeviceClass::Computer);
        let store = Arc::clone(&sender.shared.store);
        store.hub_set(Some(&own), &own, None).unwrap();
        let old = store.hub_read().unwrap();
        let peer_db = rusqlite::Connection::open(store_path(&peer.root)).unwrap();
        released_hello::merge(&peer_db, own_key, old.as_ref()).unwrap();
        assert_eq!(peer.shared.store.hub_read().unwrap(), old);
        assert_eq!(peer.shared.store.hub_joined().unwrap(), vec![own_key]);
        store.hub_set(Some(&hub_fp), &own, None).unwrap();
        let choice = store.hub_read().unwrap().unwrap().choice;
        let announced = HubAnnouncement {
            choice: choice.clone(),
            pin: Some(HubPin {
                spki_sha256: "bf".repeat(32),
                leaf_port: 7422,
            }),
        };
        let hub_manager = sender.manager_for(hub_key);
        let other_manager = sender.manager_for(other_key);
        let manager = sender.manager_for(remote_key);
        prepare_hub_hello(&hub_manager, &hub_keys, Some(announced.clone())).await;
        let suppressed = matches!(change, MergeClear | SelectAnother | PairAgain);
        if suppressed {
            commit_test_leave(&sender);
            rejoin_for_hello_test(&sender, hub_key, &announced);
            prepare_hub_hello(&other_manager, &other_keys, Some(announced.clone())).await;
            let (_, _, bytes) =
                prepare_hub_hello(&manager, &remote_keys, Some(announced.clone())).await;
            assert!(released_hello::announcement(&bytes).unwrap().is_none());
            assert!(store.hub_joined().unwrap().contains(&remote_key));
            let (_, _, bytes) = prepare_hub_hello(&manager, &remote_keys, None).await;
            assert_eq!(
                released_hello::announcement(&bytes)
                    .unwrap()
                    .unwrap()
                    .choice,
                choice
            );
        }
        let would_send = Some(HubAnnouncement { choice, pin: None });
        let capture = store.hub_hello_attempt(remote_key).unwrap();

        let (mut local, mut remote) = tokio::io::duplex(1 << 20);
        let local_keys = Arc::clone(&sender.keypair);
        let remote_keys = Arc::new(remote_keys);
        let dial_reading = matches!(pause, DialReading);
        let pinned = [if matches!(pause, DialReading | DialWriting) {
            own_key
        } else {
            remote_key
        }];
        let (local_noise, remote_noise) = if matches!(pause, DialReading | DialWriting) {
            tokio::join!(
                initiate(&mut local, local_keys, remote_key),
                respond(&mut remote, remote_keys.clone(), &pinned)
            )
        } else {
            tokio::join!(
                respond(&mut local, local_keys, &pinned),
                initiate(&mut remote, remote_keys.clone(), own_key)
            )
        };
        let mut remote_noise = remote_noise.unwrap();
        let (entered, waiting) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let (reading, writing) = if dial_reading {
            (Some(entered), None)
        } else {
            (None, Some((entered, released)))
        };
        let raw = RawConnection {
            stream: Box::new(HelloGate {
                stream: local,
                reading,
                writing,
                release: None,
                send_first_byte: matches!(pause, AcceptAfterFirstByte),
            }),
            noise: local_noise.unwrap(),
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint: RemoteEndpoint::Unknown,
            hub_attempt: capture,
        };
        let sent = matches!(change, Unchanged) || matches!(pause, AcceptAfterFirstByte);
        let remote_side = async {
            let header =
                fed_core::session::encode_hello(&remote_params(), &HelloAnnouncement::default());
            let frame = encode_frame(&header, &[]).unwrap();
            if !dial_reading {
                remote_noise.send_all(&mut remote, &frame).await.unwrap();
            }
            waiting
                .await
                .unwrap_or_else(|_| panic!("hello never reached {context:?}"));
            match change {
                Unchanged => {}
                MergeClear => {
                    let clear = HubAnnouncement {
                        choice: hub_choice(None, announced.choice.generation + 1, &other_fp),
                        pin: None,
                    };
                    prepare_hub_hello(&other_manager, &other_keys, Some(clear.clone())).await;
                    assert_eq!(store.hub_read().unwrap(), Some(clear));
                }
                SelectAnother => {
                    select_for_hello_test(
                        &sender,
                        json!({"fingerprint": other_fp}),
                        true,
                        false,
                        Some(Err(
                            subc_client_rs::OperatorConfirmError::PresenceUnsupportedPlatform,
                        )),
                    )
                    .await;
                    assert_eq!(
                        store.hub_read().unwrap().unwrap().choice.fingerprint,
                        Some(other_fp.clone())
                    );
                }
                PairAgain => {
                    // Retire the remote peer through the running store before
                    // granting a fresh pairing so the pending write sees it.
                    store.roster_delete(remote_key).unwrap();
                    pair(&sender.root, remote_key, Some(ID_X));
                    sender.set_class(remote_key, DeviceClass::Computer);
                    assert_ne!(
                        store.hub_hello_attempt(remote_key).unwrap().pairing,
                        capture.pairing
                    );
                }
                Leave | LeaveAndRejoin => {
                    commit_test_leave(&sender);
                    if matches!(change, LeaveAndRejoin) {
                        rejoin_for_hello_test(&sender, hub_key, &announced);
                    }
                    assert_eq!(store.hub_read().unwrap(), Some(announced.clone()));
                    assert_eq!(
                        store.hub_hello_attempt(remote_key).unwrap().role_revision,
                        capture.role_revision
                            + if matches!(change, LeaveAndRejoin) {
                                2
                            } else {
                                1
                            }
                    );
                }
            }
            if dial_reading {
                remote_noise.send_all(&mut remote, &frame).await.unwrap();
            } else if release.send(()).is_err() {
                // A stale sender can already have closed while the selection
                // was completing. The wire must still contain no bytes.
                assert!(!sent, "the write gate closed early: {context:?}");
            }
            let mut wire = Vec::new();
            remote.read_to_end(&mut wire).await.unwrap();
            wire
        };
        let (prepared, wire) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(
                async { manager.prepare_session(raw).await.is_some() },
                remote_side
            )
        })
        .await
        .expect("hello send test hung");

        if sent {
            assert!(prepared, "{context:?}");
            let mut plaintext = Vec::new();
            remote_noise
                .recv_chunk(&mut wire.as_slice(), &mut plaintext)
                .await
                .unwrap();
            let len = u32::from_le_bytes(plaintext[..4].try_into().unwrap()) as usize;
            let incoming = released_hello::announcement(&plaintext[4..4 + len]).unwrap();
            assert_eq!(incoming, would_send, "{context:?}");
            released_hello::merge(&peer_db, own_key, incoming.as_ref()).unwrap();
        } else {
            assert!(
                wire.is_empty(),
                "stale hello or bye reached the peer: {context:?}"
            );
            assert!(!prepared, "{context:?}");
        }
        assert_eq!(
            peer.shared.store.hub_read().unwrap(),
            if sent { would_send } else { old },
            "{context:?}"
        );
        if suppressed || matches!(change, Leave | LeaveAndRejoin) {
            assert!(
                !store.hub_joined().unwrap().contains(&remote_key),
                "{context:?}"
            );
            let current = store.hub_read().unwrap();
            let conflict = if matches!(change, PairAgain) {
                &other_fp
            } else {
                &hub_fp
            };
            let competing = suppressed.then(|| HubAnnouncement {
                choice: hub_choice(Some(conflict), 99, &remote_key.fingerprint()),
                pin: None,
            });
            let (_, _, bytes) = prepare_hub_hello(&manager, &remote_keys, competing).await;
            let hello = receive_quay_hello(&peer, own_key, true, &bytes);
            assert!(hello.hub.is_none(), "{context:?}");
            if suppressed {
                assert_peer_hub_conflict(&sender, remote_key, conflict);
                assert_eq!(store.hub_read().unwrap(), current);
            }
        }
        drop((manager, hub_manager, other_manager));
        peer.stop();
        sender.stop();
    }
}

#[tokio::test]
async fn hello_send_fence_builds_the_choice_and_alignment_from_one_snapshot() {
    let remote = DeviceKeypair::generate().unwrap().public();
    let replacement = DeviceKeypair::generate().unwrap().public();
    let mut sender = node(
        "hello-alignment-snapshot",
        Some(ID_LOCAL),
        &[(remote, None), (replacement, Some(ID_Y))],
    );
    name_hub_computers(&sender, &[(remote, "Quay"), (replacement, "Other")]);
    let store = Arc::clone(&sender.shared.store);
    let own = sender.keypair.public().fingerprint();
    store.hub_set(Some(&own), &own, None).unwrap();
    let db = rusqlite::Connection::open(store_path(&sender.root)).unwrap();
    db.execute("UPDATE hub_local_state SET outbound_suppressed = 1", [])
        .unwrap();
    db.execute(
        "INSERT INTO hub_joined (peer_key_hex) VALUES (?1)",
        [remote.to_hex()],
    )
    .unwrap();

    let manager = sender.manager_for(remote);
    let preparation = manager.preparation_context();
    let old = preparation
        .local_announcement()
        .await
        .unwrap()
        .unwrap()
        .announcement
        .hub;
    assert_eq!(
        old.as_ref().unwrap().choice.fingerprint.as_deref(),
        Some(own.as_str())
    );
    let (entered, waiting) = oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    store
        .fault_hooks()
        .arm_callback(crate::store::FaultPoint::HubHelloAfterSnapshot, move || {
            entered.send(()).unwrap();
            released.recv_timeout(Duration::from_secs(30)).unwrap();
        });
    let (built, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(preparation.local_announcement(), async {
            waiting.await.unwrap();
            select_for_hello_test(
                &sender,
                json!({"fingerprint": replacement.fingerprint()}),
                true,
                false,
                Some(Err(
                    subc_client_rs::OperatorConfirmError::PresenceUnsupportedPlatform,
                )),
            )
            .await;
            release.send(()).unwrap();
        })
    })
    .await
    .expect("hello build did not reach the hub read");
    let announced = built.unwrap().unwrap().announcement.hub;
    assert_eq!(
        announced, old,
        "the alignment to the old hub must not authorize the new choice"
    );
    assert_eq!(
        store.hub_read().unwrap().unwrap().choice.fingerprint,
        Some(replacement.fingerprint())
    );
    assert!(store.hub_joined().unwrap().is_empty());
    drop((preparation, manager));
    sender.stop();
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
        let row = node.shared.store.roster_entry(key).unwrap().unwrap();
        node.runtime.publish_roster_entry_startup(key, row);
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

fn assert_peer_hub_conflict(node: &Node, peer: PublicKey, expected: &str) {
    let actual: String = rusqlite::Connection::open(store_path(&node.root))
        .unwrap()
        .query_row(
            "SELECT fingerprint FROM hub_peer_choices WHERE peer_key_hex = ?1",
            [peer.to_hex()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(actual, expected);
}

async fn stage_hub_hello(
    manager: &ConnectionManager,
    remote: &DeviceKeypair,
    announcement: &HelloAnnouncement,
    hub_attempt: HubHelloAttempt,
    local_dials: bool,
    carrier: CarrierKind,
) -> (RawConnection, DuplexStream, NoiseSession) {
    let local = Arc::clone(&manager.runtime.shared.keypair);
    let remote = Arc::new(remote.clone());
    let (mut a, mut b) = tokio::io::duplex(1 << 20);
    let (local_noise, remote_noise) = if local_dials {
        let pins = [local.public()];
        let key = remote.public();
        tokio::join!(initiate(&mut a, local, key), respond(&mut b, remote, &pins))
    } else {
        let pins = [remote.public()];
        let key = local.public();
        tokio::join!(respond(&mut a, local, &pins), initiate(&mut b, remote, key))
    };
    let mut remote_noise = remote_noise.unwrap();
    let mut params = remote_params();
    params.features.clear();
    let header = fed_core::session::encode_hello(&params, announcement);
    remote_noise
        .send_all(&mut b, &encode_frame(&header, &[]).unwrap())
        .await
        .unwrap();
    (
        RawConnection {
            stream: Box::new(a),
            noise: local_noise.unwrap(),
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier,
            remote_endpoint: RemoteEndpoint::Unknown,
            hub_attempt,
        },
        b,
        remote_noise,
    )
}

async fn prepare_hub_hello(
    manager: &ConnectionManager,
    remote: &DeviceKeypair,
    hub: Option<HubAnnouncement>,
) -> (PreparedSession, DuplexStream, Vec<u8>) {
    let store = &manager.runtime.shared.store;
    let attempt = super::super::hub_sessions::capture_hub_attempt(store, remote.public())
        .await
        .unwrap();
    let (raw, mut b, mut remote_noise) = stage_hub_hello(
        manager,
        remote,
        &HelloAnnouncement {
            hub,
            ..Default::default()
        },
        attempt,
        true,
        CarrierKind::Tcp,
    )
    .await;
    let (prepared, frame) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(manager.prepare_session(raw), async {
            let mut frame = Vec::new();
            remote_noise.recv_chunk(&mut b, &mut frame).await.unwrap();
            let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
            frame[4..4 + len].to_vec()
        })
    })
    .await
    .expect("hello exchange hung");
    (prepared.expect("hello must prepare"), b, frame)
}

async fn connect_permission_peers(
    sender: &mut ConnectionManager,
    recipient: &mut ConnectionManager,
) -> (ActivePeerSession, ActivePeerSession) {
    let a = Arc::clone(&sender.runtime.shared.keypair);
    let b = Arc::clone(&recipient.runtime.shared.keypair);
    let a_key = a.public();
    let pins = [b.public()];
    let (mut sa, mut sb) = tokio::io::duplex(1 << 20);
    let (na, nb) = tokio::join!(respond(&mut sa, a, &pins), initiate(&mut sb, b, a_key));
    let raw = |manager: &ConnectionManager, stream, noise| RawConnection {
        stream: Box::new(stream),
        noise,
        local_attempt_id: None,
        source: CandidateSource::StaticProfile,
        carrier: CarrierKind::Tcp,
        remote_endpoint: RemoteEndpoint::Unknown,
        hub_attempt: manager
            .runtime
            .shared
            .store
            .hub_hello_attempt(manager.peer().public_key)
            .unwrap(),
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        let (a, b) = tokio::join!(
            sender.prepare_session(raw(sender, sa, na.unwrap())),
            recipient.prepare_session(raw(recipient, sb, nb.unwrap())),
        );
        let (a, b) = tokio::join!(
            sender.activate_prepared_with_recovery(
                a.unwrap(),
                ActivationRecovery::Background,
                None
            ),
            recipient.activate_prepared_with_recovery(
                b.unwrap(),
                ActivationRecovery::Background,
                None
            ),
        );
        (a.unwrap(), b.unwrap())
    })
    .await
    .expect("both ordinary sessions activate")
}

async fn await_app_notice(
    notices: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    classes: &Value,
    app: &Value,
) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let bytes = notices.recv().await.expect("the watch is still open");
            let snapshot: Value = serde_json::from_slice(&bytes).unwrap();
            let row = &snapshot["devices"][0];
            if &row["lets_us_add"] == classes && &row["our_app"] == app {
                break;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the watch never reported {classes} and {app}"));
}

#[tokio::test]
async fn lets_you_add_permission_change_renews_only_its_peer_and_updates_devices_watch() {
    use crate::approval_public_key::{
        fixture::{FINGERPRINT, SPKI},
        ApprovalKey,
    };
    use std::future::{pending, ready};
    use subc_client_rs::HandlerOutcome;
    use subc_protocol::Principal;
    let [peer, other] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap());
    let mut sender = node(
        "pair-permission-sender",
        Some(ID_LOCAL),
        &[(peer.public(), Some(ID_X)), (other.public(), None)],
    );
    let sender_key = sender.keypair.public();
    let root = temp_root("pair-permission-recipient");
    open_store(&root)
        .record_machine_id(&MachineId::parse(ID_X).unwrap())
        .unwrap();
    pair(&root, sender_key, Some(ID_LOCAL));
    let mut recipient = Node::start(&root, Arc::new(peer.clone()), &[sender_key]);
    sender.set_class(peer.public(), DeviceClass::Computer);
    sender.set_class(other.public(), DeviceClass::Computer);
    recipient.set_class(sender_key, DeviceClass::Computer);
    recipient.runtime.publish_roster_entry_startup(
        sender_key,
        recipient
            .shared
            .store
            .roster_entry(sender_key)
            .unwrap()
            .unwrap(),
    );
    for node in [&sender, &recipient] {
        node.shared
            .remote_pairing
            .get()
            .unwrap()
            .configure(crate::cpair_runtime::CpairConfig {
                keypair: Arc::clone(&node.keypair),
                relay_control: None,
                shutdown: node.shared.shutdown.clone(),
            });
    }
    let local_store = Arc::clone(&recipient.shared.store);
    let key = ApprovalKey::parse(SPKI).unwrap();
    let register_key = || {
        local_store
            .local_approval_key_register(
                local_store.local_approval_key().unwrap(),
                key.clone(),
                || 23,
                || true,
            )
            .unwrap()
            .unwrap();
    };
    let app = |state| json!({"state": state, "approval_key_fingerprint": FINGERPRINT});
    register_key();
    let store = &sender.shared.store;
    let (generation, expected) = store
        .remote_pair_permission(peer.public())
        .unwrap()
        .unwrap();
    assert!(store
        .remote_pair_permission_set(
            peer.public(),
            generation,
            expected,
            crate::store::RemotePairPermission {
                phone: true,
                app: true,
                ..Default::default()
            }
        )
        .unwrap());
    let mut from = sender.manager_for(peer.public());
    let mut to = recipient.manager_for(sender_key);
    let mut other_manager = sender.manager_for(other.public());
    let (a, b) = connect_permission_peers(&mut from, &mut to).await;
    assert_eq!(
        b.negotiated
            .peer_announcement
            .lets_you_add
            .map(LetsYouAdd::classes),
        Some(vec!["app", "phone"]),
    );
    let (mut a_slot, mut b_slot) = (None, None);
    from.install_active_session(&mut a_slot, a);
    to.install_active_session(&mut b_slot, b);
    let (prepared, other_wire, _) = prepare_hub_hello(&other_manager, &other, None).await;
    let opened = other_manager
        .activate_prepared_with_recovery(prepared, ActivationRecovery::Background, None)
        .await
        .unwrap();
    let mut other_slot = None;
    other_manager.install_active_session(&mut other_slot, opened);

    let read = || recipient.runtime.devices_read().unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        while read()["devices"][0]["our_app"] != app("kept") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first offer is kept");

    let watch_end = CancellationToken::new();
    let (send, mut notices) = mpsc::unbounded_channel();
    let watch = tokio::spawn({
        let runtime = Arc::clone(&recipient.runtime);
        let ended = watch_end.clone();
        async move {
            crate::devices_watch::serve(
                Some(&runtime),
                Some(&Principal::Direct),
                &json!({"method": crate::DEVICES_WATCH_OPERATION, "params": {}}),
                None,
                || Some(Vec::new()),
                move |bytes| ready(send.send(bytes).is_ok()),
                ended.cancelled_owned(),
                crate::devices_watch::NOTICE_INTERVAL,
            )
            .await
        }
    });
    let notice = |bytes: Vec<u8>| serde_json::from_slice::<Value>(&bytes).unwrap();
    let first = tokio::time::timeout(Duration::from_secs(30), notices.recv())
        .await
        .expect("the watch sends its first notice")
        .expect("the watch is still open");
    let first = notice(first);
    assert_eq!(
        first["devices"][0]["lets_us_add"],
        json!(["app", "phone"]),
        "{first}"
    );
    assert_eq!(first["devices"][0]["our_app"], app("kept"));

    assert_eq!(
        local_store
            .local_approval_key_remove(None, || true)
            .unwrap(),
        Some(true)
    );
    await_app_notice(
        &mut notices,
        &json!(["app", "phone"]),
        &json!({"state": "none"}),
    )
    .await;
    register_key();
    await_app_notice(&mut notices, &json!(["app", "phone"]), &app("kept")).await;

    let hub = sender.shared.remote_pairing.get().unwrap();
    let set = async |allowed, widens: bool| {
        let outcome = crate::remote_pairing::serve(Some(hub), Some(&Principal::Direct),
            &json!({"method": crate::REMOTE_PAIRING_PERMISSION_SET_OPERATION,
                "params": {"fingerprint": peer.public().fingerprint(), "phone": allowed, "app": allowed}}),
            true, |_| {
                assert!(widens, "a no-op or withdrawal does not prompt");
                ready(Ok(()))
            }, |_| ready(true), pending(),
        ).await;
        assert!(
            matches!(outcome, HandlerOutcome::Response(_)),
            "{outcome:?}"
        );
    };
    set(true, false).await;
    assert!(tokio::time::timeout(
        Duration::from_millis(250),
        a_slot.as_mut().unwrap().notices.recv()
    )
    .await
    .is_err());
    for (allowed, classes, state) in [
        (false, json!([]), "refused"),
        (true, json!(["app", "phone"]), "kept"),
    ] {
        set(allowed, allowed).await;
        let notice_a = tokio::time::timeout(
            Duration::from_secs(30),
            a_slot.as_mut().unwrap().notices.recv(),
        )
        .await;
        assert!(
            matches!(notice_a, Ok(Some(SessionNotice::RekeyDue(_)))),
            "changing the right renews the affected session"
        );
        assert!(other_slot.as_mut().unwrap().notices.try_recv().is_err());

        let a = from.take_active_session(&mut a_slot).unwrap();
        let b = to.take_active_session(&mut b_slot).unwrap();
        let _ = a.handle.bye(FED_REKEY_NEEDED_BYE).await;
        tokio::time::timeout(Duration::from_secs(30), async {
            let _ = tokio::join!(a.task, b.task);
        })
        .await
        .unwrap();
        let (a, b) = connect_permission_peers(&mut from, &mut to).await;
        from.install_active_session(&mut a_slot, a);
        to.install_active_session(&mut b_slot, b);
        await_app_notice(&mut notices, &classes, &app(state)).await;
        let inventory = read();
        assert_eq!(inventory["devices"][0]["lets_us_add"], classes);
        assert_eq!(inventory["devices"][0]["our_app"], app(state));
    }
    assert!(tokio::time::timeout(
        crate::devices_watch::NOTICE_INTERVAL + Duration::from_millis(250),
        notices.recv()
    )
    .await
    .is_err());
    assert!(other_slot.as_mut().unwrap().notices.try_recv().is_err());

    watch_end.cancel();
    assert_eq!(watch.await.unwrap(), HandlerOutcome::Streamed);
    let a = from.take_active_session(&mut a_slot).unwrap();
    let b = to.take_active_session(&mut b_slot).unwrap();
    let other_session = other_manager.take_active_session(&mut other_slot).unwrap();
    drop(other_wire);
    let _ = a.handle.bye("fed_shutdown").await;
    tokio::time::timeout(Duration::from_secs(30), async {
        let _ = tokio::join!(a.task, b.task, other_session.task);
    })
    .await
    .unwrap();
    sender.stop();
    recipient.stop();
}

fn receive_quay_hello(
    quay: &Node,
    sender: PublicKey,
    released: bool,
    bytes: &[u8],
) -> HelloAnnouncement {
    if released {
        let db = rusqlite::Connection::open(store_path(&quay.root)).unwrap();
        let hub = released_hello::announcement(bytes).unwrap();
        released_hello::merge(&db, sender, hub.as_ref()).unwrap();
        HelloAnnouncement {
            hub,
            ..Default::default()
        }
    } else {
        let fed_core::frame::FedHeader::Hello(header) =
            fed_core::frame::parse_header(bytes).unwrap()
        else {
            panic!("expected a hello header");
        };
        let announcement = header.announcement().unwrap();
        let attempt = quay.shared.store.hub_hello_attempt(sender).unwrap();
        quay.shared
            .store
            .record_session_facts(sender, attempt.pairing.unwrap(), attempt, &announcement, 1)
            .unwrap();
        announcement
    }
}

fn rejoin_for_hello_test(sender: &Node, third: PublicKey, chosen: &HubAnnouncement) {
    use crate::store::{HubMoveHold, HubMoveTarget, HubMoveWrite};
    let store = &sender.shared.store;
    let plan = store
        .hub_targeted_move_plan(sender.keypair.public(), HubMoveTarget::Peer(third))
        .unwrap()
        .with_confirmation(true);
    let key = "ae".repeat(16);
    assert_eq!(
        store
            .hub_move_begin_checked(&plan, &key, |peer, pairing| {
                (peer, pairing) == (third, plan.target_pairing())
            })
            .unwrap(),
        HubMoveWrite::Done
    );
    assert_eq!(
        store
            .hub_move_commit_hold(&plan, &key, HubMoveHold::Persistent, |peer, _| {
                assert_eq!(peer, third);
                Some(((), chosen.clone()))
            })
            .unwrap(),
        HubMoveWrite::Done
    );
    if chosen.pin.is_some() {
        let sent = store.hub_move_recovery().unwrap().notification.unwrap();
        assert_eq!(
            sent.target_hub_id.as_deref(),
            chosen.pin.as_ref().map(|pin| pin.spki_sha256.as_str())
        );
        store.hub_move_acknowledge(&sent).unwrap();
    }
}

async fn select_for_hello_test(
    node: &Node,
    mut params: Value,
    active: bool,
    move_call: bool,
    answer: Option<Result<(), subc_client_rs::OperatorConfirmError>>,
) {
    use super::super::hub_move;
    use crate::hub::HubLeaveActivation;
    use subc_client_rs::HandlerOutcome;
    use subc_protocol::Principal;

    let runtime = &node.runtime;
    let holds = hub_move::tests::timed_holds_for_hello_test();
    let asked = std::cell::Cell::new(false);
    let expect_question = answer.is_some();
    let confirm = |_| {
        asked.set(true);
        std::future::ready(answer.expect("unexpected question"))
    };
    let activation = HubLeaveActivation::for_test(active);
    let principal = Some(&Principal::Direct);
    let outcome = if move_call {
        params["shown_main"] = json!(hub_move::shown_main(
            &runtime.own_fingerprint(),
            &runtime.hub_role().unwrap()
        ));
        hub_move::direct(
            Some((runtime.clone(), holds)),
            principal,
            &json!({"params": params}),
            activation,
            confirm,
        )
        .await
    } else {
        crate::hub::set_with_admission(
            Some(runtime.clone()),
            principal,
            &json!({"params": params}),
            activation,
            Some(holds),
            confirm,
        )
        .await
    };
    assert!(
        matches!(&outcome, HandlerOutcome::Response(body) if body == b"{}"),
        "{outcome:?}"
    );
    assert_eq!(asked.get(), expect_question);
}

#[derive(Clone, Copy, Debug)]
enum SuppressedChoice {
    MergeAnother,
    SelectWithoutQuestion,
    Clear,
    AfterPairing,
    ConfirmSet,
    ConfirmMove,
}

#[tokio::test]
async fn hub_suppression_changes_only_forward_the_choice_to_currently_aligned_peers() {
    use SuppressedChoice::*;

    for (change, active) in [
        (MergeAnother, true),
        (SelectWithoutQuestion, true),
        (SelectWithoutQuestion, false),
        (Clear, true),
        (Clear, false),
        (AfterPairing, true),
        (AfterPairing, false),
        (ConfirmSet, true),
        (ConfirmSet, false),
        (ConfirmMove, true),
        (ConfirmMove, false),
    ] {
        let context = (change, active);
        let [quay_keys, hub_keys, other_keys] =
            std::array::from_fn(|_| DeviceKeypair::generate().unwrap());
        let [quay, hub, other] = [&quay_keys, &hub_keys, &other_keys].map(DeviceKeypair::public);
        let settings = matches!(change, SelectWithoutQuestion).then(|| {
            let mut settings = crate::settings::Settings::default();
            settings.live.access.confirm_hub_change = false;
            settings
        });
        let mut sender = node_with_settings(
            &format!("hub-suppression-change-{context:?}"),
            Some(ID_LOCAL),
            &[(quay, Some(ID_X)), (hub, Some(ID_Y)), (other, Some(ID_Z))],
            settings,
        );
        name_hub_computers(&sender, &[(quay, "Quay"), (hub, "Hub"), (other, "Other")]);
        let to_quay = sender.manager_for(quay);
        let to_hub = sender.manager_for(hub);
        let to_other = sender.manager_for(other);
        let store = &sender.shared.store;
        let own = sender.keypair.public().fingerprint();
        let hub_fp = hub.fingerprint();
        let other_fp = other.fingerprint();
        for _ in 0..2 {
            store.hub_set(Some(&hub_fp), &own, None).unwrap();
        }
        let old = HubAnnouncement {
            choice: hub_choice(Some(&hub_fp), 2, &own),
            pin: Some(HubPin {
                spki_sha256: "bf".repeat(32),
                leaf_port: 7422,
            }),
        };
        prepare_hub_hello(&to_hub, &hub_keys, Some(old.clone())).await;
        commit_test_leave(&sender);
        let higher = HubAnnouncement {
            choice: hub_choice(Some(&other_fp), 42, &other_fp),
            pin: None,
        };
        prepare_hub_hello(&to_other, &other_keys, Some(higher)).await;
        rejoin_for_hello_test(&sender, hub, &old);
        prepare_hub_hello(&to_quay, &quay_keys, Some(old.clone())).await;
        let (_, _, bytes) = prepare_hub_hello(&to_quay, &quay_keys, None).await;
        assert_eq!(
            released_hello::announcement(&bytes)
                .unwrap()
                .unwrap()
                .choice,
            old.choice
        );

        let expected = match change {
            MergeAnother => {
                prepare_hub_hello(&to_other, &other_keys, Some(old.clone())).await;
                let new = HubAnnouncement {
                    choice: hub_choice(Some(&other_fp), 3, &other_fp),
                    pin: None,
                };
                prepare_hub_hello(&to_other, &other_keys, Some(new)).await;
                assert_eq!(store.hub_joined().unwrap(), vec![other]);
                Some(other_fp.as_str())
            }
            SelectWithoutQuestion => {
                select_for_hello_test(
                    &sender,
                    json!({"fingerprint": other_fp}),
                    active,
                    false,
                    None,
                )
                .await;
                assert!(store.hub_joined().unwrap().is_empty());
                Some(other_fp.as_str())
            }
            Clear => {
                select_for_hello_test(
                    &sender,
                    json!({"clear": true}),
                    active,
                    false,
                    Some(Err(
                        subc_client_rs::OperatorConfirmError::PresenceUnsupportedPlatform,
                    )),
                )
                .await;
                assert!(store.hub_joined().unwrap().is_empty());
                None
            }
            AfterPairing => {
                // Recreate a simultaneous automatic join: the chosen peer
                // names us, and our generation-2 choice was made automatically.
                super::super::hub_move::tests::allow_automatic_hub_choice_for_hello_test(store);
                rusqlite::Connection::open(store_path(&sender.root)).unwrap().execute_batch(&format!(
                    "UPDATE hub SET after_pairing = 1;
                     INSERT INTO cpair_windows (generation, target_pubkey_hex, role, pinned_roster_version,
                                                 opened_at_ms, expires_at_ms, state, end_detail, ended_at_ms)
                          VALUES (1, '{key}', 'dialer', 0, 1, 2, 'granted', 'typed', {now});
                     INSERT INTO cpair_peer_evidence (peer_pubkey_hex, window_id, generation, attempt, roster_version)
                          SELECT peer_pubkey_hex, last_insert_rowid(), 1, 'attempt', roster_version
                            FROM roster WHERE peer_pubkey_hex = '{key}';",
                    key = hub.to_hex(), now = unix_now_ms().saturating_sub(1000),
                )).unwrap();
                prepare_hub_hello(
                    &to_hub,
                    &hub_keys,
                    Some(HubAnnouncement {
                        choice: hub_choice(Some(&own), 2, &hub_fp),
                        pin: None,
                    }),
                )
                .await;
                select_for_hello_test(
                    &sender,
                    json!({"self": true, "after_pairing": true}),
                    active,
                    false,
                    None,
                )
                .await;
                assert!(store.hub_joined().unwrap().is_empty());
                Some(own.as_str())
            }
            ConfirmSet | ConfirmMove => {
                select_for_hello_test(
                    &sender,
                    json!({"fingerprint": other_fp}),
                    active,
                    matches!(change, ConfirmMove),
                    Some(Ok(())),
                )
                .await;
                Some(other_fp.as_str())
            }
        };
        let chosen = store.hub_read().unwrap().unwrap();
        assert_eq!(
            chosen.choice.fingerprint.as_deref(),
            expected,
            "{context:?}"
        );
        let expected_generation = if matches!(change, MergeAnother) {
            3
        } else {
            43
        };
        assert_eq!(chosen.choice.generation, expected_generation, "{context:?}");
        assert!(!store.hub_joined().unwrap().contains(&quay));

        let root = sender.root.clone();
        let keys = Arc::clone(&sender.keypair);
        let closed_store = Arc::downgrade(store);
        drop((to_hub, to_other, to_quay));
        sender.stop();
        // A hello publication can still be releasing its store reference on
        // the blocking pool after the runtime returns the reply.
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut delay = Duration::from_millis(5);
            while closed_store.strong_count() != 0 {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_millis(100));
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the store did not close before restart: {context:?}"));
        let mut sender = Node::start(&root, keys, &[quay, hub, other]);
        let to_quay = sender.manager_for(quay);
        let store = &sender.shared.store;
        let competing = HubAnnouncement {
            choice: hub_choice(Some(&hub_fp), 99, &quay.fingerprint()),
            pin: None,
        };
        let (_, _, bytes) = prepare_hub_hello(&to_quay, &quay_keys, Some(competing)).await;
        let actual = released_hello::announcement(&bytes).unwrap();
        if matches!(change, ConfirmSet | ConfirmMove) {
            assert_eq!(actual, Some(chosen.clone()), "{context:?}");
        } else {
            assert!(actual.is_none(), "{context:?}");
        }
        assert_peer_hub_conflict(&sender, quay, &hub_fp);
        assert_eq!(store.hub_read().unwrap(), Some(chosen.clone()));
        if chosen.choice.fingerprint.is_some() && !matches!(change, ConfirmSet | ConfirmMove) {
            let (_, _, bytes) = prepare_hub_hello(&to_quay, &quay_keys, Some(chosen.clone())).await;
            assert!(released_hello::announcement(&bytes).unwrap().is_none());
            assert!(store.hub_joined().unwrap().contains(&quay));
            let (_, _, bytes) = prepare_hub_hello(&to_quay, &quay_keys, None).await;
            assert_eq!(released_hello::announcement(&bytes).unwrap(), Some(chosen));
        }
        drop(to_quay);
        sender.stop();
    }
}

#[tokio::test]
async fn hub_alignment_after_rejoin_protects_old_peers_and_rotates_only_the_aligned_peer() {
    for (released, online) in [(true, true), (true, false), (false, true), (false, false)] {
        let context = (released, online);
        let [quay_keys, old_keys, third_keys] =
            std::array::from_fn(|_| DeviceKeypair::generate().unwrap());
        let [quay_key, old, third] =
            [&quay_keys, &old_keys, &third_keys].map(DeviceKeypair::public);
        let paired = [(quay_key, None), (old, None), (third, None)];
        let mut sender = node(
            &format!("hub-alignment-{context:?}"),
            Some(ID_LOCAL),
            &paired,
        );
        let sender_key = sender.keypair.public();
        let own = sender_key.fingerprint();
        let old_fp = old.fingerprint();
        let third_fp = third.fingerprint();
        let quay = node(
            &format!("quay-{context:?}"),
            Some(ID_X),
            &[(sender_key, None)],
        );
        quay.set_class(sender_key, DeviceClass::Computer);
        for (peer, _) in paired {
            sender.set_class(peer, DeviceClass::Computer);
        }
        let to_quay = sender.manager_for(quay_key);
        let store = &sender.shared.store;
        store.hub_set(Some(&old_fp), &own, None).unwrap();
        let (_, _, bytes) = prepare_hub_hello(&to_quay, &quay_keys, None).await;
        let before = receive_quay_hello(&quay, sender_key, released, &bytes)
            .hub
            .unwrap();
        assert_eq!(before.choice.fingerprint.as_deref(), Some(old_fp.as_str()));
        assert_eq!(quay.shared.store.hub_joined().unwrap(), vec![sender_key]);
        let quay_fp = quay_key.fingerprint();
        for _ in 0..7 {
            quay.shared
                .store
                .hub_set(Some(&old_fp), &quay_fp, None)
                .unwrap();
        }
        let quay_choice = quay.shared.store.hub_read().unwrap();

        detach_for_hello_test(&sender);
        if online {
            let (_, _, bytes) = prepare_hub_hello(&to_quay, &quay_keys, quay_choice.clone()).await;
            let detached = receive_quay_hello(&quay, sender_key, released, &bytes);
            assert!(detached.hub.is_none());
            assert_eq!(detached.hub_detached, !released);
        }
        let quay_members = if online && !released {
            vec![]
        } else {
            vec![sender_key]
        };
        assert_eq!(
            quay.shared.store.hub_joined().unwrap(),
            quay_members,
            "{context:?}"
        );
        let rejoined = HubAnnouncement {
            choice: hub_choice(Some(&third_fp), 7, &third_fp),
            pin: None,
        };
        rejoin_for_hello_test(&sender, third, &rejoined);
        let root = sender.root.clone();
        let keys = Arc::clone(&sender.keypair);
        drop(to_quay);
        sender.stop();

        let mut sender = Node::start(&root, keys, &[quay_key, old, third]);
        let mut to_quay = sender.manager_for(quay_key);
        let mut to_old = sender.manager_for(old);
        let to_third = sender.manager_for(third);
        let store = &sender.shared.store;
        let sessions = sender.shared.health.own_record_sessions();
        let generation = sessions.generation();
        let (_, _, bytes) = prepare_hub_hello(&to_quay, &quay_keys, quay_choice.clone()).await;
        assert!(receive_quay_hello(&quay, sender_key, released, &bytes)
            .hub
            .is_none());
        assert_eq!(
            quay.shared.store.hub_read().unwrap(),
            quay_choice,
            "{context:?}"
        );
        assert_eq!(
            quay.shared.store.hub_joined().unwrap(),
            quay_members,
            "{context:?}"
        );
        assert!(quay_choice.unwrap().choice.generation > rejoined.choice.generation);
        assert_eq!(store.hub_read().unwrap(), Some(rejoined.clone()));
        assert!(store.hub_joined().unwrap().is_empty());
        assert_eq!(
            store.hub_inventory(&own).unwrap().conflicts[&quay_key.to_hex()],
            old_fp
        );
        assert_eq!(sessions.generation(), generation);

        let (_, _, bytes) = prepare_hub_hello(&to_third, &third_keys, Some(rejoined.clone())).await;
        assert_eq!(
            released_hello::announcement(&bytes).unwrap(),
            Some(rejoined)
        );
        assert_eq!(store.hub_joined().unwrap(), vec![third]);
        let self_choice = HubAnnouncement {
            choice: hub_choice(Some(&own), 10, &third_fp),
            pin: None,
        };
        prepare_hub_hello(&to_third, &third_keys, Some(self_choice.clone())).await;
        assert_eq!(store.hub_read().unwrap(), Some(self_choice));
        let pin = HubPin {
            spki_sha256: "bd".repeat(32),
            leaf_port: 7422,
        };
        assert!(store.hub_update_local_pin(&own, Some(pin.clone())).unwrap());

        let (old_prepared, old_wire, _) = prepare_hub_hello(&to_old, &old_keys, None).await;
        let mut old_active = None;
        let opened = to_old
            .activate_prepared_with_recovery(old_prepared, ActivationRecovery::Background, None)
            .await
            .unwrap();
        to_old.install_active_session(&mut old_active, opened);

        let (winner, quay_wire, bytes) = prepare_hub_hello(&to_quay, &quay_keys, None).await;
        assert!(released_hello::announcement(&bytes).unwrap().is_none());
        // Quay learns the new choice elsewhere before its crossing hello. It
        // can't have learned it from the winning session, which omitted it.
        quay.shared
            .store
            .hub_set(Some(&own), &quay_fp, None)
            .unwrap();
        let align = || quay.shared.store.hub_read().unwrap();
        let generation = sessions.generation();
        if online {
            // The crossing hello wins no session and arrives before tracking.
            prepare_hub_hello(&to_quay, &quay_keys, align()).await;
        }
        let mut active = None;
        let opened = to_quay
            .activate_prepared_with_recovery(winner, ActivationRecovery::Background, None)
            .await
            .unwrap();
        to_quay.install_active_session(&mut active, opened);
        if !online {
            // The crossing hello loses to the session already installed.
            prepare_hub_hello(&to_quay, &quay_keys, align()).await;
        }
        let notice = tokio::time::timeout(
            Duration::from_secs(30),
            active.as_mut().unwrap().notices.recv(),
        )
        .await;
        assert!(
            matches!(notice, Ok(Some(SessionNotice::RekeyDue(_)))),
            "{context:?}"
        );
        assert_eq!(
            sessions.generation(),
            generation,
            "alignment must not rotate all peers"
        );
        assert!(old_active.as_mut().unwrap().notices.try_recv().is_err());

        // The rotation's successor gets the self choice and pin, even though
        // the connection that established the alignment never became active.
        let (_, _, bytes) = prepare_hub_hello(&to_quay, &quay_keys, align()).await;
        let announced = receive_quay_hello(&quay, sender_key, released, &bytes)
            .hub
            .unwrap();
        assert_eq!(announced.choice.fingerprint.as_deref(), Some(own.as_str()));
        assert_eq!(announced.pin, Some(pin));
        drop((quay_wire, old_wire));
        for active in [
            to_quay.take_active_session(&mut active),
            to_old.take_active_session(&mut old_active),
        ] {
            tokio::time::timeout(Duration::from_secs(30), active.unwrap().task)
                .await
                .unwrap()
                .unwrap();
        }
        drop((to_quay, to_old, to_third));
        sender.stop();
        quay.stop();
    }
}

#[tokio::test]
async fn hub_alignment_refuses_a_waiting_hello_from_an_old_role_or_pairing() {
    for (local_dials, carrier) in [
        (true, CarrierKind::Tcp),
        (false, CarrierKind::Tcp),
        (true, CarrierKind::RelayWs),
        (false, CarrierKind::RelayWs),
    ] {
        for from_detached in [false, true] {
            let context = (local_dials, carrier, from_detached);
            let quay = DeviceKeypair::generate().unwrap();
            let quay_key = quay.public();
            let third = DeviceKeypair::generate().unwrap().public();
            let third_fp = third.fingerprint();
            let mut sender = node(
                &format!("hub-attempt-{context:?}"),
                Some(ID_LOCAL),
                &[(quay_key, Some(ID_X)), (third, None)],
            );
            sender.set_class(quay_key, DeviceClass::Computer);
            sender.set_class(third, DeviceClass::Computer);
            let manager = sender.manager_for(quay_key);
            let store = &sender.shared.store;
            let own = sender.keypair.public().fingerprint();
            store
                .hub_set(Some(&quay_key.fingerprint()), &own, None)
                .unwrap();
            detach_for_hello_test(&sender);
            let rejoined = HubAnnouncement {
                choice: hub_choice(Some(&third_fp), 7, &third_fp),
                pin: None,
            };
            if !from_detached {
                rejoin_for_hello_test(&sender, third, &rejoined);
            }
            let attempt = if local_dials || carrier == CarrierKind::RelayWs {
                super::super::hub_sessions::capture_hub_attempt(store, quay_key)
                    .await
                    .unwrap()
            } else {
                store.hub_hello_attempts().unwrap().for_peer(quay_key)
            };
            let (raw, mut wire, _) = stage_hub_hello(
                &manager,
                &quay,
                &HelloAnnouncement {
                    hub: Some(rejoined.clone()),
                    ..Default::default()
                },
                attempt,
                local_dials,
                carrier,
            )
            .await;
            // Noise has finished and Quay's old hello is waiting in the pipe.
            if from_detached {
                rejoin_for_hello_test(&sender, third, &rejoined);
            } else {
                pair(&sender.root, quay_key, Some(ID_X));
                sender
                    .admission(quay_key)
                    .publish_roster_entry(store.roster_entry(quay_key).unwrap().unwrap());
                assert_ne!(
                    store.hub_hello_attempt(quay_key).unwrap().pairing,
                    attempt.pairing
                );
            }
            let sessions = sender.shared.health.own_record_sessions();
            let generation = sessions.generation();
            assert!(
                tokio::time::timeout(Duration::from_secs(30), manager.prepare_session(raw))
                    .await
                    .unwrap()
                    .is_none(),
                "{context:?}"
            );
            let mut bytes = vec![];
            wire.read_to_end(&mut bytes).await.unwrap();
            assert!(
                bytes.is_empty(),
                "the stale attempt sent a hello or bye: {context:?}"
            );
            assert_eq!(store.hub_read().unwrap(), Some(rejoined.clone()));
            assert!(store.hub_joined().unwrap().is_empty());
            assert_eq!(sessions.generation(), generation);

            prepare_hub_hello(&manager, &quay, Some(rejoined)).await;
            assert_eq!(store.hub_joined().unwrap(), vec![quay_key]);
            drop(manager);
            sender.stop();
        }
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
