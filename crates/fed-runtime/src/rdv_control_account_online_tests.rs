// Which computers a person is told are connected, from the account service's
// signed device list to the rows of the pairing candidates, over a real control
// connection to a scripted service.

use super::*;

use crate::computer_pairing::LocalPairing;
use serde_json::json;
use tokio::sync::mpsc;

fn desk() -> PublicKey {
    PublicKey::from_hex(&"31".repeat(32)).unwrap()
}
fn lamp() -> PublicKey {
    PublicKey::from_hex(&"32".repeat(32)).unwrap()
}
fn mill() -> PublicKey {
    PublicKey::from_hex(&"33".repeat(32)).unwrap()
}

fn seen(peer: PublicKey, name: &str, online: bool, last_seen_ms: u64) -> RegistryRow {
    RegistryRow {
        online,
        last_seen_ms: last_seen_ms.into(),
        ..mac_pairing_registry_row(peer, name, true)
    }
}

enum Step {
    Send(Message),
    Disconnect,
}

/// A control client that runs against a scripted service, and an open watch of
/// the pairing candidates.
struct Setup {
    root: PathBuf,
    shared: Arc<Shared>,
    pairing: Arc<LocalPairing>,
    account_key: AccountSigningKeyPair,
    seq: u64,
    steps: mpsc::UnboundedSender<Step>,
    connections: mpsc::UnboundedReceiver<()>,
    notices: mpsc::UnboundedReceiver<Value>,
    control: tokio::task::JoinHandle<()>,
    _relay: crate::rdv_relay::RelayControlHandle,
    _candidates: watch::Sender<CandidateSet>,
}

impl Setup {
    async fn new(tag: &str) -> Self {
        let account_key = AccountSigningKeyPair::from_seed("account-key-test", [41; 32]);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (root, shared, runtime) = test_runtime_with_control(tag, address);
        let config = control_test_config(&root, &shared, &account_key, address);
        shared
            .store
            .qr_select_credential(Some(&root.join("device-token.json")), unix_now_ms())
            .unwrap();
        let pairing = LocalPairing::from_store(
            root.join("store.db"),
            Arc::clone(&shared.store),
            shared.keypair.public(),
        );

        let (steps, mut script) = mpsc::unbounded_channel();
        let (connected, connections) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut socket = accept_hdr_async(stream, negotiate_rdv_subprotocol)
                    .await
                    .unwrap();
                socket.send(hello_challenge_frame()).await.unwrap();
                if connected.send(()).is_err() {
                    return;
                }
                loop {
                    tokio::select! {
                        step = script.recv() => match step {
                            Some(Step::Send(frame)) => socket.send(frame).await.unwrap(),
                            Some(Step::Disconnect) => break,
                            None => return,
                        },
                        message = socket.next() => if !matches!(message, Some(Ok(_))) {
                            break;
                        },
                    }
                }
            }
        });

        let (sender, notices) = mpsc::unbounded_channel();
        tokio::spawn({
            let (runtime, pairing) = (Arc::clone(&runtime), Arc::clone(&pairing));
            async move {
                crate::management_watch::serve(
                    Some(&runtime),
                    Some(&pairing),
                    None,
                    Some(&Principal::Direct),
                    &json!({"method": crate::PAIRING_CANDIDATES_WATCH_OPERATION, "params": {}}),
                    move |body| {
                        let read = sender.send(serde_json::from_slice(&body).unwrap()).is_ok();
                        async move { read }
                    },
                    runtime.shutdown_signal().cancelled_owned(),
                )
                .await
            }
        });

        let (relay, relay_requests) = crate::rdv_relay::relay_control_channel();
        let (candidates, candidate_updates) = watch::channel(CandidateSet::empty());
        let control = spawn_control_client(
            Arc::clone(&shared),
            runtime,
            relay_requests,
            candidate_updates,
            Arc::new(crate::rdv_renew::production(
                shared.secrets().unwrap(),
                &config.control_url,
            )),
        )
        .expect("the test profile has an account service");
        let mut setup = Self {
            root,
            shared,
            pairing,
            account_key,
            seq: 0,
            steps,
            connections,
            notices,
            control,
            _relay: relay,
            _candidates: candidates,
        };
        setup.connection().await;
        setup
    }

    /// Waits until this computer has dialed the service once more.
    async fn connection(&mut self) {
        timeout(Duration::from_secs(30), self.connections.recv())
            .await
            .expect("this computer must dial the account service")
            .unwrap();
    }

    fn send(&mut self, payload: impl FnOnce(DecimalString) -> SignedPayload) {
        self.seq += 1;
        let payload = SignedEnvelope::sign(payload(self.seq.into()), &self.account_key)
            .unwrap()
            .to_raw()
            .unwrap();
        let frame = server_message_frame(&ServerMessage::Signed(payload));
        assert!(self.steps.send(Step::Send(frame)).is_ok());
    }

    fn device_list(&mut self, devices: Vec<RegistryRow>) {
        self.send(|server_seq| {
            SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq,
                devices,
            })
        });
    }

    fn change(&mut self, change: RegistryChange, device: RegistryRow) {
        self.send(|server_seq| {
            SignedPayload::RegistryDelta(RegistryDelta {
                server_seq,
                device,
                change,
            })
        });
    }

    /// The first notice whose rows, by name, are exactly `expected`: the
    /// members `online` and `last_seen_ms` of each.
    async fn notice(&mut self, expected: Value) {
        let mut last = Value::Null;
        let found = timeout(Duration::from_secs(30), async {
            while last != expected {
                last = connection_states(&self.notices.recv().await.unwrap());
            }
        })
        .await;
        assert!(found.is_ok(), "expected {expected}, got {last} at the end");
    }

    async fn read(&self) -> Value {
        let subc_client_rs::HandlerOutcome::Response(body) =
            crate::computer_pairing::candidates(Some(&self.pairing), &json!({"params": {}})).await
        else {
            panic!("the read was refused")
        };
        serde_json::from_slice(&body).unwrap()
    }

    async fn read_account_devices(&self) -> Value {
        let subc_client_rs::HandlerOutcome::Response(body) =
            crate::account_devices_read::handle_value(
                Some(self.shared.store.clone()),
                &self.shared.health,
                Some(&Principal::Direct),
                &json!({"method": crate::ACCOUNT_DEVICES_READ_OPERATION, "params": {}}),
                || Some("Test system".into()),
            )
            .await
        else {
            panic!("the account inventory was refused")
        };
        serde_json::from_slice(&body).unwrap()
    }

    fn known(&self) -> HashMap<PublicKey, crate::account_online::Report> {
        let store = &self.shared.store;
        let binding = store.qr_account_binding().unwrap();
        store
            .management_signals
            .account_online
            .of_account(binding.as_deref())
    }

    async fn end(self) {
        self.shared.shutdown.cancel();
        self.control.await.unwrap();
        std::fs::remove_dir_all(self.root).ok();
    }
}

fn connection_states(reply: &Value) -> Value {
    reply["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|device| {
            let shown = ["online", "last_seen_ms"]
                .into_iter()
                .filter_map(|member| Some((member.to_owned(), device.get(member)?.clone())))
                .collect::<serde_json::Map<_, _>>();
            (device["name"].as_str().unwrap().to_owned(), shown.into())
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

#[tokio::test]
async fn account_online_follows_single_changes_and_ends_with_the_connection() {
    use crate::store::removal_other::RemovalOtherKind;

    let mut setup = Setup::new("account-online-changes").await;
    let own = setup.shared.keypair.public();
    setup.shared.store.record_public_key(own, None).unwrap();
    let read = |shared: &Shared| shared.removal_other_account_list("account-test").unwrap();
    assert!(read(&setup.shared).is_none());
    let before_snapshot = unix_now_ms();
    let desk_row = seen(desk(), "Desk", true, 4);
    let mut lamp_row = seen(lamp(), "Lamp", false, 5);
    let mut phone_row = seen(mill(), "Phone", false, 5);
    phone_row.platform = "ios".into();
    setup.device_list(vec![desk_row.clone(), lamp_row.clone(), phone_row.clone()]);
    setup
        .notice(json!({"Desk": {"online": true}, "Lamp": {"online": false, "last_seen_ms": 5}}))
        .await;
    let (marker, list) = read(&setup.shared).unwrap();
    for (row, kind) in [
        (&desk_row, RemovalOtherKind::Computer),
        (&phone_row, RemovalOtherKind::Phone),
    ] {
        let target = list
            .rows
            .iter()
            .find(|listed| listed.x25519_pubkey_hex == row.x25519_pubkey_hex)
            .and_then(|listed| listed.target())
            .unwrap();
        assert_eq!(target.kind, kind);
        assert_eq!(target.keys.ed25519_pubkey_hex, row.ed25519_pubkey_hex);
        assert_eq!(target.enrollment_id, row.enrollment_id);
    }
    assert!(setup
        .shared
        .roster
        .lock_removal_other_snapshot(&marker)
        .is_some());
    let inventory = setup.read_account_devices().await;
    let snapshot_at = inventory["as_of_ms"].as_u64().unwrap();
    assert!((before_snapshot..=unix_now_ms()).contains(&snapshot_at));
    assert_eq!(inventory["live"], true);
    assert!(inventory["devices"]
        .as_array()
        .unwrap()
        .iter()
        .any(|device| {
            device["account_device"] == own.to_hex()
                && device["name"] == "Test system"
                && device["kind"] == "computer"
                && device["this_computer"] == true
        }));

    // The clock has millisecond resolution; send the delta in a later tick.
    timeout(Duration::from_secs(30), async {
        while unix_now_ms() <= snapshot_at {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    setup.change(RegistryChange::Offline, seen(desk(), "Desk", false, 7));
    setup
        .notice(json!({
            "Desk": {"online": false, "last_seen_ms": 7},
            "Lamp": {"online": false, "last_seen_ms": 5},
        }))
        .await;
    let delta_at = setup.read_account_devices().await["as_of_ms"]
        .as_u64()
        .unwrap();
    assert!((snapshot_at + 1..=unix_now_ms()).contains(&delta_at));
    lamp_row.online = true;
    lamp_row.last_seen_ms = 8u64.into();
    lamp_row.ed25519_pubkey_hex = "55".repeat(32);
    lamp_row.enrollment_id = "new-lamp-enrollment".into();
    lamp_row.supersession_generation = Some(3u64.into());
    lamp_row.platform = "linux".into();
    setup.change(RegistryChange::Online, lamp_row.clone());
    setup
        .notice(json!({"Desk": {"online": false, "last_seen_ms": 7}, "Lamp": {"online": true}}))
        .await;
    let (after_delta, list) = read(&setup.shared).unwrap();
    assert!(Arc::ptr_eq(&marker, &after_delta));
    let lamp_target = list
        .rows
        .iter()
        .find(|row| row.x25519_pubkey_hex == lamp().to_hex())
        .and_then(|row| row.target())
        .unwrap();
    assert_eq!(
        lamp_target.keys.ed25519_pubkey_hex,
        lamp_row.ed25519_pubkey_hex
    );
    assert_eq!(lamp_target.enrollment_id, lamp_row.enrollment_id);
    assert_eq!(lamp_target.kind, RemovalOtherKind::Computer);

    assert!(setup.known().contains_key(&desk()));
    setup.change(RegistryChange::Removed, seen(desk(), "Desk", false, 7));
    setup.notice(json!({"Lamp": {"online": true}})).await;
    // The row left the list with the store's write; the state goes right after.
    timeout(Duration::from_secs(30), async {
        while setup.known().contains_key(&desk()) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("nothing may stay known about a removed device");
    let before_disconnect = setup.read_account_devices().await;
    assert!(before_disconnect["devices"]
        .as_array()
        .unwrap()
        .iter()
        .all(|device| device["account_device"] != desk().to_hex()));

    assert!(setup.steps.send(Step::Disconnect).is_ok());
    setup.notice(json!({"Lamp": {}})).await;
    setup.connection().await;
    assert!(
        read(&setup.shared).is_none(),
        "a connection without a stored snapshot must not prove absence"
    );
    assert!(setup
        .shared
        .roster
        .lock_removal_other_snapshot(&marker)
        .is_none());
    assert_eq!(connection_states(&setup.read().await), json!({"Lamp": {}}));
    assert_eq!(
        setup.read_account_devices().await["as_of_ms"],
        before_disconnect["as_of_ms"]
    );

    // The new connection's list decides, not what was known before.
    setup.device_list(vec![seen(lamp(), "Lamp", false, 9)]);
    setup
        .notice(json!({"Lamp": {"online": false, "last_seen_ms": 9}}))
        .await;
    assert!(read(&setup.shared).is_some());
    setup.end().await;
}

#[tokio::test]
async fn account_online_sends_no_notice_for_a_new_last_seen_time_alone() {
    let mut setup = Setup::new("account-online-last-seen").await;
    setup.device_list(vec![
        seen(desk(), "Desk", false, 5),
        // The service never saw this one.
        seen(lamp(), "Lamp", false, 0),
        seen(mill(), "Mill", false, 1 << 53),
    ]);
    setup
        .notice(json!({
            "Desk": {"online": false, "last_seen_ms": 5},
            "Lamp": {"online": false},
            "Mill": {"online": false},
        }))
        .await;
    setup.change(RegistryChange::Updated, seen(desk(), "Desk", false, 6));
    timeout(Duration::from_secs(30), async {
        while setup.known()[&desk()].last_seen_ms != Some(6) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    // Wakes the watch, so that it reads the list with the new time.
    setup.shared.store.management_signals.pairing_changed();
    let quiet = timeout(
        crate::devices_watch::NOTICE_INTERVAL * 2 + Duration::from_millis(500),
        setup.notices.recv(),
    )
    .await;
    assert!(quiet.is_err(), "{quiet:?}");
    let expected = |lamp: Value| {
        json!({
            "Desk": {"online": false, "last_seen_ms": 6},
            "Lamp": lamp,
            "Mill": {"online": false},
        })
    };
    assert_eq!(
        connection_states(&setup.read().await),
        expected(json!({"online": false}))
    );

    // The next real change brings the new time along.
    setup.change(RegistryChange::Online, seen(lamp(), "Lamp", true, 0));
    let next = timeout(Duration::from_secs(30), setup.notices.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(connection_states(&next), expected(json!({"online": true})));
    setup.end().await;
}

#[tokio::test]
async fn account_online_of_a_former_account_is_never_shown() {
    let mut setup = Setup::new("account-online-former-account").await;
    setup.device_list(vec![
        seen(desk(), "Desk", true, 4),
        seen(lamp(), "Lamp", true, 5),
    ]);
    setup
        .notice(json!({"Desk": {"online": true}, "Lamp": {"online": true}}))
        .await;
    let former = setup.shared.store.qr_account_binding().unwrap();
    let (former_marker, _) = setup
        .shared
        .removal_other_account_list("account-test")
        .unwrap()
        .unwrap();

    let account_key = AccountSigningKeyPair::from_seed("other-key-test", [42; 32]);
    let claims = json!({
        "account_id": "account-other",
        "x25519_pubkey_hex": setup.shared.keypair.public().to_hex(),
        "token_id": "token-other",
        "token_version": "1",
        "expires_at_ms": "4102444800000",
    });
    let bearer_for = |token_id: &str| {
        let mut claims = claims.clone();
        claims["token_id"] = json!(token_id);
        format!("{}.test", URL_SAFE_NO_PAD.encode(claims.to_string()))
    };
    setup
        .shared
        .secrets()
        .unwrap()
        .publish_sign_in(bearer_for("token-other"), account_key.pin())
        .unwrap();
    // From the sign-in on, whether or not the connection has noticed it yet.
    assert!(setup.known().is_empty());
    assert!(setup
        .shared
        .roster
        .lock_removal_other_snapshot(&former_marker)
        .is_none());
    assert!(setup
        .shared
        .removal_other_account_list("account-other")
        .unwrap()
        .is_none());
    setup.notice(json!({})).await;
    setup.connection().await;
    let online = &setup.shared.store.management_signals.account_online;
    assert!(
        online.of_account(former.as_deref()).is_empty(),
        "the former account's state is gone, not only hidden"
    );

    // The same computer belongs to this account too. Only the row that this
    // account's service sent counts, and Lamp's didn't come.
    setup.account_key = account_key;
    setup.device_list(vec![seen(desk(), "Desk", false, 9)]);
    setup
        .notice(json!({"Desk": {"online": false, "last_seen_ms": 9}}))
        .await;
    assert_eq!(setup.known().len(), 1);
    assert!(setup
        .shared
        .removal_other_account_list("account-other")
        .unwrap()
        .is_some());
    assert!(setup
        .shared
        .removal_other_account_list("account-test")
        .unwrap()
        .is_none());

    // Both publications finish before the control loop sees its watch change.
    // Restoring the first token must not restore the old socket's snapshot.
    let secrets = setup.shared.secrets().unwrap();
    for token_id in ["different-token", "token-other"] {
        secrets
            .publish_sign_in(bearer_for(token_id), setup.account_key.pin())
            .unwrap();
    }
    assert!(setup.shared.roster.removal_other_snapshot().is_none());
    setup.connection().await;
    assert!(setup
        .shared
        .removal_other_account_list("account-other")
        .unwrap()
        .is_none());
    setup.device_list(vec![seen(lamp(), "Lamp", true, 10)]);
    setup.notice(json!({"Lamp": {"online": true}})).await;
    assert!(setup
        .shared
        .removal_other_account_list("account-other")
        .unwrap()
        .is_some());
    setup.end().await;
}

#[tokio::test]
async fn removal_other_list_rejects_repeated_keys_in_a_stored_snapshot() {
    let (root, shared, runtime) = test_runtime("removal-other-duplicate-snapshot");
    let account_key = AccountSigningKeyPair::from_seed("duplicate-snapshot", [41; 32]);
    seed_control_test_credential(&root, &shared, &account_key, "account-test");
    shared
        .store
        .qr_select_credential(Some(&root.join("device-token.json")), unix_now_ms())
        .unwrap();
    let host = CallosumControl {
        shared: &shared,
        runtime: &runtime,
    };
    let row = seen(desk(), "Desk", true, 4);
    let mut duplicate = row.clone();
    duplicate.ed25519_pubkey_hex = "55".repeat(32);
    for (rows, usable) in [(vec![row.clone(), duplicate], false), (vec![row], true)] {
        host.begin_reconnect();
        host.status(ControlStatus::Connected);
        deliver_signed_value(
            &runtime,
            &shared,
            &account_key,
            &mut SessionState::new(),
            &mut RecordingSink::default(),
            serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
                server_seq: 1u64.into(),
                devices: rows,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        let binding = shared.store.qr_account_binding().unwrap().unwrap();
        let stored = shared
            .store
            .removal_other_device_list_for("account-test", &binding)
            .unwrap()
            .unwrap();
        assert_eq!(stored.rows.len(), 1);
        assert_eq!(shared.roster.removal_other_snapshot().is_some(), usable);
        assert_eq!(
            shared
                .removal_other_account_list("account-test")
                .unwrap()
                .is_some(),
            usable
        );
    }
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn removal_other_list_stays_unavailable_after_an_unreadable_wire_change() {
    let mut setup = Setup::new("removal-other-unreadable-delta").await;
    let row = seen(desk(), "Desk", true, 4);
    setup.device_list(vec![row]);
    setup.notice(json!({"Desk": {"online": true}})).await;
    assert!(setup
        .shared
        .removal_other_account_list("account-test")
        .unwrap()
        .is_some());

    let mut invalid = seen(desk(), "Desk", true, 5);
    invalid.supersession_generation = Some(DecimalString::new("18446744073709551616").unwrap());
    // Send an authenticated frame without the fixture's outgoing validation, so
    // it is the receiving control loop that rejects the unreadable generation.
    setup.seq += 1;
    let payload = serde_json::to_value(SignedPayload::RegistryDelta(RegistryDelta {
        server_seq: setup.seq.into(),
        device: invalid,
        change: RegistryChange::Updated,
    }))
    .unwrap();
    let (raw, _) = signed_raw(&setup.account_key, payload);
    setup
        .steps
        .send(Step::Send(server_message_frame(&ServerMessage::Signed(
            raw,
        ))))
        .unwrap();
    setup.connection().await;
    assert!(setup
        .shared
        .removal_other_account_list("account-test")
        .unwrap()
        .is_none());
    setup.device_list(vec![seen(lamp(), "Lamp", true, 6)]);
    setup.notice(json!({"Lamp": {"online": true}})).await;
    assert!(setup
        .shared
        .removal_other_account_list("account-test")
        .unwrap()
        .is_some());
    setup.end().await;
}

#[tokio::test]
async fn removal_other_read_retries_across_reconnect_and_refuses_a_second_race() {
    let mut setup = Setup::new("removal-other-reconnect-read").await;
    setup.device_list(vec![seen(desk(), "Desk", true, 4)]);
    setup.notice(json!({"Desk": {"online": true}})).await;

    for reconnects in [1, 2] {
        let (reads, mut started) = mpsc::unbounded_channel();
        let (resume, paused) = std::sync::mpsc::channel();
        let shared = Arc::clone(&setup.shared);
        let read = tokio::task::spawn_blocking(move || {
            shared.read_removal_other_account_list(|binding| {
                let list = shared
                    .store
                    .removal_other_device_list_for("account-test", binding);
                reads.send(()).unwrap();
                paused.recv_timeout(Duration::from_secs(30)).unwrap();
                list
            })
        });
        for generation in 0..reconnects {
            timeout(Duration::from_secs(30), started.recv())
                .await
                .unwrap()
                .unwrap();
            setup.steps.send(Step::Disconnect).unwrap();
            setup.connection().await;
            let name = format!("Snapshot {reconnects}/{generation}");
            setup.device_list(vec![seen(lamp(), &name, true, 6)]);
            setup.notice(json!({(name): {"online": true}})).await;
            resume.send(()).unwrap();
        }
        if reconnects == 1 {
            timeout(Duration::from_secs(30), started.recv())
                .await
                .unwrap()
                .unwrap();
            resume.send(()).unwrap();
        }
        drop(resume);
        let list = read.await.unwrap().unwrap();
        if reconnects == 1 {
            let (_, list) = list.unwrap();
            assert_eq!(list.rows.len(), 1);
            assert_eq!(list.rows[0].x25519_pubkey_hex, lamp().to_hex());
        } else {
            assert!(list.is_none());
        }
    }
    setup.end().await;
}

#[test]
fn account_online_never_mixes_two_accounts() {
    let online = crate::account_online::AccountOnline::default();
    online.replace(Some("first"), &[seen(desk(), "Desk", true, 4)], 10);
    online.update(Some("second"), &seen(lamp(), "Lamp", true, 5), 11);
    assert!(online.of_account(Some("first")).is_empty());
    assert!(online.of_account(None).is_empty());
    let second = online.of_account(Some("second"));
    assert_eq!(second.keys().collect::<Vec<_>>(), [&lamp()]);
}
