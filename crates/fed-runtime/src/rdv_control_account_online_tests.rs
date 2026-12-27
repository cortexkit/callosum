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
    let mut setup = Setup::new("account-online-changes").await;
    let own = setup.shared.keypair.public();
    setup.shared.store.record_public_key(own, None).unwrap();
    let before_snapshot = unix_now_ms();
    setup.device_list(vec![
        seen(desk(), "Desk", true, 4),
        seen(lamp(), "Lamp", false, 5),
    ]);
    setup
        .notice(json!({"Desk": {"online": true}, "Lamp": {"online": false, "last_seen_ms": 5}}))
        .await;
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
    setup.change(RegistryChange::Online, seen(lamp(), "Lamp", true, 8));
    setup
        .notice(json!({"Desk": {"online": false, "last_seen_ms": 7}, "Lamp": {"online": true}}))
        .await;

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

    let account_key = AccountSigningKeyPair::from_seed("other-key-test", [42; 32]);
    let claims = json!({
        "account_id": "account-other",
        "x25519_pubkey_hex": setup.shared.keypair.public().to_hex(),
        "token_id": "token-other",
        "token_version": "1",
        "expires_at_ms": "4102444800000",
    });
    let bearer = format!("{}.test", URL_SAFE_NO_PAD.encode(claims.to_string()));
    setup
        .shared
        .secrets()
        .unwrap()
        .publish_sign_in(bearer, account_key.pin())
        .unwrap();
    // From the sign-in on, whether or not the connection has noticed it yet.
    assert!(setup.known().is_empty());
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
