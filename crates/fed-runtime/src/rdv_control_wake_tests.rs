// What a computer does when it wakes up: it asks its connection to the account
// service once, and reads its addresses three times.

use super::*;

/// A computer with several devices asks the account service once for each wake,
/// not once for each device.
#[tokio::test]
async fn each_wake_asks_the_account_service_once() {
    const DEVICES: usize = 3;
    let account_key = AccountSigningKeyPair::from_seed("account-key-test", [43; 32]);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (root, base, _) = test_runtime_with_control("wake-asks-once", address);
    let config = control_test_config(&root, &base, &account_key, address);
    base.store
        .qr_select_credential(Some(&root.join("device-token.json")), unix_now_ms())
        .unwrap();
    let (relay, requests) = crate::rdv_relay::relay_control_channel();
    let shared = Arc::new(Shared {
        relay_control: Some(relay),
        secrets: std::sync::OnceLock::from(base.secrets().unwrap()),
        ..Shared::for_test(
            Arc::clone(&base.keypair),
            base.profile.clone(),
            Arc::clone(&base.store),
            &root,
        )
    });
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));

    let devices = (0..DEVICES)
        .map(|index| {
            let key = DeviceKeypair::generate().unwrap().public();
            mac_pairing_registry_row(key, &format!("device-{index}"), true)
        })
        .collect();
    let list = signed_barrier_frame(&account_key, devices);
    let (asked, mut questions) = tokio::sync::mpsc::unbounded_channel();
    let service = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = accept_hdr_async(stream, negotiate_rdv_subprotocol)
            .await
            .unwrap();
        socket.send(hello_challenge_frame()).await.unwrap();
        socket.send(list).await.unwrap();
        while let Some(Ok(message)) = socket.next().await {
            // Reading on also sends the answer. Only the ping of a check carries
            // something that the answer has to repeat.
            if matches!(&message, Message::Ping(payload) if !payload.is_empty()) {
                asked.send(()).unwrap();
            }
        }
    });
    let (_candidates, candidate_updates) = watch::channel(CandidateSet::empty());
    let control = spawn_control_client(
        Arc::clone(&shared),
        Arc::clone(&runtime),
        requests,
        candidate_updates,
        Arc::new(crate::rdv_renew::production(
            shared.secrets().unwrap(),
            &config.control_url,
        )),
    )
    .expect("the test profile has an account service");
    timeout(Duration::from_secs(30), async {
        while runtime.peer_count() != DEVICES {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the device list didn't arrive");

    let (wakes, receiver) = watch::channel(Duration::ZERO);
    let checks = runtime.spawn_wake_checks(receiver);
    for wake in 1..=2 {
        wakes.send_replace(Duration::from_secs(3_600));
        timeout(Duration::from_secs(30), questions.recv())
            .await
            .unwrap_or_else(|_| panic!("wake {wake} asked nothing"));
        assert!(
            timeout(Duration::from_millis(200), questions.recv())
                .await
                .is_err(),
            "wake {wake} asked twice"
        );
    }

    shared.shutdown.cancel();
    for task in [checks, control] {
        timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
    }
    service.abort();
    std::fs::remove_dir_all(root).ok();
}

/// A computer often wakes up in another network, and before that network is up.
#[tokio::test]
async fn after_a_wake_a_changed_address_is_published_at_once_and_a_missing_one_never() {
    let (root, shared, _runtime) = test_runtime("wake-addresses");
    let set =
        |addresses: &[&str]| set_for_table(fake_interface_table("en0", &[("en0", addresses)]));
    let (old, none, new) = (set(&["192.168.1.44"]), set(&[]), set(&["10.0.0.7"]));
    let mut publication = CandidatePublicationState {
        last_published: Some(old.clone()),
        after_wake: true,
        ..CandidatePublicationState::default()
    };
    let (updates, mut receiver) = watch::channel(old.clone());
    receiver.borrow_and_update();
    let mut mdns = RecordingMdnsPublisher::default();
    // Three looks without a network: nothing is published, however often it
    // shows. Then the network is up, and one look is enough.
    for (looks, seen, published) in [(3, &none, None), (1, &new, Some(&new)), (2, &new, None)] {
        for _ in 0..looks {
            publish_candidates_around_mapping_refresh(
                &shared,
                &mut publication,
                false,
                shared.keypair.public(),
                &mut mdns,
                &updates,
                &mut 0,
                None::<
                    &mut PortMappingController<
                        startup_cost::SilentIgd,
                        startup_cost::NoEcho,
                        startup_cost::NoMemory,
                    >,
                >,
                || false,
                Ok(seen.clone()),
                None,
            )
            .await;
        }
        assert_eq!(receiver.has_changed().unwrap(), published.is_some());
        if let Some(published) = published {
            assert_eq!(&*receiver.borrow_and_update(), published);
        }
        assert_eq!(publication.pending, None, "nothing waits to be published");
    }
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}
