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

/// Nothing else would notice that this computer has no connection to the account
/// service any more. The daemon starts the program again.
#[tokio::test]
async fn the_end_of_the_account_connections_task_ends_the_program() {
    type Task = Pin<Box<dyn Future<Output = ()> + Send>>;
    let run = async |task: Task, stopping: bool| {
        let mark = crate::rdv_control::install_test_logger();
        let shutdown = CancellationToken::new();
        if stopping {
            shutdown.cancel();
        }
        spawn_needed_until_shutdown(shutdown.clone(), task)
            .await
            .expect("a panic must not escape");
        let logged = crate::rdv_control::test_records_since(mark)
            .iter()
            .any(|line| line.message.contains("although it is needed"));
        (shutdown.is_cancelled(), logged)
    };
    let panics: Task = Box::pin(async { panic!("injected panic") });
    assert_eq!(run(panics, false).await, (true, true));
    assert_eq!(run(Box::pin(async {}), false).await, (true, true));
    assert_eq!(run(Box::pin(async {}), true).await, (true, false));
}

/// Wi-Fi and a VPN, whose interface keeps its address while the Wi-Fi has none.
fn wifi_and_vpn(wifi: &[&str]) -> CandidateSet {
    set_for_table(fake_interface_table(
        "en0",
        &[("en0", wifi), ("en1", &["10.8.0.2"])],
    ))
}

/// A computer often wakes up in another network, and before that network is up.
#[tokio::test]
async fn after_a_wake_a_new_address_is_published_at_once_and_a_missing_one_only_by_the_polls() {
    let (root, shared, _runtime) = test_runtime("wake-addresses");
    let none = set_for_table(fake_interface_table("en0", &[("en0", &[])]));
    let both = wifi_and_vpn(&["192.168.1.44"]);
    let vpn = wifi_and_vpn(&[]);
    let elsewhere = wifi_and_vpn(&["10.0.0.7"]);
    let mut publication = CandidatePublicationState {
        last_published: Some(both.clone()),
        ..CandidatePublicationState::default()
    };
    let (updates, mut receiver) = watch::channel(both.clone());
    receiver.borrow_and_update();
    let mut mdns = RecordingMdnsPublisher::default();
    const LOOK: bool = true;
    const POLL: bool = false;
    // What is published, and what waits for the next poll to confirm it.
    for (what, after_wake, times, seen, published, waits) in [
        ("no network yet", LOOK, 3, &none, None, None),
        ("only the VPN yet", LOOK, 3, &vpn, None, None),
        ("still only the VPN", POLL, 1, &vpn, None, Some(&vpn)),
        ("and it stays so", POLL, 1, &vpn, Some(&vpn), None),
        ("one is new", LOOK, 1, &both, Some(&both), None),
        (
            "one is new, one missing",
            LOOK,
            1,
            &elsewhere,
            Some(&elsewhere),
            None,
        ),
        ("nothing new", LOOK, 2, &elsewhere, None, None),
    ] {
        publication.after_wake = after_wake;
        for _ in 0..times {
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
        assert_eq!(
            receiver.has_changed().unwrap(),
            published.is_some(),
            "{what}"
        );
        if let Some(published) = published {
            assert_eq!(&*receiver.borrow_and_update(), published, "{what}");
        }
        assert_eq!(publication.pending.as_ref(), waits, "{what}");
    }
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

/// Refreshed with an address set that lacks the router's network, the mapping
/// would be given up. The router here never answers, so a refresh takes time.
#[tokio::test(start_paused = true)]
async fn after_a_wake_the_router_mapping_waits_for_the_missing_address() {
    let (root, shared, _runtime) = test_runtime("wake-mapping");
    let both = wifi_and_vpn(&["192.168.1.44"]);
    let mut publication = CandidatePublicationState {
        last_published: Some(both.clone()),
        after_wake: true,
        ..CandidatePublicationState::default()
    };
    let (updates, _receiver) = watch::channel(both.clone());
    let mut mapping = startup_cost::silent_mapping();
    for (seen, refreshes) in [(wifi_and_vpn(&[]), false), (both, true)] {
        let started = Instant::now();
        publish_candidates_around_mapping_refresh(
            &shared,
            &mut publication,
            false,
            shared.keypair.public(),
            &mut RecordingMdnsPublisher::default(),
            &updates,
            &mut 0,
            Some(&mut mapping),
            || true,
            Ok(seen),
            None,
        )
        .await;
        assert_eq!(started.elapsed() >= Duration::from_secs(10), refreshes);
    }
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

/// The address at the router is published, but no interface has it. That alone
/// must not look like a loss, or the mapping would never be refreshed at a wake.
#[test]
fn the_address_at_the_router_isnt_missed_on_the_interfaces() {
    let both = wifi_and_vpn(&["192.168.1.44"]);
    let mapped = PublicCandidate {
        addr: "203.0.113.9:40000".into(),
    };
    let mut published = both.clone();
    prioritize_mapped_public_candidate(&mut published, Some(mapped.clone()));
    for (seen, lacks) in [(&both, false), (&wifi_and_vpn(&[]), true)] {
        assert_eq!(only_lacks_addresses(seen, &published, Some(&mapped)), lacks);
    }
}
