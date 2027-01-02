use super::*;
use crate::runtime::phone_management::{
    self, DELIVER, INTRODUCE, LEAVE, READ, READY, RENAME, UNPAIR, WATCH,
};
use serde_json::{json, Value};

#[path = "phone_introduction_tests.rs"]
mod phone_introduction_tests;
#[path = "phone_leave_hold_tests.rs"]
mod phone_leave_hold_tests;
#[path = "phone_leave_tests.rs"]
mod phone_leave_tests;
#[path = "phone_page_vectors_tests.rs"]
mod phone_page_vectors_tests;
#[path = "phone_rename_tests.rs"]
mod phone_rename_tests;
#[path = "phone_unpair_tests.rs"]
mod phone_unpair_tests;

const RESERVED: [&str; 8] = [
    READ, WATCH, RENAME, INTRODUCE, UNPAIR, LEAVE, DELIVER, READY,
];

const CALLERS: [(Option<DeviceClass>, bool, Option<&str>); 7] = [
    (Some(DeviceClass::Computer), true, None),
    (Some(DeviceClass::App), true, None),
    (Some(DeviceClass::Sim), true, None),
    (None, false, None),
    (Some(DeviceClass::Phone), false, Some("production")),
    // A development app cannot prove that the running app is a production build.
    (Some(DeviceClass::Phone), false, None),
    // Even a session with valid production proof needs the current pairing to
    // be recorded as production in the roster.
    (Some(DeviceClass::Phone), true, None),
];

fn db(peer: &ConsentPeer) -> rusqlite::Connection {
    rusqlite::Connection::open(peer.harness.root.join("store.db")).unwrap()
}

async fn phone_fixture(
    class: Option<DeviceClass>,
    proof: bool,
    build: Option<&str>,
    explicit: bool,
) -> ConsentPeer {
    let harness = phone_harness().await;
    phone_with_harness(harness, class, proof, build, explicit)
}

async fn phone_harness() -> Harness {
    Harness::new(&[
        FEATURE_MGMT_V1,
        FEATURE_EFFECTS_V1,
        fed_core::session::FEATURE_SUBSCRIBE_V1,
    ])
    .await
}

fn phone_with_harness(
    harness: Harness,
    class: Option<DeviceClass>,
    proof: bool,
    build: Option<&str>,
    explicit: bool,
) -> ConsentPeer {
    phone_with_dispatch(
        harness,
        class,
        proof,
        build,
        explicit,
        ConsumerDispatchShared::disconnected(),
    )
}

fn phone_with_dispatch(
    harness: Harness,
    class: Option<DeviceClass>,
    proof: bool,
    build: Option<&str>,
    explicit: bool,
    dispatch: Arc<ConsumerDispatchShared>,
) -> ConsentPeer {
    let exposure = if explicit {
        RESERVED
            .map(|name| ExposeEntry::Operation {
                module: "callosum".into(),
                operation: name.into(),
            })
            .to_vec()
    } else {
        Vec::new()
    };
    let mut peer =
        ConsentPeer::with_exposure_and_dispatch(harness, class, proof, &exposure, dispatch);
    db(&peer)
        .execute(
            "UPDATE roster SET build_class = ?2 WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer.harness.peer_public.to_hex(), build],
        )
        .unwrap();
    let secrets = crate::secret_source::SecretSource::from_keypair(
        Arc::clone(&peer.session.shared.keypair),
        Arc::clone(&peer.harness.store),
    );
    assert!(peer.session.shared.secrets.set(Arc::new(secrets)).is_ok());
    let pairing = crate::computer_pairing::LocalPairing::from_store(
        peer.harness.root.join("store.db"),
        Arc::clone(&peer.harness.store),
        peer.session.shared.keypair.public(),
    );
    assert!(peer.session.shared.local_pairing.set(pairing).is_ok());
    install_forwarder(&mut peer, 4096);
    install_page_watch(&mut peer);
    peer
}

fn install_page_watch(peer: &mut ConsentPeer) {
    let session = &mut peer.session;
    session.subscriptions = session_subscription_relay(
        &session.shared,
        &session.peer,
        &session.negotiated,
        &session.handle,
        &peer.harness.admission,
        session.admission_generation,
        &session.release_build,
        session.pairing_counter,
        &[],
    );
    if session.negotiated.peer_supports_subscriptions() {
        session
            .subscriptions
            .set_phone_management(phone_management::PhoneManagement::for_session(session).unwrap());
    }
}

fn install_forwarder(peer: &mut ConsentPeer, body_limit: u64) {
    install_forwarder_with_bound(peer, body_limit, Duration::from_secs(30));
}

fn start_phone_wire(
    peer: ConsentPeer,
) -> (
    ApprovalPeerRecorder,
    CancellationToken,
    tokio::task::JoinHandle<CloseReason>,
) {
    let ConsentPeer {
        harness,
        session,
        events,
        ..
    } = peer;
    let shutdown = session.shared.shutdown.clone();
    let serving = harness.spawn_production_session(session, events);
    (
        ApprovalPeerRecorder {
            harness,
            seq: 0,
            notices: VecDeque::new(),
        },
        shutdown,
        serving,
    )
}

fn install_forwarder_with_bound(peer: &mut ConsentPeer, body_limit: u64, bound: Duration) {
    let (out, output) = mpsc::channel(8);
    let dispatch = PeerDispatch::with_identity_provider(
        Arc::clone(&peer.dispatch),
        peer_bind_identity(
            &peer.session.peer,
            Arc::clone(&peer.harness.admission),
            Arc::clone(&peer.session.release_build),
        ),
    )
    .with_federated_peer(peer.harness.peer_public)
    .with_phone_management(phone_management::PhoneManagement::for_session(
        &peer.session,
    ));
    peer.forwarder = Arc::new(Forwarder::with_execution_budget_and_authority(
        Arc::new(dispatch),
        Arc::new(crate::ledger::LedgerAdmission::new(
            Arc::clone(&peer.harness.store),
            1024,
            1 << 20,
            crate::forwarder::EffectRegistry::new(),
        )),
        Arc::clone(&peer.harness.store),
        peer.harness.peer_fp.clone(),
        crate::forwarder::ExecutionBudget::new(8),
        bound,
        true,
        body_limit,
        Some(Arc::clone(&peer.harness.admission)),
        peer.session.shared.catalog_tx.subscribe(),
        out,
    ));
    peer.output = output;
}

fn read_request(params: Value) -> Value {
    json!({"method": READ, "params": params})
}

async fn page(peer: &mut ConsentPeer, seq: u64) -> Value {
    let response = peer.call(seq, read_request(json!({}))).await;
    assert_eq!(response.kind, "response", "{}", body(&response));
    body(&response)
}

#[tokio::test]
async fn phone_management_call_checks_authority_before_params_even_with_a_profile() {
    for (class, proof, build) in CALLERS {
        let mut peer = phone_fixture(class, proof, build, true).await;
        for (i, name) in RESERVED.into_iter().enumerate() {
            for (offset, params) in [json!({}), json!([])].into_iter().enumerate() {
                let frame = peer
                    .call(
                        (2 * i + offset + 1) as u64,
                        json!({"method":name,"params":params}),
                    )
                    .await;
                let reply = body(&frame);
                assert_eq!(frame.kind, "error", "{class:?} {name} {reply}");
                assert_eq!(reply["code"], "fed_not_exposed", "{class:?} {name} {reply}");
            }
        }
        assert_eq!(peer.dispatch.dispatched_calls(), 0);
        peer.cleanup();
    }

    let mut harness = phone_harness().await;
    let (settings, receiver) = watch::channel(Some(crate::settings::Settings::default()));
    harness.settings = Some(receiver);
    let mut peer = phone_with_harness(
        harness,
        Some(DeviceClass::Phone),
        true,
        Some("production"),
        false,
    );
    let page = page(&mut peer, 1).await;
    assert_eq!(page["phone"], peer.harness.peer_fp);
    let ready = peer.call(2, json!({"method": READY, "params": {}})).await;
    assert_eq!(ready.kind, "response", "{}", body(&ready));
    assert_eq!(
        body(&ready),
        json!({"ready":false,"reason":"no_approval_key"})
    );
    settings.send_replace(None);
    let unavailable = peer.call(3, json!({"method": READY, "params": {}})).await;
    assert_eq!(body(&unavailable)["code"], "fed_target_unavailable");
    let wrong = peer
        .call(4, json!({"method": DELIVER, "params": {"statements": []}}))
        .await;
    assert_eq!(body(&wrong)["code"], "fed_bad_request");
    for (i, params) in [json!([]), json!(null), json!({"phone":"other"})]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            body(&peer.call(i as u64 + 5, read_request(params)).await)["code"],
            "fed_bad_request"
        );
    }
    assert_eq!(
        body(&peer.call(8, json!({"method": WATCH, "params": {}})).await)["code"],
        "fed_not_exposed",
        "a watch is not a unary call"
    );
    peer.harness
        .admission
        .close_session_admission("test session fence");
    assert_eq!(
        body(&peer.call(9, read_request(json!({}))).await)["code"],
        "fed_session_closed"
    );
    for (seq, method) in [
        (10, RENAME),
        (11, INTRODUCE),
        (12, UNPAIR),
        (13, LEAVE),
        (14, DELIVER),
        (15, READY),
    ] {
        assert_eq!(
            body(
                &peer
                    .call(seq, json!({"method": method, "params": []}))
                    .await
            )["code"],
            "fed_session_closed"
        );
    }
    peer.cleanup();
}

#[tokio::test]
async fn phone_management_catalog_is_derived_from_current_authority_not_the_profile() {
    for (class, proof, build, admitted, subscriptions) in CALLERS
        .into_iter()
        .map(|(class, proof, build)| (class, proof, build, false, true))
        .chain([false, true].map(|subscriptions| {
            (
                Some(DeviceClass::Phone),
                true,
                Some("production"),
                true,
                subscriptions,
            )
        }))
    {
        let harness = if subscriptions {
            phone_harness().await
        } else {
            Harness::new(&[FEATURE_MGMT_V1, FEATURE_EFFECTS_V1]).await
        };
        let mut peer = phone_with_harness(harness, class, proof, build, !admitted);
        let local = sender_local_catalog(
            1,
            vec![sender_local_module(
                "callosum".into(),
                Vec::new(),
                RESERVED.map(str::to_owned).to_vec(),
            )],
        );
        peer.harness.register_access_catalog(&peer.session, &local);
        peer.session.send_snapshot(&local, &mut None).await;
        let frame = peer.harness.next_peer_catalog_frame().await;
        let rows: Vec<_> = callosum_operations(&frame)
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|row| {
                row["name"].as_str().is_some_and(|name| {
                    name.starts_with("callosum.phone_")
                        || name.starts_with("callosum.computer_page_")
                        || name.starts_with("callosum.computer_approval_")
                })
            })
            .cloned()
            .collect();
        let mut expected = if admitted {
            vec![
                json!({"name":"callosum.computer_page_read","kind":"query"}),
                json!({"name":"callosum.phone_rename","kind":"mutation"}),
                json!({"name":"callosum.phone_introduce","kind":"mutation"}),
                json!({"name":"callosum.phone_unpair","kind":"mutation"}),
                json!({"name":"callosum.phone_leave","kind":"mutation"}),
                json!({"name":DELIVER,"kind":"mutation"}),
                json!({"name":READY,"kind":"query"}),
            ]
        } else {
            Vec::new()
        };
        if admitted && subscriptions {
            expected.push(
                json!({"name":"callosum.computer_page_watch","kind":"query","delivery":"watch"}),
            );
        }
        assert_eq!(rows, expected, "{class:?} proof={proof} build={build:?}");
        peer.cleanup();
    }
}

#[tokio::test]
async fn phone_management_subscribe_cannot_use_an_explicit_profile_or_a_unary_operation() {
    for (class, proof, build) in CALLERS {
        let mut peer = phone_fixture(class, proof, build, true).await;
        for (i, op) in RESERVED.into_iter().enumerate() {
            for (offset, params) in [b"{}".as_slice(), b"not json"].into_iter().enumerate() {
                let id = (2 * i + offset + 1) as u64;
                subscribe_page(&peer, id, op, params).await;
                page_watch_refused(&mut peer, id, "fed_not_exposed").await;
            }
        }
        peer.cleanup();
    }

    let mut peer = phone_fixture(Some(DeviceClass::Phone), true, Some("production"), true).await;
    for (id, op) in (1..).zip([READ, RENAME, INTRODUCE, UNPAIR, LEAVE]) {
        subscribe_page(&peer, id, op, b"{}").await;
        page_watch_refused(&mut peer, id, "fed_not_exposed").await;
    }
    for (id, op) in [(12, DELIVER), (13, READY)] {
        subscribe_page(&peer, id, op, b"{}").await;
        page_watch_refused(&mut peer, id, "fed_not_exposed").await;
    }
    for (id, params) in [
        (6, &b"not json"[..]),
        (7, &b"[]"[..]),
        (8, &b"{\"x\":1}"[..]),
    ] {
        subscribe_page(&peer, id, WATCH, params).await;
        page_watch_refused(&mut peer, id, "fed_bad_request").await;
    }
    subscribe_page(&peer, 9, WATCH, b"{}").await;
    page_watch_opened(&mut peer, 9).await;
    assert_eq!(
        page_watch_notice(&mut peer, 9).await["phone"],
        peer.harness.peer_fp
    );
    peer.session.subscriptions.on_unsubscribe(9).await;
    page_watch_ended(&mut peer, 9, "unsubscribed").await;

    peer.harness.admission.lock_state().authority_generation += 1;
    subscribe_page(&peer, 10, WATCH, b"not json").await;
    page_watch_refused(&mut peer, 10, "fed_admission_fenced").await;

    peer.harness
        .admission
        .close_session_admission("test session fence");
    subscribe_page(&peer, 11, WATCH, b"not json").await;
    page_watch_refused(&mut peer, 11, "fed_session_closed").await;
    peer.cleanup();
}

async fn subscribe_page(peer: &ConsentPeer, id: u64, op: &str, params: &[u8]) {
    peer.session
        .subscriptions
        .on_subscribe(id, "callosum".into(), op.into(), params.to_vec())
        .await;
}

async fn next_page_watch_frame(peer: &mut ConsentPeer) -> FedFrame {
    timeout(Duration::from_secs(30), async {
        loop {
            let frame = peer.harness.next_peer_frame(Duration::from_secs(30)).await;
            if !matches!(frame.header, FedHeader::Keepalive { .. }) {
                return frame;
            }
        }
    })
    .await
    .expect("watch frame timed out")
}

async fn page_watch_refused(peer: &mut ConsentPeer, id: u64, expected: &str) {
    let frame = next_page_watch_frame(peer).await;
    assert!(
        matches!(frame.header, FedHeader::SubscriptionRefused { id: refused, ref code }
        if refused == id && code == expected),
        "{:?}",
        frame.header
    );
}

async fn page_watch_opened(peer: &mut ConsentPeer, expected: u64) {
    let frame = next_page_watch_frame(peer).await;
    assert!(
        matches!(frame.header, FedHeader::Open { id } if id == expected),
        "{:?}",
        frame.header
    );
}

async fn page_watch_notice(peer: &mut ConsentPeer, expected: u64) -> Value {
    let frame = next_page_watch_frame(peer).await;
    assert!(
        matches!(frame.header, FedHeader::Notice { id, .. } if id == expected),
        "{:?}",
        frame.header
    );
    serde_json::from_slice(&frame.body).unwrap()
}

async fn page_watch_ended(peer: &mut ConsentPeer, expected: u64, why: &str) {
    let frame = next_page_watch_frame(peer).await;
    assert!(
        matches!(frame.header, FedHeader::End { id, ref reason } if id == expected && reason == why),
        "{:?}",
        frame.header
    );
}

fn hold_restored(db: &rusqlite::Connection, key: PublicKey) {
    db.execute(
        "INSERT INTO trust_restore_unconfirmed VALUES (?1, 0)",
        [key.to_hex()],
    )
    .unwrap();
}

fn hold_vault(db: &rusqlite::Connection, key: PublicKey, confirmer: PublicKey) {
    db.execute(
        "INSERT INTO remote_pair_grants SELECT peer_pubkey_hex, ceremony_counter, ?2, 1 FROM roster WHERE peer_pubkey_hex = ?1",
        rusqlite::params![key.to_hex(), confirmer.to_hex()],
    ).unwrap();
}

#[tokio::test]
async fn phone_management_restore_hold_withdraws_both_catalog_and_call_but_vault_hold_does_not() {
    let mut peer = phone_fixture(Some(DeviceClass::Phone), true, Some("production"), false).await;
    let phone = peer.harness.peer_public;
    let store = Arc::clone(&peer.harness.store);
    let db = db(&peer);
    hold_vault(&db, phone, peer.session.shared.keypair.public());
    assert!(store.remote_pair_vault_hold(phone).unwrap().is_some());
    let local = sender_local_catalog(1, Vec::new());
    let mut sent = None;
    peer.session.send_snapshot(&local, &mut sent).await;
    let catalog = peer.harness.next_peer_catalog_frame().await;
    assert!(callosum_operations(&catalog)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .any(|op| op["name"] == READ));
    assert_eq!(page(&mut peer, 1).await["phone"], phone.fingerprint());
    assert_eq!(
        body(
            &peer
                .call(2, json!({"method": RENAME, "params": {"name":"Lab"}}))
                .await
        )["code"],
        "not_available",
        "only the account credential is missing"
    );

    hold_restored(&db, phone);
    peer.session.send_snapshot(&local, &mut sent).await;
    let catalog = peer.harness.next_peer_catalog_frame().await;
    assert!(!callosum_operations(&catalog)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .any(|op| op["name"] == READ));
    assert_eq!(
        body(&peer.call(3, read_request(json!([]))).await)["code"],
        "fed_not_exposed"
    );
    assert_eq!(
        body(&peer.call(4, json!({"method": RENAME, "params": []})).await)["code"],
        "fed_not_exposed"
    );

    db.execute("DELETE FROM trust_restore_unconfirmed", [])
        .unwrap();
    assert_eq!(page(&mut peer, 5).await["phone"], phone.fingerprint());
    db.execute(
        "UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = ?1",
        [phone.to_hex()],
    )
    .unwrap();
    assert_eq!(
        body(&peer.call(6, read_request(json!({}))).await)["code"],
        "fed_not_exposed"
    );
    peer.cleanup();
}

fn add_device(peer: &ConsentPeer, class: DeviceClass) -> (PublicKey, u64) {
    let key = DeviceKeypair::generate().unwrap().public();
    (key, add_device_with_key(peer, key, class))
}

fn add_device_with_key(peer: &ConsentPeer, key: PublicKey, class: DeviceClass) -> u64 {
    let roster = peer
        .harness
        .store
        .roster_commit(key, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    crate::store::roster_cli_set_class(
        &peer.harness.root.join("store.db"),
        key,
        roster.roster_version,
        None,
        class.as_str(),
    )
    .unwrap();
    peer.harness
        .store
        .roster_ceremony_counter(key)
        .unwrap()
        .unwrap()
        .try_into()
        .unwrap()
}

fn row(page: &Value, key: PublicKey) -> Option<&Value> {
    page["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["fingerprint"] == key.fingerprint())
}

fn page_router(peer: &ConsentPeer) -> AcceptRouter {
    let shared = &peer.session.shared;
    AcceptRouter::with_tombstones(
        Arc::clone(&shared.store),
        Arc::clone(&shared.roster),
        Some(Arc::clone(&shared.local_membership)),
        Arc::clone(&shared.transient_tombstones),
    )
}

#[tokio::test]
async fn phone_management_page_is_closed_and_joins_health_only_for_the_same_pairing() {
    let mut peer = phone_fixture(Some(DeviceClass::Phone), true, Some("production"), false).await;
    let store = Arc::clone(&peer.harness.store);
    let own = peer.session.shared.keypair.public();
    let router = page_router(&peer);
    let phone = peer.harness.peer_public;
    let (main, counter) = add_device(&peer, DeviceClass::Computer);
    let (held, _) = add_device(&peer, DeviceClass::App);
    let (sim, _) = add_device(&peer, DeviceClass::Sim);
    crate::store::device_configuration_cli_write(&peer.harness.root.join("store.db"), |config| {
        for (public_key, name) in [
            (main, "Lab\u{001b}".to_owned()),
            (phone, phone.fingerprint()),
            (sim, "  ".to_owned()),
        ] {
            config
                .devices
                .retain(|device| device.public_key != public_key);
            config.devices.push(crate::store::PairedDevice {
                public_key,
                name,
                address: Some("192.0.2.50:1234".into()),
                bind_session: "private-session".into(),
                permission_group: None,
            });
        }
        Ok(())
    })
    .unwrap();
    let db = db(&peer);
    hold_restored(&db, held);
    hold_vault(&db, sim, main);
    let health = Arc::clone(&peer.session.shared.health);
    let seen = health.last_seen_for_pairing(main, Some(counter));
    seen.store(123, Ordering::Relaxed);
    health.set_established_for_pairing(
        main,
        "private-health-name",
        CarrierKind::Tcp,
        true,
        (Some(counter), seen.clone(), None, None),
    );

    let first = page(&mut peer, 1).await;
    assert_eq!(first.as_object().unwrap().len(), 7);
    assert_eq!(first["computer"], json!({"fingerprint":own.fingerprint()}));
    assert_eq!(first["phone"], phone.fingerprint());
    assert!(first["served_at_ms"].as_u64().unwrap() > 0);
    assert_eq!(
        first["can"],
        json!({"rename":"not_signed_in","leave":"yes"})
    );
    assert!(first["main"].is_null());
    assert_eq!(first["missing_links"], json!([]));
    assert_eq!(first["devices"].as_array().unwrap().len(), 3);
    assert!(row(&first, held).is_none());
    assert_eq!(row(&first, phone).unwrap()["can"], json!({"unpair":"self"}));
    assert!(row(&first, phone).unwrap().get("name").is_none());
    assert!(row(&first, sim).unwrap().get("name").is_none());
    assert_eq!(row(&first, sim).unwrap()["can"], json!({"unpair":"yes"}));
    let main_fp = main.fingerprint();
    let main_name = fed_core::pairing::display_safe("Lab\u{001b}");
    let old_pairing = crate::store::pairing_id(store.incarnation(), counter);
    assert_eq!(
        row(&first, main).unwrap(),
        &json!({"fingerprint":main_fp,"name":main_name,
        "class":"computer","pairing_id":old_pairing,"connected":true,"last_seen_ms":123,
        "can":{"unpair":"yes"}})
    );

    store
        .hub_set(Some(&own.fingerprint()), &own.fingerprint(), None)
        .unwrap();
    let own_main = page(&mut peer, 2).await;
    assert_eq!(own_main["main"], own_main["computer"]);
    router.publish_tombstone(own, Some(1), "not-yet-durable");
    assert!(!store.rdv_is_tombstoned(own).unwrap());
    let removed_self = page(&mut peer, 3).await;
    assert!(removed_self["main"].is_null());
    assert_eq!(removed_self["computer"], own_main["computer"]);
    router.confirm_tombstone_durable(own, Some(1), "not-yet-durable");
    store
        .hub_set(Some(&main_fp), &own.fingerprint(), None)
        .unwrap();
    let peer_main = page(&mut peer, 4).await;
    assert_eq!(
        peer_main["main"],
        json!({"fingerprint":main_fp,"name":main_name})
    );
    router.publish_tombstone(main, Some(1), "not-yet-durable");
    assert!(!store.rdv_is_tombstoned(main).unwrap());
    let removed_peer = page(&mut peer, 5).await;
    assert!(removed_peer["main"].is_null());
    assert!(row(&removed_peer, main).is_none());
    router.confirm_tombstone_durable(main, Some(1), "not-yet-durable");

    db.execute(
        "UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = ?1",
        [main.to_hex()],
    )
    .unwrap();
    seen.store(124, Ordering::Relaxed);
    let re_paired = page(&mut peer, 6).await;
    let device = row(&re_paired, main).unwrap();
    assert_ne!(device["pairing_id"], old_pairing);
    assert_eq!(device["connected"], false);
    assert!(device.get("last_seen_ms").is_none());

    hold_restored(&db, main);
    let held_main = page(&mut peer, 7).await;
    assert!(held_main["main"].is_null());
    assert!(row(&held_main, main).is_none());
    db.execute(
        "DELETE FROM trust_restore_unconfirmed WHERE peer_pubkey_hex = ?1",
        [main.to_hex()],
    )
    .unwrap();
    let restored = page(&mut peer, 8).await;
    assert_eq!(restored["main"], peer_main["main"]);
    db.execute(
        "UPDATE roster SET gone_from_account = 1 WHERE peer_pubkey_hex = ?1",
        [main.to_hex()],
    )
    .unwrap();
    let gone = page(&mut peer, 9).await;
    assert!(gone["main"].is_null());
    assert!(row(&gone, main).is_none());
    db.execute(
        "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
        [main.to_hex()],
    )
    .unwrap();
    let unpaired = page(&mut peer, 10).await;
    assert!(unpaired["main"].is_null());
    install_forwarder(&mut peer, 128);
    let capped = peer.call(11, read_request(json!({}))).await;
    assert_eq!(capped.kind, "error");
    assert_eq!(body(&capped)["code"], "fed_body_too_large");
    peer.cleanup();
}

struct PageFixture {
    peer: ConsentPeer,
    settings: watch::Sender<Option<crate::settings::Settings>>,
    seq: u64,
}

impl PageFixture {
    async fn new() -> Self {
        Self::with_control_url("ws://127.0.0.1:1/v1/ws".into()).await
    }

    async fn with_control_url(control_url: String) -> Self {
        Self::with_dispatch(control_url, ConsumerDispatchShared::disconnected()).await
    }

    async fn with_dispatch(control_url: String, dispatch: Arc<ConsumerDispatchShared>) -> Self {
        Self::with_harness(phone_harness().await, control_url, dispatch)
    }

    fn with_harness(
        mut harness: Harness,
        control_url: String,
        dispatch: Arc<ConsumerDispatchShared>,
    ) -> Self {
        let (settings, receiver) = watch::channel(Some(crate::settings::Settings::default()));
        harness.settings = Some(receiver);
        harness.rendezvous = Some(fed_core::profile::RendezvousConfig {
            control_url,
            relay_base_url: "wss://relay.example".into(),
            allow_insecure_relay: false,
            allow_insecure_enrollment: false,
        });
        Self {
            peer: phone_with_dispatch(
                harness,
                Some(DeviceClass::Phone),
                true,
                Some("production"),
                false,
                dispatch,
            ),
            settings,
            seq: 0,
        }
    }

    async fn read(&mut self) -> Value {
        self.seq += 1;
        page(&mut self.peer, self.seq).await
    }

    fn set_access(&self, access: crate::settings::AccessChangesFrom) {
        let mut settings = crate::settings::Settings::default();
        settings.live.access.access_changes_from = access;
        self.settings.send_replace(Some(settings));
    }

    fn register_key(&self, bytes: &[u8]) {
        let peer = &self.peer;
        let pairing = crate::store::pairing_id(
            peer.harness.store.incarnation(),
            peer.session.pairing_counter.unwrap(),
        );
        db(peer).execute(
            "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms, source)
             VALUES (?1, ?2, ?3, 0, 'self')
             ON CONFLICT(peer_pubkey_hex, pairing_id) DO UPDATE SET public_key = excluded.public_key",
            rusqlite::params![peer.harness.peer_public.to_hex(), pairing, bytes],
        ).unwrap();
    }

    fn sign_in(&self) -> PathBuf {
        let shared = &self.peer.session.shared;
        let secrets = shared.secrets.get().unwrap();
        let path = self.peer.harness.root.join("device-token.json");
        secrets.initialize_credential(&path).unwrap();
        let key = fed_core::rdv::AccountSigningKeyPair::from_seed("phone-page-test", [22; 32]);
        let token =
            crate::rdv_renew::tests::token(&shared.keypair, fed_core::time::now_ms() + 60_000);
        secrets.publish_sign_in(token, key.pin()).unwrap();
        path
    }
}

#[tokio::test]
async fn phone_management_page_reports_rename_and_unpair_capabilities() {
    use phone_rename_tests::{account_rename, rename_fixture, request};
    use phone_unpair_tests::{assert_capability_outcomes, signed};

    let (mut f, server) = rename_fixture().await;
    let caller = f.peer.harness.peer_public;
    let (ordinary, _) = add_device(&f.peer, DeviceClass::Sim);
    let (approver, generation) = add_device(&f.peer, DeviceClass::Computer);
    let (unknown, _) = add_device(&f.peer, DeviceClass::Computer);
    let db = db(&f.peer);
    db.execute(
        "INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app, computer)
         VALUES (?1, ?2, 0, 1, 0)",
        rusqlite::params![approver.to_hex(), i64::try_from(generation).unwrap()],
    ).unwrap();
    db.execute(
        "UPDATE roster SET device_class = NULL WHERE peer_pubkey_hex = ?1",
        [unknown.to_hex()],
    )
    .unwrap();

    let approval_key = p256::ecdsa::SigningKey::from_slice(&[21; 32]).unwrap();
    let encoded = approval_key.verifying_key().to_encoded_point(false);
    let before = f.read().await;
    let first_signed = signed(
        &before,
        approver,
        &approval_key,
        before["served_at_ms"].as_i64().unwrap(),
    );
    for (bytes, ordinary_can, approver_can) in [
        (None, "yes", "unavailable"),
        (Some(encoded.as_bytes()), "yes", "check"),
        (Some(&[0; 65]), "unavailable", "unavailable"),
    ] {
        if let Some(bytes) = bytes {
            f.register_key(bytes);
        }
        let page = f.read().await;
        assert_eq!(page["can"], json!({"rename":"not_signed_in","leave":"yes"}));
        assert_eq!(row(&page, caller).unwrap()["can"], json!({"unpair":"self"}));
        assert_eq!(row(&page, ordinary).unwrap()["can"]["unpair"], ordinary_can);
        assert_eq!(row(&page, approver).unwrap()["connected"], false);
        assert_eq!(row(&page, approver).unwrap()["can"]["unpair"], approver_can);
        assert_eq!(row(&page, unknown).unwrap()["can"]["unpair"], "unavailable");
        assert_capability_outcomes(
            &mut f,
            &page,
            [ordinary, approver, unknown],
            &first_signed,
            bytes,
        )
        .await;
    }

    let rename = request(json!({"name":"Lab"}));
    f.seq += 1;
    let signed_out = body(&f.peer.call(f.seq, rename.clone()).await);
    assert_eq!(signed_out["code"], "not_available");
    assert_eq!(signed_out["message"], "this computer is not signed in");

    let path = f.sign_in();
    assert_eq!(f.read().await["can"], json!({"rename":"yes","leave":"yes"}));
    f.seq += 1;
    let (renamed, ()) = tokio::join!(
        f.peer.call(f.seq, rename.clone()),
        account_rename(&server, "Lab", Some("200 OK"))
    );
    assert_eq!(renamed.kind, "response");
    assert_eq!(body(&renamed), json!({}));

    std::fs::remove_file(&path).unwrap();
    f.peer
        .session
        .shared
        .secrets
        .get()
        .unwrap()
        .initialize_credential(&path)
        .unwrap();
    assert_eq!(
        f.read().await["can"],
        json!({"rename":"unavailable","leave":"yes"})
    );
    f.seq += 1;
    let unreadable = body(&f.peer.call(f.seq, rename).await);
    assert_eq!(unreadable["code"], "not_available");
    assert_eq!(
        unreadable["message"],
        "this computer's account is not available"
    );
    f.peer.cleanup();
}

#[tokio::test]
async fn phone_management_watch_coalesces_inventory_changes_but_not_clock_or_contact() {
    use crate::devices_watch::NOTICE_INTERVAL;
    use crate::settings::AccessChangesFrom::{AppOnly, Computer};

    let mut f = PageFixture::new().await;
    let a = DeviceKeypair::generate().unwrap().public();
    let b = DeviceKeypair::generate().unwrap().public();
    let a_machine = subc_protocol::MachineId::from_bytes([61; 16]);
    let b_machine = subc_protocol::MachineId::from_bytes([62; 16]);
    let a_generation = pair_link_computer(&f.peer, a, Some(&a_machine));
    let b_generation = pair_link_computer(&f.peer, b, Some(&b_machine));
    let (held, _) = add_device(&f.peer, DeviceClass::App);
    let router = page_router(&f.peer);
    let hub = install_link_hub(&f.peer, &router);
    let store = Arc::clone(&f.peer.harness.store);
    let health = Arc::clone(&f.peer.session.shared.health);
    let seen = health.last_seen_for_pairing(a, Some(a_generation));
    seen.store(123, Ordering::Relaxed);
    health.set_established_for_pairing(
        a,
        "private",
        CarrierKind::Tcp,
        true,
        (Some(a_generation), seen.clone(), None, None),
    );
    let caller = f.peer.harness.peer_public;
    let own = f.peer.session.shared.keypair.public();
    let db = db(&f.peer);
    hold_vault(&db, caller, own);
    subscribe_page(&f.peer, 1, WATCH, b"{}").await;
    page_watch_opened(&mut f.peer, 1).await;
    let initial = page_watch_notice(&mut f.peer, 1).await;
    let initial_clock = initial["served_at_ms"].as_u64().unwrap();
    let read = f.read().await;
    assert_page_matches_read(initial, read);

    let no_notice_for = NOTICE_INTERVAL + Duration::from_millis(250);
    for contact in [123, 124] {
        seen.store(contact, Ordering::Relaxed);
        if let Ok(frame) = timeout(no_notice_for, next_page_watch_frame(&mut f.peer)).await {
            panic!("clock or contact generated {frame:?}");
        }
        let current = f.read().await;
        assert!(current["served_at_ms"].as_u64().unwrap() > initial_clock);
        assert_eq!(row(&current, a).unwrap()["last_seen_ms"], contact);
    }

    // Let the first runtime link report make the missing link visible, then
    // publish a burst of store, settings and account changes before refresh.
    report_missing_link(&f.peer, &hub, (a, a_generation)).await;
    let link = page_watch_notice(&mut f.peer, 1).await;
    assert_eq!(link["missing_links"][0]["can"]["introduce"], "yes");
    let (added, _) = add_device(&f.peer, DeviceClass::Sim);
    let a_fp = a.fingerprint();
    store
        .hub_set(Some(&a_fp), &own.fingerprint(), None)
        .unwrap();
    crate::store::device_configuration_cli_write(&f.peer.harness.root.join("store.db"), |config| {
        config.devices.retain(|device| device.public_key != a);
        config.devices.push(crate::store::PairedDevice {
            public_key: a,
            name: "Lab".into(),
            address: None,
            bind_session: "private-session".into(),
            permission_group: None,
        });
        Ok(())
    })
    .unwrap();
    hold_restored(&db, held);
    f.sign_in();
    f.set_access(AppOnly);
    db.execute(
        "INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app, computer)
         VALUES (?1, ?2, 0, 1, 0)",
        rusqlite::params![b.to_hex(), i64::try_from(b_generation).unwrap()],
    ).unwrap();
    let b_seen = health.last_seen_for_pairing(b, Some(b_generation));
    health.set_established_for_pairing(
        b,
        "private",
        CarrierKind::Tcp,
        true,
        (Some(b_generation), b_seen, None, None),
    );
    seen.store(125, Ordering::Relaxed);

    let changed = page_watch_notice(&mut f.peer, 1).await;
    assert!(changed["served_at_ms"].as_u64().unwrap() > initial_clock);
    assert_eq!(row(&changed, a).unwrap()["last_seen_ms"], 125);
    assert!(row(&changed, held).is_none());
    assert!(row(&changed, added).is_some());
    assert_eq!(changed["main"], json!({"fingerprint":a_fp,"name":"Lab"}));
    assert_eq!(changed["can"]["rename"], "yes");
    assert_eq!(
        changed["missing_links"][0]["can"]["introduce"],
        "unavailable"
    );
    assert_eq!(row(&changed, b).unwrap()["connected"], true);
    assert_eq!(row(&changed, b).unwrap()["can"]["unpair"], "unavailable");
    let read = f.read().await;
    assert_page_matches_read(changed, read);
    if let Ok(frame) = timeout(no_notice_for, next_page_watch_frame(&mut f.peer)).await {
        panic!("the burst was published more than once: {frame:?}");
    }

    f.set_access(Computer);
    let approval_key = p256::ecdsa::SigningKey::from_slice(&[21; 32]).unwrap();
    f.register_key(
        approval_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes(),
    );
    let changed = page_watch_notice(&mut f.peer, 1).await;
    assert_eq!(row(&changed, b).unwrap()["can"]["unpair"], "check");
    assert_eq!(changed["missing_links"][0]["can"]["introduce"], "yes");

    let old_pairing = row(&changed, a).unwrap()["pairing_id"].clone();
    let new_generation = pair_link_computer(&f.peer, a, Some(&a_machine));
    assert_ne!(a_generation, new_generation);
    let changed = page_watch_notice(&mut f.peer, 1).await;
    let changed_a = row(&changed, a).unwrap();
    assert_ne!(changed_a["pairing_id"], old_pairing);
    assert_eq!(changed_a["connected"], false);
    assert!(changed_a.get("last_seen_ms").is_none());
    assert_eq!(changed["missing_links"], json!([]));

    hold_restored(&db, caller);
    page_watch_ended(&mut f.peer, 1, "revoked").await;
    subscribe_page(&f.peer, 2, WATCH, b"not json").await;
    page_watch_refused(&mut f.peer, 2, "fed_not_exposed").await;
    f.peer.cleanup();
}

fn assert_page_matches_read(mut notice: Value, mut reply: Value) {
    notice.as_object_mut().unwrap().remove("served_at_ms");
    reply.as_object_mut().unwrap().remove("served_at_ms");
    assert_eq!(notice, reply);
}

#[tokio::test]
async fn phone_management_watch_ends_lagged_on_an_oversized_first_or_later_page() {
    let mut peer = phone_fixture(Some(DeviceClass::Phone), true, Some("production"), false).await;
    let first = page(&mut peer, 1).await;
    peer.session.negotiated.peer_max_body_bytes =
        serde_json::to_vec(&first).unwrap().len() as u64 + 16;
    install_page_watch(&mut peer);
    subscribe_page(&peer, 1, WATCH, b"{}").await;
    page_watch_opened(&mut peer, 1).await;
    let notice = page_watch_notice(&mut peer, 1).await;
    assert_page_matches_read(notice, first);

    let (new, _) = add_device(&peer, DeviceClass::Sim);
    page_watch_ended(&mut peer, 1, "lagged").await;
    assert!(row(&page(&mut peer, 2).await, new).is_some());

    subscribe_page(&peer, 2, WATCH, b"{}").await;
    page_watch_opened(&mut peer, 2).await;
    page_watch_ended(&mut peer, 2, "lagged").await;
    peer.cleanup();
}

fn pair_link_computer(
    peer: &ConsentPeer,
    key: PublicKey,
    machine: Option<&subc_protocol::MachineId>,
) -> u64 {
    use crate::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        RdvPairingConfirmationOutcome,
    };

    let path = peer.harness.root.join("store.db");
    rdv_cli_begin_pairing_ceremony_for_machine(
        &path,
        key,
        fed_core::time::now_ms() + 60_000,
        machine,
    )
    .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&path, key, machine, "computer").unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    peer.harness
        .store
        .remote_pair_computer_generation(key)
        .unwrap()
        .unwrap()
}

fn install_link_hub(
    peer: &ConsentPeer,
    router: &AcceptRouter,
) -> Arc<crate::remote_pair_runtime::RemotePairHub> {
    let shared = &peer.session.shared;
    let hub = router.remote_pairing();
    hub.configure(crate::cpair_runtime::CpairConfig {
        keypair: Arc::clone(&shared.keypair),
        relay_control: None,
        shutdown: shared.shutdown.clone(),
    });
    assert!(shared.remote_pairing.set(Arc::clone(&hub)).is_ok());
    hub
}

async fn report_missing_link(
    peer: &ConsentPeer,
    hub: &Arc<crate::remote_pair_runtime::RemotePairHub>,
    sender: (PublicKey, u64),
) {
    report_links(peer, hub, sender, Vec::new()).await;
}

async fn report_links(
    peer: &ConsentPeer,
    hub: &Arc<crate::remote_pair_runtime::RemotePairHub>,
    (key, generation): (PublicKey, u64),
    links: Vec<fed_core::introduce::Fingerprint>,
) {
    let control = crate::remote_pair_runtime::Control {
        key,
        generation,
        name: "Private link report name".into(),
        session: [41; 32],
        handle: peer.session.handle.clone(),
        ended: CancellationToken::new(),
        unanswered_open: Default::default(),
        ambiguous_open: Default::default(),
        last_opened: Default::default(),
        batch_device: None,
        remote_pair: false,
        approval_key: false,
        rsa_approval_key: false,
        own_app_key: false,
        our_app: None,
        own_app_heard: Default::default(),
        introduce: true,
        introduce_added: false,
        rotate: None,
    };
    assert!(
        hub.introduction_frame(&control, fed_core::introduce::Frame::Links(links))
            .await
    );
}

#[tokio::test]
async fn phone_management_page_projects_current_missing_links_and_introduction_capabilities() {
    use crate::settings::AccessChangesFrom::{AppOnly, Computer};
    use fed_core::introduce::{Refused, State, LIFETIME_MS};
    use fed_core::time::now_ms;

    let mut f = PageFixture::new().await;
    let db = db(&f.peer);
    let mut computers = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    computers.sort_unstable_by_key(|key| *key.as_bytes());
    let [a, b] = computers;
    let [a_machine, b_machine] =
        [11, 22].map(|byte| subc_protocol::MachineId::from_bytes([byte; 16]));
    let mut left = (a, pair_link_computer(&f.peer, a, Some(&a_machine)));
    let mut right = (b, pair_link_computer(&f.peer, b, Some(&b_machine)));
    let router = page_router(&f.peer);
    let hub = install_link_hub(&f.peer, &router);
    let store = Arc::clone(&f.peer.harness.store);
    let fp = (left.0.fingerprint(), right.0.fingerprint());
    let link = |state, can| json!({"left":fp.0,"right":fp.1,"state":state,"can":{"introduce":can}});
    let enabled = json!([link("not_paired", "yes")]);
    let unavailable = json!([link("not_paired", "unavailable")]);

    assert_eq!(f.read().await["missing_links"], json!([]));
    report_missing_link(&f.peer, &hub, left).await;
    let signed_out = f.read().await;
    assert_eq!(signed_out["can"]["rename"], "not_signed_in");
    assert_eq!(signed_out["missing_links"], enabled);
    for (key, _) in [left, right] {
        assert_eq!(row(&signed_out, key).unwrap()["class"], "computer");
    }

    f.set_access(AppOnly);
    assert_eq!(f.read().await["missing_links"], unavailable);
    f.settings.send_replace(None);
    assert_eq!(f.read().await["missing_links"], unavailable);
    f.set_access(Computer);
    pair_link_computer(&f.peer, right.0, None);
    assert_eq!(f.read().await["missing_links"], unavailable);
    right.1 = pair_link_computer(&f.peer, right.0, Some(&b_machine));

    hold_vault(&db, right.0, left.0);
    assert_eq!(f.read().await["missing_links"], enabled);
    hold_restored(&db, right.0);
    let held = f.read().await;
    assert_eq!(held["missing_links"], json!([]));
    assert!(row(&held, right.0).is_none());
    db.execute(
        "DELETE FROM trust_restore_unconfirmed WHERE peer_pubkey_hex = ?1",
        [right.0.to_hex()],
    )
    .unwrap();
    router.publish_tombstone(left.0, Some(1), "not-yet-durable");
    let removed = f.read().await;
    assert_eq!(removed["missing_links"], json!([]));
    assert!(row(&removed, left.0).is_none());
    router.confirm_tombstone_durable(left.0, Some(1), "not-yet-durable");
    assert_eq!(f.read().await["missing_links"], enabled);

    let make = |a, b| store.introduction_make(a, b, now_ms()).unwrap().unwrap();
    let made = make(left.0, right.0);
    let mut waiting = link("waiting", "waiting");
    waiting["waiting_for"] = json!("connection");
    waiting["on"] = json!(fp.0);
    assert_eq!(f.read().await["missing_links"], json!([waiting]));
    store
        .introduction_report(
            right.0,
            right.1,
            made.id,
            State::Refused(Refused::Declined),
            now_ms(),
        )
        .unwrap();
    let mut refused = link("refused", "yes");
    refused["reason"] = json!("declined");
    refused["on"] = json!(fp.1);
    assert_eq!(f.read().await["missing_links"], json!([refused]));

    // Whichever endpoint re-paired, the old row still blocks a new introduction
    // but no longer describes the state of the current pair.
    let orders = [(left.0, right.0), (right.0, left.0)];
    for (index, ((first, second), (changed, machine))) in orders
        .into_iter()
        .zip([(&mut left, &a_machine), (&mut right, &b_machine)])
        .enumerate()
    {
        let made = make(first, second);
        changed.1 = pair_link_computer(&f.peer, changed.0, Some(machine));
        // The roster trigger ends the old introduction on re-pair. Put it
        // back in flight to check that the page won't offer another one.
        assert_eq!(
            db.execute(
                "UPDATE introductions_made SET ended = NULL WHERE introduction_id = ?1 AND ended = 'ended'",
                [hex::encode(made.id)],
            )
            .unwrap(),
            1
        );
        if index == 0 {
            assert_eq!(
                f.read().await["missing_links"],
                json!([]),
                "the old report alone must not show a missing link"
            );
        }
        report_missing_link(&f.peer, &hub, *changed).await;
        assert_eq!(f.read().await["missing_links"], unavailable);
        db.execute(
            "UPDATE introductions_made SET created_ms = ?2 WHERE introduction_id = ?1",
            rusqlite::params![
                hex::encode(made.id),
                i64::try_from(now_ms() - LIFETIME_MS).unwrap()
            ],
        )
        .unwrap();
        assert_eq!(f.read().await["missing_links"], enabled);
    }
    f.peer.cleanup();
}
