use super::*;
use crate::runtime::phone_management::{self, READ, WATCH};
use serde_json::{json, Value};

const RESERVED: [&str; 6] = [
    READ,
    WATCH,
    "callosum.phone_rename",
    "callosum.phone_introduce",
    "callosum.phone_unpair",
    "callosum.phone_leave",
];

const CALLERS: [(Option<DeviceClass>, bool, Option<&str>); 6] = [
    (Some(DeviceClass::Computer), true, None),
    (Some(DeviceClass::App), true, None),
    (Some(DeviceClass::Sim), true, None),
    (None, false, None),
    (Some(DeviceClass::Phone), false, Some("production")),
    // The durable roster leaves build_class unset for non-production builds.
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
    let harness = Harness::new(&[
        FEATURE_MGMT_V1,
        FEATURE_EFFECTS_V1,
        fed_core::session::FEATURE_SUBSCRIBE_V1,
    ])
    .await;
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
    let mut peer = ConsentPeer::with_exposure(harness, class, proof, &exposure);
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
    install_forwarder(&mut peer, 4096);
    peer
}

fn install_forwarder(peer: &mut ConsentPeer, body_limit: u64) {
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
    peer.forwarder = Forwarder::with_execution_budget_and_authority(
        Arc::new(dispatch),
        Arc::new(crate::forwarder::RingAdmission::new()),
        Arc::clone(&peer.harness.store),
        peer.harness.peer_fp.clone(),
        crate::forwarder::ExecutionBudget::new(8),
        Duration::from_secs(30),
        true,
        body_limit,
        Some(Arc::clone(&peer.harness.admission)),
        peer.session.shared.catalog_tx.subscribe(),
        out,
    );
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
            let reply = body(
                &peer
                    .call(i as u64 + 1, json!({"method":name,"params":[]}))
                    .await,
            );
            assert_eq!(reply["code"], "fed_not_exposed", "{class:?} {name} {reply}");
        }
        assert_eq!(peer.dispatch.dispatched_calls(), 0);
        peer.cleanup();
    }

    let mut peer = phone_fixture(Some(DeviceClass::Phone), true, Some("production"), false).await;
    let page = page(&mut peer, 1).await;
    assert_eq!(page["phone"], peer.harness.peer_fp);
    for (i, params) in [json!([]), json!(null), json!({"phone":"other"})]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            body(&peer.call(i as u64 + 2, read_request(params)).await)["code"],
            "fed_bad_request"
        );
    }
    peer.harness
        .admission
        .close_session_admission("test session fence");
    assert_eq!(
        body(&peer.call(5, read_request(json!({}))).await)["code"],
        "fed_session_closed"
    );
    peer.cleanup();
}

#[tokio::test]
async fn phone_management_catalog_is_derived_from_current_authority_not_the_profile() {
    for (class, proof, build, admitted) in CALLERS
        .into_iter()
        .map(|(class, proof, build)| (class, proof, build, false))
        .chain([(Some(DeviceClass::Phone), true, Some("production"), true)])
    {
        let mut peer = phone_fixture(class, proof, build, !admitted).await;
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
            .filter(|row| row["name"].as_str().is_some_and(phone_management::reserved))
            .cloned()
            .collect();
        let expected = if admitted {
            vec![json!({"name":READ,"kind":"query"})]
        } else {
            Vec::new()
        };
        assert_eq!(rows, expected, "{class:?} proof={proof} build={build:?}");
        peer.cleanup();
    }
}

#[tokio::test]
async fn phone_management_subscribe_cannot_use_an_explicit_profile_or_the_unary_read() {
    for (class, proof, build) in
        CALLERS
            .into_iter()
            .chain([(Some(DeviceClass::Phone), true, Some("production"))])
    {
        let mut peer = phone_fixture(class, proof, build, true).await;
        for (i, name) in [READ, WATCH].into_iter().enumerate() {
            let id = i as u64 + 1;
            peer.session
                .subscriptions
                .on_subscribe(id, "callosum".into(), name.into(), b"[]".to_vec())
                .await;
            let frame = peer.harness.next_peer_frame(Duration::from_secs(30)).await;
            assert!(
                matches!(frame.header, FedHeader::SubscriptionRefused { id: refused, ref code }
                if refused == id && code == "fed_not_exposed"),
                "{class:?} {name}: {:?}",
                frame.header
            );
        }
        peer.cleanup();
    }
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
        body(&peer.call(2, read_request(json!([]))).await)["code"],
        "fed_not_exposed"
    );

    db.execute("DELETE FROM trust_restore_unconfirmed", [])
        .unwrap();
    assert_eq!(page(&mut peer, 3).await["phone"], phone.fingerprint());
    db.execute(
        "UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = ?1",
        [phone.to_hex()],
    )
    .unwrap();
    assert_eq!(
        body(&peer.call(4, read_request(json!({}))).await)["code"],
        "fed_not_exposed"
    );
    peer.cleanup();
}

fn add_device(peer: &ConsentPeer, class: DeviceClass) -> (PublicKey, u64) {
    let key = DeviceKeypair::generate().unwrap().public();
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
    let counter = peer
        .harness
        .store
        .roster_ceremony_counter(key)
        .unwrap()
        .unwrap()
        .try_into()
        .unwrap();
    (key, counter)
}

fn row(page: &Value, key: PublicKey) -> Option<&Value> {
    page["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["fingerprint"] == key.fingerprint())
}

#[tokio::test]
async fn phone_management_page_is_closed_and_joins_health_only_for_the_same_pairing() {
    let mut peer = phone_fixture(Some(DeviceClass::Phone), true, Some("production"), false).await;
    let store = Arc::clone(&peer.harness.store);
    let own = peer.session.shared.keypair.public();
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
        (Some(counter), seen.clone()),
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
    store
        .hub_set(Some(&main_fp), &own.fingerprint(), None)
        .unwrap();
    let peer_main = page(&mut peer, 3).await;
    assert_eq!(
        peer_main["main"],
        json!({"fingerprint":main_fp,"name":main_name})
    );

    db.execute(
        "UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = ?1",
        [main.to_hex()],
    )
    .unwrap();
    seen.store(124, Ordering::Relaxed);
    let re_paired = page(&mut peer, 4).await;
    let device = row(&re_paired, main).unwrap();
    assert_ne!(device["pairing_id"], old_pairing);
    assert_eq!(device["connected"], false);
    assert!(device.get("last_seen_ms").is_none());

    hold_restored(&db, main);
    let held_main = page(&mut peer, 5).await;
    assert!(held_main["main"].is_null());
    assert!(row(&held_main, main).is_none());
    install_forwarder(&mut peer, 128);
    let capped = peer.call(6, read_request(json!({}))).await;
    assert_eq!(capped.kind, "error");
    assert_eq!(body(&capped)["code"], "fed_body_too_large");
    peer.cleanup();
}
