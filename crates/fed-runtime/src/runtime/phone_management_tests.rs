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
        let mut harness = phone_harness().await;
        let (settings, receiver) = watch::channel(Some(crate::settings::Settings::default()));
        harness.settings = Some(receiver);
        Self {
            peer: phone_with_harness(
                harness,
                Some(DeviceClass::Phone),
                true,
                Some("production"),
                false,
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
    let mut f = PageFixture::new().await;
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
    }

    let path = f.sign_in();
    assert_eq!(f.read().await["can"], json!({"rename":"yes","leave":"yes"}));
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
    f.peer.cleanup();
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
    (key, generation): (PublicKey, u64),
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
        introduce: true,
        rotate: None,
    };
    assert!(
        hub.introduction_frame(&control, fed_core::introduce::Frame::Links(vec![]))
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
