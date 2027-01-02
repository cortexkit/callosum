use super::*;
use crate::{
    hub::HubLeaveActivation,
    runtime::{hub_leave, hub_move},
    subc::{scripted_daemon, tests::phone_catalog_script_modules},
    trust_confirmation::Question,
};
use std::collections::BTreeMap;
use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
use subc_control::{CatalogEntry, CatalogState, ClientControlResponse};
use subc_protocol::{manifest::CapabilityDeclarations, Frame, FrameType, Principal};

const HANG_GUARD: Duration = Duration::from_secs(30);
const ENTO: &str = crate::fleet_carrier::ENTORHINAL_MODULE;
const BUS: &str = "ckbus";
const LOCAL_HUB: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const STUDIO_HUB: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const LOFT_HUB: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const JOIN: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const RESERVATION: &str = "ffffffffffffffffffffffffffffffff";

fn provider(module: &str, spawn: u64, caps: &[&str], ops: &[&str]) -> CatalogEntry {
    let mut entry = crate::sharing::tests::entry(module, ops, None, true);
    entry.state = Some(CatalogState::Running);
    entry.incarnation = Some(format!("incarnation-{spawn}"));
    entry.spawn = Some(spawn);
    entry.capabilities = Some(CapabilityDeclarations {
        provides: caps.iter().map(|name| (*name).into()).collect(),
        requires: vec![],
        must_never_reach: vec![],
    });
    entry
}

struct Providers {
    daemon: scripted_daemon::ScriptedDaemon,
    routes: BTreeMap<u16, u64>,
    catalog: tokio::task::JoinHandle<()>,
    bus_spawn: u64,
    ento_spawn: u64,
}

impl Providers {
    /// Restart over the same store and attach the real clients to scripted registrations.
    async fn restart(
        node: Node,
        peers: &[PublicKey],
        registrations: Vec<Vec<CatalogEntry>>,
        ento_spawn: u64,
        bus_spawn: u64,
    ) -> (Node, Self) {
        let keys = node.keypair.clone();
        let root = node.root.clone();
        node.stop();
        let responses = registrations
            .into_iter()
            .enumerate()
            .map(|(index, entries)| (None, index as u64 + 1, entries, Duration::ZERO))
            .collect();
        let (catalog, server, _, _) = phone_catalog_script_modules(responses).await;
        let (dispatch, daemon) = scripted_daemon::start_pin_capable("hub-activation", false).await;
        let node = Node::start_with_services(&root, keys, peers, None, catalog, dispatch);
        (
            node,
            Self {
                daemon,
                routes: BTreeMap::new(),
                catalog: server,
                bus_spawn,
                ento_spawn,
            },
        )
    }

    async fn next(&mut self, method: &str) -> (Frame, Value) {
        let spawn = if method.starts_with("ckbus.") {
            self.bus_spawn
        } else {
            self.ento_spawn
        };
        let frame = loop {
            let frame = self.daemon.next_of(FrameType::Request).await;
            if frame.header.channel != 0 {
                break frame;
            }
            let open: Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(open["op"], "route.open");
            assert_eq!(
                open["expect_target"],
                json!({"incarnation": format!("incarnation-{spawn}"), "spawn": spawn})
            );
            let channel = scripted_daemon::FIRST_ROUTE_CHANNEL + self.routes.len() as u16;
            self.routes.insert(channel, spawn);
            self.reply(
                &frame,
                FrameType::Response,
                serde_json::to_value(ClientControlResponse::RouteOpen {
                    route_channel: channel,
                    route_epoch: scripted_daemon::ROUTE_EPOCH,
                    request_window: None,
                    watch_window: None,
                })
                .unwrap(),
            );
        };
        assert_eq!(self.routes[&frame.header.channel], spawn);
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["method"], method);
        (frame, body["params"].clone())
    }

    fn reply(&self, frame: &Frame, kind: FrameType, body: Value) {
        self.daemon.send(scripted_daemon::reply(
            kind,
            frame.header.channel,
            frame.header.epoch,
            frame.header.corr,
            serde_json::to_vec(&body).unwrap(),
        ));
    }

    async fn success(&mut self, method: &str, params: Value, body: Value) {
        let (frame, received) = self.next(method).await;
        assert_eq!(received, params);
        self.reply(&frame, FrameType::Response, body);
    }

    async fn finish(self) {
        tokio::time::timeout(HANG_GUARD, self.catalog)
            .await
            .expect("the expected catalog checks were not made")
            .unwrap();
    }
}

fn start_move(
    node: &Node,
    target: PublicKey,
    confirm: impl FnOnce(Question) -> Result<(), OperatorConfirmError> + Send + 'static,
) -> tokio::task::JoinHandle<HandlerOutcome> {
    let runtime = node.runtime.clone();
    tokio::spawn(async move {
        let main = hub_move::shown_main(&runtime.own_fingerprint(), &runtime.hub_role().unwrap());
        hub_move::direct(
            Some((runtime.clone(), hub_move::local_holds(&runtime))),
            Some(&Principal::Direct),
            &json!({"params":{"fingerprint":target.fingerprint(), "shown_main":main}}),
            HubLeaveActivation::for_test(true),
            |question| std::future::ready(confirm(question)),
        )
        .await
    })
}

async fn outcome(call: tokio::task::JoinHandle<HandlerOutcome>) -> HandlerOutcome {
    tokio::time::timeout(HANG_GUARD, call)
        .await
        .unwrap()
        .unwrap()
}

fn assert_ok(outcome: HandlerOutcome) {
    assert!(
        matches!(&outcome, HandlerOutcome::Response(body) if body == b"{}"),
        "{outcome:?}"
    );
}

fn assert_refusal(outcome: HandlerOutcome, expected: &str) {
    assert!(
        matches!(&outcome, HandlerOutcome::Error { code, .. } if code == expected),
        "{outcome:?}"
    );
}

fn start_set(
    node: &Node,
    params: Value,
    confirm: impl FnOnce(Question) -> Result<(), OperatorConfirmError> + Send + 'static,
) -> tokio::task::JoinHandle<HandlerOutcome> {
    let runtime = node.runtime.clone();
    tokio::spawn(async move {
        crate::hub::set_with_admission(
            Some(runtime),
            Some(&Principal::Direct),
            &json!({"params":params}),
            HubLeaveActivation::for_test(true),
            None,
            |question| std::future::ready(confirm(question)),
        )
        .await
    })
}

#[tokio::test]
async fn hub_activation_archives_fence_all_local_selections_but_not_joined_hello_merges() {
    let studio_keys = DeviceKeypair::generate().unwrap();
    let studio = studio_keys.public();
    let node = node(
        "hub-activation-archives",
        Some(ID_LOCAL),
        &[(studio, Some(ID_X))],
    );
    name_hub_computers(&node, &[(studio, "Studio")]);
    let own = node.runtime.own_fingerprint();
    node.shared.store.hub_set(Some(&own), &own, None).unwrap();
    let before = node.shared.store.hub_read().unwrap();
    // Load the computer-pairing evidence that an automatic choice requires.
    let db = rusqlite::Connection::open(store_path(&node.root)).unwrap();
    db.execute(
        "INSERT INTO cpair_windows (generation, target_pubkey_hex, role, pinned_roster_version,
                                    opened_at_ms, expires_at_ms, state, end_detail, ended_at_ms)
         VALUES (1, ?1, 'dialer', 0, 1, 2, 'granted', 'typed', ?2)",
        rusqlite::params![
            studio.to_hex(),
            i64::try_from(fed_core::time::now_ms().saturating_sub(1000)).unwrap()
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO cpair_peer_evidence (peer_pubkey_hex, window_id, generation, attempt, roster_version)
         SELECT peer_pubkey_hex, ?1, 1, 'attempt', roster_version FROM roster WHERE peer_pubkey_hex = ?2",
        rusqlite::params![db.last_insert_rowid(), studio.to_hex()],
    ).unwrap();
    drop(db);
    let studio_hub = HubAnnouncement {
        choice: hub_choice(Some(&studio.fingerprint()), 2, &studio.fingerprint()),
        pin: None,
    };

    let old = provider(ENTO, 1, &["hub-move-callosum/v1"], &["hub.admit_move"]);
    let capable = provider(ENTO, 2, &["hub-admit-target/v1"], &["hub.admit_move"]);
    let registrations = vec![vec![old]; 3];
    let (mut node, mut providers) = Providers::restart(
        node,
        &[studio],
        registrations
            .into_iter()
            .chain(vec![vec![capable]; 4])
            .collect(),
        2,
        0,
    )
    .await;
    hub_move::tests::allow_automatic_hub_choice_for_hello_test(&node.shared.store);
    let manager = node.manager_for(studio);
    prepare_hub_hello(&manager, &studio_keys, Some(studio_hub.clone())).await;
    let store = &node.shared.store;
    assert_eq!(store.hub_read().unwrap(), before);

    let explicit = json!({"fingerprint":studio.fingerprint()});
    let automatic = json!({"fingerprint":studio.fingerprint(),"after_pairing":true});
    let no_question =
        |_| panic!("a selection without admission support or an automatic selection cannot ask");
    assert_refusal(
        outcome(start_move(&node, studio, no_question)).await,
        "hub_move_unavailable",
    );
    for params in [&explicit, &automatic] {
        assert_refusal(
            outcome(start_set(&node, params.clone(), no_question)).await,
            "hub_move_unavailable",
        );
    }
    assert_eq!(store.hub_read().unwrap(), before);
    assert_eq!(store.hub_move_recovery().unwrap(), Default::default());

    let mut keys = std::collections::BTreeSet::new();
    for operation in ["move", "set", "after_pairing"] {
        let call = match operation {
            "move" => start_move(&node, studio, |_| Ok(())),
            "set" => start_set(&node, explicit.clone(), |_| Ok(())),
            _ => start_set(&node, automatic.clone(), no_question),
        };
        let (admit, params) = providers.next("hub.admit_move").await;
        let pending = store.hub_move_recovery().unwrap().pending.unwrap();
        assert_eq!(
            params,
            json!({"request_key":pending.request_key, "target_machine_id":ID_X})
        );
        assert!(keys.insert(pending.request_key));
        assert_eq!(
            store.hub_read().unwrap(),
            before,
            "{operation} wrote before admission"
        );
        providers.reply(
            &admit,
            FrameType::Error,
            json!({
                "code":"join_archived_agents_present", "message":"never sent to the caller"
            }),
        );
        let refused = outcome(call).await;
        assert!(
            matches!(&refused, HandlerOutcome::Error { code, message } if code == "join_archived_agents_present" && message == "Restore the archived Fonsos on this computer before joining another group."),
            "{refused:?}"
        );
        assert_eq!(store.hub_read().unwrap(), before);
        assert_eq!(store.hub_move_recovery().unwrap(), Default::default());
    }

    // The Fonso stays archived. ENTO verifies same-fleet membership and grants a timed hold.
    let call = start_move(&node, studio, |_| Ok(()));
    let (admit, params) = providers.next("hub.admit_move").await;
    assert_eq!(params["target_machine_id"], ID_X);
    providers.reply(
        &admit,
        FrameType::Response,
        json!({
            "result":{"admitted":true,"hold_until_ms":fed_core::time::now_ms() + 60_000}
        }),
    );
    assert_ok(outcome(call).await);
    assert_eq!(
        store.hub_read().unwrap().unwrap().choice.fingerprint,
        Some(studio.fingerprint())
    );
    assert_eq!(store.hub_move_recovery().unwrap(), Default::default());

    prepare_hub_hello(&manager, &studio_keys, Some(studio_hub)).await;
    assert_eq!(store.hub_joined().unwrap(), vec![studio]);
    let newer = HubAnnouncement {
        choice: hub_choice(Some(&own), 3, &studio.fingerprint()),
        pin: None,
    };
    providers.finish().await;
    // This is a peer merge, not a local selection. The admission catalog is no longer available.
    prepare_hub_hello(&manager, &studio_keys, Some(newer.clone())).await;
    assert_eq!(store.hub_read().unwrap(), Some(newer));
    assert_eq!(store.hub_move_recovery().unwrap(), Default::default());
    drop(manager);
    node.stop();
}

fn leave_registrations(ento_spawn: u64, bus_spawn: u64) -> Vec<CatalogEntry> {
    vec![
        provider(
            ENTO,
            ento_spawn,
            &["hub-admit-target/v1", "hub-leave/v1"],
            &[
                "hub.admit_move",
                "hub.move_committed",
                "hub.leave_preview",
                "hub.leave_prepare",
                "hub.leave_finalize",
            ],
        ),
        provider(
            BUS,
            bus_spawn,
            &["bus-hub-renew/v1"],
            &["ckbus.own_hub_read", "ckbus.hub_status"],
        ),
    ]
}

fn publish_bus(node: &Node, spawn: u64) {
    use crate::subc::{LocalCatalog, ModulePhoneDeclaration};
    node.shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(LocalCatalog {
            generation: spawn,
            outbound_projection_revision: None,
            modules: Vec::new(),
            sharing: Default::default(),
            phone_declarations: Arc::new(
                [(
                    BUS.into(),
                    ModulePhoneDeclaration {
                        incarnation: Some(format!("incarnation-{spawn}")),
                        spawn: Some(spawn),
                        management_descriptions: [(
                            "ckbus.own_hub_read".into(),
                            "Read the installed hub".into(),
                        )]
                        .into(),
                        unread: false,
                        operations: Default::default(),
                        module_name: BUS.into(),
                        effective_digest: None,
                    }
                    .into(),
                )]
                .into(),
            ),
            operation_metadata: Default::default(),
            drain_offers: None,
        }))));
}

fn bus_principal() -> Principal {
    Principal::Reserved {
        module_id: BUS.into(),
    }
}

async fn bus_read(node: &Node) -> HandlerOutcome {
    crate::hub::read(
        Some(node.runtime.clone()),
        Some(&bus_principal()),
        &json!({"params":{"resume_hub":true}}),
    )
    .await
}

fn row(outcome: HandlerOutcome) -> Value {
    let HandlerOutcome::Response(body) = outcome else {
        panic!("expected a bus row: {outcome:?}");
    };
    serde_json::from_slice(&body).unwrap()
}

fn installed_hub() -> Value {
    json!({"own_hub":{"hub_id":LOCAL_HUB,"generation":"007"}})
}

fn link(hub: &str, generation: &str) -> Value {
    json!({"linked":true,"hub":{"id":hub,"generation":generation}})
}

#[tokio::test]
async fn hub_activation_stuck_join_returns_to_its_intact_hub_after_restart_and_rejoins_by_move() {
    use crate::store::HubLeaveStatus;
    let [studio_keys, loft_keys] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap());
    let [studio, loft] = [&studio_keys, &loft_keys].map(DeviceKeypair::public);
    let quay_keys = Arc::new(DeviceKeypair::generate().unwrap());
    let quay_key = quay_keys.public();
    let peers = [studio, loft, quay_key];
    let sender = node(
        "hub-activation-return",
        Some(ID_LOCAL),
        &[
            (studio, Some(ID_X)),
            (loft, Some(ID_Y)),
            (quay_key, Some(ID_Z)),
        ],
    );
    let sender_key = sender.keypair.public();
    let own = sender_key.fingerprint();
    let quay = node(
        "hub-activation-quay",
        Some(ID_Z),
        &[(sender_key, Some(ID_LOCAL))],
    );
    name_hub_computers(
        &sender,
        &[(studio, "Studio"), (loft, "Loft"), (quay_key, "Quay")],
    );
    name_hub_computers(&quay, &[(sender_key, "Workshop")]);
    let store = &sender.shared.store;
    store.hub_set(Some(&own), &own, None).unwrap();
    let pin = |hub_id: &str| HubPin {
        spki_sha256: hub_id.into(),
        leaf_port: 7422,
    };
    assert!(store
        .hub_update_local_pin(&own, Some(pin(LOCAL_HUB)))
        .unwrap());

    let (mut sender, mut providers) =
        Providers::restart(sender, &peers, vec![leave_registrations(1, 2); 7], 1, 2).await;
    publish_bus(&sender, 2);
    assert_eq!(
        row(bus_read(&sender).await)["hub"]["spki_sha256"],
        LOCAL_HUB
    );
    let (mut to_studio, to_quay) = (sender.manager_for(studio), sender.manager_for(quay_key));
    let joining = start_move(&sender, studio, |_| Ok(()));
    let (admit, params) = providers.next("hub.admit_move").await;
    let join_key = params["request_key"].clone();
    assert_eq!(params["target_machine_id"], ID_X);
    providers.reply(
        &admit,
        FrameType::Response,
        json!({"result":{"admitted":true,"persistent":true}}),
    );
    assert_ok(outcome(joining).await);
    let store = &sender.shared.store;
    let studio_choice = HubAnnouncement {
        choice: hub_choice(Some(&studio.fingerprint()), 3, &studio.fingerprint()),
        pin: Some(pin(STUDIO_HUB)),
    };
    let (prepared, studio_wire, _) =
        prepare_hub_hello(&to_studio, &studio_keys, Some(studio_choice.clone())).await;
    let mut studio_slot = None;
    let active = to_studio
        .activate_prepared_with_recovery(prepared, ActivationRecovery::Background, None)
        .await
        .unwrap();
    to_studio.install_active_session(&mut studio_slot, active);
    let (_, _, bytes) = prepare_hub_hello(&to_quay, &quay_keys, None).await;
    receive_quay_hello(&quay, sender_key, false, &bytes);
    let quay_before = quay.shared.store.hub_read().unwrap();
    assert_eq!(quay_before.as_ref().unwrap().choice, studio_choice.choice);
    assert_eq!(store.hub_read().unwrap(), Some(studio_choice.clone()));
    assert_eq!(
        row(bus_read(&sender).await)["hub"]["spki_sha256"],
        STUDIO_HUB
    );

    // The bus linked to Studio, but ENTO never applied the join. The local record still names
    // the same installed hub even while the bus is linked elsewhere.
    let (leave_question, asked_to_leave) = tokio::sync::oneshot::channel();
    let leaving = tokio::spawn({
        let runtime = sender.runtime.clone();
        async move {
            hub_leave::direct(
                Some(runtime),
                Some(&Principal::Direct),
                &json!({"params":{}}),
                HubLeaveActivation::for_test(true),
                None,
                move |question| async move {
                    leave_question.send(question.english().to_owned()).unwrap();
                    Ok(())
                },
                Some(Arc::new(hub_leave::StoreCommit)),
            )
            .await
        }
    });
    providers
        .success(
            "hub.move_committed",
            json!({"request_key":join_key,"target_hub_id":null}),
            json!({"result":{}}),
        )
        .await;
    providers
        .success("ckbus.own_hub_read", json!({}), installed_hub())
        .await;
    providers
        .success("ckbus.hub_status", json!({}), link(STUDIO_HUB, "3"))
        .await;
    providers
        .success(
            "hub.leave_preview",
            json!({}),
            json!({"result":{
                "fleet_id":ID_W,"hub_id":STUDIO_HUB,"installed_hub_id":LOCAL_HUB,"join_id":JOIN
            }}),
        )
        .await;
    let (prepare, params) = providers.next("hub.leave_prepare").await;
    let leave_key = params["request_key"].clone();
    assert_ne!(leave_key, join_key);
    assert_eq!(
        params,
        json!({"request_key":leave_key,"join_id":JOIN,
        "fleet_id":ID_W,"hub_id":STUDIO_HUB,"installed_hub_id":LOCAL_HUB})
    );
    providers.reply(
        &prepare,
        FrameType::Response,
        json!({"result":{"reservation_id":RESERVATION,"installed_hub_id":LOCAL_HUB}}),
    );
    providers
        .success("ckbus.own_hub_read", json!({}), installed_hub())
        .await;
    providers
        .success("ckbus.hub_status", json!({}), link(STUDIO_HUB, "3"))
        .await;
    providers
        .success("ckbus.own_hub_read", json!({}), installed_hub())
        .await;
    let (status, params) = providers.next("ckbus.hub_status").await;
    assert_eq!(params, json!({}));
    let pending = row(bus_read(&sender).await);
    assert_eq!(
        pending,
        json!({"hub":{"source":"self","fingerprint":own,"generation":"007","candidates":[],"resume_hub_id":LOCAL_HUB}})
    );
    providers.reply(&status, FrameType::Response, link(LOCAL_HUB, "007"));
    let (finalize, finalize_params) = providers.next("hub.leave_finalize").await;
    assert_eq!(
        finalize_params,
        json!({"request_key":leave_key,"reservation_id":RESERVATION})
    );
    providers.reply(
        &finalize,
        FrameType::Error,
        json!({"code":"caller_forbidden","message":"not finalized"}),
    );
    assert_refusal(outcome(leaving).await, "hub_leave_pending");
    assert_eq!(asked_to_leave.await.unwrap(), "Don't sync this computer with \"Studio\" after all? It goes on with what it had before. Your other computers don't change.");
    let pending_status = store.hub_leave_status().unwrap();
    assert!(matches!(
        pending_status,
        HubLeaveStatus::Pending {
            role_revision: 1,
            ..
        }
    ));
    assert_eq!(store.hub_read().unwrap(), Some(studio_choice.clone()));
    assert!(store.hub_move_recovery().unwrap().null_binding);
    let (_, _, bytes) = prepare_hub_hello(&to_quay, &quay_keys, quay_before.clone()).await;
    let detached = receive_quay_hello(&quay, sender_key, false, &bytes);
    assert!(detached.hub_detached && detached.hub.is_none());
    assert_eq!(quay.shared.store.hub_read().unwrap(), quay_before);
    assert!(quay.shared.store.hub_joined().unwrap().is_empty());
    drop(studio_wire);
    let ended = to_studio
        .take_active_session(&mut studio_slot)
        .unwrap()
        .task;
    tokio::time::timeout(HANG_GUARD, ended)
        .await
        .unwrap()
        .unwrap();
    drop((to_studio, to_quay));
    providers.finish().await;

    let (mut sender, mut providers) =
        Providers::restart(sender, &peers, vec![leave_registrations(3, 4); 4], 3, 4).await;
    let (mut to_loft, to_quay) = (sender.manager_for(loft), sender.manager_for(quay_key));
    publish_bus(&sender, 4);
    let store = &sender.shared.store;
    assert_eq!(store.hub_leave_status().unwrap(), pending_status);
    assert_refusal(bus_read(&sender).await, "fed_not_ready");
    let recovery = hub_move::spawn_hub_move_recovery(sender.runtime.clone());
    providers
        .success("ckbus.own_hub_read", json!({}), installed_hub())
        .await;
    let (status, params) = providers.next("ckbus.hub_status").await;
    assert_eq!(params, json!({}));
    assert_eq!(row(bus_read(&sender).await), pending);
    providers.reply(&status, FrameType::Response, link(LOCAL_HUB, "007"));
    let mut hub_updates = store.management_signals.subscribe_hub();
    providers
        .success("hub.leave_finalize", finalize_params, json!({"result":{}}))
        .await;
    tokio::time::timeout(HANG_GUARD, async {
        while store.hub_leave_status().unwrap() == pending_status {
            hub_updates.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(
        store.hub_leave_status().unwrap(),
        HubLeaveStatus::Finalized { role_revision: 1 }
    );
    assert_eq!(store.hub_move_recovery().unwrap(), Default::default());
    assert_eq!(store.hub_read().unwrap(), Some(studio_choice));
    let mut finalized = pending;
    finalized["hub"]
        .as_object_mut()
        .unwrap()
        .remove("resume_hub_id");
    assert_eq!(row(bus_read(&sender).await), finalized);

    let loft_choice = HubAnnouncement {
        choice: hub_choice(Some(&loft.fingerprint()), 19, &loft.fingerprint()),
        pin: Some(pin(LOFT_HUB)),
    };
    let (prepared, loft_wire, bytes) =
        prepare_hub_hello(&to_loft, &loft_keys, Some(loft_choice.clone())).await;
    assert!(
        matches!(fed_core::frame::parse_header(&bytes).unwrap(), fed_core::frame::FedHeader::Hello(header) if header.announcement().unwrap().hub_detached)
    );
    let mut loft_slot = None;
    let active = to_loft
        .activate_prepared_with_recovery(prepared, ActivationRecovery::Background, None)
        .await
        .unwrap();
    to_loft.install_active_session(&mut loft_slot, active);
    let (rejoin_question, asked_to_rejoin) = tokio::sync::oneshot::channel();
    let rejoining = start_move(&sender, loft, move |question| {
        rejoin_question.send(question.english().to_owned()).unwrap();
        Ok(())
    });
    let (admit, params) = providers.next("hub.admit_move").await;
    let rejoin_key = params["request_key"].clone();
    assert_ne!(rejoin_key, join_key);
    assert_ne!(rejoin_key, leave_key);
    assert_eq!(params["target_machine_id"], ID_Y);
    providers.reply(
        &admit,
        FrameType::Response,
        json!({"result":{"admitted":true,"persistent":true}}),
    );
    assert_ok(outcome(rejoining).await);
    assert_eq!(
        asked_to_rejoin.await.unwrap(),
        "Keep this computer in sync with \"Loft\" from now on? Your other computers don't change."
    );
    assert_eq!(store.hub_read().unwrap(), Some(loft_choice.clone()));
    assert_eq!(store.hub_leave_status().unwrap(), HubLeaveStatus::None);
    assert_eq!(row(bus_read(&sender).await)["hub"]["spki_sha256"], LOFT_HUB);
    providers
        .success(
            "hub.move_committed",
            json!({"request_key":rejoin_key,"target_hub_id":LOFT_HUB}),
            json!({"result":{}}),
        )
        .await;
    {
        let _turn = tokio::time::timeout(HANG_GUARD, store.hub_move_turn.lock())
            .await
            .unwrap();
        assert_eq!(store.hub_move_recovery().unwrap(), Default::default());
    }
    let (_, _, bytes) = prepare_hub_hello(&to_quay, &quay_keys, quay_before.clone()).await;
    let suppressed = receive_quay_hello(&quay, sender_key, false, &bytes);
    assert!(!suppressed.hub_detached && suppressed.hub.is_none());
    assert_eq!(quay.shared.store.hub_read().unwrap(), quay_before);
    assert_eq!(store.hub_read().unwrap(), Some(loft_choice));

    drop(loft_wire);
    let ended = to_loft.take_active_session(&mut loft_slot).unwrap().task;
    tokio::time::timeout(HANG_GUARD, ended)
        .await
        .unwrap()
        .unwrap();
    drop((to_loft, to_quay));
    providers.finish().await;
    sender.stop();
    tokio::time::timeout(HANG_GUARD, recovery)
        .await
        .unwrap()
        .unwrap();
    quay.stop();
}
