use super::*;
use crate::sharing::{
    self,
    tests::{declaration, entry, install, request, setup, share, VAULT_OPERATIONS},
};
use subc_protocol::Principal;

fn hub_entry(operations: &[&str]) -> subc_control::CatalogEntry {
    entry(
        "ckbus",
        operations,
        Some(sharing::tests::hub_declaration(operations)),
        true,
    )
}

fn hub_entry_for_all_classes(operations: &[&str]) -> subc_control::CatalogEntry {
    let mut declaration = sharing::tests::hub_declaration(operations);
    declaration["shares"][0]["peer_classes"] = serde_json::json!(["computer", "phone", "sim"]);
    entry("ckbus", operations, Some(declaration), true)
}

fn hub_move_status_entry(operations: &[&str]) -> subc_control::CatalogEntry {
    entry(
        "entorhinal",
        operations,
        Some(serde_json::json!({"shares":[{
            "id":"hub-move", "label":"Read hub move progress", "operations":operations,
            "peer_classes":["computer", "phone", "sim"]
        }]})),
        true,
    )
}

fn pair_automatic(
    f: &crate::devices_read::fixture::InventoryFixture,
    peer: PublicKey,
    class: &str,
) {
    let path = f.store_root.as_ref().unwrap().join("store.db");
    crate::store::rdv_cli_begin_pairing_ceremony(&path, peer, crate::qr_pairing::now_ms() + 30_000)
        .unwrap();
    assert_eq!(
        crate::store::rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, None, class)
            .unwrap(),
        crate::store::RdvPairingConfirmationOutcome::Granted
    );
    let roster = f.shared.store.roster_entry(peer).unwrap().unwrap();
    f.runtime.publish_roster_entry_startup(peer, roster);
}

#[tokio::test]
async fn saving_device_access_does_not_wake_an_unrelated_device_watch() {
    let peer = DeviceKeypair::generate().unwrap().public();
    let other = DeviceKeypair::generate().unwrap().public();
    let f = setup(peer);
    pair_automatic(&f, peer, "phone");
    pair_automatic(&f, other, "phone");
    let subscribe_for = |key| f.shared.sharing.subscribe_device_access(key);
    let for_peer = subscribe_for(peer);
    let for_other = subscribe_for(other);
    let choices = f.shared.store.device_access_choices(peer).unwrap().unwrap();
    let choice =
        serde_json::from_value(serde_json::json!({"change":{"module":"notes","enabled":false}}))
            .unwrap();
    f.shared
        .sharing
        .edit_device_access(&f.shared.store, peer, &choices, "notes-off", |_, _| {
            Some((
                crate::store::DeviceAccessEdit::Append(vec![choice]),
                b"{}".to_vec(),
            ))
        })
        .unwrap();
    assert!(
        for_peer.has_changed().unwrap(),
        "the edited device needs an update"
    );
    assert!(
        !for_other.has_changed().unwrap(),
        "a different device's save cannot wake this watch"
    );
}

#[tokio::test]
async fn hub_default_holds_added_operations_until_confirmed_reapproval() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let signup = "ckbus.hub_leaf_issue";
    let extra = "ckbus.hub_admin";
    install(&f, &[hub_entry(&[signup])]);
    pair_automatic(&f, peer, "computer");
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _events, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let allowed = |operation| {
        harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Management,
                "ckbus",
                operation,
                &harness.admission.authority_snapshot(),
            )
            .is_some()
    };
    let row = || f.runtime.devices_read().unwrap()["devices"][0]["shares"][0].clone();
    assert_eq!(
        row(),
        serde_json::json!({"module":"ckbus", "share":"hub", "label":"Sign up for this computer's hub", "enabled":true, "needs_review":false})
    );
    assert!(allowed(signup));
    install(&f, &[hub_entry(&[signup, extra])]);
    assert_eq!(row()["needs_review"], true);
    assert!(allowed(signup));
    assert!(!allowed(extra));
    let request = serde_json::json!({"method":sharing::OPERATION, "params":{"fingerprint":peer.fingerprint(), "module":"ckbus", "share":"hub", "enabled":true}});
    let refused = sharing::set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request,
        true,
        |_| async { Err(subc_client_rs::OperatorConfirmError::OperationInvalid) },
    )
    .await;
    assert_eq!(
        crate::trust_confirmation::test_support::refusal_code(&refused),
        "fed_operator_confirmation_refused"
    );
    assert_eq!(row()["needs_review"], true);
    assert!(!allowed(extra));
    let prompted = std::sync::atomic::AtomicBool::new(false);
    let accepted = sharing::set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request,
        true,
        |_| async {
            prompted.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        },
    )
    .await;
    assert!(matches!(
        accepted,
        subc_client_rs::HandlerOutcome::Response(_)
    ));
    assert!(prompted.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(row()["needs_review"], false);
    assert!(allowed(extra));
    assert_eq!(
        f.shared.store.sharing_approvals(peer).unwrap()[&("ckbus".into(), "hub".into())],
        sharing::Approval::Snapshot(BTreeSet::from([
            signup.into(),
            "ckbus.hub_status".into(),
            extra.into()
        ]))
    );
    install(&f, &[hub_entry(&[signup, extra, "ckbus.hub_future"])]);
    assert_eq!(row()["needs_review"], true);
    assert!(!allowed("ckbus.hub_future"));
    harness.cleanup();
}

#[tokio::test]
async fn a_failed_read_of_a_computers_switches_is_tried_again() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let signup = "ckbus.hub_leaf_issue";
    install(&f, &[hub_entry(&[signup])]);
    pair_automatic(&f, peer, "computer");
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _events, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    let paired = f.shared.store.roster_entry(peer).unwrap().unwrap();
    let publish = |entry: &RosterEntry| {
        harness.admission.lock_state().roster_entry = Some(entry.clone());
    };
    publish(&paired);
    let answer = |module| {
        harness
            .admission
            .final_start_checked(
                session.peer(),
                CallSurfaceKind::Management,
                module,
                signup,
                &harness.admission.authority_snapshot(),
            )
            .err()
    };
    let allowed = || answer("ckbus").is_none();
    // The switches count as unknown, and not as off: a computer that hears "not shared"
    // can throw away what the switch let it keep.
    let unknown = || {
        assert_eq!(answer("ckbus"), Some("fed_not_ready"));
        assert_eq!(answer("astrocyte"), Some("fed_not_ready"));
        assert_eq!(answer("notes"), Some("fed_not_exposed"));
    };
    let sharing = &f.shared.sharing;
    let retry = || {
        sharing.retry_pending_access(&f.shared.store);
        sharing.needs_access_retry()
    };
    let db = rusqlite::Connection::open(f.store_root.as_ref().unwrap().join("store.db")).unwrap();
    db.execute_batch("ALTER TABLE peer_sharing RENAME TO peer_sharing_away")
        .unwrap();
    assert!(sharing
        .register(&f.shared.store, peer, &harness.admission)
        .is_err());
    unknown();
    assert!(retry(), "the table is still away");
    // Another list of modules changes nothing about it.
    install(
        &f,
        &[hub_entry(&[signup]), entry("notes", &[signup], None, true)],
    );
    unknown();
    db.execute_batch("ALTER TABLE peer_sharing_away RENAME TO peer_sharing")
        .unwrap();

    // The switches in the store belong to another pairing than the session.
    let mut previous = paired.clone();
    previous.roster_version += 1;
    publish(&previous);
    assert!(retry());
    unknown();

    publish(&paired);
    assert!(!retry());
    assert!(allowed());
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn hub_move_status_phone_gets_neither_automatic_share() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let hub_ops = ["ckbus.hub_leaf_issue", "ckbus.hub_status"];
    let move_status = "hub.move_status";
    install(
        &f,
        &[
            hub_entry_for_all_classes(&hub_ops),
            hub_move_status_entry(&[move_status]),
        ],
    );
    pair_automatic(&f, peer, "phone");
    assert!(f.shared.store.sharing_approvals(peer).unwrap().is_empty());
    assert_eq!(
        f.runtime.devices_read().unwrap()["devices"][0]["shares"],
        serde_json::json!([])
    );
    assert!(f
        .runtime
        .sharing_target(&peer.fingerprint(), "ckbus", "hub", true)
        .is_err());
    assert!(f
        .runtime
        .sharing_target(&peer.fingerprint(), "entorhinal", "hub-move", true)
        .is_err());
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _events, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Phone);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    for (module, op) in [
        ("ckbus", hub_ops[0]),
        ("ckbus", hub_ops[1]),
        ("entorhinal", move_status),
    ] {
        assert!(harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Management,
                module,
                op,
                &harness.admission.authority_snapshot()
            )
            .is_none());
    }
    let local = sender_local_catalog(
        1,
        vec![
            sender_local_module("ckbus".into(), vec![], hub_ops.map(str::to_owned).to_vec()),
            sender_local_module("entorhinal".into(), vec![], vec![move_status.into()]),
        ],
    );
    session.send_snapshot(&local, &mut None).await;
    assert_eq!(
        modules_without_own_declared(&catalog_frame(harness.next_peer_catalog_frame().await).1),
        serde_json::json!([])
    );
    harness.cleanup();
}

#[tokio::test]
async fn hub_move_status_stays_inert_and_unadvertised_until_declared() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let signup = "ckbus.hub_leaf_issue";
    let hub_status = "ckbus.hub_status";
    let move_status = "hub.move_status";
    let old_hub = entry(
        "ckbus",
        &[signup, hub_status],
        Some(sharing::tests::hub_declaration(&[signup])),
        true,
    );
    install(
        &f,
        &[old_hub, entry("entorhinal", &[move_status], None, true)],
    );
    pair_automatic(&f, peer, "computer");
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let admission = Arc::clone(&harness.admission);
    let allowed = |module, op| {
        admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Management,
                module,
                op,
                &admission.authority_snapshot(),
            )
            .is_some()
    };
    assert!(allowed("ckbus", signup));
    assert!(!allowed("ckbus", hub_status));
    assert!(!allowed("entorhinal", move_status));
    let snapshot = harness.admission.authority_snapshot();
    assert!(!snapshot.module_unavailable("entorhinal"));
    assert!(!snapshot.module_unavailable("ckbus"));
    let shares = f.runtime.devices_read().unwrap()["devices"][0]["shares"].clone();
    assert_eq!(shares.as_array().unwrap().len(), 1);
    assert_eq!(shares[0]["module"], "ckbus");
    let local = sender_local_catalog(
        1,
        vec![
            sender_local_module(
                "ckbus".into(),
                vec![],
                vec![signup.into(), hub_status.into()],
            ),
            sender_local_module("entorhinal".into(), vec![], vec![move_status.into()]),
        ],
    );
    let names = |catalog: serde_json::Value| {
        catalog["modules"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|module| module["management"]["operations"].as_array().unwrap())
            .map(|op| op["name"].as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>()
    };
    let mut last_sent = None;
    session.send_snapshot(&local, &mut last_sent).await;
    assert_eq!(
        names(catalog_frame(harness.next_peer_catalog_frame().await).1),
        BTreeSet::from([signup.into()])
    );

    install(
        &f,
        &[
            hub_entry(&[signup, hub_status]),
            hub_move_status_entry(&[move_status]),
        ],
    );
    assert!(allowed("ckbus", hub_status));
    assert!(allowed("entorhinal", move_status));
    session.send_snapshot(&local, &mut last_sent).await;
    assert_eq!(
        names(catalog_frame(harness.next_peer_catalog_frame().await).1),
        BTreeSet::from([signup.into(), hub_status.into(), move_status.into()])
    );
    harness.cleanup();
}

#[tokio::test]
async fn alfonso_coordination_is_dormant_and_only_grants_declared_approved_queries() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let [board, waits, workspace, extra] = [
        "fleet.board_item",
        "fleet.waits_on",
        "fleet.workspace_read",
        "fleet.extra_query",
    ];
    let operations = [board, waits, workspace, extra];
    let prefrontal = |declaration| {
        use subc_protocol::manifest::{ManagementOperationKind, ProviderRole};

        let mut entry = entry("prefrontal", &operations, declaration, true);
        let ProviderRole::ManagementSurface { operations, .. } = &mut entry.roles[0] else {
            panic!("expected a management surface");
        };
        for operation in operations {
            operation.kind = ManagementOperationKind::Query;
        }
        entry
    };
    install(&f, &[prefrontal(None)]);
    pair_automatic(&f, peer, "computer");
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let allowed = |op| {
        harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Management,
                "prefrontal",
                op,
                &harness.admission.authority_snapshot(),
            )
            .is_some()
    };
    assert!(operations.iter().all(|op| !allowed(op)));
    assert!(!harness
        .admission
        .authority_snapshot()
        .module_unavailable("prefrontal"));
    assert_eq!(
        f.runtime.devices_read().unwrap()["devices"][0]["shares"],
        serde_json::json!([])
    );

    let declare = |live: &[&str]| {
        install(
            &f,
            &[prefrontal(Some(serde_json::json!({"shares":[{
                "id":"alfonso-coordination", "label":"Read Alfonso coordination",
                "operations":live, "peer_classes":["computer"]
            }]})))],
        );
    };
    declare(&[board, waits]);
    assert!(allowed(board));
    assert!(allowed(waits));
    assert!(!allowed(workspace));
    assert!(!allowed(extra));
    assert_eq!(share(&f)["enabled"], true);
    assert_eq!(share(&f)["needs_review"], false);

    declare(&[waits, workspace, extra]);
    assert!(!allowed(board));
    assert!(allowed(waits));
    assert!(allowed(workspace));
    assert!(!allowed(extra));
    assert_eq!(share(&f)["needs_review"], true);
    harness.cleanup();
}

#[tokio::test]
async fn spending_figures_stays_dormant_and_holds_added_operations_for_review() {
    use subc_protocol::manifest::{ManagementOperationKind, ProviderRole};

    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let [read, extra] = ["spend.share.read", "spend.share.extra_query"];
    let tracker = |declaration| {
        let mut tracker = entry("astrocyte", &[read, extra], declaration, true);
        let ProviderRole::ManagementSurface { operations, .. } = &mut tracker.roles[0] else {
            panic!("expected a management surface");
        };
        for operation in operations {
            operation.kind = ManagementOperationKind::Query;
        }
        tracker
    };
    install(&f, &[tracker(None)]);
    pair_automatic(&f, peer, "computer");
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let allowed = |op| {
        harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Management,
                "astrocyte",
                op,
                &harness.admission.authority_snapshot(),
            )
            .is_some()
    };
    let assert_dormant = || {
        assert!(!allowed(read));
        assert!(!harness
            .admission
            .authority_snapshot()
            .module_unavailable("astrocyte"));
        assert_eq!(
            f.runtime.devices_read().unwrap()["devices"][0]["shares"],
            serde_json::json!([])
        );
    };
    assert_dormant();

    let declare = |live: &[&str]| {
        install(
            &f,
            &[tracker(Some(serde_json::json!({"shares":[{
                "id":"spending-figures", "label":"Read spending figures",
                "operations":live, "peer_classes":["computer"]
            }]})))],
        );
    };
    declare(&[read]);
    assert!(allowed(read));
    assert_eq!(share(&f)["enabled"], true);
    assert_eq!(share(&f)["needs_review"], false);

    declare(&[read, extra]);
    assert!(allowed(read));
    assert!(!allowed(extra));
    assert_eq!(share(&f)["needs_review"], true);

    declare(&[extra]);
    assert!(!allowed(read));
    assert!(!allowed(extra));
    install(&f, &[]);
    assert_not_running(&harness.admission, session.peer(), "astrocyte", read);
    harness.cleanup();
}

/// The module isn't in the list of running modules, so nobody knows whether it shares
/// this. "Not shared" would be a definite answer, and the asking computer keeps to it.
fn assert_not_running(admission: &Arc<PeerAdmission>, peer: &Peer, module: &str, operation: &str) {
    let snapshot = admission.authority_snapshot();
    assert!(snapshot.module_unavailable(module));
    let answer = admission.final_start_checked(
        peer,
        CallSurfaceKind::Management,
        module,
        operation,
        &snapshot,
    );
    assert_eq!(answer.err(), Some("fed_not_ready"));
}

#[tokio::test]
async fn backup_join_sharing_stays_dormant_and_only_grants_fixed_operations_automatically() {
    use subc_protocol::manifest::{ManagementOperationKind, ProviderRole};

    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let [join, status, extra] = ["engram.join_request", "engram.join_status", "engram.other"];
    let install_engram = |operations: Option<&[&str]>| {
        let declaration = operations.map(|ops| {
            serde_json::json!({"shares":[{
                "id":"backup-join", "label":"Join this computer's backup",
                "operations":ops, "peer_classes":["computer","phone","sim"]
            }]})
        });
        let mut engram = entry("engram", &[join, status, extra], declaration, true);
        let ProviderRole::ManagementSurface { operations, .. } = &mut engram.roles[0] else {
            panic!("expected a management surface");
        };
        operations
            .iter_mut()
            .find(|op| op.name == status)
            .unwrap()
            .kind = ManagementOperationKind::Query;
        install(&f, &[engram]);
    };
    install_engram(None);
    pair_automatic(&f, peer, "computer");
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let allowed = |op| {
        harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Management,
                "engram",
                op,
                &harness.admission.authority_snapshot(),
            )
            .is_some()
    };
    let assert_dormant = || {
        assert!(!allowed(join));
        assert!(!allowed(status));
        assert!(!harness
            .admission
            .authority_snapshot()
            .module_unavailable("engram"));
        assert_eq!(
            f.runtime.devices_read().unwrap()["devices"][0]["shares"],
            serde_json::json!([])
        );
    };
    assert_dormant();

    install_engram(Some(&[join, status]));
    assert!(allowed(join));
    assert!(allowed(status));
    assert!(!allowed(extra));
    assert_eq!(share(&f)["enabled"], true);
    assert_eq!(share(&f)["needs_review"], false);

    install_engram(Some(&[join, status, extra]));
    assert!(allowed(join));
    assert!(allowed(status));
    assert!(!allowed(extra));
    assert_eq!(share(&f)["needs_review"], true);

    for (enabled, expected) in [(true, true), (false, false)] {
        let outcome = sharing::set_with(
            Some(f.runtime.clone()),
            Some(&Principal::Direct),
            &serde_json::json!({"method":sharing::OPERATION,"params":{
                "fingerprint":peer.fingerprint(),"module":"engram","share":"backup-join","enabled":enabled
            }}),
            true,
            |_| async { Ok(()) },
        )
        .await;
        assert!(
            matches!(outcome, subc_client_rs::HandlerOutcome::Response(_)),
            "{outcome:?}"
        );
        assert_eq!(allowed(join), expected);
        assert_eq!(allowed(status), expected);
        assert_eq!(allowed(extra), expected);
    }
    // The person switched it off, which stays an answer without the module.
    install(&f, &[]);
    assert_dormant();
    assert!(f
        .shared
        .store
        .sharing_set(
            peer,
            "engram",
            "backup-join",
            Some(&BTreeSet::from([join.into(), status.into()]))
        )
        .unwrap());
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    assert_not_running(&harness.admission, session.peer(), "engram", join);
    harness.cleanup();
}

#[tokio::test]
async fn hub_move_status_extends_enabled_hub_snapshot_without_review() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let signup = "ckbus.hub_leaf_issue";
    let status = "ckbus.hub_status";
    let extra = "ckbus.hub_admin";
    assert!(f
        .shared
        .store
        .sharing_set(
            peer,
            "ckbus",
            "hub",
            Some(&BTreeSet::from([signup.into(), extra.into()]))
        )
        .unwrap());
    install(&f, &[hub_entry(&[signup, status, extra])]);
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let row = &f.runtime.devices_read().unwrap()["devices"][0]["shares"][0];
    assert_eq!(row["enabled"], true);
    assert_eq!(row["needs_review"], false);
    for op in [signup, status, extra] {
        assert!(
            harness
                .admission
                .final_start(
                    session.peer(),
                    CallSurfaceKind::Management,
                    "ckbus",
                    op,
                    &harness.admission.authority_snapshot()
                )
                .is_some(),
            "{op}"
        );
    }
    harness.cleanup();
}

#[tokio::test]
async fn hub_default_reclassified_phone_loses_computer_approval_on_same_session() {
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let signup = "ckbus.hub_leaf_issue";
    install(&f, &[hub_entry_for_all_classes(&[signup])]);
    pair_automatic(&f, peer, "computer");
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _events, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let snapshot = harness.admission.authority_snapshot();
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "ckbus",
            signup,
            &snapshot
        )
        .is_some());
    // The approval and declaration stay installed; only the live roster changes.
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Phone);
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "ckbus",
            signup,
            &snapshot
        )
        .is_none());
    assert!(!harness.admission.subscription_still_exposed(
        session.peer(),
        "ckbus",
        signup,
        &snapshot
    ));
    let local = sender_local_catalog(
        1,
        vec![sender_local_module(
            "ckbus".into(),
            vec![],
            vec![signup.into()],
        )],
    );
    session.send_snapshot(&local, &mut None).await;
    assert_eq!(
        modules_without_own_declared(&catalog_frame(harness.next_peer_catalog_frame().await).1),
        serde_json::json!([])
    );
    harness.cleanup();
}

async fn toggle(
    f: &crate::devices_read::fixture::InventoryFixture,
    peer: PublicKey,
    enabled: bool,
) {
    let outcome = sharing::set_with(
        Some(f.runtime.clone()),
        Some(&Principal::Direct),
        &request(peer, enabled),
        true,
        |_| async { Ok(()) },
    )
    .await;
    assert!(
        matches!(outcome, subc_client_rs::HandlerOutcome::Response(_)),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn origin_watch_sharing_approved_set_and_live_switch_match_unary_gates() {
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _events, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let watch = "federation.remote_watch";
    let allowed = |op| {
        let snapshot = harness.admission.authority_snapshot();
        let unary = harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Management,
                "claustrum",
                op,
                &snapshot,
            )
            .is_some();
        let watch = harness.admission.subscription_still_exposed(
            session.peer(),
            "claustrum",
            op,
            &snapshot,
        );
        assert_eq!(unary, watch);
        watch
    };
    assert!(!allowed(VAULT_OPERATIONS[0]));
    toggle(&f, peer, true).await;
    assert!(allowed(VAULT_OPERATIONS[0]));
    let mut operations = VAULT_OPERATIONS.to_vec();
    operations.push(watch);
    install(
        &f,
        &[entry(
            "claustrum",
            &operations,
            Some(declaration(&operations)),
            true,
        )],
    );
    assert!(
        allowed(watch),
        "vault approval includes newly declared watch operations immediately"
    );
    assert_eq!(share(&f)["needs_review"], false);
    assert!(allowed(watch));
    toggle(&f, peer, false).await;
    assert!(
        !allowed(watch),
        "switch-off removes live watch exposure too"
    );
    harness.cleanup();
}

#[tokio::test]
async fn catalog_lifecycle_stopped_module_withdraws_offer_and_ends_watch_as_restarted() {
    use crate::{
        subc::tests::phone_catalog_script_modules, subscription::test_support::ScriptedRoutes,
    };
    use subc_control::CatalogState;
    use subc_protocol::manifest::{
        Concurrency, ManagementOperationKind, OperationDelivery, ProviderRole,
    };

    const MODULE: &str = "claustrum";
    const WATCH: &str = "federation.remote_watch";
    let operations = &[WATCH];
    let mut running = entry(MODULE, operations, Some(declaration(operations)), true);
    running.state = Some(CatalogState::Running);
    running.incarnation = Some("daemon-incarnation".into());
    running.spawn = Some(7);
    let ProviderRole::ManagementSurface {
        operations,
        concurrency,
        ..
    } = &mut running.roles[0]
    else {
        panic!("expected a management surface");
    };
    operations[0].kind = ManagementOperationKind::Query;
    *concurrency = Concurrency::ModuleManaged;
    running
        .operation_delivery
        .insert(WATCH.into(), OperationDelivery::Watch);
    let mut restarting = running.clone();
    restarting.state = Some(CatalogState::Restarting);
    restarting.ready = false;
    restarting.incarnation = None;
    restarting.spawn = None;
    let mut stopped = restarting.clone();
    stopped.state = Some(CatalogState::Stopped);
    let mut restored = running.clone();
    restored.spawn = Some(8);
    let (catalog, server, _, _) = phone_catalog_script_modules(vec![
        (None, 1, vec![running], Duration::ZERO),
        (None, 2, vec![restarting], Duration::ZERO),
        (None, 3, vec![stopped], Duration::ZERO),
        (None, 4, vec![restored], Duration::ZERO),
    ])
    .await;

    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let peer = harness.peer_public;
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::Computer);
    let roster = harness.commit_access_fixture_roster(roster);
    assert!(harness.admission.publish_roster_entry(roster));
    assert!(harness
        .store
        .sharing_set(peer, MODULE, "vault", Some(&BTreeSet::from([WATCH.into()])))
        .unwrap());
    let approvals = harness.store.sharing_approvals(peer).unwrap();
    let (mut session, _, _, link) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog);
    let _origin_watches = peer_session::WatchRegistration::new(
        &link.session,
        session.admission_generation,
        session.handle.clone(),
        &session.negotiated,
    );
    let shared = Arc::clone(&session.shared);
    shared
        .sharing
        .register(&harness.store, peer, &harness.admission)
        .unwrap();
    let routes = ScriptedRoutes::new();
    session.subscriptions = session_subscription_relay_with_routes(
        &shared,
        &session.peer,
        &session.negotiated,
        &session.handle,
        &harness.admission,
        session.admission_generation,
        routes.clone(),
    );
    link.enable_fake_provider_spawn();
    let mut last_sent = None;
    for (generation, offered) in [(1, true), (2, true), (3, false), (4, true)] {
        seed_catalog_hub(&shared).await.unwrap();
        let local = shared
            .catalog_tx
            .borrow()
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .clone();
        assert_eq!(local.generation, generation);
        let switches =
            shared
                .sharing
                .module_switches(&approvals, Some(DeviceClass::Computer), MODULE);
        assert_eq!(
            switches.map(|rows| rows
                .into_iter()
                .map(|row| (row.share, row.enabled))
                .collect::<Vec<_>>()),
            offered.then(|| vec![("vault".into(), true)]),
            "vault switch at catalog generation {generation}"
        );
        if generation == 2 {
            // A restarting vault keeps its switch even when it has no route pin.
            assert!(local.target_pin(MODULE).is_none());
            continue;
        }
        if !offered {
            assert_eq!(
                harness.next_peer_catalog_frame().await.header,
                FedHeader::End {
                    id: 1,
                    reason: "module_restarted".into()
                }
            );
            assert!(routes.watch(0).unsubscribed());
        }
        session.send_snapshot(&local, &mut last_sent).await;
        let (revision, body) = catalog_frame(harness.next_peer_catalog_frame().await);
        assert_eq!(
            body["modules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["module_id"] == MODULE),
            offered
        );
        link.process_catalog(
            session.admission_generation,
            revision,
            &serde_json::to_vec(&body).unwrap(),
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        link.with_provider_set(|providers| {
            assert_eq!(providers.providers.contains_key(MODULE), offered)
        });
        if offered {
            session
                .subscriptions
                .on_subscribe(generation, MODULE.into(), WATCH.into(), b"{}".to_vec())
                .await;
            assert_eq!(
                harness.next_peer_catalog_frame().await.header,
                FedHeader::Open { id: generation }
            );
        }
    }
    server.await.unwrap();
    link.teardown_providers().await;
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn catalog_restart_samples_keep_named_share_offered_but_refuse_routes() {
    check_restart_share("sample-reader", "vault", "usage.watch", "usage.get").await;
}

#[tokio::test]
async fn catalog_restart_samples_automatic_shares_are_retryable() {
    check_restart_share(
        "prefrontal",
        "alfonso-coordination",
        "fleet.waits_on",
        "fleet.board_item",
    )
    .await;
    check_restart_share("entorhinal", "hub-move", "usage.watch", "hub.move_status").await;
}

async fn check_restart_share(module: &str, share_id: &str, watch: &str, query: &str) {
    use crate::{
        subc::tests::{phone_catalog_script_modules, restart_sample_entries},
        subscription::test_support::ScriptedRoutes,
    };
    use subc_control::CatalogState;
    use subc_protocol::manifest::{
        Concurrency, ManagementOperationKind, OperationDelivery, ProviderRole,
    };

    let names = &[watch, query];
    let mut declaration = declaration(names);
    declaration["shares"][0]["id"] = share_id.into();
    let mut share = entry(module, names, Some(declaration), true);
    let ProviderRole::ManagementSurface {
        operations,
        concurrency,
        ..
    } = &mut share.roles[0]
    else {
        panic!("expected a management surface");
    };
    for operation in operations {
        operation.kind = ManagementOperationKind::Query;
    }
    *concurrency = Concurrency::ModuleManaged;
    let samples = restart_sample_entries().map(|(generation, mut sample)| {
        sample.module_id = module.into();
        sample.roles.extend(share.roles.clone());
        sample
            .role_declarations
            .clone_from(&share.role_declarations);
        sample
            .operation_delivery
            .insert(watch.into(), OperationDelivery::Watch);
        let draining = sample.state == Some(CatalogState::Restarting);
        if !draining {
            sample.nonce_verified = true;
            sample.spawn = Some(generation);
        }
        (generation, draining, sample)
    });
    let phases = samples
        .each_ref()
        .map(|(generation, draining, _)| (*generation, *draining));
    let mut again = samples[1].2.clone();
    again
        .module_version
        .clone_from(&samples[3].2.module_version);
    let (catalog, server, _, _) = phone_catalog_script_modules(
        samples
            .into_iter()
            .map(|(generation, _, sample)| (None, generation, vec![sample], Duration::ZERO))
            .chain(std::iter::once((
                None,
                phases[3].0 + 1,
                vec![again],
                Duration::ZERO,
            )))
            .collect(),
    )
    .await;
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let peer = harness.peer_public;
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::Computer);
    let roster = harness.commit_access_fixture_roster(roster);
    assert!(harness.admission.publish_roster_entry(roster));
    assert!(harness
        .store
        .sharing_set(
            peer,
            module,
            share_id,
            Some(&BTreeSet::from([watch.into(), query.into()]))
        )
        .unwrap());
    let approvals = harness.store.sharing_approvals(peer).unwrap();
    let (mut session, events, dispatch, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog);
    let shared = Arc::clone(&session.shared);
    shared
        .sharing
        .register(&harness.store, peer, &harness.admission)
        .unwrap();
    let routes = ScriptedRoutes::new();
    session.subscriptions = session_subscription_relay_with_routes(
        &shared,
        &session.peer,
        &session.negotiated,
        &session.handle,
        &harness.admission,
        session.admission_generation,
        routes.clone(),
    );
    let mut last_sent = None;
    let mut open_watch = None;
    for (generation, draining) in phases {
        seed_catalog_hub(&shared).await.unwrap();
        let local = shared
            .catalog_tx
            .borrow()
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .clone();
        assert_eq!(local.generation, generation);
        let switches = shared
            .sharing
            .module_switches(&approvals, Some(DeviceClass::Computer), module)
            .unwrap();
        assert!(switches[0].enabled);
        let builds = session.snapshot_build_attempts.load(Ordering::Relaxed);
        let sends = session.snapshot_send_attempts.load(Ordering::Relaxed);
        session.send_snapshot(&local, &mut last_sent).await;
        if draining {
            assert_eq!(
                session.snapshot_build_attempts.load(Ordering::Relaxed),
                builds
            );
            assert_eq!(
                session.snapshot_send_attempts.load(Ordering::Relaxed),
                sends
            );
            let live = harness.admission.authority_snapshot();
            assert!(live.module_unavailable(module));
            assert!(!live.profile_grants(
                session.peer(),
                CallSurfaceKind::Management,
                module,
                watch
            ));
            assert!(matches!(
                harness.admission.final_start_checked(
                    session.peer(),
                    CallSurfaceKind::Management,
                    module,
                    query,
                    &live
                ),
                Err("fed_not_ready")
            ));
            if let Some(id) = open_watch.take() {
                session.subscriptions.reevaluate().await;
                assert_eq!(
                    harness.next_peer_catalog_frame().await.header,
                    FedHeader::End {
                        id,
                        reason: "module_restarted".into()
                    }
                );
                assert!(routes.watch(0).unsubscribed());
            }
            session
                .subscriptions
                .on_subscribe(generation, module.into(), watch.into(), b"{}".to_vec())
                .await;
            assert_eq!(
                harness.next_peer_catalog_frame().await.header,
                FedHeader::SubscriptionRefused {
                    id: generation,
                    code: "fed_target_unavailable".into()
                }
            );
        } else {
            let (_, body) = catalog_frame(harness.next_peer_catalog_frame().await);
            assert_eq!(body["modules"][0]["module_id"], module);
            let operations = body["modules"][0]["management"]["operations"]
                .as_array()
                .unwrap();
            for name in names {
                assert!(operations.iter().any(|entry| entry["name"] == *name));
            }
            session
                .subscriptions
                .on_subscribe(generation, module.into(), watch.into(), b"{}".to_vec())
                .await;
            assert_eq!(
                harness.next_peer_catalog_frame().await.header,
                FedHeader::Open { id: generation }
            );
            open_watch = Some(generation);
        }
    }
    seed_catalog_hub(&shared).await.unwrap();
    session.subscriptions.reevaluate().await;
    assert!(
        matches!(harness.next_peer_catalog_frame().await.header, FedHeader::End { reason, .. } if reason == "module_restarted")
    );
    let task = harness.spawn_production_session(session, events);
    let header = call_header(
        INC_B,
        1,
        module,
        Some(&CallSurface::Management),
        Some(false),
        None,
        30_000,
    );
    let body = serde_json::to_vec(&serde_json::json!({"method":query,"params":{}})).unwrap();
    let frame = encode_frame(&header, &body).unwrap();
    harness
        .peer_noise
        .send_all(&mut harness.peer_stream, &frame)
        .await
        .unwrap();
    let answer = loop {
        let frame = harness.next_peer_catalog_frame().await;
        if !matches!(frame.header, FedHeader::Catalog { .. }) {
            break frame;
        }
    };
    assert!(matches!(
        answer.header,
        FedHeader::CallFrame {
            kind: CallFrameKind::Error,
            ..
        }
    ));
    let refusal: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(refusal["code"], "fed_not_ready");
    assert_eq!(dispatch.dispatched_calls(), 0);
    harness.handle.fence();
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
    harness.cleanup();
}

#[tokio::test]
async fn named_sharing_live_catalog_dispatch_review_removal_and_off_preserve_the_session() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _events, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let before = harness.admission.authority_snapshot();
    let local = sender_local_catalog(
        1,
        vec![sender_local_module(
            "claustrum".into(),
            vec![],
            VAULT_OPERATIONS.iter().map(|op| (*op).into()).collect(),
        )],
    );
    let mut last_sent = None;
    session.send_snapshot(&local, &mut last_sent).await;
    assert_eq!(
        modules_without_own_declared(&catalog_frame(harness.next_peer_catalog_frame().await).1),
        serde_json::json!([])
    );
    toggle(&f, peer, true).await;
    let approved = harness.admission.authority_snapshot();
    assert_eq!(
        approved.authority_generation, before.authority_generation,
        "a switch is not a trust change"
    );
    assert_eq!(approved.session_generation, before.session_generation);
    assert!(approved.capability_generation > before.capability_generation);
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "claustrum",
            VAULT_OPERATIONS[0],
            &approved
        )
        .is_some());
    session.send_snapshot(&local, &mut last_sent).await;
    assert_eq!(
        catalog_frame(harness.next_peer_catalog_frame().await).1["modules"][0]["management"]
            ["operations"]
            .as_array()
            .unwrap()
            .len(),
        6
    );

    let mut new_ops = VAULT_OPERATIONS.to_vec();
    new_ops.push("federation.new_operation");
    install(
        &f,
        &[entry(
            "claustrum",
            &new_ops,
            Some(declaration(&new_ops)),
            true,
        )],
    );
    assert_eq!(share(&f)["needs_review"], false);
    let held = harness.admission.authority_snapshot();
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "claustrum",
            "federation.new_operation",
            &held
        )
        .is_some());
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "claustrum",
            VAULT_OPERATIONS[0],
            &held
        )
        .is_some());
    let local = sender_local_catalog(
        2,
        vec![sender_local_module(
            "claustrum".into(),
            vec![],
            new_ops.iter().map(|op| (*op).into()).collect(),
        )],
    );
    session.send_snapshot(&local, &mut last_sent).await;
    assert_eq!(
        catalog_frame(harness.next_peer_catalog_frame().await).1["modules"][0]["management"]
            ["operations"]
            .as_array()
            .unwrap()
            .len(),
        7,
        "catalog must publish the added vault operation immediately"
    );
    assert_eq!(share(&f)["needs_review"], false);
    let reapproved = harness.admission.authority_snapshot();
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "claustrum",
            "federation.new_operation",
            &reapproved
        )
        .is_some());
    install(
        &f,
        &[entry(
            "claustrum",
            &["federation.new_operation"],
            Some(declaration(&["federation.new_operation"])),
            true,
        )],
    );
    let removed = harness.admission.authority_snapshot();
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "claustrum",
            VAULT_OPERATIONS[0],
            &removed
        )
        .is_none());
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "claustrum",
            "federation.new_operation",
            &removed
        )
        .is_some());
    session.send_snapshot(&local, &mut last_sent).await;
    assert_eq!(
        catalog_frame(harness.next_peer_catalog_frame().await).1["modules"][0]["management"]
            ["operations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    toggle(&f, peer, false).await;
    let disabled = harness.admission.authority_snapshot();
    assert!(
        harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Management,
                "claustrum",
                "federation.new_operation",
                &removed
            )
            .is_none(),
        "stale permit must not cross withdrawal"
    );
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "claustrum",
            "federation.new_operation",
            &disabled
        )
        .is_none());
    assert_eq!(disabled.authority_generation, before.authority_generation);
    assert_eq!(disabled.session_generation, before.session_generation);
    assert!(
        harness
            .admission
            .catalog_session_current(before.session_generation),
        "switches must not fence transport"
    );
    session.send_snapshot(&local, &mut last_sent).await;
    assert_eq!(
        modules_without_own_declared(&catalog_frame(harness.next_peer_catalog_frame().await).1),
        serde_json::json!([])
    );
    harness.cleanup();
}

#[tokio::test]
async fn named_sharing_class_consumed_and_never_federate_ceilings_apply_at_final_dispatch() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let catalog_client = CatalogClient::new(&harness.root.join("missing.json"));
    let (session, _, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let phone_op = fed_core::profile::PHONE_VAULT_OPERATIONS[0];
    let ops = [VAULT_OPERATIONS[0], phone_op, crate::SHARING_SET_OPERATION];
    install(
        &f,
        &[entry("claustrum", &ops, Some(declaration(&ops)), true)],
    );
    toggle(&f, peer, true).await;
    let snapshot = harness.admission.authority_snapshot();
    for (op, starts) in [
        (VAULT_OPERATIONS[0], true),
        (phone_op, false),
        (crate::SHARING_SET_OPERATION, false),
    ] {
        assert_eq!(
            harness
                .admission
                .final_start(
                    session.peer(),
                    CallSurfaceKind::Management,
                    "claustrum",
                    op,
                    &snapshot
                )
                .is_some(),
            starts,
            "{op}"
        );
    }
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Phone);
    let phone = harness.admission.authority_snapshot();
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "claustrum",
            VAULT_OPERATIONS[0],
            &phone
        )
        .is_none());
    assert!(
        phone.static_expose.is_empty(),
        "live roster class must gate share projection"
    );
    harness.cleanup();
}

#[tokio::test]
async fn named_sharing_overlaps_and_existing_exposure_remain_additive() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let catalog_client = CatalogClient::new(&harness.root.join("missing.json"));
    let (session, _, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let op = VAULT_OPERATIONS[0];
    let mut declared = declaration(&[op]);
    let mut second = declared["shares"][0].clone();
    second["id"] = serde_json::json!("second");
    declared["shares"].as_array_mut().unwrap().push(second);
    install(&f, &[entry("claustrum", &[op], Some(declared), true)]);
    toggle(&f, peer, true).await;
    let mut req = request(peer, true);
    req["params"]["share"] = serde_json::json!("second");
    assert!(matches!(
        sharing::set_with(
            Some(f.runtime.clone()),
            Some(&Principal::Direct),
            &req,
            true,
            |_| async { Ok(()) }
        )
        .await,
        subc_client_rs::HandlerOutcome::Response(_)
    ));
    toggle(&f, peer, false).await;
    let snapshot = harness.admission.authority_snapshot();
    assert!(
        harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Management,
                "claustrum",
                op,
                &snapshot
            )
            .is_some(),
        "another enabled switch retains overlapping authority"
    );
    let static_entry = ExposeEntry::Operation {
        module: "other".into(),
        operation: "read".into(),
    };
    harness.admission.lock_state().static_expose = vec![static_entry.clone()].into();
    let snapshot = harness.admission.authority_snapshot();
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "other",
            "read",
            &snapshot
        )
        .is_some());
    assert!(harness
        .admission
        .set_org_grant_exposure(Some(vec![static_entry]), ExposureProvenance::OrgGrant));
    let snapshot = harness.admission.authority_snapshot();
    assert!(snapshot.org_grant_exposure.as_ref().unwrap().iter().any(|entry| matches!(entry,ExposeEntry::Operation { module,operation } if module=="claustrum" && operation==op)),"switch grants survive the existing org exposure path");
    harness.cleanup();
}

/// After a restart a module can register after callosum's first catalog. An
/// approved switch whose module is missing, or listed without a usable
/// declaration, is unknown rather than off: the peer is answered "not ready"
/// and nothing is granted. A declaration that simply leaves the share or the
/// operation out, and an explicit off, stay definite.
#[tokio::test]
async fn approved_switch_without_a_known_declaration_is_unavailable_not_withdrawn() {
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let peer = harness.peer_public;
    let f = setup(peer);
    let catalog_client = CatalogClient::new(&harness.root.join("missing.json"));
    let (session, _, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog_client);
    harness
        .admission
        .lock_state()
        .roster_entry
        .as_mut()
        .unwrap()
        .device_class = Some(DeviceClass::Computer);
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    let op = VAULT_OPERATIONS[0];
    let declared = || {
        entry(
            "claustrum",
            VAULT_OPERATIONS,
            Some(declaration(VAULT_OPERATIONS)),
            true,
        )
    };
    let watches = SessionSubscriptionAuthority {
        admission: Arc::clone(&harness.admission),
        session_generation: harness.admission.authority_snapshot().session_generation,
    };
    // (verdict published, unary fence refusal, subscription recheck refusal)
    let check = || {
        let snapshot = harness.admission.authority_snapshot();
        let unary = harness
            .admission
            .final_start_checked(
                session.peer(),
                CallSurfaceKind::Management,
                "claustrum",
                op,
                &snapshot,
            )
            .err();
        let watch = crate::subscription::SubscriptionAuthority::still_exposed(
            &watches,
            session.peer(),
            "claustrum",
            op,
            &snapshot,
        )
        .err();
        (snapshot.module_unavailable("claustrum"), unary, watch)
    };
    let ready = (false, None, None);
    let unavailable = (
        true,
        Some("fed_not_ready"),
        Some(crate::subscription::FED_TARGET_UNAVAILABLE),
    );
    let withdrawn = (
        false,
        Some("fed_not_exposed"),
        Some(crate::subscription::FED_NOT_EXPOSED),
    );

    toggle(&f, peer, true).await;
    assert_eq!(check(), ready, "live vault declaration");

    // A registry with no catalog installed yet, as at startup, then a first
    // catalog that predates the module's registration.
    let fresh = SharingRegistry::default();
    fresh
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    assert_eq!(check(), unavailable, "no catalog installed yet");
    fresh.catalog(&f.shared.store, &sharing::Declarations::from_catalog(&[]));
    assert_eq!(check(), unavailable, "catalog without the module");
    fresh.catalog(
        &f.shared.store,
        &sharing::Declarations::from_catalog(&[declared()]),
    );
    assert_eq!(check(), ready, "first catalog with the declaration");

    // The module disappears, then comes back.
    f.shared
        .sharing
        .register(&f.shared.store, peer, &harness.admission)
        .unwrap();
    install(&f, &[declared()]);
    assert_eq!(check(), ready);
    install(&f, &[]);
    assert_eq!(check(), unavailable, "module gone from the catalog");
    assert!(
        harness.admission.lock_state().named_shares.is_empty(),
        "no grant is kept while the switch is unknown"
    );
    install(&f, &[declared()]);
    assert_eq!(check(), ready, "module back");

    // Listed without a usable declaration: no role, or a malformed role.
    install(&f, &[entry("claustrum", VAULT_OPERATIONS, None, true)]);
    assert_eq!(check(), unavailable, "no role");
    install(
        &f,
        &[entry(
            "claustrum",
            VAULT_OPERATIONS,
            Some(serde_json::json!({"shares": "malformed"})),
            true,
        )],
    );
    assert_eq!(check(), unavailable, "malformed role");

    // A valid declaration that leaves out the share or the operation is the
    // module's authoritative answer.
    install(
        &f,
        &[entry(
            "claustrum",
            VAULT_OPERATIONS,
            Some(serde_json::json!({"shares": []})),
            true,
        )],
    );
    assert_eq!(check(), withdrawn, "declaration without the share");
    let others = &VAULT_OPERATIONS[1..];
    install(
        &f,
        &[entry("claustrum", others, Some(declaration(others)), true)],
    );
    assert_eq!(check(), withdrawn, "declaration without the operation");

    // The operator's off is definite, even once the module is gone.
    install(&f, &[declared()]);
    assert_eq!(check(), ready);
    toggle(&f, peer, false).await;
    assert_eq!(check(), withdrawn, "switched off");
    install(&f, &[]);
    assert_eq!(check(), withdrawn, "switched off, module gone");
    harness.cleanup();
}

/// The switch stays on screen while its module restarts, so turning it off must
/// work then too. Turning one on still needs the running module.
#[tokio::test]
async fn a_share_can_be_turned_off_while_its_module_is_away() {
    use crate::{devices_read::fixture::InventoryFixture, sharing::Declarations};
    let peer = DeviceKeypair::generate().unwrap().public();
    let running = [entry(
        "claustrum",
        VAULT_OPERATIONS,
        Some(declaration(VAULT_OPERATIONS)),
        true,
    )];
    async fn set(
        f: &InventoryFixture,
        request: serde_json::Value,
    ) -> subc_client_rs::HandlerOutcome {
        crate::sharing::set_with(
            Some(f.runtime.clone()),
            Some(&Principal::Direct),
            &request,
            true,
            |_| async { Ok(()) },
        )
        .await
    }
    for restarting in [true, false] {
        let f = setup(peer);
        let key = ("claustrum".to_owned(), "vault".to_owned());
        assert!(matches!(
            set(&f, request(peer, true)).await,
            subc_client_rs::HandlerOutcome::Response(_)
        ));
        // A restarting module's switches stay shown from its last running
        // entry; a module that is gone leaves only the saved approval.
        let offers = restarting.then(|| crate::subc::CatalogDrainOffers {
            sharing: Declarations::from_catalog(&running),
            phone_declarations: Default::default(),
            modules: Arc::new(BTreeSet::from(["claustrum".to_owned()])),
        });
        f.shared.sharing.catalog_with_offers(
            &f.shared.store,
            &Declarations::from_catalog(&[]),
            offers.as_ref(),
        );
        assert!(
            matches!(
                set(&f, request(peer, true)).await,
                subc_client_rs::HandlerOutcome::ErrorWithDetail { code, detail, .. }
                    if code == "fed_bad_request"
                        && detail["causes"][0]["code"] == "sharing_switch_gone"
            ),
            "turning on needs the running module"
        );
        let off = set(&f, request(peer, false)).await;
        assert!(
            matches!(off, subc_client_rs::HandlerOutcome::Response(_)),
            "{off:?}"
        );
        assert_eq!(
            f.shared.store.sharing_approvals(peer).unwrap()[&key],
            sharing::Approval::Off
        );
        install(&f, &running);
        assert_eq!(
            f.runtime.devices_read().unwrap()["devices"][0]["shares"][0]["enabled"],
            false,
            "the share stays off once the module is back"
        );
        // A share this device never had stays unknown.
        let mut unknown = request(peer, false);
        unknown["params"]["share"] = "other".into();
        assert!(matches!(
            set(&f, unknown).await,
            subc_client_rs::HandlerOutcome::ErrorWithDetail { code, .. }
                if code == "fed_bad_request"
        ));
    }
}
