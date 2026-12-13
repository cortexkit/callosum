use super::*;

fn phone_declaration_shared(harness: &Harness, catalog: CatalogClient) -> Shared {
    let keypair = Arc::new(DeviceKeypair::generate().unwrap());
    let profile = Profile::parse(
        r#"{"device_key_path":"unused-test-key", "peers":[]}"#,
        keypair.public(),
    )
    .unwrap();
    Shared {
        settings: None,
        remote_pairing: Default::default(),
        secrets: Default::default(),
        catalog,
        own_module_id: "custom-callosum".into(),
        ..Shared::for_test(keypair, profile, Arc::clone(&harness.store), &harness.root)
    }
}

#[tokio::test]
async fn phone_declaration_many_modules_seed_once_despite_generation_churn() {
    use crate::subc::tests::{
        phone_catalog_entry, phone_catalog_filtered, phone_catalog_script_modules,
    };
    let harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let entries: Vec<_> = (0..26)
        .map(|index| {
            let mut entry = phone_catalog_entry("approved");
            entry.module_id = format!("module-{index}");
            entry
        })
        .collect();
    let mut responses = vec![(None, 1, entries.clone(), Duration::ZERO)];
    for (index, entry) in entries.iter().enumerate() {
        responses.push((
            Some(entry.module_id.as_str()),
            index as u64 + 2,
            vec![phone_catalog_filtered(entry.clone())],
            Duration::ZERO,
        ));
    }
    let (catalog, server, filtered_reads, plain_reads) =
        phone_catalog_script_modules(responses).await;
    let shared = phone_declaration_shared(&harness, catalog);
    seed_catalog_hub(&shared).await.unwrap();
    assert_eq!(
        plain_reads.load(Ordering::Relaxed),
        1,
        "startup must not retry the plain catalog for declarations"
    );
    assert_eq!(filtered_reads.load(Ordering::Relaxed), 26);
    let published = shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    assert_eq!(published.generation, 1);
    assert_eq!(published.modules.len(), 26);
    assert_eq!(published.phone_declarations.len(), 26);
    assert!(published
        .phone_declarations
        .values()
        .all(|declaration| !declaration.operations.is_empty()));
    server.await.unwrap();
    drop(shared);
    harness.cleanup();
}

#[tokio::test]
async fn phone_declaration_race_publishes_plain_catalog_and_updates_other_modules() {
    use crate::subc::tests::{
        phone_catalog_entry, phone_catalog_filtered, phone_catalog_script_modules,
    };
    let harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let quota = phone_catalog_entry("old");
    let mut other = quota.clone();
    other.module_id = "other".into();
    let mut quota_next = quota.clone();
    quota_next.effective_declarations_digest = Some("new".into());
    quota_next.spawn = Some(9);
    quota_next.first_party = Some(false);
    let mut other_next = other.clone();
    other_next.effective_declarations_digest = Some("new".into());
    let mut new = quota_next.clone();
    new.module_id = "new-module".into();
    let mut raced_quota = phone_catalog_filtered(quota_next.clone());
    raced_quota.effective_declarations_digest = Some("raced".into());
    let mut raced_new = phone_catalog_filtered(new.clone());
    raced_new.spawn = Some(10);
    let (catalog, server, filtered_reads, plain_reads) = phone_catalog_script_modules(vec![
        (None, 1, vec![quota.clone(), other.clone()], Duration::ZERO),
        (
            Some("quota"),
            1,
            vec![phone_catalog_filtered(quota)],
            Duration::ZERO,
        ),
        (
            Some("other"),
            1,
            vec![phone_catalog_filtered(other)],
            Duration::ZERO,
        ),
        (
            None,
            2,
            vec![quota_next.clone(), other_next.clone(), new.clone()],
            Duration::ZERO,
        ),
        (Some("quota"), 3, vec![raced_quota], Duration::ZERO),
        (
            Some("other"),
            4,
            vec![phone_catalog_filtered(other_next.clone())],
            Duration::ZERO,
        ),
        (Some("new-module"), 5, vec![raced_new], Duration::ZERO),
        (
            None,
            2,
            vec![quota_next.clone(), other_next, new.clone()],
            Duration::ZERO,
        ),
        (
            Some("quota"),
            7,
            vec![phone_catalog_filtered(quota_next)],
            Duration::ZERO,
        ),
        (
            Some("new-module"),
            8,
            vec![phone_catalog_filtered(new)],
            Duration::ZERO,
        ),
    ])
    .await;
    let shared = phone_declaration_shared(&harness, catalog);
    seed_catalog_hub(&shared).await.unwrap();
    let before = shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    seed_catalog_hub(&shared).await.unwrap();
    let raced = shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    assert_eq!(raced.generation, 2);
    assert_eq!(raced.modules.len(), 3);
    assert!(!before.phone_declarations["quota"].operations.is_empty());
    assert!(raced.phone_declarations["quota"].operations.is_empty());
    assert_eq!(
        raced.phone_declarations["other"]
            .effective_digest
            .as_deref(),
        Some("new")
    );
    assert!(raced.phone_declarations["new-module"].operations.is_empty());
    seed_catalog_hub(&shared).await.unwrap();
    let retried = shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    assert_eq!(retried.generation, 2);
    assert_eq!(
        retried.phone_declarations["quota"]
            .effective_digest
            .as_deref(),
        Some("new")
    );
    assert_eq!(retried.phone_declarations["quota"].spawn, Some(9));
    assert!(!retried.phone_declarations["new-module"]
        .operations
        .is_empty());
    assert_eq!(plain_reads.load(Ordering::Relaxed), 3);
    assert_eq!(filtered_reads.load(Ordering::Relaxed), 7);
    server.await.unwrap();
    drop(shared);
    harness.cleanup();
}

#[tokio::test]
async fn unread_declaration_is_retryable_but_loaded_empty_declaration_is_not() {
    use crate::subc::tests::{phone_catalog_entry, phone_catalog_script_modules};
    use serde_json::json;
    use subc_protocol::manifest::{Concurrency, ProviderRole};

    let mut entry = phone_catalog_entry("digest");
    entry.operation_delivery = serde_json::from_value(json!({"usage.get": "watch"})).unwrap();
    for role in &mut entry.roles {
        if let ProviderRole::ManagementSurface { concurrency, .. } = role {
            *concurrency = Concurrency::ModuleManaged;
        }
    }
    let mut raced = entry.clone();
    raced.spawn = Some(8);
    let mut empty = entry.clone();
    empty.effective_declarations = Some(Default::default());
    let (catalog, server, _, _) = phone_catalog_script_modules(vec![
        (None, 1, vec![entry.clone()], Duration::ZERO),
        (Some("quota"), 2, vec![raced], Duration::ZERO),
        (None, 1, vec![entry], Duration::ZERO),
        (Some("quota"), 1, vec![empty], Duration::ZERO),
    ])
    .await;
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::Phone);
    let roster = harness.commit_access_fixture_roster(roster);
    assert!(harness.admission.publish_roster_entry(roster));
    let (mut session, events, dispatch, _) = harness.peer_session_with_catalog_and_exposure(
        None,
        None,
        &[],
        CatalogClient::new(&harness.root.join("missing-connection.json")),
    );
    session.release_build = harness
        .admission
        .session_release_build(session.admission_generation);
    session.release_build.store(true, Ordering::Release);
    let shared = Arc::clone(&session.shared);
    shared
        .sharing
        .register(&harness.store, harness.peer_public, &harness.admission)
        .unwrap();
    publish_catalog_if_changed(&shared, catalog.list().await.unwrap())
        .await
        .unwrap();
    let task = harness.spawn_production_session(session, events);

    let mut codes = Vec::new();
    for seq in 1..=2 {
        if seq == 2 {
            publish_catalog_if_changed(&shared, catalog.list().await.unwrap())
                .await
                .unwrap();
        }
        harness
            .send_call_to_module(seq, "quota", br#"{"name":"read","arguments":{}}"#.to_vec())
            .await;
        loop {
            let frame = harness.next_peer_catalog_frame().await;
            if matches!(frame.header, FedHeader::Catalog { .. }) {
                continue;
            }
            assert!(
                matches!(
                    frame.header,
                    FedHeader::CallFrame {
                        kind: CallFrameKind::Error,
                        ..
                    }
                ),
                "{:?}",
                frame.header
            );
            let error: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
            codes.push(error["code"].as_str().unwrap().to_owned());
            break;
        }
        let header = serde_json::to_vec(
            &json!({"type":"subscribe", "id":seq, "module":"quota", "op":"usage.get"}),
        )
        .unwrap();
        let frame = encode_frame(&header, b"{}").unwrap();
        harness
            .peer_noise
            .send_all(&mut harness.peer_stream, &frame)
            .await
            .unwrap();
        loop {
            let frame = harness.next_peer_catalog_frame().await;
            if matches!(frame.header, FedHeader::Catalog { .. }) {
                continue;
            }
            let FedHeader::SubscriptionRefused { code, .. } = frame.header else {
                panic!("expected a subscription refusal, got {:?}", frame.header);
            };
            codes.push(code);
            break;
        }
    }
    assert_eq!(dispatch.dispatched_calls(), 0);
    harness.handle.fence();
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
    harness.cleanup();
    assert_eq!(
        codes,
        [
            "fed_not_ready",
            "fed_target_unavailable",
            "fed_unknown_module",
            "fed_unknown_module"
        ]
    );
}

#[tokio::test]
async fn catalog_restart_samples_refuse_declared_routes_as_retryable() {
    check_restart_declared_routes(DeviceClass::Phone).await;
    check_restart_declared_routes(DeviceClass::App).await;
}

async fn check_restart_declared_routes(class: DeviceClass) {
    use crate::{
        subc::tests::{phone_catalog_entry, phone_catalog_script_modules, restart_sample_entries},
        subscription::test_support::ScriptedRoutes,
    };
    use serde_json::json;
    use subc_protocol::manifest::{Concurrency, OperationDelivery, ProviderRole};

    const MODULE: &str = "sample-reader";
    const WATCH: &str = "usage.get";
    let [(first_gen, mut first), (accepting_gen, mut accepting), _, _] = restart_sample_entries();
    let mut role = phone_catalog_entry("unused")
        .roles
        .into_iter()
        .find(|role| matches!(role, ProviderRole::ManagementSurface { .. }))
        .unwrap();
    let ProviderRole::ManagementSurface { concurrency, .. } = &mut role else {
        unreachable!()
    };
    *concurrency = Concurrency::ModuleManaged;
    for entry in [&mut first, &mut accepting] {
        entry.roles.push(role.clone());
        entry
            .operation_delivery
            .insert(WATCH.into(), OperationDelivery::Watch);
    }
    first.spawn = Some(7);
    first.effective_declarations_digest = Some("effective".into());
    let mut filtered = first.clone();
    filtered.effective_declarations = Some(
        serde_json::from_value(json!({"fed-test": {"version":1,"phone_operations":[
            {"surface":"tool", "name":"read", "audience":["phone","app"]},
            {"surface":"management", "name":WATCH, "audience":["phone","app"]}
        ]}}))
        .unwrap(),
    );
    let (catalog, server, _, _) = phone_catalog_script_modules(vec![
        (None, first_gen, vec![first], Duration::ZERO),
        (Some(MODULE), first_gen, vec![filtered], Duration::ZERO),
        (None, accepting_gen, vec![accepting], Duration::ZERO),
    ])
    .await;
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(class);
    let roster = harness.commit_access_fixture_roster(roster);
    assert!(harness.admission.publish_roster_entry(roster));
    let (mut session, events, dispatch, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog);
    session.release_build = harness
        .admission
        .session_release_build(session.admission_generation);
    session
        .release_build
        .store(class == DeviceClass::Phone, Ordering::Release);
    let shared = Arc::clone(&session.shared);
    shared
        .sharing
        .register(&harness.store, harness.peer_public, &harness.admission)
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
    seed_catalog_hub(&shared).await.unwrap();
    let running = shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    session.send_snapshot(&running, &mut last_sent).await;
    let (_, body) = catalog_frame(harness.next_peer_catalog_frame().await);
    let offered = body["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["module_id"] == MODULE)
        .unwrap();
    assert_eq!(offered["tools"][0]["name"], "read");
    assert_eq!(offered["management"]["operations"][0]["name"], WATCH);
    routes.expect_declaration_fence(
        harness
            .admission
            .authority_snapshot()
            .declaration_fence(MODULE, CallSurfaceKind::Management, WATCH)
            .unwrap()
            .clone(),
    );
    session
        .subscriptions
        .on_subscribe(1, MODULE.into(), WATCH.into(), b"{}".to_vec())
        .await;
    assert_eq!(
        harness.next_peer_catalog_frame().await.header,
        FedHeader::Open { id: 1 }
    );

    seed_catalog_hub(&shared).await.unwrap();
    let drain = shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    let attempts = session.snapshot_build_attempts.load(Ordering::Relaxed);
    session.send_snapshot(&drain, &mut last_sent).await;
    assert_eq!(
        session.snapshot_build_attempts.load(Ordering::Relaxed),
        attempts,
        "raw declaration loss is not a peer catalog change"
    );
    assert!(drain.target_pin(MODULE).is_none());
    session.subscriptions.reevaluate().await;
    assert_eq!(
        harness.next_peer_catalog_frame().await.header,
        FedHeader::End {
            id: 1,
            reason: "module_restarted".into()
        }
    );
    assert!(routes.watch(0).unsubscribed());
    session
        .subscriptions
        .on_subscribe(2, MODULE.into(), WATCH.into(), b"{}".to_vec())
        .await;
    assert_eq!(
        harness.next_peer_catalog_frame().await.header,
        FedHeader::SubscriptionRefused {
            id: 2,
            code: "fed_target_unavailable".into()
        }
    );

    let task = harness.spawn_production_session(session, events);
    harness
        .send_call_to_module(3, MODULE, br#"{"name":"read","arguments":{}}"#.to_vec())
        .await;
    let frame = loop {
        let frame = harness.next_peer_catalog_frame().await;
        if !matches!(frame.header, FedHeader::Catalog { .. }) {
            break frame;
        }
    };
    assert!(matches!(
        frame.header,
        FedHeader::CallFrame {
            kind: CallFrameKind::Error,
            ..
        }
    ));
    let refusal: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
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
async fn phone_declaration_catalog_is_release_phone_only_and_narrows_live() {
    use crate::subc::{
        ModulePhoneDeclaration, PhoneAudience, PhoneOperation, PhoneOperationSurface,
    };
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let exposure = [ExposeEntry::Operation {
        module: "quota".into(),
        operation: "usage.get".into(),
    }];
    let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (mut session, _events, _dispatch, _link) =
        harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
    session.release_build = harness
        .admission
        .session_release_build(session.admission_generation);
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::Phone);
    harness
        .store
        .roster_commit(harness.peer_public, roster.clone())
        .unwrap();
    assert!(harness.admission.publish_roster_entry(roster));
    session
        .shared
        .sharing
        .register(&harness.store, harness.peer_public, &harness.admission)
        .unwrap();
    let before_exposure =
        serde_json::to_vec(&*harness.admission.authority_snapshot().static_expose).unwrap();
    let mut local = sender_local_catalog(
        1,
        vec![sender_local_module(
            "quota".into(),
            vec![],
            vec!["usage.get".into(), "usage.reset".into()],
        )],
    );
    publish_catalog_if_changed(&session.shared, local.clone())
        .await
        .unwrap();
    let mut last_sent = None;
    session.send_snapshot(&local, &mut last_sent).await;
    let before_body = harness.next_peer_catalog_frame().await.body;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&before_body).unwrap()["modules"][0]
            ["management"]["operations"],
        serde_json::json!([{"name": "usage.get", "kind": "query"}])
    );
    local.generation = 2;
    local.modules[0].tools = sender_local_module("quota".into(), vec!["read".into()], vec![]).tools;
    local.modules[0].concurrency = Some(fed_core::catalog::WireConcurrency::Serial);
    Arc::make_mut(&mut local.phone_declarations).insert(
        "quota".into(),
        ModulePhoneDeclaration {
            management_descriptions: Default::default(),
            unread: false,
            operations: std::collections::BTreeMap::from([
                (
                    (PhoneOperationSurface::Tool, "read".into()),
                    PhoneOperation {
                        audiences: std::collections::BTreeSet::from([PhoneAudience::Phone]),
                        ..Default::default()
                    },
                ),
                (
                    (PhoneOperationSurface::Management, "usage.reset".into()),
                    PhoneOperation {
                        audiences: std::collections::BTreeSet::from([PhoneAudience::Phone]),
                        ..Default::default()
                    },
                ),
            ]),
            module_name: "Quota".into(),
            incarnation: Some("daemon".into()),
            spawn: Some(7),
            effective_digest: Some("effective".into()),
        },
    );
    publish_catalog_if_changed(&session.shared, local.clone())
        .await
        .unwrap();
    let published = session
        .shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    assert_eq!(published.phone_declarations, local.phone_declarations);
    let sends = session.snapshot_send_attempts.load(Ordering::Relaxed);
    session.send_snapshot(&published, &mut last_sent).await;
    assert_eq!(
        session.snapshot_send_attempts.load(Ordering::Relaxed),
        sends,
        "the unproven phone's profile-only catalog must not be sent again"
    );
    assert_eq!(
        before_exposure,
        serde_json::to_vec(&*harness.admission.authority_snapshot().static_expose).unwrap()
    );

    let admission = Arc::clone(&harness.admission);
    let verify_class = |class, version| {
        let mut roster = RosterEntry::local(LocalTrust::Verified, version);
        roster.device_class = Some(class);
        assert!(admission.publish_roster_entry(roster));
    };
    session.release_build.store(true, Ordering::Release);
    for (class, version) in [(DeviceClass::Sim, 2), (DeviceClass::Computer, 3)] {
        verify_class(class, version);
        session.send_snapshot(&published, &mut last_sent).await;
        let (_, catalog) = catalog_frame(harness.next_peer_catalog_frame().await);
        assert!(
            catalog["modules"][0]
                .get("tools")
                .is_none_or(|tools| tools.as_array().unwrap().is_empty()),
            "no declaration for {class:?}"
        );
        assert_eq!(
            management_operation_names(&catalog),
            ["usage.get"],
            "no declaration for {class:?}"
        );
    }
    verify_class(DeviceClass::Phone, 4);
    session.send_snapshot(&published, &mut last_sent).await;
    let (_, catalog) = catalog_frame(harness.next_peer_catalog_frame().await);
    assert_eq!(catalog["modules"][0]["tools"][0]["name"], "read");
    // A declared unary management operation is offered like a declared tool.
    assert_eq!(
        management_operation_names(&catalog),
        ["usage.get", "usage.reset"]
    );

    let before = harness.admission.authority_snapshot();
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Tool,
            "quota",
            "read",
            &before
        )
        .is_some());
    local.generation = 3;
    Arc::make_mut(&mut local.phone_declarations).clear();
    publish_catalog_if_changed(&session.shared, local.clone())
        .await
        .unwrap();
    session.send_snapshot(&local, &mut last_sent).await;
    let (_, catalog) = catalog_frame(harness.next_peer_catalog_frame().await);
    assert!(catalog["modules"][0]
        .get("tools")
        .is_none_or(|tools| tools.as_array().unwrap().is_empty()));
    assert_eq!(management_operation_names(&catalog), ["usage.get"]);
    let after = harness.admission.authority_snapshot();
    assert!(after.capability_generation > before.capability_generation);
    assert_eq!(before.session_generation, after.session_generation);
    for snapshot in [&before, &after] {
        assert!(harness
            .admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Tool,
                "quota",
                "read",
                snapshot
            )
            .is_none());
    }
    assert!(harness
        .admission
        .final_start(
            session.peer(),
            CallSurfaceKind::Management,
            "quota",
            "usage.get",
            &after
        )
        .is_some());
    harness.cleanup();
}

fn management_operation_names(catalog: &serde_json::Value) -> Vec<&str> {
    catalog["modules"][0]["management"]["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|operation| operation["name"].as_str().unwrap())
        .collect()
}

fn assert_management_schema(body: &serde_json::Value, class: Option<DeviceClass>) {
    let modules = body["modules"].as_array().unwrap();
    // The operations callosum adds itself for each class, in catalog order.
    let builtin_operations = match class {
        Some(DeviceClass::Phone | DeviceClass::Sim) => Some(serde_json::json!([
            {"name": "callosum.own_declared_operations_read", "kind": "query"}
        ])),
        Some(DeviceClass::App) => Some(serde_json::json!([
            {"name": crate::consent_key::STATUS_OPERATION, "kind": "query"},
            {"name": crate::consent_key::REMOVE_OPERATION, "kind": "mutate"}
        ])),
        _ => None,
    };
    assert_eq!(
        modules.len(),
        1 + usize::from(builtin_operations.is_some()),
        "{class:?}"
    );
    assert_eq!(
        modules[0]["module_id"], "quota",
        "schema omission must not hide the module"
    );
    let management = &modules[0]["management"];
    assert_eq!(
        management["operations"],
        serde_json::json!([{"name": "usage.get", "kind": "query"}])
    );
    if class == Some(DeviceClass::Computer) {
        assert_eq!(
            management["config_schema"],
            serde_json::json!({"type": "object"})
        );
    } else {
        assert!(
            management.get("config_schema").is_none(),
            "non-computer catalog must omit config_schema: {class:?}"
        );
    }
    if let Some(operations) = builtin_operations {
        assert_eq!(modules[1]["module_id"], "callosum");
        assert_eq!(
            modules[1]["management"]["operations"], operations,
            "only callosum's built-in operations belong in its catalog for {class:?}"
        );
        assert!(modules[1]["management"].get("config_schema").is_none());
    }
}

#[tokio::test]
async fn non_computer_catalogs_never_contain_config_schema() {
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    assert!(harness
        .admission
        .publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1)));
    let exposure = [ExposeEntry::Operation {
        module: "quota".into(),
        operation: "usage.get".into(),
    }];
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, events, _dispatch, _link) =
        harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog_client);
    let local = sender_local_catalog(
        7,
        vec![sender_local_module(
            "quota".into(),
            vec![],
            vec!["usage.get".into()],
        )],
    );
    harness.register_access_catalog(&session, &local);
    session
        .shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(local))));
    let shutdown = session.shared.shutdown.clone();
    let task = harness.spawn_production_session(session, events);
    let (mut generation, initial) = catalog_frame(harness.next_peer_catalog_frame().await);
    assert_management_schema(&initial, None);

    // The same session and local catalog generation stay live throughout.
    // Only a published roster change can cause these automatic updates.
    for (version, class) in [
        (1, Some(DeviceClass::Phone)),
        (2, Some(DeviceClass::Sim)),
        (3, Some(DeviceClass::Computer)),
        (4, Some(DeviceClass::Phone)),
        (5, None),
        (6, Some(DeviceClass::App)),
    ] {
        let mut entry = RosterEntry::local(LocalTrust::Verified, version);
        entry.device_class = class;
        assert!(harness.admission.publish_roster_entry(entry));
        let snapshot = harness.admission.authority_snapshot();
        assert_eq!(snapshot.device_class, class);
        let (next_generation, body) = catalog_frame(harness.next_peer_catalog_frame().await);
        assert!(next_generation > generation);
        generation = next_generation;
        assert_management_schema(&body, class);
    }

    shutdown.cancel();
    let _ = task.await.unwrap();
    harness.cleanup();
}
