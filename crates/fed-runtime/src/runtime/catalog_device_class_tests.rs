use super::*;

#[tokio::test]
async fn restore_status_samples_and_paired_catalog() {
    use crate::{restore_status as restore, subc::tests::phone_catalog_script_modules};
    use serde_json::{json, Value};
    use subc_protocol::manifest::{Concurrency, OperationDelivery, ProviderRole};

    let mut entry = subc_control::CatalogEntry::new(
        "callosum",
        vec![ProviderRole::ManagementSurface {
            operations: restore::operations().collect(),
            config_schema: json!({"type":"object"}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        }],
        vec![],
    );
    entry.first_party = Some(true);
    entry.incarnation = Some("daemon-incarnation".into());
    entry.spawn = Some(7);
    entry.effective_declarations_digest = Some("b".repeat(64));
    entry
        .operation_delivery
        .insert(restore::WATCH.into(), OperationDelivery::Watch);
    let mut filtered = entry.clone();
    filtered.effective_declarations = Some(BTreeMap::from([(
        "callosum".into(),
        restore::declaration().as_object().unwrap().clone(),
    )]));
    let (catalog, server, reads, _) = phone_catalog_script_modules(vec![
        (None, 1, vec![entry], Duration::ZERO),
        (Some("callosum"), 1, vec![filtered], Duration::ZERO),
    ])
    .await;
    let local = catalog.list_for_provider("callosum").await.unwrap();
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let (mut session, _, _, _) =
        harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog);
    session.release_build = harness
        .admission
        .session_release_build(session.admission_generation);
    publish_catalog_if_changed(&session.shared, local.clone())
        .await
        .unwrap();
    assert_eq!(
        reads.load(Ordering::Relaxed),
        1,
        "read the effective declaration"
    );
    let mut cases = restore::tests::sample_cases().await;
    let expected = [
        json!({"name": restore::READ, "kind": "query"}),
        json!({"name": restore::TODO_SET, "kind": "mutate"}),
        json!({"name": restore::WATCH, "kind": "query", "delivery": "watch"}),
    ];
    for (index, (class, proven, allowed)) in [
        (DeviceClass::Phone, false, false),
        (DeviceClass::Computer, false, false),
        (DeviceClass::Sim, false, false),
        (DeviceClass::App, false, true),
        (DeviceClass::Phone, true, true),
    ]
    .into_iter()
    .enumerate()
    {
        let mut roster = RosterEntry::local(LocalTrust::Verified, index as u64 + 1);
        roster.device_class = Some(class);
        // The store is only needed for access choices. Change the class in the
        // session's roster cache to exercise the other catalog audiences.
        if index == 0 {
            roster = harness.commit_access_fixture_roster(roster);
        }
        assert!(harness.admission.publish_roster_entry(roster));
        session.release_build.store(proven, Ordering::Release);
        harness.register_access_catalog(&session, &local);
        session.send_snapshot(&local, &mut None).await;
        let (_, catalog) = catalog_frame(harness.next_peer_catalog_frame().await);
        let mut operations: Vec<Value> = catalog["modules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|module| module["module_id"] == "callosum")
            .flat_map(|module| {
                module["management"]["operations"]
                    .as_array()
                    .into_iter()
                    .flatten()
            })
            .filter(|operation| {
                operation["name"]
                    .as_str()
                    .is_some_and(|name| name.starts_with("callosum.restore_"))
            })
            .cloned()
            .collect();
        operations.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        assert_eq!(
            operations.as_slice(),
            if allowed { expected.as_slice() } else { &[] },
            "{class:?} (proven: {proven})"
        );
        if class == DeviceClass::Phone && proven {
            cases.extend(
                operations
                    .into_iter()
                    .map(|operation| json!({"case": "phone-catalog", "operation": operation})),
            );
        }
    }
    server.await.unwrap();

    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_string_pretty(&cases).unwrap() + "\n";
    let sums = format!("{:x}  cases.json\n", Sha256::digest(bytes.as_bytes()));
    let writing = std::env::var_os("CK_CALLOSUM_WRITE_RESTORE_STATUS_VECTORS");
    let dir = writing
        .as_ref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/restore-status-v1")
        });
    if writing.is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cases.json"), bytes).unwrap();
        std::fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(dir.join("cases.json")).unwrap(),
            bytes
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
            sums
        );
    }
}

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
async fn a_phone_and_app_declaration_does_not_grant_the_paired_host() {
    use crate::subc::{
        ModulePhoneDeclaration, PhoneAudience, PhoneOperation, PhoneOperationSurface,
    };
    for (class, proof, allowed) in [
        (DeviceClass::Computer, false, false),
        (DeviceClass::App, false, true),
        (DeviceClass::Phone, false, false),
        (DeviceClass::Phone, true, true),
        (DeviceClass::Sim, true, false),
    ] {
        let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
        let exposure = [ExposeEntry::Operation {
            module: "quota".into(),
            operation: "usage.get".into(),
        }];
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (mut session, _events, _dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
        roster.device_class = Some(class);
        harness
            .store
            .roster_commit(harness.peer_public, roster.clone())
            .unwrap();
        assert!(harness.admission.publish_roster_entry(roster));
        session.release_build = harness
            .admission
            .session_release_build(session.admission_generation);
        session.release_build.store(proof, Ordering::Release);
        session
            .shared
            .sharing
            .register(&harness.store, harness.peer_public, &harness.admission)
            .unwrap();
        let mut local = sender_local_catalog(
            1,
            vec![sender_local_module(
                "quota".into(),
                vec![],
                vec!["usage.get".into(), "usage.reset".into()],
            )],
        );
        Arc::make_mut(&mut local.phone_declarations).insert(
            "quota".into(),
            ModulePhoneDeclaration {
                management_descriptions: Default::default(),
                unread: false,
                operations: [(
                    (PhoneOperationSurface::Management, "usage.reset".into()),
                    PhoneOperation {
                        audiences: [PhoneAudience::Phone, PhoneAudience::App].into(),
                        ..Default::default()
                    },
                )]
                .into(),
                module_name: "Quota".into(),
                incarnation: Some("daemon".into()),
                spawn: Some(7),
                effective_digest: Some("effective".into()),
            }
            .into(),
        );
        publish_catalog_if_changed(&session.shared, local.clone())
            .await
            .unwrap();
        session.send_snapshot(&local, &mut None).await;
        let (_, catalog) = catalog_frame(harness.next_peer_catalog_frame().await);
        let names = management_operation_names(&catalog);
        assert!(names.contains(&"usage.get"));
        assert_eq!(
            names.contains(&"usage.reset"),
            allowed,
            "{class:?} proof={proof}"
        );
        harness.cleanup();
    }
}

#[tokio::test]
async fn phone_and_app_management_declaration_gates_dispatch() {
    use fed_core::catalog::WireOpKind;
    use serde_json::json;
    use subc_protocol::manifest::{
        Concurrency, ManagementOperation, ManagementOperationKind, OperationDelivery, ProviderRole,
    };

    let mut entry = subc_control::CatalogEntry::new(
        "quota",
        vec![ProviderRole::ManagementSurface {
            operations: [
                ("usage.reset", ManagementOperationKind::Mutate),
                ("usage.watch", ManagementOperationKind::Query),
            ]
            .into_iter()
            .map(|(name, kind)| ManagementOperation {
                name: name.into(),
                kind,
                description: None,
            })
            .collect(),
            config_schema: json!({}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        }],
        vec![],
    );
    entry
        .operation_delivery
        .insert("usage.watch".into(), OperationDelivery::Watch);
    entry.effective_declarations = Some(
        serde_json::from_value(json!({
            "callosum": {"version": 1, "phone_operations": [
                {"surface": "management", "name": "usage.reset", "audience": ["phone", "app"]},
                {"surface": "management", "name": "usage.watch", "audience": ["phone", "app"]}
            ]}
        }))
        .unwrap(),
    );

    check_phone_app_management_dispatch(
        entry,
        &[
            ("usage.reset", WireOpKind::Mutate, false),
            ("usage.watch", WireOpKind::Query, true),
        ],
    )
    .await;
}

#[tokio::test]
async fn computer_update_declaration_gates_dispatch_and_honors_the_start_switch() {
    use crate::computer_update::{self, ACCEPT, START, WITHDRAW};
    use fed_core::catalog::WireOpKind;
    use subc_protocol::manifest::{Concurrency, ProviderRole};

    let mut entry = subc_control::CatalogEntry::new(
        "callosum",
        vec![ProviderRole::ManagementSurface {
            operations: computer_update::operations().collect(),
            config_schema: serde_json::json!({}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        }],
        vec![],
    );
    entry.effective_declarations = Some(
        serde_json::from_value(serde_json::json!({"callosum": {"version": 1,
            "phone_operations": computer_update::phone_operations().collect::<Vec<_>>()}}))
        .unwrap(),
    );
    check_phone_app_management_dispatch(
        entry,
        &[ACCEPT, START, WITHDRAW].map(|name| (name, WireOpKind::Mutate, false)),
    )
    .await;
}

async fn check_phone_app_management_dispatch(
    mut entry: subc_control::CatalogEntry,
    operations: &[(&str, fed_core::catalog::WireOpKind, bool)],
) {
    use crate::{
        subc::{tests::phone_catalog_script_modules, PhoneAudience, PhoneOperationSurface},
        subscription::test_support::ScriptedRoutes,
    };
    use fed_core::catalog::WireOpKind;
    use serde_json::json;

    entry.nonce_verified = true;
    entry.incarnation = Some("daemon-incarnation".into());
    entry.spawn = Some(7);
    entry.effective_declarations_digest = Some("b".repeat(64));
    let module = entry.module_id.clone();
    let mut plain = entry.clone();
    plain.effective_declarations = None;
    // The daemon returns effective declarations only for a module-filtered read.
    let (catalog, server, reads, _) = phone_catalog_script_modules(vec![
        (None, 1, vec![plain], Duration::ZERO),
        (Some(&module), 1, vec![entry], Duration::ZERO),
    ])
    .await;
    let local = catalog.list().await.unwrap();
    server.await.unwrap();
    assert_eq!(reads.load(Ordering::Relaxed), 1);
    let declared = &local.phone_declarations[&module].operations;
    assert_eq!(declared.len(), operations.len());
    let local_module = local
        .modules
        .iter()
        .find(|item| item.module_id == module)
        .unwrap();
    for (name, kind, is_watch) in operations {
        assert_eq!(
            declared[&(PhoneOperationSurface::Management, (*name).into())].audiences,
            [PhoneAudience::Phone, PhoneAudience::App].into()
        );
        let operation = local_module
            .management
            .as_ref()
            .unwrap()
            .operations
            .iter()
            .find(|operation| operation.name == *name)
            .unwrap();
        assert_eq!(operation.kind, *kind, "{name}");
        assert_eq!(local_module.is_watch_operation(name), *is_watch, "{name}");
    }

    for (class, proof, allowed) in [
        (DeviceClass::Computer, false, false),
        (DeviceClass::Sim, true, false),
        (DeviceClass::Phone, false, false),
        (DeviceClass::App, false, true),
        (DeviceClass::Phone, true, true),
    ] {
        let mut harness = Harness::new(&[
            FEATURE_EFFECTS_V1,
            FEATURE_MGMT_V1,
            fed_core::session::FEATURE_SUBSCRIBE_V1,
        ])
        .await;
        let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
        roster.device_class = Some(class);
        let roster = harness.commit_access_fixture_roster(roster);
        assert!(harness.admission.publish_roster_entry(roster.clone()));
        let client = CatalogClient::new(&harness.root.join("unused-connection.json"));
        let (mut session, events, dispatch, _) =
            harness.peer_session_with_catalog_and_exposure(None, None, &[], client);
        session.release_build = harness
            .admission
            .session_release_build(session.admission_generation);
        session.release_build.store(proof, Ordering::Release);
        dispatch.enable_scripted_target_pins();
        dispatch.set_scripted_outcome(DispatchOutcome::Response {
            body: br#"{"stub":true}"#.to_vec(),
            binary: false,
        });

        publish_catalog_if_changed(&session.shared, local.clone())
            .await
            .unwrap();
        let update_runtime = (allowed && module == "callosum").then(|| {
            let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&session.shared));
            runtime.publish_roster_entry_startup(harness.peer_public, roster);
            session
                .shared
                .health
                .track_release_build(harness.peer_public, &session.release_build);
            runtime
        });
        harness.register_access_catalog(&session, &local);
        let routes = ScriptedRoutes::new();
        session.subscriptions = session_subscription_relay_with_routes(
            &session.shared,
            &session.peer,
            &session.negotiated,
            &session.handle,
            &harness.admission,
            session.admission_generation,
            routes.clone(),
        );
        let authority = harness.admission.authority_snapshot();
        let task = harness.spawn_production_session(session, events);

        for (index, &(name, kind, is_watch)) in operations.iter().enumerate() {
            let id = (index + 1) as u64;
            let case = format!("{class:?} proof={proof}: {name}");
            if is_watch {
                if let Some(fence) =
                    authority.declaration_fence(&module, CallSurfaceKind::Management, name)
                {
                    routes.expect_declaration_fence(fence.clone());
                }
                let before = routes.requests().len();
                send_connector_frame(
                    &mut harness,
                    json!({"type":"subscribe", "id":id, "module":module, "op":name}),
                    b"{}",
                )
                .await;
                let expected = if allowed {
                    FedHeader::Open { id }
                } else {
                    FedHeader::SubscriptionRefused {
                        id,
                        code: "fed_unknown_module".into(),
                    }
                };
                assert_eq!(
                    next_connector_frame(&mut harness).await.header,
                    expected,
                    "{case}"
                );
                assert_eq!(
                    routes.requests().len() - before,
                    usize::from(allowed),
                    "{case}"
                );
            } else {
                let before = dispatch.dispatched_calls();
                let params = match name {
                    crate::computer_update::ACCEPT => json!({"plan_digest":"ab".repeat(32),
                        "approval":{"statement":"YQ", "signature":"YQ"}}),
                    crate::computer_update::START | crate::computer_update::WITHDRAW => {
                        json!({"plan_digest":"ab".repeat(32)})
                    }
                    _ => json!({}),
                };
                let request = json!({"method":name, "params":params});
                let header = json!({
                    "type": "call", "effect": {"incarnation": INC_B, "seq": id},
                    "module": module, "surface": "management",
                    "mutating": kind == WireOpKind::Mutate, "deadline_ms": 30_000
                });
                send_connector_frame(&mut harness, header, &serde_json::to_vec(&request).unwrap())
                    .await;
                if allowed {
                    let result =
                        connector_call_result(&mut harness, id, CallFrameKind::Response).await;
                    assert_eq!(result, json!({"stub":true}), "{case}");
                    assert_eq!(
                        connector_json(&dispatch.dispatched_bodies()[before].0),
                        request,
                        "{case}"
                    );
                } else {
                    let result =
                        connector_call_result(&mut harness, id, CallFrameKind::Error).await;
                    assert_eq!(result["code"], "fed_unknown_module", "{case}");
                }
                assert_eq!(
                    dispatch.dispatched_calls() - before,
                    usize::from(allowed),
                    "{case}"
                );
            }
        }

        if let Some(runtime) = update_runtime {
            use crate::computer_update::START;
            let revision = harness
                .store
                .device_access_choices(harness.peer_public)
                .unwrap()
                .unwrap()
                .revision;
            let saved = device_access::handle_with_test_approval(
                Some(&runtime),
                Some(&subc_protocol::Principal::Direct),
                &json!({"method":device_access::SAVE, "params":{
                    "fingerprint":harness.peer_public.fingerprint(), "revision":revision,
                    "request_id":"update-start-off", "changes":[{"module":module,
                        "surface":"management", "name":START, "enabled":false}]
                }}),
                true,
            )
            .await;
            let subc_client_rs::HandlerOutcome::Response(bytes) = saved else {
                panic!("saving start switch failed: {saved:?}");
            };
            assert_eq!(connector_json(&bytes)["refused"], json!([]));

            let before = dispatch.dispatched_calls();
            let id = (operations.len() + 1) as u64;
            send_connector_frame(
                &mut harness,
                json!({
                    "type":"call", "effect":{"incarnation":INC_B,"seq":id}, "module":module,
                    "surface":"management", "mutating":true, "deadline_ms":30_000,
                }),
                &serde_json::to_vec(
                    &json!({"method":START,"params":{"plan_digest":"ab".repeat(32)}}),
                )
                .unwrap(),
            )
            .await;
            let result = connector_call_result(&mut harness, id, CallFrameKind::Error).await;
            // The profile names no Callosum operations, so without the start grant
            // the forwarder treats the module as unknown to this call.
            assert_eq!(result["code"], "fed_unknown_module");
            assert_eq!(dispatch.dispatched_calls(), before);
        }

        harness.handle.fence();
        timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        harness.cleanup();
    }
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
                        audiences: crate::subc::PhoneAudiences::from([PhoneAudience::Phone]),
                        ..Default::default()
                    },
                ),
                (
                    (PhoneOperationSurface::Management, "usage.reset".into()),
                    PhoneOperation {
                        audiences: crate::subc::PhoneAudiences::from([PhoneAudience::Phone]),
                        ..Default::default()
                    },
                ),
            ]),
            module_name: "Quota".into(),
            incarnation: Some("daemon".into()),
            spawn: Some(7),
            effective_digest: Some("effective".into()),
        }
        .into(),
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

const CONNECTOR_MODULE: &str = "mcp-stdio-adapter";
const CONNECTOR_LIST: &str = "connectors.list";
const CONNECTOR_WATCH: &str = "connectors.watch";

#[tokio::test]
async fn reviewed_connector_declarations_obey_session_audience() {
    use crate::subc::tests::{phone_catalog_script_modules, reviewed_connector_entry};

    let adapter = reviewed_connector_entry();
    let (catalog, server, _, _) = phone_catalog_script_modules(vec![
        (None, 1, vec![adapter.clone()], Duration::ZERO),
        (Some(CONNECTOR_MODULE), 1, vec![adapter], Duration::ZERO),
    ])
    .await;
    let local = catalog.list().await.unwrap();
    for (class, release) in [
        (DeviceClass::Sim, true),
        (DeviceClass::Phone, false),
        (DeviceClass::App, true),
        (DeviceClass::Computer, true),
        (DeviceClass::Phone, true),
    ] {
        let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
        let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
        roster.device_class = Some(class);
        let roster = harness.commit_access_fixture_roster(roster);
        assert!(harness.admission.publish_roster_entry(roster));
        let catalog = CatalogClient::new(&harness.root.join("unused-connection.json"));
        let (session, _, _, _) =
            harness.peer_session_with_catalog_and_exposure(None, None, &[], catalog);
        let release_proof = harness
            .admission
            .session_release_build(session.admission_generation);
        release_proof.store(release, Ordering::Release);
        publish_catalog_if_changed(&session.shared, local.clone())
            .await
            .unwrap();
        harness.register_access_catalog(&session, &local);
        let authority = harness.admission.authority_snapshot();
        let expected = class == DeviceClass::Phone && release;
        assert_eq!(
            harness
                .admission
                .final_start(
                    session.peer(),
                    CallSurfaceKind::Management,
                    CONNECTOR_MODULE,
                    CONNECTOR_LIST,
                    &authority,
                )
                .is_some(),
            expected,
            "call admission for {class:?} with release proof = {release}"
        );
        assert_eq!(
            harness.admission.subscription_still_exposed(
                session.peer(),
                CONNECTOR_MODULE,
                CONNECTOR_WATCH,
                &authority
            ),
            expected,
            "watch admission for {class:?} with release proof = {release}"
        );
        harness.cleanup();
    }
    server.await.unwrap();
}

/// Exercise the offers-only level in the route code: an offer never gives a
/// call or watch the mark that a proven session carries.
#[tokio::test]
async fn offers_only_does_not_mark_a_declared_call_or_watch() {
    use crate::subc::{
        scripted_daemon::{self, ROUTE_EPOCH},
        tests::{phone_catalog_script_modules, reviewed_connector_entry},
    };
    use serde_json::json;
    use subc_protocol::FrameType;

    let adapter = reviewed_connector_entry();
    let (catalog, server, _, _) = phone_catalog_script_modules(vec![
        (None, 1, vec![adapter.clone()], Duration::ZERO),
        (
            Some(CONNECTOR_MODULE),
            1,
            vec![adapter.clone()],
            Duration::ZERO,
        ),
    ])
    .await;
    let (dispatch, mut daemon) = scripted_daemon::start_pin_capable("offers-only", false).await;
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::Phone);
    let roster = harness.commit_access_fixture_roster(roster);
    assert!(harness.admission.publish_roster_entry(roster));
    let (mut session, events, _, _) =
        harness.peer_session_with_dispatch(None, None, &[], catalog, dispatch);
    let proof = harness
        .admission
        .session_release_build(session.admission_generation);
    assert!(proof.raise(ProofLevel::OffersOnly));
    // The relay of the watches was built with the session's first proof.
    assert!(session.release_build.raise(ProofLevel::OffersOnly));
    session.release_build = proof;
    let shared = Arc::clone(&session.shared);
    seed_catalog_hub(&shared).await.unwrap();
    let running = shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    harness.register_access_catalog(&session, &running);
    let task = harness.spawn_production_session(session, events);

    let phone = format!("fed-phone:{}", harness.peer_public.fingerprint());
    let first = scripted_daemon::FIRST_ROUTE_CHANNEL;
    for (operation, channel) in [(CONNECTOR_LIST, first), (CONNECTOR_WATCH, first + 1)] {
        if operation == CONNECTOR_LIST {
            send_connector_call(&mut harness, 1, CONNECTOR_MODULE, operation).await;
        } else {
            send_connector_frame(
                &mut harness,
                json!({"type":"subscribe", "id":1, "module":CONNECTOR_MODULE, "op":operation}),
                b"{}",
            )
            .await;
        }
        let open = daemon.next_of(FrameType::Request).await;
        assert_eq!(open.header.channel, 0);
        let subc_control::ClientControlRequest::RouteOpen { identity, .. } =
            serde_json::from_slice(&open.body).unwrap()
        else {
            panic!("expected route.open");
        };
        assert_eq!(identity.harness, phone);
        assert_eq!(identity.build_class, None, "{operation} carries no mark");
        daemon.send(scripted_daemon::reply(
            FrameType::Response, 0, 0, open.header.corr,
            serde_json::to_vec(&json!({"op":"route.open", "route_channel":channel, "route_epoch":ROUTE_EPOCH,
                "target":{"kind":"spawn", "spawn":adapter.spawn, "incarnation":adapter.incarnation,
                          "first_party":false, "authority_epoch":1, "approved_declarations_digest":"0".repeat(64),
                          "effective_declarations_digest":adapter.effective_declarations_digest}
            })).unwrap(),
        ));
        let request = daemon.next_of(FrameType::Request).await;
        assert_eq!(request.header.channel, channel);
        assert_eq!(
            connector_json(&request.body),
            json!({"method": operation, "params": {}})
        );
        if operation == CONNECTOR_LIST {
            let listed = json!({"servers":[]});
            daemon.send(scripted_daemon::reply(
                FrameType::Response,
                channel,
                request.header.epoch,
                request.header.corr,
                listed.to_string().into_bytes(),
            ));
            assert_eq!(
                connector_call_result(&mut harness, 1, CallFrameKind::Response).await,
                listed
            );
        } else {
            assert_eq!(
                next_connector_frame(&mut harness).await.header,
                FedHeader::Open { id: 1 }
            );
        }
    }

    harness.handle.fence();
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
    harness.cleanup();
}

#[tokio::test]
async fn reviewed_connector_declarations_use_phone_routes_and_keep_switches() {
    use crate::subc::{
        scripted_daemon,
        tests::{phone_catalog_script_modules, reviewed_connector_entry},
    };
    use serde_json::json;
    use subc_protocol::FrameType;

    let adapter = reviewed_connector_entry();
    let mut restarting = adapter.clone();
    restarting.state = Some(subc_control::CatalogState::Restarting);
    restarting.ready = false;
    restarting.spawn = None;
    restarting.incarnation = None;
    restarting.nonce_verified = false;
    restarting.effective_declarations_digest = None;
    let mut restarted = adapter.clone();
    restarted.spawn = Some(8);
    let (catalog, server, _, _) = phone_catalog_script_modules(vec![
        (None, 1, vec![adapter.clone()], Duration::ZERO),
        (
            Some(CONNECTOR_MODULE),
            1,
            vec![adapter.clone()],
            Duration::ZERO,
        ),
        (None, 2, vec![restarting], Duration::ZERO),
        (None, 3, vec![restarted.clone()], Duration::ZERO),
        (
            Some(CONNECTOR_MODULE),
            3,
            vec![restarted.clone()],
            Duration::ZERO,
        ),
        (None, 4, vec![restarted], Duration::ZERO),
    ])
    .await;
    let (dispatch, mut daemon) = scripted_daemon::start_pin_capable("connectors", false).await;
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::Phone);
    let roster = harness.commit_access_fixture_roster(roster);
    assert!(harness.admission.publish_roster_entry(roster.clone()));
    let (session, events, _, _) =
        harness.peer_session_with_dispatch(None, None, &[], catalog, dispatch);
    session.release_build.store(true, Ordering::Release);
    let release_proof = harness
        .admission
        .session_release_build(session.admission_generation);
    release_proof.store(true, Ordering::Release);
    let shared = Arc::clone(&session.shared);
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    runtime.publish_roster_entry_startup(harness.peer_public, roster);
    shared
        .health
        .track_release_build(harness.peer_public, &session.release_build);
    seed_catalog_hub(&shared).await.unwrap();
    let running = shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    harness.register_access_catalog(&session, &running);

    let mut last_sent = None;
    session.send_snapshot(&running, &mut last_sent).await;
    let (_, body) = catalog_frame(harness.next_peer_catalog_frame().await);
    let offered = body["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["module_id"] == CONNECTOR_MODULE)
        .unwrap();
    assert_eq!(
        offered["management"]["operations"],
        json!([
            {"name": CONNECTOR_LIST, "kind": "query"},
            {"name": CONNECTOR_WATCH, "kind": "query", "delivery": "watch"},
        ])
    );
    let task = harness.spawn_production_session(session, events);

    send_connector_call(&mut harness, 1, CONNECTOR_MODULE, CONNECTOR_LIST).await;
    let call_channel = scripted_daemon::FIRST_ROUTE_CHANNEL;
    open_connector_route(&mut daemon, &mut harness, &adapter, call_channel).await;
    let request = daemon.next_of(FrameType::Request).await;
    assert_eq!(request.header.channel, call_channel);
    assert_eq!(
        connector_json(&request.body),
        json!({"method": CONNECTOR_LIST, "params": {}})
    );
    let listed = json!({"servers":[{"name":"notes","state":"running","folder_scoped":true,"folders":["/notes"]}]});
    daemon.send(scripted_daemon::reply(
        FrameType::Response,
        call_channel,
        request.header.epoch,
        request.header.corr,
        listed.to_string().into_bytes(),
    ));
    assert_eq!(
        connector_call_result(&mut harness, 1, CallFrameKind::Response).await,
        listed
    );

    send_connector_frame(
        &mut harness,
        json!({"type":"subscribe", "id":1, "module":CONNECTOR_MODULE, "op":CONNECTOR_WATCH}),
        b"{}",
    )
    .await;
    let watch_channel = call_channel + 1;
    open_connector_route(&mut daemon, &mut harness, &adapter, watch_channel).await;
    let request = daemon.next_of(FrameType::Request).await;
    assert_eq!(request.header.channel, watch_channel);
    assert_eq!(
        connector_json(&request.body),
        json!({"method": CONNECTOR_WATCH, "params": {}})
    );
    assert_eq!(
        next_connector_frame(&mut harness).await.header,
        FedHeader::Open { id: 1 }
    );

    let fingerprint = harness.peer_public.fingerprint();
    let direct = Some(&subc_protocol::Principal::Direct);
    let result = device_access::handle_with_test_approval(
        Some(&runtime),
        direct,
        &json!({"method":device_access::READ, "params":{"fingerprint":fingerprint}}),
        true,
    )
    .await;
    let subc_client_rs::HandlerOutcome::Response(bytes) = result else {
        panic!("access inventory failed: {result:?}");
    };
    let access = connector_json(&bytes);
    let access_ops = connector_access_ops(&access);
    assert_eq!(access_ops.len(), 2);
    assert_eq!(access_ops[0]["title"], "List servers");
    assert_eq!(
        access_ops[0]["description"],
        "Description for connectors.list."
    );
    assert_eq!(access_ops[1]["title"], "Watch servers");
    assert_eq!(
        access_ops[1]["description"],
        "Description for connectors.watch."
    );
    send_connector_call(&mut harness, 2, "callosum", declared_operations::OWN_READ).await;
    let own = connector_call_result(&mut harness, 2, CallFrameKind::Response).await;
    assert_eq!(connector_access_ops(&own), access_ops);

    seed_catalog_hub(&shared).await.unwrap();
    let drain = shared
        .catalog_tx
        .borrow()
        .as_ref()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    assert!(drain.target_pin(CONNECTOR_MODULE).is_none());
    assert_eq!(
        drain.offered_phone_declarations()[CONNECTOR_MODULE].operations,
        running.phone_declarations[CONNECTOR_MODULE].operations
    );
    assert_eq!(
        next_connector_frame(&mut harness).await.header,
        FedHeader::End {
            id: 1,
            reason: "module_restarted".into()
        }
    );
    send_connector_call(&mut harness, 3, CONNECTOR_MODULE, CONNECTOR_LIST).await;
    let retry = connector_call_result(&mut harness, 3, CallFrameKind::Error).await;
    assert_eq!(retry["code"], "fed_not_ready");

    seed_catalog_hub(&shared).await.unwrap();
    let saved = device_access::handle_with_test_approval(Some(&runtime), direct, &json!({"method":device_access::SAVE, "params":{
        "fingerprint":fingerprint, "revision":access["revision"], "request_id":"connectors-off",
        "changes":[{"module":CONNECTOR_MODULE, "surface":"management", "name":CONNECTOR_LIST, "enabled":false},
                   {"module":CONNECTOR_MODULE, "surface":"management", "name":CONNECTOR_WATCH, "enabled":false}]
    }}), true).await;
    let subc_client_rs::HandlerOutcome::Response(bytes) = saved else {
        panic!("saving switches failed: {saved:?}");
    };
    assert_eq!(connector_json(&bytes)["refused"], json!([]));
    seed_catalog_hub(&shared).await.unwrap();
    send_connector_call(&mut harness, 4, "callosum", declared_operations::OWN_READ).await;
    let own = connector_call_result(&mut harness, 4, CallFrameKind::Response).await;
    assert!(connector_access_ops(&own)
        .iter()
        .all(|op| op["state"] == "off"));
    send_connector_call(&mut harness, 5, CONNECTOR_MODULE, CONNECTOR_LIST).await;
    let refusal = connector_call_result(&mut harness, 5, CallFrameKind::Error).await;
    assert_eq!(refusal["code"], "fed_unknown_module");
    send_connector_frame(
        &mut harness,
        json!({"type":"subscribe", "id":2, "module":CONNECTOR_MODULE, "op":CONNECTOR_WATCH}),
        b"{}",
    )
    .await;
    assert_eq!(
        next_connector_frame(&mut harness).await.header,
        FedHeader::SubscriptionRefused {
            id: 2,
            code: "fed_unknown_module".into()
        }
    );
    harness.handle.fence();
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
    harness.cleanup();
}

fn connector_json(bytes: &[u8]) -> serde_json::Value {
    serde_json::from_slice(bytes).unwrap()
}

fn connector_access_ops(access: &serde_json::Value) -> &[serde_json::Value] {
    access["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["module"] == CONNECTOR_MODULE)
        .expect("the adapter is listed in device access")["operations"]
        .as_array()
        .unwrap()
}

async fn send_connector_frame(harness: &mut Harness, header: serde_json::Value, body: &[u8]) {
    let frame = encode_frame(&serde_json::to_vec(&header).unwrap(), body).unwrap();
    harness
        .peer_noise
        .send_all(&mut harness.peer_stream, &frame)
        .await
        .unwrap();
}

async fn send_connector_call(harness: &mut Harness, seq: u64, module: &str, method: &str) {
    use serde_json::json;
    send_connector_frame(
        harness,
        json!({"type":"call", "effect":{"incarnation":INC_B, "seq":seq}, "module":module,
               "surface":"management", "mutating":false, "deadline_ms":30_000}),
        &serde_json::to_vec(&json!({"method":method, "params":{}})).unwrap(),
    )
    .await;
}

async fn next_connector_frame(harness: &mut Harness) -> FedFrame {
    loop {
        let frame = harness.next_peer_catalog_frame().await;
        if !matches!(frame.header, FedHeader::Catalog { .. }) {
            return frame;
        }
    }
}

async fn connector_call_result(
    harness: &mut Harness,
    seq: u64,
    expected: CallFrameKind,
) -> serde_json::Value {
    loop {
        let frame = next_connector_frame(harness).await;
        let FedHeader::CallFrame { effect, kind, .. } = frame.header else {
            panic!("expected a call frame, got {:?}", frame.header);
        };
        assert_eq!(effect.seq, seq);
        if kind.is_terminal() {
            assert_eq!(kind, expected, "{}", String::from_utf8_lossy(&frame.body));
            return connector_json(&frame.body);
        }
    }
}

async fn open_connector_route(
    daemon: &mut crate::subc::scripted_daemon::ScriptedDaemon,
    harness: &mut Harness,
    adapter: &subc_control::CatalogEntry,
    channel: u16,
) {
    use crate::subc::scripted_daemon::{self, ROUTE_EPOCH};
    use subc_protocol::FrameType;

    let unexpected = async {
        loop {
            let frame = next_connector_frame(harness).await;
            if !matches!(&frame.header, FedHeader::CallFrame { kind, .. } if !kind.is_terminal()) {
                break frame;
            }
        }
    };
    let open = tokio::select! {
        open = daemon.next_of(FrameType::Request) => open,
        frame = unexpected => panic!("expected a route open, got {:?}: {}", frame.header, String::from_utf8_lossy(&frame.body)),
    };
    assert_eq!(open.header.channel, 0);
    assert_eq!(
        connector_json(&open.body)["expect_target"],
        serde_json::json!({
            "spawn": adapter.spawn, "incarnation": adapter.incarnation,
        })
    );
    let subc_control::ClientControlRequest::RouteOpen {
        identity,
        target,
        scope,
        ..
    } = serde_json::from_slice(&open.body).unwrap()
    else {
        panic!("expected route.open");
    };
    assert_eq!(
        target,
        subc_protocol::RouteTarget::ManagementSurface {
            module_id: CONNECTOR_MODULE.into()
        }
    );
    assert_eq!(
        identity.harness,
        format!("fed-phone:{}", harness.peer_public.fingerprint())
    );
    assert_eq!(
        identity.build_class.as_deref(),
        Some(subc_protocol::BUILD_CLASS_PRODUCTION)
    );
    assert!(
        scope.is_none(),
        "the adapter does not advertise federated scopes"
    );
    daemon.send(scripted_daemon::reply(
        FrameType::Response, 0, 0, open.header.corr,
        serde_json::to_vec(&serde_json::json!({"op":"route.open", "route_channel":channel, "route_epoch":ROUTE_EPOCH,
            "target":{"kind":"spawn", "spawn":adapter.spawn, "incarnation":adapter.incarnation,
                      "first_party":false, "authority_epoch":1, "approved_declarations_digest":"0".repeat(64),
                      "effective_declarations_digest":adapter.effective_declarations_digest}
        })).unwrap(),
    ));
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
        Some(DeviceClass::Phone) => Some(serde_json::json!([
            {"name": "callosum.own_declared_operations_read", "kind": "query"},
            {"name": "callosum.own_proof_read", "kind": "query"}
        ])),
        Some(DeviceClass::Sim) => Some(serde_json::json!([
            {"name": "callosum.own_declared_operations_read", "kind": "query"}
        ])),
        Some(DeviceClass::App) => Some(serde_json::json!([
            {"name": crate::consent_key::STATUS_OPERATION, "kind": "query"},
            {"name": crate::consent_key::REMOVE_OPERATION, "kind": "mutate"},
            {"name": crate::consent_key::STANDING_OPERATION, "kind": "query"},
            {"name": crate::tap_key::REGISTER, "kind": "mutate"},
            {"name": crate::tap_key::STATUS, "kind": "query"}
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
    match class {
        Some(DeviceClass::Phone | DeviceClass::Sim | DeviceClass::App) => {
            assert_eq!(
                modules[0]["provides"],
                serde_json::json!(["person-wrote/v1"])
            );
        }
        Some(DeviceClass::Computer) | None => assert!(modules[0].get("provides").is_none()),
    }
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
    let mut module = sender_local_module("quota".into(), vec![], vec!["usage.get".into()]);
    module.provides.push("person-wrote/v1".into());
    let local = sender_local_catalog(7, vec![module]);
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
