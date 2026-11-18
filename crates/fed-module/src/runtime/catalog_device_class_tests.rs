use super::*;

fn phone_declaration_shared(harness: &Harness, catalog: CatalogClient) -> Shared {
    let keypair = Arc::new(DeviceKeypair::generate().unwrap());
    let profile = Profile::parse(
        r#"{"device_key_path":"unused-test-key", "peers":[]}"#,
        keypair.public(),
    )
    .unwrap();
    Shared {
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
    quota_next.approved_declarations_digest = Some("new".into());
    quota_next.spawn = Some(9);
    quota_next.first_party = Some(false);
    let mut other_next = other.clone();
    other_next.approved_declarations_digest = Some("new".into());
    let mut new = quota_next.clone();
    new.module_id = "new-module".into();
    let mut raced_quota = phone_catalog_filtered(quota_next.clone());
    raced_quota.approved_declarations_digest = Some("raced".into());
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
    assert_eq!(
        raced.phone_declarations["quota"],
        before.phone_declarations["quota"]
    );
    assert_eq!(
        raced.phone_declarations["other"].approved_digest.as_deref(),
        Some("new")
    );
    assert!(!raced.phone_declarations.contains_key("new-module"));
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
            .approved_digest
            .as_deref(),
        Some("new")
    );
    assert_eq!(retried.phone_declarations["quota"].spawn, Some(9));
    assert!(!retried.phone_declarations["quota"].first_party);
    assert!(retried.phone_declarations.contains_key("new-module"));
    assert_eq!(plain_reads.load(Ordering::Relaxed), 3);
    assert_eq!(filtered_reads.load(Ordering::Relaxed), 7);
    server.await.unwrap();
    drop(shared);
    harness.cleanup();
}

#[tokio::test]
async fn phone_declaration_does_not_grant_exposure_or_change_peer_catalog() {
    use crate::subc::{ModulePhoneDeclaration, PhoneAudience, PhoneOperationSurface};
    let mut harness = Harness::new(&[FEATURE_MGMT_V1]).await;
    let exposure = [ExposeEntry::Operation {
        module: "quota".into(),
        operation: "usage.get".into(),
    }];
    let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, _events, _dispatch, _link) =
        harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
    let mut roster = RosterEntry::local(LocalTrust::Verified, 1);
    roster.device_class = Some(DeviceClass::Phone);
    assert!(harness.admission.publish_roster_entry(roster));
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
    session.send_snapshot(&local, &mut None).await;
    let before_body = harness.next_peer_catalog_frame().await.body;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&before_body).unwrap()["modules"][0]
            ["management"]["operations"],
        serde_json::json!([{"name": "usage.get", "kind": "query"}])
    );
    local.generation = 2;
    Arc::make_mut(&mut local.phone_declarations).insert(
        "quota".into(),
        ModulePhoneDeclaration {
            operations: std::collections::BTreeMap::from([(
                (PhoneOperationSurface::Management, "usage.reset".into()),
                std::collections::BTreeSet::from([PhoneAudience::Phone]),
            )]),
            first_party: true,
            incarnation: Some("daemon".into()),
            spawn: Some(7),
            approved_digest: Some("approved".into()),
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
    session.send_snapshot(&published, &mut None).await;
    let after_body = harness.next_peer_catalog_frame().await.body;
    assert_eq!(
        before_body, after_body,
        "declarations are observations, not grants"
    );
    assert_eq!(
        before_exposure,
        serde_json::to_vec(&*harness.admission.authority_snapshot().static_expose).unwrap()
    );
    harness.cleanup();
}

fn assert_management_schema(body: &serde_json::Value, class: Option<DeviceClass>) {
    let modules = body["modules"].as_array().unwrap();
    assert_eq!(modules.len(), 1, "schema omission must not hide the module");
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
