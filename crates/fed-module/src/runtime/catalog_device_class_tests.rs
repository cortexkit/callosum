use super::*;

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
        assert_eq!(management["config_schema"], serde_json::json!({"type": "object"}));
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
    let exposure = [ExposeEntry::Operation {
        module: "quota".into(),
        operation: "usage.get".into(),
    }];
    let catalog_client = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, events, _dispatch, _link) = harness.peer_session_with_catalog_and_exposure(
        None, None, &exposure, catalog_client,
    );
    let local = sender_local_catalog(
        7,
        vec![sender_local_module("quota".into(), vec![], vec!["usage.get".into()])],
    );
    session.shared.catalog_tx.send_replace(Some(Ok(Arc::new(local))));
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
