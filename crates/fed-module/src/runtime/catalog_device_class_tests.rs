use super::*;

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
