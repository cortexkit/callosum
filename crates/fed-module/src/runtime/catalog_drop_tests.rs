use super::*;
use serde_json::{json, Value};

fn module(id: &str) -> Value {
    provider_catalog_module(id.to_string(), json!({"type": "object"}))
}

#[test]
fn deferred_catalog_away_copy_retains_only_marks_negotiated_when_observed() {
    let body = serde_json::to_vec(&json!({"modules":[{
        "module_id":"provider", "module_version":"1", "concurrency":"serial",
        "tools":[{"name":"read", "execution_mode":"pure", "schema":{}, "deferrable":true}],
        "management":{"operations":[{"name":"usage.get", "kind":"query", "deferrable":true}]}
    }]}))
    .unwrap();
    for negotiated in [false, true] {
        let stored = catalog_body_for_storage(&body, negotiated);
        // Away restoration trusts only a stamp written from local negotiation.
        let restored = translate_and_validate_stored_catalog(&stored).unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].tools.len(), 1);
        assert_eq!(restored[0].tools[0].deferrable, negotiated);
        let operations = &restored[0].management.as_ref().unwrap().operations;
        assert_eq!(operations.len(), 1);
        assert_eq!(operations[0].deferrable, negotiated);
    }
    let legacy = translate_and_validate_stored_catalog(&body).unwrap();
    assert!(!legacy[0].tools[0].deferrable);
    assert!(!legacy[0].management.as_ref().unwrap().operations[0].deferrable);
    let mut forged: Value = serde_json::from_slice(&body).unwrap();
    forged["$callosum.store.peer_catalog.deferred-v1"] = json!(true);
    let stored = catalog_body_for_storage(&serde_json::to_vec(&forged).unwrap(), false);
    let restored = translate_and_validate_stored_catalog(&stored).unwrap();
    assert!(!restored[0].tools[0].deferrable);
    assert!(!restored[0].management.as_ref().unwrap().operations[0].deferrable);
    assert!(serde_json::from_slice::<Value>(&stored)
        .unwrap()
        .get("$callosum.store.peer_catalog.deferred-v1")
        .is_none());
}

#[test]
fn stored_away_catalog_withholds_watches_until_live_subscription_republish() {
    use subc_protocol::manifest::{OperationDelivery, ProviderRole};

    let forbidden = crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS
        .iter()
        .map(|name| json!({"name": name, "kind": "query", "deferrable": true}))
        .collect::<Vec<_>>();
    let body = serde_json::to_vec(&json!({"modules": [{
        "module_id": "provider", "module_version": "1", "concurrency": "module_managed",
        "tools": [{"name": "read", "execution_mode": "pure", "schema": {}, "deferrable": true}],
        "management": {"operations": [
            {"name": "usage.get", "kind": "query", "deferrable": true},
            {"name": "usage.watch", "kind": "query", "delivery": "watch", "deferrable": true}
        ]}
    }, {
        "module_id": "watch_only", "management": {"operations": [
            {"name": "changes", "kind": "query", "delivery": "watch"}
        ]}
    }, {
        "module_id": "forbidden_only", "management": {"operations": forbidden}
    }]}))
    .unwrap();

    for deferred_v1 in [false, true] {
        let live_negotiation = CatalogNegotiation {
            subscriptions: true,
            deferred_v1,
        };
        let live = translate_and_validate_catalog(&body, live_negotiation).unwrap();
        assert_eq!(live.len(), 2);
        assert_eq!(live[0].tools[0].deferrable, deferred_v1);
        let operations = &live[0].management.as_ref().unwrap().operations;
        assert_eq!(operations.len(), 2);
        assert!(operations.iter().all(|op| op.deferrable == deferred_v1));
        let manifest = crate::reexport::reexport_manifest("peer", &live[0]);
        assert_eq!(
            manifest.operation_delivery["usage.watch"],
            OperationDelivery::Watch
        );

        let stored = catalog_body_for_storage(&body, deferred_v1);
        let restored = translate_and_validate_stored_catalog(&stored).unwrap();
        assert_eq!(
            restored.len(),
            1,
            "away watch-only and forbidden modules disappear"
        );
        assert_eq!(restored[0].tools[0].deferrable, deferred_v1);
        let operations = &restored[0].management.as_ref().unwrap().operations;
        assert_eq!(operations.len(), 1);
        assert_eq!(operations[0].name, "usage.get");
        assert_eq!(operations[0].deferrable, deferred_v1);
        assert!(restored[0].operation_delivery.is_empty());
        let manifest = crate::reexport::reexport_manifest("peer", &restored[0]);
        assert!(manifest.operation_delivery.is_empty());
        let operations = manifest
            .provides
            .iter()
            .find_map(|role| match role {
                ProviderRole::ManagementSurface { operations, .. } => Some(operations),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            operations
                .iter()
                .map(|op| op.name.as_str())
                .collect::<Vec<_>>(),
            vec!["usage.get"]
        );

        for subscriptions in [false, true] {
            let republished = translate_and_validate_catalog(
                &body,
                CatalogNegotiation {
                    subscriptions,
                    deferred_v1,
                },
            )
            .unwrap();
            let manifest = crate::reexport::reexport_manifest("peer", &republished[0]);
            assert_eq!(
                manifest.operation_delivery.contains_key("usage.watch"),
                subscriptions
            );
            assert_eq!(republished[0].tools[0].deferrable, deferred_v1);
        }
    }
}

fn defects() -> Vec<Vec<Value>> {
    let mut invalid = module("bad");
    invalid["module_id"] = json!("fed:bad");
    let mut duplicate_tool = module("bad");
    duplicate_tool["tools"].as_array_mut().unwrap().push(json!({
        "name": "read", "execution_mode": "pure"
    }));
    let mut duplicate_op = module("bad");
    duplicate_op["management"] = json!({"operations": [
        {"name": "get", "kind": "query"}, {"name": "get", "kind": "mutate"}
    ]});
    let mut over_ops = module("bad");
    over_ops["management"] = json!({"operations": (0..257).map(|i| {
        json!({"name": format!("op.{i}"), "kind": "query"})
    }).collect::<Vec<_>>()});
    vec![
        vec![Value::Null],
        vec![invalid],
        vec![module("bad"), module("bad")],
        vec![duplicate_tool],
        vec![duplicate_op],
        vec![over_ops],
    ]
}

#[tokio::test]
async fn each_module_drop_still_applies_the_remaining_snapshot() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let session_generation = link.admission.session_generation().unwrap();
    for (index, offenders) in defects().into_iter().enumerate() {
        // A fresh incumbent must disappear when the filtered replacement applies.
        let generation = 1 + index as u64 * 2;
        link.process_catalog(
            session_generation,
            generation,
            &provider_catalog_body(vec![module("incumbent")]),
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        let mut candidate = vec![module("before")];
        candidate.extend(offenders);
        candidate.push(module("after"));
        link.process_catalog(
            session_generation,
            generation + 1,
            &provider_catalog_body(candidate),
        )
        .await
        .expect("a dropped module must not reject the replacement");
        link.wait_for_provider_reconcile_quiescence().await;
        link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(generation + 1));
            assert_eq!(providers.providers.len(), 2, "drop arm {index}");
            assert!(providers.providers.contains_key("before"));
            assert!(providers.providers.contains_key("after"));
        });
    }
    link.teardown_providers().await;
    harness.cleanup();
}

#[tokio::test]
async fn module_cap_counts_only_entries_with_a_usable_surface() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let mut entries = (0..64)
        .map(|i| module(&format!("kept-{i}")))
        .collect::<Vec<_>>();
    entries.extend([
        Value::Null,
        json!({"module_id": "empty"}),
        module("fed:bad"),
    ]);
    entries.extend([module("duplicate"), module("duplicate")]);
    link.process_catalog(
        link.admission.session_generation().unwrap(),
        1,
        &provider_catalog_body(entries),
    )
    .await
    .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    link.with_provider_set(|providers| {
        assert_eq!(providers.last_applied_generation, Some(1));
        assert_eq!(providers.providers.len(), 64);
        for i in 0..64 {
            assert!(providers.providers.contains_key(&format!("kept-{i}")));
        }
    });
    assert_eq!(link.provider_registration_attempts(), 64);
    link.teardown_providers().await;
    harness.cleanup();
}

#[tokio::test]
async fn unusable_catalog_bodies_preserve_the_applied_snapshot() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let session_generation = link.admission.session_generation().unwrap();
    link.process_catalog(
        session_generation,
        1,
        &provider_catalog_body(vec![module("incumbent")]),
    )
    .await
    .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    for body in [b"null".as_slice(), b"[]", b"{}", br#"{"modules":{}}"#] {
        assert!(link
            .process_catalog(session_generation, 2, body)
            .await
            .is_err());
        link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(1));
            assert_eq!(providers.providers.len(), 1);
            assert!(providers.providers.contains_key("incumbent"));
        });
    }
    assert_eq!(link.provider_registration_attempts(), 1);
    link.teardown_providers().await;
    harness.cleanup();
}
