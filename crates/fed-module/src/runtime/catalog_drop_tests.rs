use super::*;
use serde_json::{json, Value};

fn module(id: &str) -> Value {
    provider_catalog_module(id.to_string(), json!({"type": "object"}))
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
        link.process_catalog(session_generation, generation, &provider_catalog_body(vec![module("incumbent")]))
            .await.unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        let mut candidate = vec![module("before")];
        candidate.extend(offenders);
        candidate.push(module("after"));
        link.process_catalog(session_generation, generation + 1, &provider_catalog_body(candidate))
            .await.expect("a dropped module must not reject the replacement");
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
    let mut entries = (0..64).map(|i| module(&format!("kept-{i}"))).collect::<Vec<_>>();
    entries.extend([Value::Null, json!({"module_id": "empty"}), module("fed:bad")]);
    entries.extend([module("duplicate"), module("duplicate")]);
    link.process_catalog(link.admission.session_generation().unwrap(), 1, &provider_catalog_body(entries))
        .await.unwrap();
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
    link.process_catalog(session_generation, 1, &provider_catalog_body(vec![module("incumbent")]))
        .await.unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    for body in [b"null".as_slice(), b"[]", b"{}", br#"{"modules":{}}"#] {
        assert!(link.process_catalog(session_generation, 2, body).await.is_err());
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
