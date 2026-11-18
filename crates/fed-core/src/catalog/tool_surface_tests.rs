//! A local module whose tool surface has no concurrency class.

use super::*;
use crate::identity::PublicKey;
use crate::profile::Profile;

fn peer_exposing_tool_and_operation() -> Peer {
    let own = PublicKey::from_hex(&"11".repeat(32)).unwrap();
    let peer = PublicKey::from_hex(&"22".repeat(32)).unwrap().to_hex();
    let raw = json!({
        "device_key_path": "/tmp/fed.key",
        "expose_profiles": { "phone": { "expose": [
            { "module": "quota", "tool": "usage_tool" },
            { "module": "quota", "operation": "usage.get" }
        ] } },
        "peers": [{
            "name": "p",
            "public_key_hex": peer,
            "expose_profile": "phone",
            "bind_identity": { "session": "s" }
        }]
    });
    Profile::parse(&raw.to_string(), own)
        .unwrap()
        .peers
        .remove(0)
}

fn module_without_concurrency(management: bool) -> LocalModule {
    LocalModule {
        operation_deferral: Default::default(),
        scope_federated: false,
        module_id: "quota".into(),
        module_version: "1.0.0".into(),
        concurrency: None,
        tools: vec![LocalTool {
            name: "usage_tool".into(),
            description: None,
            execution_mode: WireExecutionMode::Pure,
            schema: json!({"type": "object"}),
        }],
        management: management.then(|| ManagementSurface {
            operations: vec![ManagementOp {
                payload_max_bytes: None,
                deferrable: false,
                name: "usage.get".into(),
                kind: WireOpKind::Query,
            }],
            config_schema: json!({}),
        }),
        management_concurrency: WireConcurrency::Serial,
        operation_payload: Default::default(),
        confirm_operations: Default::default(),
        operation_delivery: Default::default(),
    }
}

fn snapshot(local: &[LocalModule], peer: &Peer) -> Value {
    build_snapshot_with_exposure(
        local,
        peer,
        true,
        &peer.expose,
        None,
        true,
        false,
        false,
        true,
        false,
    )
}

#[test]
fn tools_without_a_concurrency_class_are_not_advertised() {
    let peer = peer_exposing_tool_and_operation();

    let only_tools = snapshot(&[module_without_concurrency(false)], &peer);
    assert_eq!(
        only_tools,
        json!({ "modules": [] }),
        "tools without a concurrency class must not be advertised"
    );

    let with_operations = snapshot(&[module_without_concurrency(true)], &peer);
    let modules = with_operations["modules"].as_array().unwrap();
    assert_eq!(modules.len(), 1);
    assert!(modules[0].get("tools").is_none());
    assert!(modules[0].get("concurrency").is_none());
    assert_eq!(
        modules[0]["management"]["operations"][0]["name"],
        "usage.get"
    );

    // What goes out is a snapshot the receiving side accepts as sent.
    let bytes = serde_json::to_vec(&with_operations).unwrap();
    let translated = translate_snapshot(&bytes, CatalogNegotiation::default()).unwrap();
    assert_eq!(translated.len(), 1);
    assert!(translated[0].tools.is_empty());
}

#[test]
fn tools_with_a_concurrency_class_still_carry_it() {
    let peer = peer_exposing_tool_and_operation();
    let mut module = module_without_concurrency(false);
    module.concurrency = Some(WireConcurrency::Serial);
    let built = snapshot(&[module], &peer);
    assert_eq!(built["modules"][0]["concurrency"], "serial");
    assert_eq!(built["modules"][0]["tools"][0]["name"], "usage_tool");
}
