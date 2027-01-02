use super::*;
use fed_core::{catalog::build_snapshot_with_exposure, identity::DeviceKeypair, profile::Profile};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn live_modules() -> Vec<LocalModule> {
    let entries: Value = serde_json::from_str(include_str!(
        "../../../fed-module/tests/fixtures/catalog-device-class/live-daemon-catalog.json"
    ))
    .unwrap();
    let body = serde_json::to_vec(
        &json!({"op": "catalog.list", "generation": 1, "modules": entries, "subc_ops": []}),
    )
    .unwrap();
    let ClientControlResponse::CatalogList { modules, .. } =
        decode_catalog_response(&body).unwrap()
    else {
        panic!("catalog.list response expected");
    };
    modules
        .into_iter()
        .filter_map(local_module_from_catalog_entry)
        .collect()
}

fn phone_peer(with_astrocyte: bool) -> fed_core::profile::Peer {
    let mut expose: Vec<Value> = serde_json::from_str(include_str!(
        "../../../fed-module/tests/fixtures/catalog-device-class/phone-expose.json"
    ))
    .unwrap();
    if !with_astrocyte {
        expose.retain(|entry| entry["module"] != "astrocyte");
    }
    let own = DeviceKeypair::generate().unwrap().public();
    let key = DeviceKeypair::generate().unwrap().public().to_hex();
    let profile = json!({
        "device_key_path": "unused-test-key",
        "expose_profiles": {"phone": {"expose": expose}},
        "peers": [{"name": "not-a-device-class", "public_key_hex": key,
                   "expose_profile": "phone",
                   "bind_identity": {"project_root": "/fixture", "session": "fixture"}}]
    });
    Profile::parse(&profile.to_string(), own)
        .unwrap()
        .peers
        .remove(0)
}

fn live_snapshot(with_astrocyte: bool, peer_is_computer: bool) -> Value {
    let peer = phone_peer(with_astrocyte);
    build_snapshot_with_exposure(
        &live_modules(),
        &peer,
        true,
        &peer.expose,
        None,
        true,
        true,
        false,
        peer_is_computer,
        !peer_is_computer,
    )
}

fn unsafe_integers(value: &Value, path: &str, bad: &mut Vec<(String, String)>) {
    match value {
        Value::Number(n)
            if (n.is_i64() || n.is_u64()) && n.as_u64().is_none_or(|n| n >= 1 << 53) =>
        {
            bad.push((path.to_owned(), n.to_string()));
        }
        Value::Array(values) => {
            for (i, value) in values.iter().enumerate() {
                unsafe_integers(value, &format!("{path}/{i}"), bad);
            }
        }
        Value::Object(values) => {
            for (key, value) in values {
                unsafe_integers(value, &format!("{path}/{key}"), bad);
            }
        }
        _ => {}
    }
}

fn check_catalog_shape(body: &[u8], expected_counts: &[(&str, usize)]) -> Value {
    let header = fed_core::session::catalog_header(1);
    let encoded = fed_core::frame::encode_frame(&header, body).unwrap();
    let mut assembler = fed_core::frame::FrameAssembler::new(1_048_576);
    let frames = assembler.feed(&encoded).unwrap();
    assert_eq!(frames.len(), 1);
    assert!(matches!(
        frames[0].header,
        fed_core::frame::FedHeader::Catalog { .. }
    ));
    assert_eq!(frames[0].body, body);
    // These checks mirror the catalog decoder's whole-body and per-module
    // rejection arms, independently of the numeric walk below.
    let value: Value = serde_json::from_slice(body).expect("body must be JSON");
    let modules = value["modules"]
        .as_array()
        .expect("modules must be an array");
    assert!(
        modules.len() <= 64,
        "raw module count exceeds the phone cap"
    );
    assert_eq!(modules.len(), expected_counts.len());
    let mut ids = BTreeSet::new();
    for entry in modules {
        assert!(entry.is_object(), "non-object module entry");
        let id = entry["module_id"].as_str().unwrap();
        assert!(ids.insert(id), "duplicate module_id: {id}");
        let operations = entry["management"]["operations"].as_array().unwrap();
        assert!(operations.len() <= 256, "too many operations in {id}");
        let mut names = BTreeSet::new();
        for op in operations {
            let name = op["name"].as_str().unwrap();
            assert!(fed_core::profile::valid_operation_name(name));
            assert!(matches!(op["kind"].as_str(), Some("query" | "mutate")));
            assert!(names.insert(name), "duplicate operation name: {id}/{name}");
        }
        assert_eq!(
            operations.len(),
            expected_counts
                .iter()
                .find(|(name, _)| *name == id)
                .unwrap()
                .1
        );
        assert!(entry.get("tools").is_none(), "phone exposes no tools");
    }
    let translated = fed_core::catalog::translate_snapshot(
        body,
        fed_core::catalog::CatalogNegotiation::default(),
    )
    .unwrap();
    crate::reexport::validate_class_a(&translated).unwrap();
    crate::reexport::validate_outbound_class_a(&value).unwrap();
    value
}

const PHONE_COUNTS: &[(&str, usize)] = &[
    ("astrocyte", 3),
    ("basal", 3),
    ("cingulate", 6),
    ("entorhinal", 7),
    ("insula", 3),
    ("prefrontal", 55),
    ("thalamus-harness", 6),
];

#[test]
fn live_phone_catalog_keeps_astrocyte_without_schema_numbers() {
    for with_astrocyte in [true, false] {
        let snapshot = live_snapshot(with_astrocyte, false);
        let counts: Vec<_> = PHONE_COUNTS
            .iter()
            .copied()
            .filter(|(id, _)| with_astrocyte || *id != "astrocyte")
            .collect();
        let body = serde_json::to_vec(&snapshot).unwrap();
        let value = check_catalog_shape(&body, &counts);
        let mut bad = Vec::new();
        unsafe_integers(&value, "", &mut bad);
        println!(
            "with_astrocyte={with_astrocyte}: modules={}, ops={}, bytes={}, unsafe_integers={}",
            counts.len(),
            counts.iter().map(|(_, n)| n).sum::<usize>(),
            body.len(),
            bad.len()
        );
        assert!(
            bad.is_empty(),
            "phone body carries unsafe integers: {bad:?}"
        );
        for entry in value["modules"].as_array().unwrap() {
            assert!(entry["management"].get("config_schema").is_none());
        }
        if with_astrocyte {
            let astrocyte = value["modules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["module_id"] == "astrocyte")
                .unwrap();
            assert_eq!(
                astrocyte["management"]["operations"],
                json!([
                    {"name": "usage.cache.steps", "kind": "query"},
                    {"name": "usage.steps.subscribe", "kind": "query", "delivery": "watch"},
                    {"name": "usage.steps.read", "kind": "query"}
                ])
            );
        }
    }
}

#[test]
fn live_computer_catalog_preserves_module_authored_config_schema() {
    let local = live_modules();
    for with_astrocyte in [true, false] {
        // The computer body retains module-authored schemas. Its operation
        // lists match the phone body built from the same live exposures.
        let snapshot = live_snapshot(with_astrocyte, true);
        let counts: Vec<_> = PHONE_COUNTS
            .iter()
            .copied()
            .filter(|(id, _)| with_astrocyte || *id != "astrocyte")
            .collect();
        let body = serde_json::to_vec(&snapshot).unwrap();
        assert_eq!(body.len(), if with_astrocyte { 14_286 } else { 6_024 });
        let value = check_catalog_shape(&body, &counts);
        let phone = live_snapshot(with_astrocyte, false);
        for (entry, phone_entry) in value["modules"]
            .as_array()
            .unwrap()
            .iter()
            .zip(phone["modules"].as_array().unwrap())
        {
            let id = entry["module_id"].as_str().unwrap();
            let source = local.iter().find(|module| module.module_id == id).unwrap();
            assert_eq!(
                entry["management"]["config_schema"],
                source.management.as_ref().unwrap().config_schema.to_value(),
                "schema must be verbatim for {id}"
            );
            assert_eq!(
                entry["management"]["operations"],
                phone_entry["management"]["operations"]
            );
        }
        let mut bad = Vec::new();
        unsafe_integers(&value, "", &mut bad);
        println!("original with_astrocyte={with_astrocyte}: modules={}, ops={}, bytes={}, unsafe_integers={}", counts.len(), counts.iter().map(|(_, n)| n).sum::<usize>(), body.len(), bad.len());
        assert_eq!(bad.len(), if with_astrocyte { 31 } else { 0 });
        for (path, number) in bad {
            println!("unsafe {path} = {number}");
            assert!(path.starts_with("/modules/0/management/config_schema/"));
            assert_eq!(value["modules"][0]["module_id"], "astrocyte");
        }
    }
}
