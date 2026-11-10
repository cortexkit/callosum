use std::cell::RefCell;
use std::sync::Once;

use fed_core::catalog::{translate_snapshot, CatalogNegotiation, RemoteModule};
use fed_core::frame::parse_header;
use serde_json::{json, Value};

struct Capture;
thread_local! {
    static WARNINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

impl log::Log for Capture {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() == log::Level::Warn
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            WARNINGS.with(|warnings| warnings.borrow_mut().push(record.args().to_string()));
        }
    }

    fn flush(&self) {}
}

fn tool_module(id: &str) -> Value {
    json!({
        "module_id": id, "concurrency": "serial",
        "tools": [{"name": "read", "execution_mode": "pure", "schema": {}}]
    })
}

fn translate_with_warnings(snapshot: &Value) -> (Vec<RemoteModule>, Vec<String>) {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        log::set_logger(&Capture).unwrap();
        log::set_max_level(log::LevelFilter::Warn);
    });
    WARNINGS.with(|warnings| warnings.borrow_mut().clear());
    let modules = translate_snapshot(
        &serde_json::to_vec(snapshot).unwrap(),
        CatalogNegotiation::default(),
    )
    .expect("an unusable module must not reject its snapshot");
    let warnings = WARNINGS.with(|warnings| std::mem::take(&mut *warnings.borrow_mut()));
    (modules, warnings)
}

fn assert_drops_only(offenders: Vec<Value>) {
    let count = offenders.len();
    let mut entries = vec![tool_module("before")];
    entries.extend(offenders);
    entries.push(tool_module("after"));
    let (modules, warnings) = translate_with_warnings(&json!({"modules": entries}));
    assert_eq!(
        modules
            .iter()
            .map(|m| m.module_id.as_str())
            .collect::<Vec<_>>(),
        ["before", "after"]
    );
    assert_eq!(
        warnings.len(),
        count,
        "one WARN per dropped entry: {warnings:?}"
    );
}

#[test]
fn non_object_module_drops_only_itself() {
    for entry in [Value::Null, json!(7), json!("module"), json!([])] {
        assert_drops_only(vec![entry]);
    }
}

#[test]
fn invalid_module_id_drops_only_itself() {
    for id in [
        json!(null),
        json!(5),
        json!(""),
        json!("fed:bad"),
        json!("a.b"),
        json!("a b"),
    ] {
        let mut entry = tool_module("bad");
        entry["module_id"] = id;
        assert_drops_only(vec![entry]);
    }
    let mut entry = tool_module("bad");
    entry.as_object_mut().unwrap().remove("module_id");
    assert_drops_only(vec![entry]);
}

#[test]
fn duplicate_module_ids_drop_every_copy() {
    // Even a copy without a usable surface disqualifies the id, in either order.
    let unusable = json!({"module_id": "bad"});
    for copies in [
        vec![tool_module("bad"), tool_module("bad"), tool_module("bad")],
        vec![tool_module("bad"), unusable.clone()],
        vec![unusable, tool_module("bad")],
    ] {
        assert_drops_only(copies);
    }
}

#[test]
fn duplicate_tool_names_drop_only_the_module() {
    for mode in ["pure", "future-mode"] {
        let mut entry = tool_module("bad");
        entry["tools"].as_array_mut().unwrap().push(json!({
            "name": "read", "execution_mode": mode
        }));
        entry["management"] = json!({"operations": [{"name": "get", "kind": "query"}]});
        assert_drops_only(vec![entry]);
    }
}

#[test]
fn duplicate_operation_names_drop_only_the_module() {
    for second in [
        json!({"name": "usage.get", "kind": "mutate"}),
        json!({"name": "usage.get", "kind": "future-kind"}),
        json!({"name": "usage.get", "kind": "query", "delivery": "watch"}),
    ] {
        let mut entry = tool_module("bad");
        entry["management"] = json!({"operations": [
            {"name": "usage.get", "kind": "query"}, second
        ]});
        assert_drops_only(vec![entry]);
    }
}

fn operations(count: usize) -> Vec<Value> {
    (0..count)
        .map(|i| json!({"name": format!("op.{i}"), "kind": "query"}))
        .collect()
}

#[test]
fn too_many_operations_drop_only_the_module() {
    let mut entry = tool_module("bad");
    entry["management"] = json!({"operations": operations(257)});
    assert_drops_only(vec![entry]);
}

#[test]
fn operations_cap_counts_survivors() {
    let mut ops = operations(256);
    ops.push(json!({"name": "future", "kind": "future-kind"}));
    let (modules, warnings) = translate_with_warnings(&json!({"modules": [{
        "module_id": "at_cap", "management": {"operations": ops}
    }]}));
    assert_eq!(modules.len(), 1);
    assert_eq!(
        modules[0].management.as_ref().unwrap().operations.len(),
        256
    );
    assert!(warnings.is_empty());
}

#[test]
fn catalog_schemas_and_unknown_members_keep_opaque_numbers() {
    let schema = json!({
        "minimum": i64::MIN, "maximum": i64::MAX, "unsigned": u64::MAX,
        "fraction": -0.125, "exponent": 1e100,
        "nested": [{"negative": -1, "above_safe": 9_007_199_254_740_992_u64}]
    });
    let mut entry = tool_module("opaque");
    entry["tools"][0]["schema"] = schema.clone();
    entry["management"] = json!({"operations": [{"name": "get", "kind": "query"}],
        "config_schema": schema, "future": -1e100});
    // Callosum does not interpret payload declarations on received catalogs.
    entry["management"]["operations"][0]["payload"] = json!({"max_bytes": -1e100});
    entry["future"] = json!({"number": u64::MAX});
    let (modules, warnings) = translate_with_warnings(&json!({"modules": [entry], "future": -1}));
    assert!(warnings.is_empty());
    assert_eq!(modules.len(), 1);
    assert_eq!(modules[0].tools[0].schema, schema);
    assert_eq!(
        modules[0].management.as_ref().unwrap().config_schema,
        schema
    );
}

#[test]
fn whole_frame_errors_still_reject() {
    for body in [
        b"null".as_slice(),
        b"[]",
        b"{}",
        br#"{"modules":{}}"#,
        br#"{"modules":null}"#,
    ] {
        assert!(
            translate_snapshot(body, CatalogNegotiation::default()).is_err(),
            "body: {body:?}"
        );
    }
    for header in [
        r#"{"type":null,"generation":1}"#,
        r#"{"type":"catalog"}"#,
        r#"{"type":"catalog","generation":-1}"#,
        r#"{"type":"catalog","generation":9007199254740992}"#,
        r#"{"type":"catalog","generation":1.0}"#,
        r#"{"type":"catalog","generation":"1"}"#,
    ] {
        assert!(parse_header(header.as_bytes()).is_err(), "header: {header}");
    }
    assert!(parse_header(br#"{"type":"catalog","generation":9007199254740991}"#).is_ok());
}
