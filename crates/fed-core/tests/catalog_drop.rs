use std::sync::{Arc, Mutex};

use fed_core::catalog::{translate_snapshot, CatalogNegotiation, RemoteModule};
use fed_core::frame::parse_header;
use serde_json::{json, Value};
use tracing::{field, span, Event, Level, Metadata, Subscriber};

/// Collects the text of every warning.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<String>>>);

impl Subscriber for Capture {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() == Level::WARN
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        struct Text(String);
        impl field::Visit for Text {
            fn record_debug(&mut self, field: &field::Field, value: &dyn std::fmt::Debug) {
                self.0 += &format!("{field}={value:?} ");
            }
        }
        let mut text = Text(String::new());
        event.record(&mut text);
        self.0.lock().unwrap().push(text.0);
    }

    fn enter(&self, _: &span::Id) {}

    fn exit(&self, _: &span::Id) {}
}

fn tool_module(id: &str) -> Value {
    json!({
        "module_id": id, "concurrency": "serial",
        "tools": [{"name": "read", "execution_mode": "pure", "schema": {}}]
    })
}

fn translate_with_warnings(snapshot: &Value) -> (Vec<RemoteModule>, Vec<String>) {
    let log = Capture::default();
    // With a single subscriber in the process, tracing would let the thread that
    // reaches a log call first decide for all threads whether it is wanted.
    let _second = tracing::Dispatch::new(log.clone());
    let _guard = tracing::subscriber::set_default(log.clone());
    let modules = translate_snapshot(
        &serde_json::to_vec(snapshot).unwrap(),
        CatalogNegotiation::default(),
    )
    .expect("an unusable module must not reject its snapshot");
    let warnings = std::mem::take(&mut *log.0.lock().unwrap());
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
    let first = json!({"name": "usage.get", "kind": "query"});
    for second in [
        json!({"name": "usage.get", "kind": "mutate"}),
        json!({"name": "usage.get", "kind": "future-kind"}),
        json!({"name": "usage.get", "kind": "query", "delivery": "watch"}),
    ] {
        for operations in [[&first, &second], [&second, &first]] {
            let mut entry = tool_module("bad");
            entry["management"] = json!({"operations": operations});
            assert_drops_only(vec![entry]);
        }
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
    assert_eq!(modules[0].tools[0].schema.to_value(), schema);
    assert_eq!(
        modules[0]
            .management
            .as_ref()
            .unwrap()
            .config_schema
            .to_value(),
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
