//! Discovery for local deferred tools and validation of the schema version named by a call.

use cortexkit_role_tool_provider::{
    call::{check_call, ToolCallRequest},
    catalog::{self, CatalogAnswer, CatalogRequest, CatalogTool},
    check_capability_tag,
    describe::{Major, RoleDescribe},
    errors, ops, CATALOG_CAPABILITY_FILTER, PROVIDES, REQUIRED_OPS,
};
use serde_json::Value;
use subc_protocol::ErrorBody;

const CAPABILITY: &str = "callosum:federation.deferred_call/v1";

pub(super) enum Request {
    Answer(Value),
    Call(Box<ToolCallRequest>),
}

pub(super) fn error_outcome(error: ErrorBody) -> subc_client_rs::HandlerOutcome {
    match error.detail {
        Some(detail) => subc_client_rs::HandlerOutcome::ErrorWithDetail {
            code: error.code,
            message: error.message,
            detail,
        },
        None => subc_client_rs::HandlerOutcome::Error {
            code: error.code,
            message: error.message,
        },
    }
}

fn describe() -> RoleDescribe {
    RoleDescribe::new(
        vec![Major {
            version: PROVIDES.into(),
            ops: REQUIRED_OPS.iter().map(|op| (*op).into()).collect(),
            stability: "alpha".into(),
        }],
        env!("CARGO_PKG_VERSION"),
    )
    .with_capabilities(vec![CATALOG_CAPABILITY_FILTER.into()])
    .with_tool_capabilities([CAPABILITY])
}

fn tools() -> Vec<CatalogTool> {
    use cortexkit_role_tool_provider::reply_custody::ExecutionMode;
    let subc_protocol::manifest::ProviderRole::ToolProvider { tools, .. } =
        super::deferred_tools::provider_role()
    else {
        unreachable!("deferred tools have a ToolProvider manifest");
    };
    check_capability_tag(CAPABILITY).expect("deferred tool capability is valid");
    tools
        .into_iter()
        .map(|tool| {
            catalog::check_flat_schema(&tool.schema).expect("deferred tool schema is flat");
            let mode = match tool.execution_mode {
                subc_protocol::manifest::ExecutionMode::Pure => ExecutionMode::Pure,
                subc_protocol::manifest::ExecutionMode::Mutating => ExecutionMode::Mutating,
                subc_protocol::manifest::ExecutionMode::Unfenceable => ExecutionMode::Unfenceable,
            };
            let mut entry = CatalogTool::new(
                tool.name,
                catalog::schema_digest(&tool.schema).expect("deferred schema is canonicalizable"),
                1,
                tool.schema,
            )
            .with_execution_mode(mode)
            .with_capabilities(vec![CAPABILITY.into()]);
            entry.description = tool.description;
            entry
        })
        .collect()
}

fn content_digest(value: &impl serde::Serialize) -> String {
    catalog::composition_digest(&serde_json::to_value(value).expect("catalog serializes"))
        .expect("catalog is canonicalizable")
}

fn catalog(arguments: Value) -> Result<Value, ErrorBody> {
    let request: CatalogRequest = serde_json::from_value(arguments)
        .map_err(|error| errors::invalid_request("arguments", error.to_string()))?;
    if request.preset.is_some() {
        return Err(errors::invalid_request(
            "preset",
            "no catalog presets are defined",
        ));
    }
    if request.system_text.is_some() {
        return Err(errors::invalid_request(
            "system_text",
            "no system text is served",
        ));
    }
    if let Some(key) = request
        .params
        .keys()
        .find(|key| key.as_str() != "capabilities")
    {
        return Err(errors::invalid_request(
            &format!("params.{key}"),
            "unknown catalog parameter",
        ));
    }
    let tools = tools();
    // Generation names the full definitions even when a request selects no tools.
    let generation = content_digest(&tools);
    let selected = catalog::select_by_capabilities(&request.params, &tools)?
        .into_iter()
        .cloned()
        .collect();
    let mut answer = CatalogAnswer::new(generation, "").with_tools(selected);
    if let Some(composition) = request.composition {
        answer.composition_digest = Some(
            catalog::composition_digest(&Value::Object(composition))
                .map_err(|error| errors::invalid_request("composition", error.to_string()))?,
        );
    }
    answer.catalog_digest = content_digest(&answer);
    if request.digest_only == Some(true) {
        // CatalogAnswer serializes an empty tools list; digest-only responses omit it.
        let mut digest =
            serde_json::to_value(CatalogAnswer::new(answer.generation, answer.catalog_digest))
                .expect("catalog digest serializes");
        digest
            .as_object_mut()
            .expect("catalog is an object")
            .remove("tools");
        return Ok(digest);
    }
    Ok(serde_json::to_value(answer).expect("catalog serializes"))
}

pub(super) fn request(value: Value) -> Result<Request, ErrorBody> {
    for field in ["call_key", "schema_pin"] {
        if value
            .get(field)
            .is_some_and(|value| !value.is_null() && !value.is_string())
        {
            return Err(errors::invalid_request(field, "expected a string"));
        }
    }
    let request: ToolCallRequest = serde_json::from_value(value)
        .map_err(|error| errors::invalid_request("request", error.to_string()))?;
    match request.name.as_str() {
        ops::ROLE_DESCRIBE => {
            return Ok(Request::Answer(
                serde_json::to_value(describe()).expect("description serializes"),
            ));
        }
        ops::TOOL_CATALOG => return catalog(request.arguments).map(Request::Answer),
        _ => {}
    }
    let pin = check_call(&request)?;
    let Some(tool) = tools().into_iter().find(|tool| tool.name == request.name) else {
        return Err(errors::unknown_tool(&request.name));
    };
    if let Some(pin) = pin {
        let difference = if pin.schema_digest != tool.schema_digest {
            Some((
                errors::TOOL_SCHEMA_CHANGED,
                serde_json::json!(pin.schema_digest),
                serde_json::json!(tool.schema_digest),
            ))
        } else if pin.semantics != tool.semantics {
            Some((
                errors::TOOL_SEMANTICS_CHANGED,
                serde_json::json!(pin.semantics),
                serde_json::json!(tool.semantics),
            ))
        } else {
            None
        };
        if let Some((code, expected, current)) = difference {
            return Err(
                ErrorBody::new(code, "the pinned tool definition changed").with_detail(
                    serde_json::json!({"tool":tool.name,"expected":expected,"current":current}),
                ),
            );
        }
    }
    Ok(Request::Call(Box::new(request)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CALL_CANCEL_TOOL, CALL_STATUS_TOOL, CALL_WHEN_ONLINE_TOOL};
    use cortexkit_role_tool_provider::call::SchemaPin;
    use serde_json::json;

    fn answer(name: &str, arguments: Value) -> Value {
        match request(json!({"name":name,"arguments":arguments})).unwrap() {
            Request::Answer(answer) => answer,
            Request::Call(_) => panic!("expected a role answer"),
        }
    }

    fn refused(name: &str, arguments: Value) -> ErrorBody {
        match request(json!({"name":name,"arguments":arguments})) {
            Err(error) => error,
            Ok(_) => panic!("expected a refusal"),
        }
    }

    #[test]
    fn deferred_tool_provider_catalog_contract() {
        let full = answer(ops::TOOL_CATALOG, json!({"params":{}}));
        let repeated = answer(ops::TOOL_CATALOG, json!({"params":{}}));
        assert_eq!(full, repeated);
        let catalog: CatalogAnswer = serde_json::from_value(full.clone()).unwrap();
        assert_eq!(
            catalog
                .tools
                .iter()
                .map(|tool| tool.name.as_str())
                .collect::<Vec<_>>(),
            [CALL_WHEN_ONLINE_TOOL, CALL_STATUS_TOOL, CALL_CANCEL_TOOL]
        );
        for (tool, expected_mode) in catalog.tools.iter().zip(["mutating", "pure", "mutating"]) {
            assert_eq!(tool.semantics, 1);
            assert_eq!(tool.capabilities, [CAPABILITY]);
            check_capability_tag(&tool.capabilities[0]).unwrap();
            catalog::check_flat_schema(&tool.input_schema).unwrap();
            assert_eq!(
                tool.schema_digest,
                catalog::schema_digest(&tool.input_schema).unwrap()
            );
            assert_eq!(
                serde_json::to_value(&tool.execution_mode).unwrap(),
                expected_mode
            );
            assert!(!tool.description.as_ref().unwrap().is_empty());
        }
        assert!(catalog::is_schema_digest(&catalog.generation));
        assert!(catalog::is_schema_digest(&catalog.catalog_digest));
        assert_eq!(
            answer(ops::TOOL_CATALOG, json!({"params":{},"digest_only":true})),
            json!({"generation":catalog.generation,"catalog_digest":catalog.catalog_digest})
        );
        let filtered = answer(
            ops::TOOL_CATALOG,
            json!({"params":{"capabilities":[CAPABILITY]}}),
        );
        assert_eq!(filtered, full);
        let empty = answer(ops::TOOL_CATALOG, json!({"params":{"capabilities":[]}}));
        assert_eq!(empty["tools"], json!([]));
        assert_eq!(empty["generation"], full["generation"]);
        assert_ne!(empty["catalog_digest"], full["catalog_digest"]);
        assert_eq!(
            answer(
                ops::TOOL_CATALOG,
                json!({"params":{"capabilities":[]},"digest_only":true})
            )["catalog_digest"],
            empty["catalog_digest"]
        );
        let mut changed = catalog.tools;
        changed[0].description = Some("Changed description".into());
        assert_ne!(content_digest(&changed), full["generation"]);
        let composed = answer(
            ops::TOOL_CATALOG,
            json!({"params":{},"composition":{"b":2,"a":1}}),
        );
        assert_eq!(
            composed["composition_digest"],
            catalog::composition_digest(&json!({"a":1,"b":2})).unwrap()
        );
        assert_eq!(composed["generation"], full["generation"]);
        assert_ne!(composed["catalog_digest"], full["catalog_digest"]);
        assert_eq!(
            answer(
                ops::TOOL_CATALOG,
                json!({"params":{},"composition":{"a":1,"b":2},"digest_only":true})
            )["catalog_digest"],
            composed["catalog_digest"]
        );
    }

    #[test]
    fn deferred_tool_provider_describe_is_stable_and_minimal() {
        let value = answer(ops::ROLE_DESCRIBE, json!({}));
        assert_eq!(value, answer(ops::ROLE_DESCRIBE, json!({})));
        let describe: RoleDescribe = serde_json::from_value(value.clone()).unwrap();
        cortexkit_role_tool_provider::describe::check_describe(&value).unwrap();
        assert_eq!(describe.majors.len(), 1);
        assert_eq!(describe.majors[0].version, PROVIDES);
        assert_eq!(describe.majors[0].ops, REQUIRED_OPS);
        assert_eq!(describe.capabilities, [CATALOG_CAPABILITY_FILTER]);
        assert_eq!(describe.tool_capabilities, [CAPABILITY]);
        assert!(value.get("tools").is_none());
    }

    #[test]
    fn deferred_tool_provider_refuses_unknown_presets_params_and_tags() {
        for (arguments, field) in [
            (json!({"params":{},"preset":"unknown"}), "preset"),
            (json!({"params":{"model":{}}}), "params.model"),
            (
                json!({"params":{"capabilities":[CAPABILITY],"extra":true}}),
                "params.extra",
            ),
            (
                json!({"params":{"capabilities":"bad"}}),
                "params.capabilities",
            ),
            (
                json!({"params":{"capabilities":[42]}}),
                "params.capabilities[0]",
            ),
            (
                json!({"params":{"capabilities":[CAPABILITY,CAPABILITY]}}),
                "params.capabilities",
            ),
            (
                json!({"params":{"capabilities":["z:unknown/v1",CAPABILITY]}}),
                "params.capabilities",
            ),
        ] {
            let error = refused(ops::TOOL_CATALOG, arguments);
            assert_eq!(error.code, errors::INVALID_REQUEST);
            assert_eq!(error.detail.unwrap()["field"], field);
        }
        let error = refused(
            ops::TOOL_CATALOG,
            json!({"params":{"capabilities":["fixture:unknown/v1"]}}),
        );
        assert_eq!(error.code, errors::INVALID_REQUEST);
        assert_eq!(
            error.detail.unwrap(),
            json!({"field":"params.capabilities[0]","capability":"fixture:unknown/v1"})
        );
        let error = refused("no_such_tool", json!({"not":"submit params"}));
        assert_eq!(error.code, errors::UNKNOWN_TOOL);
        assert_eq!(error.detail.unwrap(), json!({"tool":"no_such_tool"}));
    }

    #[test]
    fn deferred_tool_provider_accepts_call_envelope_and_checks_pins() {
        let tool = tools()
            .into_iter()
            .find(|tool| tool.name == CALL_STATUS_TOOL)
            .unwrap();
        for (digest, semantics, expected) in [
            (tool.schema_digest.clone(), 1, None),
            ("0".repeat(64), 1, Some(errors::TOOL_SCHEMA_CHANGED)),
            (
                tool.schema_digest.clone(),
                2,
                Some(errors::TOOL_SEMANTICS_CHANGED),
            ),
        ] {
            let pin = SchemaPin::new(CALL_STATUS_TOOL, digest, semantics)
                .encode()
                .unwrap();
            let result = request(
                json!({"name":CALL_STATUS_TOOL,"arguments":{"request_id":"unknown"},"call_key":"fixture:1","schema_pin":pin,"tool_call_id":"id","progress_token":1}),
            );
            if let Some(expected) = expected {
                let Err(error) = result else {
                    panic!("expected changed pin refusal")
                };
                assert_eq!(error.code, expected);
                assert_eq!(error.detail.unwrap()["tool"], CALL_STATUS_TOOL);
            } else {
                assert!(matches!(result, Ok(Request::Call(_))));
            }
        }
        for (field, value) in [
            ("call_key", json!("bad key")),
            ("call_key", json!(42)),
            ("schema_pin", json!("bad-pin")),
        ] {
            let mut body = json!({"name":CALL_STATUS_TOOL,"arguments":{"request_id":"unknown"}});
            body[field] = value;
            let Err(error) = request(body) else {
                panic!("expected invalid envelope refusal")
            };
            assert_eq!(error.code, errors::INVALID_REQUEST);
            assert_eq!(error.detail.unwrap()["field"], field);
        }
    }
}
