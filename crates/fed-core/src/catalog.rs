//! Catalog snapshot: exposure filtering + raw-document translation
//! (fed-wire §7; design §6.5 — filter/translate BEFORE typed decode).
//!
//! Two directions, one module:
//! - [`build_snapshot`] (serving side of future calls): produce the exposed
//!   catalog body for a peer from the local catalog + its profile allowlist.
//!   The unexposed surface is invisible, not merely refused.
//! - [`translate_snapshot`] (receiving side): treat the peer's body as a raw
//!   JSON document, drop everything this version does not understand, and
//!   only then hand back typed entries. A newer peer's vocabulary can never
//!   fail a closed-enum decode because the closed enums are only ever built
//!   from the filtered document.
//!
//! The typed output uses fed-core's own wire vocabulary enums; `fed-module`
//! maps them onto `subc_protocol` manifest types when it HELLOs the re-export
//! providers. This keeps fed-core wire-pure (no subc dependency).

use std::collections::HashSet;

use serde_json::{json, Map, Value};

use crate::profile::{valid_identifier, Peer};
use crate::strict_json::{self, StrictJsonError};

/// Wire vocabulary for `execution_mode` (fed-wire §7.1). Closed set; an
/// unknown value drops the TOOL at translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireExecutionMode {
    Pure,
    Mutating,
    Unfenceable,
}

impl WireExecutionMode {
    fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "pure" => Self::Pure,
            "mutating" => Self::Mutating,
            "unfenceable" => Self::Unfenceable,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pure => "pure",
            Self::Mutating => "mutating",
            Self::Unfenceable => "unfenceable",
        }
    }
}

/// Wire vocabulary for `concurrency` (fed-wire §7.1). Closed set; an unknown
/// value drops the MODULE at translation (concurrency is a role-fidelity
/// property — guessing one would misrepresent the remote module to subc).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireConcurrency {
    Serial,
    ModuleManaged,
    StatelessParallel,
}

impl WireConcurrency {
    fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "serial" => Self::Serial,
            "module_managed" => Self::ModuleManaged,
            "stateless_parallel" => Self::StatelessParallel,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Serial => "serial",
            Self::ModuleManaged => "module_managed",
            Self::StatelessParallel => "stateless_parallel",
        }
    }
}

/// A translated (already filtered) remote module entry.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteModule {
    pub module_id: String,
    pub module_version: String,
    pub concurrency: WireConcurrency,
    pub tools: Vec<RemoteTool>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RemoteTool {
    pub name: String,
    pub description: Option<String>,
    pub execution_mode: WireExecutionMode,
    /// JSON schema, carried verbatim (never interpreted here).
    pub schema: Value,
}

/// What the serving side knows about one local module when building a
/// snapshot. The caller (fed-module) assembles these from its subc catalog.
#[derive(Debug, Clone)]
pub struct LocalModule {
    pub module_id: String,
    pub module_version: String,
    pub concurrency: WireConcurrency,
    pub tools: Vec<LocalTool>,
}

#[derive(Debug, Clone)]
pub struct LocalTool {
    pub name: String,
    pub description: Option<String>,
    pub execution_mode: WireExecutionMode,
    pub schema: Value,
}

/// Serving side (§7.2 before-send): the exposed snapshot body for `peer`.
///
/// Only tools in the peer's allowlist appear; modules with zero exposed tools
/// are absent entirely. The output is the §7.1 body, ready to serialize.
pub fn build_snapshot(local: &[LocalModule], peer: &Peer) -> Value {
    let exposed_modules = peer.exposed_modules();
    let mut modules = Vec::new();
    for module in local {
        if !exposed_modules.contains(module.module_id.as_str()) {
            continue;
        }
        let tools: Vec<Value> = module
            .tools
            .iter()
            .filter(|t| peer.exposes(&module.module_id, &t.name))
            .map(|t| {
                let mut obj = Map::new();
                obj.insert("name".into(), Value::String(t.name.clone()));
                if let Some(d) = &t.description {
                    obj.insert("description".into(), Value::String(d.clone()));
                }
                obj.insert(
                    "execution_mode".into(),
                    Value::String(t.execution_mode.as_str().into()),
                );
                obj.insert("schema".into(), t.schema.clone());
                Value::Object(obj)
            })
            .collect();
        // A module can be in the allowlist yet expose zero of ITS tools when
        // the allowlisted tool vanished locally; skip it then too.
        if tools.is_empty() {
            continue;
        }
        modules.push(json!({
            "module_id": module.module_id,
            "module_version": module.module_version,
            "concurrency": module.concurrency.as_str(),
            "tools": tools,
        }));
    }
    json!({ "modules": modules })
}

/// Receiving side (§7.2 before-typed-decode): parse, filter, and translate a
/// peer's snapshot body.
///
/// Drop rules (fed-wire §7.1–§7.2):
/// - unknown FIELDS anywhere → ignored (additive evolution),
/// - unknown `execution_mode` / non-string name / bad identifier → drop TOOL,
/// - unknown `concurrency` / bad module_id / non-object shape → drop MODULE,
/// - duplicate module_ids or duplicate tool names in one module → reject the
///   WHOLE snapshot (protocol violation: two implementations must never
///   expose different surfaces from the same bytes).
pub fn translate_snapshot(body: &[u8]) -> Result<Vec<RemoteModule>, CatalogError> {
    let doc = strict_json::parse(body).map_err(CatalogError::Json)?;
    let modules_raw = doc
        .get("modules")
        .and_then(Value::as_array)
        .ok_or(CatalogError::MissingModules)?;

    let mut seen_module_ids: HashSet<String> = HashSet::new();
    let mut modules = Vec::new();

    for entry in modules_raw {
        let Some(obj) = entry.as_object() else {
            continue; // non-object module entry: drop module
        };
        let Some(module_id) = obj.get("module_id").and_then(Value::as_str) else {
            continue;
        };
        if !valid_identifier(module_id) {
            continue; // includes ':'-bearing and oversized ids (§7.1)
        }
        if !seen_module_ids.insert(module_id.to_string()) {
            return Err(CatalogError::DuplicateModule {
                module_id: module_id.to_string(),
            });
        }
        let Some(concurrency) = obj
            .get("concurrency")
            .and_then(Value::as_str)
            .and_then(WireConcurrency::from_str)
        else {
            continue; // unknown concurrency: drop module (role fidelity)
        };
        let module_version = obj
            .get("module_version")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();

        let Some(tools_raw) = obj.get("tools").and_then(Value::as_array) else {
            continue;
        };
        let mut seen_tool_names: HashSet<String> = HashSet::new();
        let mut tools = Vec::new();
        for tool in tools_raw {
            let Some(tool_obj) = tool.as_object() else {
                continue; // non-object tool: drop tool
            };
            let Some(name) = tool_obj.get("name").and_then(Value::as_str) else {
                continue;
            };
            if !valid_identifier(name) {
                continue;
            }
            if !seen_tool_names.insert(name.to_string()) {
                return Err(CatalogError::DuplicateTool {
                    module_id: module_id.to_string(),
                    tool: name.to_string(),
                });
            }
            let Some(execution_mode) = tool_obj
                .get("execution_mode")
                .and_then(Value::as_str)
                .and_then(WireExecutionMode::from_str)
            else {
                continue; // unknown execution_mode: drop tool
            };
            let description = tool_obj
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_string);
            let schema = tool_obj.get("schema").cloned().unwrap_or(json!({}));
            tools.push(RemoteTool {
                name: name.to_string(),
                description,
                execution_mode,
                schema,
            });
        }
        // A module whose tools all dropped still re-exports (empty provider)?
        // No: an empty provides list serves nothing — drop the module. If the
        // peer later exposes a tool we understand, a fresh snapshot arrives.
        if tools.is_empty() {
            continue;
        }
        modules.push(RemoteModule {
            module_id: module_id.to_string(),
            module_version,
            concurrency,
            tools,
        });
    }
    Ok(modules)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    Json(StrictJsonError),
    MissingModules,
    DuplicateModule { module_id: String },
    DuplicateTool { module_id: String, tool: String },
}

impl std::fmt::Display for CatalogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(e) => write!(f, "catalog json: {e}"),
            Self::MissingModules => write!(f, "catalog body missing 'modules' array"),
            Self::DuplicateModule { module_id } => {
                write!(f, "catalog repeats module_id '{module_id}'")
            }
            Self::DuplicateTool { module_id, tool } => {
                write!(f, "catalog repeats tool '{tool}' in module '{module_id}'")
            }
        }
    }
}

impl std::error::Error for CatalogError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceKeypair;
    use crate::profile::Profile;

    fn peer_with_expose(expose: &[(&str, &str)]) -> Peer {
        let own = DeviceKeypair::generate().unwrap().public();
        let peer_hex = DeviceKeypair::generate().unwrap().public().to_hex();
        let expose_json: Vec<String> = expose
            .iter()
            .map(|(m, t)| format!(r#"{{ "module": "{m}", "tool": "{t}" }}"#))
            .collect();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "p", "public_key_hex": "{peer_hex}",
                   "expose": [ {} ],
                   "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }}
              ]
            }}"#,
            expose_json.join(", ")
        );
        let mut profile = Profile::parse(&json, own).unwrap();
        profile.peers.remove(0)
    }

    fn local_catalog() -> Vec<LocalModule> {
        vec![
            LocalModule {
                module_id: "stub".into(),
                module_version: "1.0.0".into(),
                concurrency: WireConcurrency::StatelessParallel,
                tools: vec![
                    LocalTool {
                        name: "stub_echo".into(),
                        description: Some("echoes".into()),
                        execution_mode: WireExecutionMode::Pure,
                        schema: json!({"type": "object"}),
                    },
                    LocalTool {
                        name: "stub_hidden".into(),
                        description: None,
                        execution_mode: WireExecutionMode::Unfenceable,
                        schema: json!({"type": "object"}),
                    },
                ],
            },
            LocalModule {
                module_id: "aft".into(),
                module_version: "0.39.2".into(),
                concurrency: WireConcurrency::ModuleManaged,
                tools: vec![LocalTool {
                    name: "read".into(),
                    description: None,
                    execution_mode: WireExecutionMode::Pure,
                    schema: json!({"type": "object"}),
                }],
            },
        ]
    }

    #[test]
    fn snapshot_contains_only_exposed_tools_and_modules() {
        let peer = peer_with_expose(&[("stub", "stub_echo")]);
        let snapshot = build_snapshot(&local_catalog(), &peer);

        let modules = snapshot["modules"].as_array().unwrap();
        // aft has no exposed tools → absent entirely (invisible, not refused).
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0]["module_id"], "stub");
        let tools = modules[0]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "stub_echo");
        // stub_hidden must not leak in any field.
        assert!(!snapshot.to_string().contains("stub_hidden"));
    }

    #[test]
    fn deny_all_peer_gets_empty_snapshot() {
        let peer = peer_with_expose(&[]);
        let snapshot = build_snapshot(&local_catalog(), &peer);
        assert_eq!(snapshot["modules"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn own_snapshot_round_trips_through_translate() {
        let peer = peer_with_expose(&[("stub", "stub_echo"), ("aft", "read")]);
        let snapshot = build_snapshot(&local_catalog(), &peer);
        let body = serde_json::to_vec(&snapshot).unwrap();

        let translated = translate_snapshot(&body).expect("own snapshot translates");
        assert_eq!(translated.len(), 2);
        assert_eq!(translated[0].module_id, "stub");
        assert_eq!(
            translated[0].concurrency,
            WireConcurrency::StatelessParallel
        );
        assert_eq!(translated[0].tools[0].name, "stub_echo");
        assert_eq!(
            translated[0].tools[0].execution_mode,
            WireExecutionMode::Pure
        );
        assert_eq!(translated[1].module_id, "aft");
    }

    /// GOLDEN FUTURE-VOCABULARY FIXTURE (broker-demanded): a catalog from a
    /// hypothetical newer peer — unknown execution_mode variant, unknown
    /// concurrency, unknown role-like and top-level fields, module ids that
    /// violate v1 rules. The filtered typed result must build, keeping
    /// exactly the v1-understandable subset. This is the §6.5 property that
    /// gets exercised for real the first time one side upgrades first.
    #[test]
    fn future_vocabulary_catalog_translates_to_the_v1_subset() {
        let body = br#"{
          "modules": [
            {
              "module_id": "modern",
              "module_version": "9.0.0",
              "concurrency": "module_managed",
              "future_module_field": {"anything": [1, 2, 3]},
              "roles": ["tool_provider", "quantum_surface"],
              "tools": [
                {
                  "name": "classic_tool",
                  "execution_mode": "pure",
                  "schema": {"type": "object"},
                  "future_tool_field": true
                },
                {
                  "name": "streaming_tool",
                  "execution_mode": "resumable_stream",
                  "schema": {"type": "object"}
                },
                {
                  "name": "bad:name",
                  "execution_mode": "pure",
                  "schema": {}
                },
                {
                  "name": "mutator",
                  "description": "writes things",
                  "execution_mode": "mutating",
                  "schema": {"type": "object", "properties": {"x": {"type": "string"}}}
                }
              ]
            },
            {
              "module_id": "exotic",
              "module_version": "9.0.0",
              "concurrency": "hive_mind",
              "tools": [
                {"name": "t", "execution_mode": "pure", "schema": {}}
              ]
            },
            {
              "module_id": "fed:sneaky:injection",
              "module_version": "1.0.0",
              "concurrency": "serial",
              "tools": [
                {"name": "t", "execution_mode": "pure", "schema": {}}
              ]
            },
            "not-an-object-module",
            {
              "module_id": "all_tools_unknown",
              "module_version": "9.0.0",
              "concurrency": "serial",
              "tools": [
                {"name": "z", "execution_mode": "telepathic", "schema": {}}
              ]
            }
          ],
          "future_top_level_field": "ignored"
        }"#;

        let translated = translate_snapshot(body).expect("future vocabulary must not fail decode");

        // Only `modern` survives: `exotic` dropped (unknown concurrency),
        // the `fed:`-injection id dropped (identifier rules), the non-object
        // dropped, `all_tools_unknown` dropped (zero surviving tools).
        assert_eq!(translated.len(), 1);
        let modern = &translated[0];
        assert_eq!(modern.module_id, "modern");
        assert_eq!(modern.concurrency, WireConcurrency::ModuleManaged);

        // classic_tool + mutator survive; streaming_tool (unknown mode) and
        // bad:name (identifier) dropped.
        let names: Vec<&str> = modern.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["classic_tool", "mutator"]);
        assert_eq!(
            modern.tools[1].description.as_deref(),
            Some("writes things")
        );
        assert_eq!(modern.tools[1].schema["properties"]["x"]["type"], "string");
    }

    #[test]
    fn duplicate_module_ids_reject_the_whole_snapshot() {
        let body = br#"{
          "modules": [
            {"module_id": "m", "module_version": "1", "concurrency": "serial",
             "tools": [{"name": "a", "execution_mode": "pure", "schema": {}}]},
            {"module_id": "m", "module_version": "2", "concurrency": "serial",
             "tools": [{"name": "b", "execution_mode": "pure", "schema": {}}]}
          ]
        }"#;
        assert_eq!(
            translate_snapshot(body),
            Err(CatalogError::DuplicateModule {
                module_id: "m".to_string()
            })
        );
    }

    #[test]
    fn duplicate_tool_names_reject_the_whole_snapshot() {
        let body = br#"{
          "modules": [
            {"module_id": "m", "module_version": "1", "concurrency": "serial",
             "tools": [
               {"name": "a", "execution_mode": "pure", "schema": {}},
               {"name": "a", "execution_mode": "mutating", "schema": {}}
             ]}
          ]
        }"#;
        assert_eq!(
            translate_snapshot(body),
            Err(CatalogError::DuplicateTool {
                module_id: "m".to_string(),
                tool: "a".to_string()
            })
        );
    }

    #[test]
    fn snapshot_with_duplicate_json_keys_is_rejected_at_parse() {
        // §5.0 applies to catalog bodies: an entry using duplicate keys to
        // present different surfaces to different parsers dies at the door.
        let body = br#"{
          "modules": [
            {"module_id": "m", "module_id": "m2", "module_version": "1",
             "concurrency": "serial",
             "tools": [{"name": "a", "execution_mode": "pure", "schema": {}}]}
          ]
        }"#;
        assert!(matches!(
            translate_snapshot(body),
            Err(CatalogError::Json(StrictJsonError::DuplicateKey { .. }))
        ));
    }

    #[test]
    fn missing_modules_array_is_rejected() {
        assert_eq!(
            translate_snapshot(br#"{"not_modules": []}"#),
            Err(CatalogError::MissingModules)
        );
    }
}
