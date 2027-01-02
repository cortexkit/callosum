//! Catalog snapshot: exposure filtering + raw-document translation
//! (fed-wire §7; design §6.5 — filter/translate BEFORE typed decode).
//!
//! Two directions, one module:
//! - [`build_snapshot_with_exposure`] (serving side of future calls): produce the exposed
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

use std::collections::{BTreeMap, HashSet};

use serde_json::{json, Map, Value};

use crate::profile::{valid_identifier, valid_operation_name, ExposeEntry, Peer};
use crate::strict_json::{self, StrictJsonError};

mod json_document;
pub use json_document::JsonDocument;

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
/// value drops the MODULE at translation when a tool surface is present.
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

/// Wire vocabulary for management operation mutability (fed-wire §7.1 r4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireOpKind {
    Query,
    Mutate,
}

impl WireOpKind {
    fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "query" => Self::Query,
            "mutate" => Self::Mutate,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Mutate => "mutate",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ManagementSurface {
    pub operations: Vec<ManagementOp>,
    pub config_schema: JsonDocument,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagementOp {
    pub name: String,
    pub kind: WireOpKind,
    /// The valid raw-payload limit advertised for this unary operation, if any.
    pub payload_max_bytes: Option<u64>,
}

/// A translated (already filtered) remote module entry.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteModule {
    pub module_id: String,
    pub module_version: String,
    pub provides: Vec<String>,
    pub concurrency: Option<WireConcurrency>,
    pub tools: Vec<RemoteTool>,
    pub management: Option<ManagementSurface>,
    /// Watch deliveries accepted for this negotiated session; absent entries are unary.
    pub operation_delivery: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RemoteTool {
    pub name: String,
    pub description: Option<String>,
    pub execution_mode: WireExecutionMode,
    /// JSON schema, carried verbatim (never interpreted here).
    pub schema: JsonDocument,
}

/// What the serving side knows about one local module when building a
/// snapshot. The caller (fed-module) assembles these from its subc catalog.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalModule {
    pub module_id: String,
    pub module_version: String,
    pub provides: Vec<String>,
    pub concurrency: Option<WireConcurrency>,
    pub tools: Vec<LocalTool>,
    pub management: Option<ManagementSurface>,
    /// Management route capacity is independent of the tool provider's capacity.
    /// Use serial when the local catalog supplies no management concurrency.
    pub management_concurrency: WireConcurrency,
    /// Open delivery vocabulary keyed by management operation name. Missing
    /// entries are unary; unknown values are retained but are not subscribable.
    pub operation_delivery: BTreeMap<String, String>,
    /// Raw-payload limits (`max_bytes`) keyed by management operation name,
    /// from the module's `operation_payload` declaration. Only an entry that
    /// [`LocalModule::payload_max_bytes`] accepts is ever used.
    pub operation_payload: BTreeMap<String, u64>,
}

/// The largest `max_bytes` a module may declare for one operation (8 MiB),
/// subc-protocol's `framed_body::MAX_DECLARED_PAYLOAD_BYTES`. fed-core has no
/// subc dependency, so fed-module's tests pin the two values equal.
pub const MAX_DECLARED_PAYLOAD_BYTES: u64 = 8_388_608;

impl LocalModule {
    /// The payload limit of `op`, when it accepts framed calls: a declared
    /// management operation that is not a watch, with a limit from 1 byte to
    /// [`MAX_DECLARED_PAYLOAD_BYTES`]. The daemon validates declarations at
    /// HELLO; one that slips through anyway counts as no declaration.
    pub fn payload_max_bytes(&self, op: &str) -> Option<u64> {
        let max_bytes = *self.operation_payload.get(op)?;
        let declared_operation = self.management.as_ref().is_some_and(|surface| {
            surface
                .operations
                .iter()
                .any(|operation| operation.name == op)
        });
        ((1..=MAX_DECLARED_PAYLOAD_BYTES).contains(&max_bytes)
            && declared_operation
            && !self.is_watch_operation(op))
        .then_some(max_bytes)
    }
}

impl LocalModule {
    /// A delivery marker is subscribable only for a management query.
    pub fn is_watch_operation(&self, op: &str) -> bool {
        self.operation_delivery
            .get(op)
            .is_some_and(|delivery| delivery == "watch")
            && self.management.as_ref().is_some_and(|surface| {
                surface
                    .operations
                    .iter()
                    .any(|operation| operation.name == op && operation.kind == WireOpKind::Query)
            })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LocalTool {
    pub name: String,
    pub description: Option<String>,
    pub execution_mode: WireExecutionMode,
    pub schema: JsonDocument,
}

/// Serving side (§7.2 before-send): the exposed snapshot body for `peer`.
///
/// Only surfaces in the effective exposure appear, read through the same
/// optional org-grant authority as inbound authorization. Modules with zero
/// exposed tools AND zero exposed operations are absent entirely.
/// `management` is omitted without `mgmt-v1`; watch queries are omitted
/// without negotiated `subscribe-v1`. An operation's `payload` declaration is
/// shown only with negotiated `framed-calls-v1`, so every other session gets
/// the same bytes as before payload declarations existed.
/// Both class flags come from the current local roster, not the peer's name or
/// hello. Computers receive `management.config_schema` for re-export; phones,
/// simulators and apps receive module capability words for discovery.
// Negotiated features and roster flags stay separate policy inputs.
#[allow(clippy::too_many_arguments)]
pub fn build_snapshot_with_exposure(
    local: &[LocalModule],
    peer: &Peer,
    verified: bool,
    static_expose: &[ExposeEntry],
    org_grant_exposure: Option<&[ExposeEntry]>,
    peer_mgmt_v1: bool,
    peer_subscribe_v1: bool,
    peer_framed_calls_v1: bool,
    peer_is_computer: bool,
    peer_receives_provides: bool,
) -> Value {
    let exposed_modules = peer.exposed_modules(verified, static_expose, org_grant_exposure);
    let mut modules = Vec::new();
    for module in local {
        if !exposed_modules.contains(module.module_id.as_str()) {
            continue;
        }

        // fed-wire §7.1 sends a tool list only together with its concurrency
        // class, and a receiver drops a module whose tools arrive without one.
        // So a local module that lacks the class advertises no tools (its
        // operations may still go out) instead of a list the peer would
        // discard or a module this side would have to fail on.
        let tool_surface = module.concurrency.and_then(|concurrency| {
            let tools: Vec<Value> = module
                .tools
                .iter()
                .filter(|tool| {
                    peer.exposes_tool(
                        &module.module_id,
                        &tool.name,
                        verified,
                        static_expose,
                        org_grant_exposure,
                    )
                })
                .map(|tool| {
                    let mut obj = Map::new();
                    obj.insert("name".into(), Value::String(tool.name.clone()));
                    if let Some(description) = &tool.description {
                        obj.insert("description".into(), Value::String(description.clone()));
                    }
                    obj.insert(
                        "execution_mode".into(),
                        Value::String(tool.execution_mode.as_str().into()),
                    );
                    obj.insert("schema".into(), tool.schema.to_value());
                    Value::Object(obj)
                })
                .collect();
            (!tools.is_empty()).then_some((concurrency, tools))
        });

        let management = if peer_mgmt_v1 {
            module.management.as_ref().and_then(|surface| {
                let operations: Vec<Value> = surface
                    .operations
                    .iter()
                    .filter(|op| {
                        (!module.is_watch_operation(&op.name)
                            || (peer_subscribe_v1
                                && module.management_concurrency != WireConcurrency::Serial))
                            && peer.exposes_operation(
                                &module.module_id,
                                &op.name,
                                verified,
                                static_expose,
                                org_grant_exposure,
                            )
                    })
                    .map(|op| {
                        let mut operation = json!({
                            "name": op.name,
                            "kind": op.kind.as_str(),
                        });
                        if module.is_watch_operation(&op.name) {
                            operation["delivery"] = json!("watch");
                        }
                        if peer_framed_calls_v1 {
                            if let Some(max_bytes) = module.payload_max_bytes(&op.name) {
                                operation["payload"] = json!({ "max_bytes": max_bytes });
                            }
                        }
                        operation
                    })
                    .collect();
                if operations.is_empty() {
                    None
                } else {
                    let mut management = json!({
                        "operations": operations,
                    });
                    // Only computers re-export the schema into a local manifest.
                    // Other clients need the operations, not module-authored
                    // schema numbers that their strict fed JSON parser may reject.
                    if peer_is_computer {
                        management["config_schema"] = surface.config_schema.to_value();
                    }
                    Some(management)
                }
            })
        } else {
            None
        };

        if tool_surface.is_none() && management.is_none() {
            continue;
        }

        let mut obj = Map::new();
        obj.insert("module_id".into(), Value::String(module.module_id.clone()));
        obj.insert(
            "module_version".into(),
            Value::String(module.module_version.clone()),
        );
        if let Some((concurrency, tools)) = tool_surface {
            obj.insert(
                "concurrency".into(),
                Value::String(concurrency.as_str().into()),
            );
            obj.insert("tools".into(), Value::Array(tools));
        }
        if let Some(management) = management {
            obj.insert("management".into(), management);
        }
        if peer_receives_provides {
            let mut words: Vec<_> = module
                .provides
                .iter()
                .map(String::as_str)
                .filter(|word| valid_provides_word(word))
                .collect();
            words.sort_unstable();
            words.dedup();
            words.truncate(MAX_PROVIDES_WORDS);
            if !words.is_empty() {
                obj.insert("provides".into(), json!(words));
            }
        }
        modules.push(Value::Object(obj));
    }
    json!({ "modules": modules })
}

const MAX_PROVIDES_WORDS: usize = 256;

fn valid_provides_word(word: &str) -> bool {
    (1..=128).contains(&word.len()) && word.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Negotiated receive-side features that may be retained in a peer catalog.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CatalogNegotiation {
    pub subscriptions: bool,
}

/// Receiving side (§7.2 before-typed-decode): parse, filter, and translate a
/// peer's snapshot body.
///
/// Drop rules (fed-wire §7.1–§7.2):
/// - unknown FIELDS anywhere → ignored (additive evolution),
/// - unknown `execution_mode` / non-string name / bad identifier → drop TOOL,
/// - unknown `kind` / non-string name / bad operation name / unsupported
///   `delivery` → drop OPERATION (watch queries require subscriptions),
/// - `confirm` present with a value other than true → drop OPERATION (true is
///   accepted but not retained),
/// - `payload` on a watch or with an invalid limit → treat the declaration as
///   absent, leaving the operation's other catalog fields unchanged,
/// - unknown `concurrency` / bad module_id / invalid conditional tool shape /
///   non-object shape → drop MODULE,
/// - duplicate module_ids (all copies) / duplicate tool or operation names /
///   more than 256 surviving operations → drop MODULE, never the snapshot.
pub fn translate_snapshot(
    body: &[u8],
    negotiation: CatalogNegotiation,
) -> Result<Vec<RemoteModule>, CatalogError> {
    // Take the document apart so the parsed trees can be freed as schemas
    // are converted to compact text.
    let Value::Object(mut root) = strict_json::parse(body).map_err(CatalogError::Json)? else {
        unreachable!("strict parse guarantees an object");
    };
    let Some(Value::Array(modules_raw)) = root.remove("modules") else {
        return Err(CatalogError::MissingModules);
    };

    // Count ids before surface filtering so an unusable duplicate cannot make
    // another entry with the same id win by position.
    let mut seen_module_ids = HashSet::new();
    let mut duplicate_module_ids = HashSet::new();
    for module_id in modules_raw
        .iter()
        .filter_map(|entry| entry.get("module_id").and_then(Value::as_str))
    {
        if !seen_module_ids.insert(module_id) {
            duplicate_module_ids.insert(module_id.to_owned());
        }
    }
    let mut modules = Vec::new();

    'module: for entry in modules_raw {
        let Value::Object(mut obj) = entry else {
            tracing::warn!("catalog: dropping a module entry that is not an object");
            continue; // non-object module entry: drop module
        };
        let Some(module_id) = obj
            .get("module_id")
            .and_then(Value::as_str)
            .filter(|id| valid_identifier(id))
            .map(str::to_owned)
        else {
            tracing::warn!("catalog: dropping a module entry with an invalid module_id");
            continue;
        };
        if duplicate_module_ids.contains(&module_id) {
            tracing::warn!(module_name = %module_id,
                "catalog: dropping a module with a duplicate module_id");
            continue;
        }

        let module_version = obj
            .get("module_version")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();

        let tools_present = obj.contains_key("tools");
        let concurrency_present = obj.contains_key("concurrency");
        // An empty `tools` array carries no tool surface (fed-wire §7.1), so
        // without `concurrency` it is read as no tools at all and any
        // management surface stands alone.
        let empty_tools_alone = !concurrency_present
            && obj
                .get("tools")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty);
        let (concurrency, tools) = if (tools_present || concurrency_present) && !empty_tools_alone {
            let Some(concurrency) = obj
                .get("concurrency")
                .and_then(Value::as_str)
                .and_then(WireConcurrency::from_str)
            else {
                tracing::warn!(module_name = %module_id,
                    "catalog: dropping a module with missing or unknown concurrency");
                continue; // concurrency is required with the tool surface
            };
            let Some(Value::Array(tools_raw)) = obj.remove("tools") else {
                tracing::warn!(module_name = %module_id,
                    "catalog: dropping a module whose tools are not an array");
                continue;
            };
            let mut seen_tool_names: HashSet<String> = HashSet::new();
            let mut tools = Vec::new();
            for tool in tools_raw {
                let Value::Object(mut tool_obj) = tool else {
                    continue; // non-object tool: drop tool
                };
                let Some(name) = tool_obj.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if !valid_identifier(name) {
                    continue;
                }
                let name = name.to_owned();
                if !seen_tool_names.insert(name.clone()) {
                    tracing::warn!(module_name = %module_id, tool_name = %name,
                        "catalog: dropping a module with a duplicate tool name");
                    continue 'module;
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
                let schema = tool_obj
                    .remove("schema")
                    .map(Into::into)
                    .unwrap_or_default();
                tools.push(RemoteTool {
                    name,
                    description,
                    execution_mode,
                    schema,
                });
            }
            let concurrency = if tools.is_empty() {
                None
            } else {
                Some(concurrency)
            };
            (concurrency, tools)
        } else {
            (None, Vec::new())
        };

        let mut operation_delivery = BTreeMap::new();
        let management = if let Some(raw_management) = obj.get_mut("management") {
            if let Some(management_obj) = raw_management.as_object_mut() {
                if let Some(operations_raw) =
                    management_obj.get("operations").and_then(Value::as_array)
                {
                    let mut seen_operations: HashSet<String> = HashSet::new();
                    let mut operations = Vec::new();
                    for operation in operations_raw {
                        let Some(operation_obj) = operation.as_object() else {
                            continue; // non-object op: drop op
                        };
                        let Some(name) = operation_obj.get("name").and_then(Value::as_str) else {
                            continue;
                        };
                        if !valid_operation_name(name) {
                            continue;
                        }
                        if !seen_operations.insert(name.to_string()) {
                            tracing::warn!(module_name = %module_id, operation = %name,
                                "catalog: dropping a module with a duplicate operation name");
                            continue 'module;
                        }
                        let watch = match operation_obj.get("delivery") {
                            None => false,
                            Some(Value::String(delivery))
                                if negotiation.subscriptions && delivery == "watch" =>
                            {
                                true
                            }
                            Some(_) => continue,
                        };
                        if watch
                            && operation_obj.get("kind").and_then(Value::as_str) != Some("query")
                        {
                            continue;
                        }
                        if operation_obj
                            .get("confirm")
                            .is_some_and(|confirm| confirm != &Value::Bool(true))
                        {
                            continue;
                        }
                        let Some(kind) = operation_obj
                            .get("kind")
                            .and_then(Value::as_str)
                            .and_then(WireOpKind::from_str)
                        else {
                            continue; // unknown kind: drop op
                        };
                        operations.push(ManagementOp {
                            name: name.to_string(),
                            kind,
                            payload_max_bytes: operation_obj
                                .get("payload")
                                .and_then(|payload| payload.get("max_bytes"))
                                .and_then(Value::as_u64)
                                .filter(|max| {
                                    !watch && (1..=MAX_DECLARED_PAYLOAD_BYTES).contains(max)
                                }),
                        });
                        if watch {
                            operation_delivery.insert(name.to_string(), "watch".to_string());
                        }
                    }
                    if operations.len() > CLASS_A_OPERATIONS_PER_MODULE {
                        tracing::warn!(module_name = %module_id,
                            "catalog: dropping a module with more than 256 operations");
                        continue 'module;
                    }
                    if operations.is_empty() {
                        None
                    } else {
                        Some(ManagementSurface {
                            operations,
                            config_schema: management_obj
                                .remove("config_schema")
                                .map(Into::into)
                                .unwrap_or_default(),
                        })
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if tools.is_empty() && management.is_none() {
            tracing::warn!(module_name = %module_id,
                "catalog: dropping a module without a usable surface");
            continue;
        }

        let provides = match obj.remove("provides") {
            Some(Value::Array(words)) => words
                .into_iter()
                .take(MAX_PROVIDES_WORDS)
                .filter_map(|word| match word {
                    Value::String(word) if valid_provides_word(&word) => Some(word),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        modules.push(RemoteModule {
            module_id,
            module_version,
            provides,
            concurrency,
            tools,
            management,
            operation_delivery,
        });
    }
    Ok(modules)
}

pub const CLASS_A_MODULES_PER_PEER: usize = 64;
pub const CLASS_A_TOOLS_PER_MODULE: usize = 256;
pub const CLASS_A_OPERATIONS_PER_MODULE: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogCapViolation {
    pub dimension: &'static str,
    pub observed: usize,
    pub limit: usize,
}

impl std::fmt::Display for CatalogCapViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "dimension={} observed={} limit={}",
            self.dimension, self.observed, self.limit
        )
    }
}

/// Check the filtered catalog's module and surface counts against wire limits.
/// The translator already drops individual modules over the operations cap.
pub fn validate_class_a(modules: &[RemoteModule]) -> Result<(), CatalogCapViolation> {
    validate_class_a_counts(
        modules.len(),
        modules.iter().map(|module| {
            (
                module.tools.len(),
                module
                    .management
                    .as_ref()
                    .map_or(0, |surface| surface.operations.len()),
            )
        }),
    )
}

/// Check the wire limits from module and per-module tool and operation counts.
pub fn validate_class_a_counts(
    module_count: usize,
    counts: impl Iterator<Item = (usize, usize)>,
) -> Result<(), CatalogCapViolation> {
    if module_count > CLASS_A_MODULES_PER_PEER {
        return Err(CatalogCapViolation {
            dimension: "modules_per_peer",
            observed: module_count,
            limit: CLASS_A_MODULES_PER_PEER,
        });
    }
    for (tools, operations) in counts {
        if tools > CLASS_A_TOOLS_PER_MODULE {
            return Err(CatalogCapViolation {
                dimension: "tools_per_module",
                observed: tools,
                limit: CLASS_A_TOOLS_PER_MODULE,
            });
        }
        if operations > CLASS_A_OPERATIONS_PER_MODULE {
            return Err(CatalogCapViolation {
                dimension: "operations_per_module",
                observed: operations,
                limit: CLASS_A_OPERATIONS_PER_MODULE,
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    Json(StrictJsonError),
    MissingModules,
    ClassA(CatalogCapViolation),
}

impl std::fmt::Display for CatalogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(e) => write!(f, "catalog json: {e}"),
            Self::MissingModules => write!(f, "catalog body missing 'modules' array"),
            Self::ClassA(violation) => write!(f, "catalog exceeds a Class-A limit: {violation}"),
        }
    }
}

impl std::error::Error for CatalogError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translate_snapshot_retains_only_valid_unary_payload_declarations() {
        let body = br#"{"modules":[{"module_id":"upload","management":{"operations":[
            {"name":"chunk","kind":"mutate","payload":{"max_bytes":8388608}},
            {"name":"zero","kind":"query","payload":{"max_bytes":0}},
            {"name":"huge","kind":"query","payload":{"max_bytes":8388609}},
            {"name":"wrong_type","kind":"query","payload":{"max_bytes":"4"}},
            {"name":"watch","kind":"query","delivery":"watch","payload":{"max_bytes":4}}
        ]}}]}"#;
        let modules = translate_snapshot(
            body,
            CatalogNegotiation {
                subscriptions: true,
            },
        )
        .unwrap();
        let ops = &modules[0].management.as_ref().unwrap().operations;
        assert_eq!(
            ops.iter()
                .map(|op| op.payload_max_bytes)
                .collect::<Vec<_>>(),
            vec![Some(MAX_DECLARED_PAYLOAD_BYTES), None, None, None, None]
        );
    }
    use crate::identity::DeviceKeypair;
    use crate::profile::Profile;

    fn peer_with_expose(expose_json: &[&str]) -> Peer {
        let own = DeviceKeypair::generate().unwrap().public();
        let peer_hex = DeviceKeypair::generate().unwrap().public().to_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [ {} ] }} }},
              "peers": [
                {{ "name": "p", "public_key_hex": "{peer_hex}",
                   "expose_profile": "phone",
                   "bind_identity": {{ "project_root": "/a", "session": "s" }} }}
              ]
            }}"#,
            expose_json.join(", ")
        );
        let mut profile = Profile::parse(&json, own).unwrap();
        profile.peers.remove(0)
    }

    /// The snapshot under the peer's own static exposure and no org grant,
    /// which is what most of these tests need.
    fn build_snapshot(
        local: &[LocalModule],
        peer: &Peer,
        verified: bool,
        peer_mgmt_v1: bool,
        peer_subscribe_v1: bool,
    ) -> Value {
        build_snapshot_with_exposure(
            local,
            peer,
            verified,
            &peer.expose,
            None,
            peer_mgmt_v1,
            peer_subscribe_v1,
            false,
            true,
            false,
        )
    }

    fn local_catalog() -> Vec<LocalModule> {
        vec![
            LocalModule {
                provides: Vec::new(),
                module_id: "stub".into(),
                management_concurrency: WireConcurrency::Serial,
                operation_payload: Default::default(),
                operation_delivery: Default::default(),
                module_version: "1.0.0".into(),
                concurrency: Some(WireConcurrency::StatelessParallel),
                tools: vec![
                    LocalTool {
                        name: "stub_echo".into(),
                        description: Some("echoes".into()),
                        execution_mode: WireExecutionMode::Pure,
                        schema: json!({"type": "object"}).into(),
                    },
                    LocalTool {
                        name: "stub_hidden".into(),
                        description: None,
                        execution_mode: WireExecutionMode::Unfenceable,
                        schema: json!({"type": "object"}).into(),
                    },
                ],
                management: Some(ManagementSurface {
                    operations: vec![
                        ManagementOp {
                            payload_max_bytes: None,
                            name: "usage.get".into(),
                            kind: WireOpKind::Query,
                        },
                        ManagementOp {
                            payload_max_bytes: None,
                            name: "usage.reset".into(),
                            kind: WireOpKind::Mutate,
                        },
                    ],
                    config_schema:
                        json!({"type": "object", "properties": {"limit": {"type": "integer"}}})
                            .into(),
                }),
            },
            LocalModule {
                provides: Vec::new(),
                module_id: "aft".into(),
                management_concurrency: WireConcurrency::Serial,
                operation_payload: Default::default(),
                operation_delivery: Default::default(),
                module_version: "0.39.2".into(),
                concurrency: Some(WireConcurrency::ModuleManaged),
                tools: vec![LocalTool {
                    name: "read".into(),
                    description: None,
                    execution_mode: WireExecutionMode::Pure,
                    schema: json!({"type": "object"}).into(),
                }],
                management: None,
            },
            LocalModule {
                provides: Vec::new(),
                module_id: "quota".into(),
                management_concurrency: WireConcurrency::Serial,
                operation_payload: Default::default(),
                operation_delivery: Default::default(),
                module_version: "2.0.0".into(),
                concurrency: None,
                tools: vec![],
                management: Some(ManagementSurface {
                    operations: vec![ManagementOp {
                        payload_max_bytes: None,
                        name: "usage.get".into(),
                        kind: WireOpKind::Query,
                    }],
                    config_schema:
                        json!({"type": "object", "properties": {"window": {"type": "string"}}})
                            .into(),
                }),
            },
        ]
    }

    #[test]
    fn snapshot_contains_only_exposed_tools_and_modules() {
        let peer = peer_with_expose(&[r#"{ "module": "stub", "tool": "stub_echo" }"#]);
        let snapshot = build_snapshot(&local_catalog(), &peer, true, true, false);

        let modules = snapshot["modules"].as_array().unwrap();
        // aft has no exposed tools and no management exposure → absent entirely.
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0]["module_id"], "stub");
        let tools = modules[0]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "stub_echo");
        assert!(modules[0].get("management").is_none());
        // stub_hidden must not leak in any field.
        assert!(!snapshot.to_string().contains("stub_hidden"));
    }

    fn app_snapshot(local: &[LocalModule], peer: &Peer, verified: bool) -> Value {
        build_snapshot_with_exposure(
            local,
            peer,
            verified,
            &peer.expose,
            None,
            true,
            false,
            false,
            false,
            true,
        )
    }

    #[test]
    fn catalog_provides_sender_sorts_deduplicates_and_bounds_words() {
        let peer = peer_with_expose(&[r#"{ "module": "stub", "tool": "stub_echo" }"#]);
        let mut local = local_catalog();
        let baseline = serde_json::to_vec(&app_snapshot(&local, &peer, true)).unwrap();
        let longest = "z".repeat(128);
        local[0].provides = vec![
            "".into(),
            "a b".into(),
            "a\tb".into(),
            "non-ascii-é".into(),
            "\x7f".into(),
            "z".repeat(129),
        ];
        assert_eq!(
            serde_json::to_vec(&app_snapshot(&local, &peer, true)).unwrap(),
            baseline
        );

        local[0].provides.extend([
            longest.clone(),
            "person-wrote/v1".into(),
            "!".into(),
            "person-wrote/v1".into(),
        ]);
        assert_eq!(
            app_snapshot(&local, &peer, true)["modules"][0]["provides"],
            json!(["!", "person-wrote/v1", longest])
        );
        assert_eq!(app_snapshot(&local, &peer, false), json!({"modules": []}));
        let blocked = peer_with_expose(&[r#"{ "module": "stub", "tool": "not-present" }"#]);
        assert_eq!(app_snapshot(&local, &blocked, true), json!({"modules": []}));

        local[0]
            .provides
            .extend((0..270).rev().map(|n| format!("word-{n:03}")));
        let sent = app_snapshot(&local, &peer, true);
        let words = sent["modules"][0]["provides"].as_array().unwrap();
        assert_eq!(words.len(), 256);
        assert_eq!(words[0], "!");
        assert_eq!(words[1], "person-wrote/v1");
        assert_eq!(words[2], "word-000");
        assert_eq!(words[255], "word-253");
    }

    #[test]
    fn catalog_provides_receiver_ignores_invalid_members_entries_and_excess_entries() {
        let peer = peer_with_expose(&[r#"{ "module": "stub", "tool": "stub_echo" }"#]);
        let baseline = app_snapshot(&local_catalog(), &peer, true);
        let translate = |body: &Value| {
            let modules = translate_snapshot(
                &serde_json::to_vec(body).unwrap(),
                CatalogNegotiation::default(),
            )
            .unwrap();
            assert_eq!(modules.len(), 1);
            assert_eq!(modules[0].module_id, "stub");
            assert_eq!(modules[0].tools[0].name, "stub_echo");
            modules.into_iter().next().unwrap().provides
        };
        assert!(translate(&baseline).is_empty());

        let mut with_words = baseline;
        with_words["modules"][0]["provides"] = json!("person-wrote/v1");
        assert!(translate(&with_words).is_empty());
        with_words["modules"][0]["provides"] = json!([
            null,
            {},
            1,
            "",
            "bad word",
            "ü",
            "x".repeat(129),
            "person-wrote/v1"
        ]);
        assert_eq!(translate(&with_words), ["person-wrote/v1"]);

        let mut entries = vec![Value::Null; 255];
        entries.extend([json!("person-wrote/v1"), json!("too-late/v1")]);
        with_words["modules"][0]["provides"] = Value::Array(entries);
        assert_eq!(translate(&with_words), ["person-wrote/v1"]);
    }

    #[test]
    fn catalog_provides_vectors_match_production() {
        let peer = peer_with_expose(&[r#"{ "module": "fixture-module", "tool": "stub_echo" }"#]);
        let mut no_words = local_catalog();
        no_words[0].module_id = "fixture-module".into();
        let mut has_words = no_words.clone();
        has_words[0].provides = ["wake-agent/v1", "person-wrote/v1", "wake-agent/v1"]
            .map(str::to_owned)
            .into();
        let phone = app_snapshot(&has_words, &peer, true);
        let app = app_snapshot(&has_words, &peer, true);
        let computer = build_snapshot(&has_words, &peer, true, true, false);
        let empty = app_snapshot(&no_words, &peer, true);
        assert_eq!(
            serde_json::to_vec(&computer).unwrap(),
            serde_json::to_vec(&empty).unwrap()
        );
        let cases = json!({"cases": [
            {"name": "phone", "peer_class": "phone", "body": phone},
            {"name": "desktop_app", "peer_class": "app", "body": app},
            {"name": "computer", "peer_class": "computer", "body": computer},
            {"name": "module_without_words", "peer_class": "phone", "body": empty}
        ]});
        let mut bytes = serde_json::to_vec_pretty(&cases).unwrap();
        bytes.push(b'\n');
        if let Some(output) = std::env::var_os("CATALOG_PROVIDES_VECTOR_OUTPUT") {
            let output = std::path::PathBuf::from(output);
            std::fs::create_dir_all(&output).unwrap();
            std::fs::write(output.join("cases.json"), &bytes).unwrap();
        } else {
            assert_eq!(
                bytes,
                include_bytes!("../../../test-vectors/catalog-provides-v1/cases.json").as_slice()
            );
        }
    }

    #[test]
    fn computer_class_gates_only_management_config_schema() {
        let peer = peer_with_expose(&[
            r#"{ "module": "stub", "tool": "stub_echo" }"#,
            r#"{ "module": "stub", "operation": "usage.get" }"#,
        ]);
        let mut local = local_catalog();
        let config_schema = json!({"minimum": 0, "maximum": 9_007_199_254_740_991_u64});
        let tool_schema = json!({
            "properties": {"name": {"default": "literal \\\" -0.0"}, "threshold": {"minimum": -0.0}},
            "examples": [0.12345678901234568_f64, f64::MAX, f64::MIN_POSITIVE, u64::MAX],
            "type": "object",
        });
        local[0].management.as_mut().unwrap().config_schema = (&config_schema).into();
        local[0].tools[0].schema = (&tool_schema).into();
        let snapshot = |computer| {
            build_snapshot_with_exposure(
                &local,
                &peer,
                true,
                &peer.expose,
                None,
                true,
                true,
                false,
                computer,
                !computer,
            )
        };
        let computer = snapshot(true);
        let other = snapshot(false);
        assert_eq!(
            computer["modules"][0]["management"]["config_schema"].to_string(),
            config_schema.to_string()
        );
        assert!(other["modules"][0]["management"]
            .get("config_schema")
            .is_none());
        assert_eq!(
            other["modules"][0]["tools"],
            computer["modules"][0]["tools"]
        );
        assert_eq!(
            other["modules"][0]["tools"][0]["schema"].to_string(),
            tool_schema.to_string()
        );
        assert_eq!(
            other["modules"][0]["management"]["operations"],
            computer["modules"][0]["management"]["operations"]
        );
    }

    #[test]
    fn dynamic_exposure_filters_each_capability_and_includes_org_only_modules() {
        let peer = peer_with_expose(&[
            r#"{ "module": "stub", "tool": "stub_hidden" }"#,
            r#"{ "module": "stub", "operation": "usage.reset" }"#,
        ]);
        let org_grant_exposure = vec![
            ExposeEntry::Tool {
                module: "stub".into(),
                tool: "stub_echo".into(),
            },
            ExposeEntry::Operation {
                module: "stub".into(),
                operation: "usage.get".into(),
            },
            ExposeEntry::Tool {
                module: "aft".into(),
                tool: "read".into(),
            },
        ];

        let snapshot = build_snapshot_with_exposure(
            &local_catalog(),
            &peer,
            true,
            &peer.expose,
            Some(&org_grant_exposure),
            true,
            false,
            false,
            true,
            false,
        );
        let modules = snapshot["modules"].as_array().unwrap();

        assert_eq!(modules.len(), 2);
        assert_eq!(modules[0]["module_id"], "stub");
        assert_eq!(modules[0]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(modules[0]["tools"][0]["name"], "stub_echo");
        let operations = modules[0]["management"]["operations"].as_array().unwrap();
        assert_eq!(operations.len(), 1);
        assert_eq!(operations[0]["name"], "usage.get");
        assert_eq!(modules[1]["module_id"], "aft");
        assert_eq!(modules[1]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(modules[1]["tools"][0]["name"], "read");
        let snapshot_json = snapshot.to_string();
        assert!(!snapshot_json.contains("stub_hidden"));
        assert!(!snapshot_json.contains("usage.reset"));
    }

    #[test]
    fn explicit_static_exposure_overrides_boot_peer_for_catalog() {
        let peer = peer_with_expose(&[r#"{ "module": "stub", "tool": "stub_echo" }"#]);
        let empty = build_snapshot_with_exposure(
            &local_catalog(),
            &peer,
            true,
            &[],
            None,
            true,
            false,
            false,
            true,
            false,
        );
        assert!(empty["modules"].as_array().unwrap().is_empty());
        let peer = peer_with_expose(&[]);
        let live = [ExposeEntry::Tool {
            module: "stub".into(),
            tool: "stub_echo".into(),
        }];
        let snapshot = build_snapshot_with_exposure(
            &local_catalog(),
            &peer,
            true,
            &live,
            None,
            true,
            false,
            false,
            true,
            false,
        );
        assert_eq!(snapshot["modules"][0]["tools"][0]["name"], "stub_echo");
    }

    #[test]
    fn deny_all_peer_gets_empty_snapshot() {
        let peer = peer_with_expose(&[]);
        let snapshot = build_snapshot(&local_catalog(), &peer, true, true, false);
        assert_eq!(snapshot["modules"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn unverified_peer_with_authored_expose_still_gets_an_empty_snapshot() {
        let own = DeviceKeypair::generate().unwrap().public();
        let peer_hex = DeviceKeypair::generate().unwrap().public().to_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "expose_profiles": {{ "phone": {{ "expose": [ {{ "module": "stub", "tool": "stub_echo" }} ] }} }},
              "peers": [
                {{
                  "name": "p",
                  "public_key_hex": "{peer_hex}",
                   "expose_profile": "phone",
                  "bind_identity": {{ "project_root": "/a", "session": "s" }}
                }}
              ]
            }}"#
        );

        let mut profile = Profile::parse(&json, own).unwrap();
        let peer = profile.peers.remove(0);
        let snapshot = build_snapshot(&local_catalog(), &peer, false, true, false);
        assert!(peer.exposed_modules(false, &peer.expose, None).is_empty());
        assert_eq!(snapshot["modules"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn management_snapshot_is_feature_gated_and_management_only_modules_can_survive() {
        let peer = peer_with_expose(&[
            r#"{ "module": "stub", "tool": "stub_echo" }"#,
            r#"{ "module": "quota", "operation": "usage.get" }"#,
        ]);

        let without_mgmt = build_snapshot(&local_catalog(), &peer, true, false, false);
        let without_mgmt_modules = without_mgmt["modules"].as_array().unwrap();
        assert_eq!(without_mgmt_modules.len(), 1);
        assert_eq!(without_mgmt_modules[0]["module_id"], "stub");
        assert!(without_mgmt_modules[0].get("management").is_none());

        let with_mgmt = build_snapshot(&local_catalog(), &peer, true, true, false);
        let modules = with_mgmt["modules"].as_array().unwrap();
        assert_eq!(modules.len(), 2);
        assert_eq!(modules[0]["module_id"], "stub");
        assert_eq!(modules[1]["module_id"], "quota");
        assert!(modules[1].get("concurrency").is_none());
        assert!(modules[1].get("tools").is_none());
        assert_eq!(
            modules[1]["management"]["operations"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn own_snapshot_round_trips_through_translate() {
        let peer = peer_with_expose(&[
            r#"{ "module": "stub", "tool": "stub_echo" }"#,
            r#"{ "module": "stub", "operation": "usage.get" }"#,
            r#"{ "module": "aft", "tool": "read" }"#,
            r#"{ "module": "quota", "operation": "usage.get" }"#,
        ]);
        let snapshot = build_snapshot(&local_catalog(), &peer, true, true, false);
        let body = serde_json::to_vec(&snapshot).unwrap();

        let translated = translate_snapshot(&body, CatalogNegotiation::default())
            .expect("own snapshot translates");
        assert_eq!(translated.len(), 3);
        assert_eq!(translated[0].module_id, "stub");
        assert_eq!(
            translated[0].concurrency,
            Some(WireConcurrency::StatelessParallel)
        );
        assert_eq!(translated[0].tools[0].name, "stub_echo");
        assert_eq!(
            translated[0].management.as_ref().unwrap().operations[0].name,
            "usage.get"
        );
        assert_eq!(translated[1].module_id, "aft");
        assert_eq!(translated[1].management, None);
        assert_eq!(translated[2].module_id, "quota");
        assert_eq!(translated[2].concurrency, None);
        assert!(translated[2].tools.is_empty());
        assert_eq!(
            translated[2]
                .management
                .as_ref()
                .unwrap()
                .config_schema
                .to_value()["properties"]["window"]["type"],
            "string"
        );
    }

    #[test]
    fn watch_predicate_requires_a_marked_management_query() {
        let mut module = local_catalog().remove(0);
        assert!(!module.is_watch_operation("usage.get"));
        module.operation_delivery = BTreeMap::from([
            ("usage.get".into(), "watch".into()),
            ("usage.reset".into(), "watch".into()),
            ("stub_echo".into(), "watch".into()),
            ("missing".into(), "watch".into()),
        ]);
        assert!(module.is_watch_operation("usage.get"));
        assert!(!module.is_watch_operation("usage.reset"));
        assert!(!module.is_watch_operation("stub_echo"));
        assert!(!module.is_watch_operation("missing"));
        module
            .operation_delivery
            .insert("usage.get".into(), "future".into());
        assert!(!module.is_watch_operation("usage.get"));
        assert_eq!(module.operation_delivery["usage.get"], "future");
        module
            .operation_delivery
            .insert("usage.get".into(), "watch".into());
        module.management = None;
        assert!(!module.is_watch_operation("usage.get"));
    }

    #[test]
    fn watch_catalog_requires_subscribe_and_management_features() {
        let peer = peer_with_expose(&[r#"{ "module": "quota", "operation": "usage.get" }"#]);
        let mut local = local_catalog();
        local[2].management_concurrency = WireConcurrency::ModuleManaged;
        local[2]
            .operation_delivery
            .insert("usage.get".into(), "watch".into());
        for (management, subscribe) in [(false, false), (false, true), (true, false)] {
            let snapshot = build_snapshot(&local, &peer, true, management, subscribe);
            assert_eq!(
                snapshot,
                json!({"modules": []}),
                "unnegotiated watch must be invisible"
            );
        }
        let snapshot = build_snapshot(&local, &peer, true, true, true);
        assert_eq!(
            snapshot["modules"][0]["management"]["operations"],
            json!([
                {"name": "usage.get", "kind": "query", "delivery": "watch"}
            ])
        );
    }

    #[test]
    fn serial_management_catalog_omits_watch_but_keeps_unary_operations() {
        let peer = peer_with_expose(&[
            r#"{ "module": "stub", "operation": "usage.get" }"#,
            r#"{ "module": "stub", "operation": "usage.reset" }"#,
        ]);
        let mut local = local_catalog();
        local[0]
            .operation_delivery
            .insert("usage.get".into(), "watch".into());
        assert_eq!(local[0].management_concurrency, WireConcurrency::Serial);
        assert_eq!(
            local[0].concurrency,
            Some(WireConcurrency::StatelessParallel)
        );

        let snapshot = build_snapshot(&local, &peer, true, true, true);
        assert_eq!(
            snapshot["modules"][0]["management"]["operations"],
            json!([{"name": "usage.reset", "kind": "mutate"}])
        );
    }

    #[test]
    fn unary_catalog_bytes_omit_unknown_and_invalid_watch_delivery() {
        let peer = peer_with_expose(&[
            r#"{ "module": "stub", "operation": "usage.get" }"#,
            r#"{ "module": "stub", "operation": "usage.reset" }"#,
        ]);
        let mut local = local_catalog();
        let baseline =
            serde_json::to_vec(&build_snapshot(&local, &peer, true, true, false)).unwrap();
        let expected = json!({"modules": [{
            "module_id": "stub", "module_version": "1.0.0",
            "management": {
                "operations": [
                    {"name": "usage.get", "kind": "query"},
                    {"name": "usage.reset", "kind": "mutate"}
                ],
                "config_schema": {"type": "object", "properties": {"limit": {"type": "integer"}}}
            }
        }]});
        assert_eq!(baseline, serde_json::to_vec(&expected).unwrap());
        local[0].operation_delivery = BTreeMap::from([
            ("usage.get".into(), "future".into()),
            ("usage.reset".into(), "watch".into()),
        ]);
        for subscribe in [false, true] {
            let snapshot = build_snapshot(&local, &peer, true, true, subscribe);
            assert_eq!(
                serde_json::to_vec(&snapshot).unwrap(),
                baseline,
                "only a watch query may change the unary catalog bytes"
            );
        }
    }

    /// A payload declaration counts only for a declared, non-watch management
    /// operation with a limit from 1 byte to 8 MiB; anything else reads as no
    /// declaration, which refuses framed calls to that operation.
    #[test]
    fn payload_limits_need_a_declared_unary_operation_and_an_in_range_limit() {
        let mut module = local_catalog().remove(0);
        module.operation_payload = BTreeMap::from([
            ("usage.get".into(), 1),
            ("usage.reset".into(), MAX_DECLARED_PAYLOAD_BYTES),
            ("stub_echo".into(), 10),
            ("missing".into(), 10),
        ]);
        assert_eq!(module.payload_max_bytes("usage.get"), Some(1));
        assert_eq!(
            module.payload_max_bytes("usage.reset"),
            Some(MAX_DECLARED_PAYLOAD_BYTES)
        );
        // A tool name and an undeclared name are not management operations.
        assert_eq!(module.payload_max_bytes("stub_echo"), None);
        assert_eq!(module.payload_max_bytes("missing"), None);
        for out_of_range in [0, MAX_DECLARED_PAYLOAD_BYTES + 1] {
            module
                .operation_payload
                .insert("usage.get".into(), out_of_range);
            assert_eq!(
                module.payload_max_bytes("usage.get"),
                None,
                "{out_of_range}"
            );
        }
        module.operation_payload.insert("usage.get".into(), 4);
        module
            .operation_delivery
            .insert("usage.get".into(), "watch".into());
        assert_eq!(module.payload_max_bytes("usage.get"), None, "watch");
    }

    /// `payload` sits beside `delivery`, joined by operation name, and only a
    /// framed-calls-v1 session sees it; every other session gets the bytes it
    /// got before declarations existed.
    #[test]
    fn payload_declarations_reach_only_framed_sessions() {
        let peer = peer_with_expose(&[
            r#"{ "module": "stub", "operation": "usage.get" }"#,
            r#"{ "module": "stub", "operation": "usage.reset" }"#,
        ]);
        let mut local = local_catalog();
        let snapshot = |local: &[LocalModule], framed: bool| {
            serde_json::to_vec(&build_snapshot_with_exposure(
                local,
                &peer,
                true,
                &peer.expose,
                None,
                true,
                false,
                framed,
                true,
                false,
            ))
            .unwrap()
        };
        let baseline = snapshot(&local, false);
        assert_eq!(baseline, snapshot(&local, true), "no declarations");
        local[0].operation_payload =
            BTreeMap::from([("usage.reset".into(), 1_048_576), ("usage.get".into(), 0)]);
        assert_eq!(snapshot(&local, false), baseline, "not negotiated");
        let framed: Value = serde_json::from_slice(&snapshot(&local, true)).unwrap();
        assert_eq!(
            framed["modules"][0]["management"]["operations"],
            json!([
                {"name": "usage.get", "kind": "query"},
                {"name": "usage.reset", "kind": "mutate", "payload": {"max_bytes": 1_048_576}}
            ]),
            "an invalid declaration is not shown"
        );
        // No management surface without mgmt-v1, whatever else is negotiated.
        let without_mgmt = build_snapshot_with_exposure(
            &local,
            &peer,
            true,
            &peer.expose,
            None,
            false,
            false,
            true,
            true,
            false,
        );
        assert_eq!(without_mgmt, json!({"modules": []}));
    }

    #[test]
    fn translate_accepts_true_confirm_and_drops_every_other_present_value() {
        let body = json!({"modules": [{
            "module_id": "quota", "management": {"operations": [
                {"name": "usage.get", "kind": "query"},
                {"name": "usage.reset", "kind": "mutate", "confirm": true},
                {"name": "usage.false", "kind": "query", "confirm": false},
                {"name": "usage.string", "kind": "query", "confirm": "true"},
                {"name": "usage.number", "kind": "query", "confirm": 1},
                {"name": "usage.null", "kind": "query", "confirm": null},
                {"name": "usage.array", "kind": "query", "confirm": []},
                {"name": "usage.object", "kind": "query", "confirm": {}},
                {"name": "usage.watch", "kind": "query", "confirm": true, "delivery": "watch"}
            ]}
        }, {
            "module_id": "invalid_only", "management": {"operations": [
                {"name": "reset", "kind": "mutate", "confirm": false}
            ]}
        }]});
        let modules = translate_snapshot(
            &serde_json::to_vec(&body).unwrap(),
            CatalogNegotiation::default(),
        )
        .unwrap();
        assert_eq!(modules.len(), 1);
        assert_eq!(
            modules[0].management.as_ref().unwrap().operations,
            vec![
                ManagementOp {
                    payload_max_bytes: None,
                    name: "usage.get".into(),
                    kind: WireOpKind::Query
                },
                ManagementOp {
                    payload_max_bytes: None,
                    name: "usage.reset".into(),
                    kind: WireOpKind::Mutate
                },
            ],
            "accepted marks are not retained in the re-exported management surface"
        );
    }

    #[test]
    fn translate_drops_every_present_delivery_value() {
        let body = json!({"modules": [{
            "module_id": "quota", "management": {"operations": [
                {"name": "usage.get", "kind": "query"},
                {"name": "usage.watch", "kind": "query", "delivery": "watch"},
                {"name": "usage.future", "kind": "query", "delivery": "future"},
                {"name": "usage.null", "kind": "query", "delivery": null},
                {"name": "usage.number", "kind": "query", "delivery": 1}
            ]}
        }, {
            "module_id": "watch_only", "management": {"operations": [
                {"name": "changes", "kind": "query", "delivery": "watch"}
            ]}
        }]});
        let modules = translate_snapshot(
            &serde_json::to_vec(&body).unwrap(),
            CatalogNegotiation::default(),
        )
        .unwrap();
        assert_eq!(modules.len(), 1);
        assert_eq!(
            modules[0].management.as_ref().unwrap().operations,
            vec![ManagementOp {
                payload_max_bytes: None,
                name: "usage.get".into(),
                kind: WireOpKind::Query,
            }]
        );
    }

    #[test]
    fn module_with_tools_but_no_concurrency_is_dropped_because_reexport_requires_it() {
        let body = br#"{
          "modules": [{
            "module_id": "tools_without_concurrency",
            "module_version": "1.0.0",
            "tools": [{"name": "read", "execution_mode": "pure", "schema": {}}]
          }]
        }"#;

        assert!(translate_snapshot(body, CatalogNegotiation::default())
            .expect("catalog with a malformed module still translates")
            .is_empty());
    }

    /// An empty `tools` array is no tool surface (fed-wire §7.1), so it needs
    /// no `concurrency`, and the module's management surface stands alone.
    #[test]
    fn empty_tools_without_concurrency_keeps_the_management_surface() {
        let body = br#"{
          "modules": [{
            "module_id": "management_only",
            "module_version": "1.0.0",
            "tools": [],
            "management": {"operations": [{"name": "usage.get", "kind": "query"}]}
          }]
        }"#;

        let modules = translate_snapshot(body, CatalogNegotiation::default()).unwrap();
        assert_eq!(modules.len(), 1);
        assert!(modules[0].tools.is_empty());
        assert_eq!(modules[0].concurrency, None);
        assert_eq!(
            modules[0].management.as_ref().unwrap().operations[0].name,
            "usage.get"
        );

        // An unknown concurrency still drops the module, empty tools or not.
        let body = br#"{
          "modules": [{
            "module_id": "management_only",
            "module_version": "1.0.0",
            "concurrency": "unbounded",
            "tools": [],
            "management": {"operations": [{"name": "usage.get", "kind": "query"}]}
          }]
        }"#;
        assert!(translate_snapshot(body, CatalogNegotiation::default())
            .unwrap()
            .is_empty());
    }

    /// GOLDEN FUTURE-VOCABULARY FIXTURE: a catalog from a hypothetical newer
    /// peer — unknown execution_mode variant, unknown concurrency, extra
    /// role-like and top-level fields, management ops with future kinds, and
    /// module ids that violate v1 rules. The filtered typed result must build,
    /// keeping exactly the v1-understandable subset.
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
              ],
              "management": {
                "operations": [
                  {"name": "usage.get", "kind": "query"},
                  {"name": "usage.future", "kind": "stream"},
                  {"name": "bad:name", "kind": "mutate"},
                  {"name": "usage.reset", "kind": "mutate"}
                ],
                "config_schema": {"type": "object", "properties": {"limit": {"type": "integer"}}}
              }
            },
            {
              "module_id": "quota",
              "module_version": "9.0.0",
              "management": {
                "operations": [
                  {"name": "usage.get", "kind": "query"},
                  {"name": "usage.reset", "kind": "mutate"}
                ],
                "config_schema": {"type": "object"}
              }
            },
            {
              "module_id": "ops_all_drop",
              "module_version": "9.0.0",
              "management": {
                "operations": [
                  {"name": "bad:name", "kind": "query"},
                  {"name": "usage.future", "kind": "stream"}
                ],
                "config_schema": {}
              }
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

        let translated = translate_snapshot(body, CatalogNegotiation::default())
            .expect("future vocabulary must not fail decode");

        // `modern` survives with the v1-understandable tool and management
        // subset; `quota` survives as management-only; the rest drop.
        assert_eq!(translated.len(), 2);

        let modern = &translated[0];
        assert_eq!(modern.module_id, "modern");
        assert_eq!(modern.concurrency, Some(WireConcurrency::ModuleManaged));
        let tool_names: Vec<&str> = modern.tools.iter().map(|tool| tool.name.as_str()).collect();
        assert_eq!(tool_names, vec!["classic_tool", "mutator"]);
        let operations = modern.management.as_ref().unwrap();
        let operation_names: Vec<&str> = operations
            .operations
            .iter()
            .map(|op| op.name.as_str())
            .collect();
        assert_eq!(operation_names, vec!["usage.get", "usage.reset"]);
        assert_eq!(
            modern.tools[1].description.as_deref(),
            Some("writes things")
        );
        assert_eq!(
            modern.tools[1].schema.to_value()["properties"]["x"]["type"],
            "string"
        );

        let quota = &translated[1];
        assert_eq!(quota.module_id, "quota");
        assert_eq!(quota.concurrency, None);
        assert!(quota.tools.is_empty());
        let quota_ops: Vec<&str> = quota
            .management
            .as_ref()
            .unwrap()
            .operations
            .iter()
            .map(|op| op.name.as_str())
            .collect();
        assert_eq!(quota_ops, vec!["usage.get", "usage.reset"]);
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
            translate_snapshot(body, CatalogNegotiation::default()),
            Err(CatalogError::Json(StrictJsonError::DuplicateKey { .. }))
        ));
    }

    #[test]
    fn missing_modules_array_is_rejected() {
        assert_eq!(
            translate_snapshot(br#"{"not_modules": []}"#, CatalogNegotiation::default()),
            Err(CatalogError::MissingModules)
        );
    }
}

#[cfg(test)]
#[path = "catalog/tool_surface_tests.rs"]
mod tool_surface_tests;
