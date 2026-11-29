//! Local, scope-stamped tools for bounded calls to an offline computer.

use super::RendezvousRuntime;
use crate::{
    blocking::run_blocking,
    store::{
        DeferredAdmission, DeferredAdmitOutcome, DeferredReceiptLookup, DeferredStatus, FedStore,
    },
    CALL_CANCEL_TOOL, CALL_STATUS_TOOL, CALL_WHEN_ONLINE_TOOL,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use subc_client_rs::{HandlerOutcome, ModuleHandle, ScopeCallError};
use subc_protocol::{
    scope::{
        RouteAuthorizeExpected, RouteAuthorizeOutcome, RouteAuthorizeResponse, RouteAuthorizeScope,
        ScopeStamp,
    },
    Principal,
};

#[derive(Clone, Default)]
pub struct Caller {
    pub principal: Option<Principal>,
    pub scope: Option<ScopeStamp>,
}

/// The exact source tuple and expected claim inputs are retained for every
/// attempt. Display names are not authority and are excluded from the namespace.
#[derive(Clone, Serialize, Deserialize)]
pub struct Source {
    pub principal: Principal,
    pub scope: RouteAuthorizeScope,
    pub expected: RouteAuthorizeExpected,
    pub claim: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Value>,
    pub target: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    machine_fingerprint: String,
    surface: String,
    module: String,
    name: String,
    arguments: Value,
    expires_in: u64,
    client_request_id: String,
}

struct Prepared {
    id: uuid::Uuid,
    params: Submit,
    body: Vec<u8>,
    digest: [u8; 32],
}

fn refusal(code: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.into(),
        message: format!("deferred call: {code}"),
    }
}
fn receipt_reply(hit: crate::store::DeferredReceipt) -> Value {
    json!({"request_id":hit.request_id,"state":hit.state})
}
fn response(value: Value) -> HandlerOutcome {
    HandlerOutcome::Response(serde_json::to_vec(&value).expect("tool reply serializes"))
}
fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(k, v)| (k.clone(), canonical(v)))
                .collect::<std::collections::BTreeMap<_, _>>()
                .into_iter()
                .collect(),
        ),
        Value::Array(values) => Value::Array(values.iter().map(canonical).collect()),
        value => value.clone(),
    }
}
fn prepare(value: Value) -> Result<Prepared, HandlerOutcome> {
    let params: Submit = serde_json::from_value(value).map_err(|_| refusal("invalid_params"))?;
    let id =
        uuid::Uuid::parse_str(&params.client_request_id).map_err(|_| refusal("invalid_params"))?;
    if !(61..=86_400).contains(&params.expires_in)
        || params.machine_fingerprint.len() != 32
        || !params
            .machine_fingerprint
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        || params.module.is_empty()
        || params.module.contains(':')
        || id.get_version_num() != 7
        || id.get_variant() != uuid::Variant::RFC4122
    {
        return Err(refusal("invalid_params"));
    }
    // Use the same strict body canonicalizers as direct calls. They reject
    // inexact numbers and reserved fields rather than silently rounding.
    let body = match params.surface.as_str() {
        "tool" => crate::forwarder::canonicalize_call_body(
            &serde_json::to_vec(&json!({"name":params.name,"arguments":params.arguments})).unwrap(),
        ),
        "management" => crate::forwarder::canonicalize_management_body(
            &serde_json::to_vec(&json!({"method":params.name,"params":params.arguments})).unwrap(),
        ),
        _ => return Err(refusal("invalid_params")),
    }
    .map_err(|_| refusal("invalid_params"))?
    .bytes;
    let digest = Sha256::digest(
        serde_json::to_vec(&canonical(&json!([
            params.machine_fingerprint,
            params.surface,
            params.module,
            params.name,
            params.arguments,
            params.expires_in
        ])))
        .unwrap(),
    )
    .into();
    Ok(Prepared {
        id,
        params,
        body,
        digest,
    })
}

fn identity(caller: &Caller) -> Option<(String, Value)> {
    let claim = crate::claims::derive(caller.scope.as_ref()).ok()??;
    let wire_claim = claim.canonical_value();
    let namespace = if wire_claim["kind"] == "worker" {
        let scope = caller.scope.as_ref()?;
        json!(["worker", scope.owner, scope.scope_ref])
    } else {
        // Keep the original identity so receipt lookups still find older submissions.
        claim.legacy_identity()
    };
    Some((canonical(&namespace).to_string(), wire_claim))
}

#[derive(Clone)]
struct Target {
    pairing_id: String,
    machine_name: String,
    deferrable: bool,
    mutating: bool,
}

#[async_trait::async_trait]
trait Targets: Send + Sync {
    fn allows_new(&self) -> bool {
        true
    }
    async fn lookup(&self, params: &Submit) -> Result<Option<Target>, HandlerOutcome>;
}
#[async_trait::async_trait]
trait Authorizer: Send + Sync {
    async fn authorize(&self, source: &Source) -> Result<RouteAuthorizeResponse, ScopeCallError>;
}
#[async_trait::async_trait]
impl Authorizer for ModuleHandle {
    async fn authorize(&self, source: &Source) -> Result<RouteAuthorizeResponse, ScopeCallError> {
        self.route_authorize(
            source.principal.clone(),
            source.scope.clone(),
            source.target.clone(),
            source.expected.clone(),
        )
        .await
    }
}

#[async_trait::async_trait]
impl Targets for RendezvousRuntime {
    fn allows_new(&self) -> bool {
        self.shared.local_membership.allows_new()
    }
    async fn lookup(&self, params: &Submit) -> Result<Option<Target>, HandlerOutcome> {
        let candidate = {
            let peers = crate::lock_poison::lock_or_refuse(&self.peers)
                .map_err(|_| refusal("authorization_unavailable"))?;
            peers
                .iter()
                .find(|(peer, entry)| {
                    peer.fingerprint() == params.machine_fingerprint && !entry.withdrawing
                })
                .and_then(|(peer, entry)| {
                    let state = entry.admission.lock_state();
                    let roster = state.roster_entry.as_ref()?;
                    if state.tombstoned
                        || !roster.effective_verified()
                        || !state.providers.values().any(|provider| {
                            matches!(
                                provider.lifecycle,
                                super::ProviderLifecycle::Active | super::ProviderLifecycle::Away
                            )
                        })
                    {
                        return None;
                    }
                    Some(*peer)
                })
        };
        let Some(peer) = candidate else {
            return Ok(None);
        };
        let store = Arc::clone(&self.shared.store);
        let stored = run_blocking("deferred catalog lookup", move || {
            let pairing = store.paired_device_snapshot(peer)?;
            let catalog = store.peer_catalog(peer)?;
            Ok::<_, cortexkit_store::StoreError>((pairing, catalog, store.incarnation().to_owned()))
        })
        .await
        .map_err(|_| refusal("authorization_unavailable"))?
        .map_err(|_| refusal("authorization_unavailable"))?;
        let (Some(pairing), Some((body, _)), incarnation) = stored else {
            return Ok(None);
        };
        if pairing.tombstoned || !pairing.entry.effective_verified() {
            return Ok(None);
        }
        let pairing_id = format!("{}:{}", incarnation, pairing.ceremony_counter);
        let modules = super::admission::translate_and_validate_stored_catalog(&body)
            .map_err(|_| refusal("authorization_unavailable"))?;
        let Some(module) = modules.iter().find(|module| {
            module.module_id == params.module && crate::reexport::reexportable(true, module)
        }) else {
            return Ok(None);
        };
        let operation = if params.surface == "tool" {
            module
                .tools
                .iter()
                .find(|tool| tool.name == params.name)
                .map(|tool| {
                    (
                        tool.deferrable,
                        tool.execution_mode != fed_core::catalog::WireExecutionMode::Pure,
                    )
                })
        } else {
            module
                .management
                .as_ref()
                .and_then(|management| {
                    management
                        .operations
                        .iter()
                        .find(|op| op.name == params.name)
                })
                .map(|op| {
                    (
                        op.deferrable,
                        op.kind == fed_core::catalog::WireOpKind::Mutate,
                    )
                })
        };
        let (deferrable, mutating) = operation.unwrap_or((false, true));
        Ok(Some(Target {
            pairing_id,
            machine_name: self.shared.health.peer_snapshot(peer)["name"]
                .as_str()
                .filter(|name| !name.is_empty())
                .unwrap_or(&params.machine_fingerprint)
                .to_owned(),
            deferrable,
            mutating,
        }))
    }
}

async fn submit(
    store: Arc<FedStore>,
    caller: &Caller,
    value: Value,
    targets: &dyn Targets,
    authorizer: &dyn Authorizer,
) -> HandlerOutcome {
    let prepared = match prepare(value) {
        Ok(prepared) => prepared,
        Err(error) => return error,
    };
    let Some((namespace, claim)) = identity(caller) else {
        return refusal("deferred_claim_required");
    };
    if claim["kind"] == "run" {
        return refusal("deferred_run_claim");
    }
    let Some(principal) = caller.principal.clone() else {
        return refusal("deferred_claim_required");
    };
    let scope = caller.scope.as_ref().expect("derived claim has scope");
    let source = Source {
        principal,
        scope: RouteAuthorizeScope::new(
            scope.owner.clone(),
            scope.scope_ref.clone(),
            scope.scope_epoch,
        ),
        expected: RouteAuthorizeExpected::new(scope.kind, &scope.attributes),
        claim,
        origin: crate::claims::Origin::derive(caller.principal.as_ref(), Some(scope))
            .map(|origin| origin.wire()),
        target: format!(
            "fed:{}:{}",
            prepared.params.machine_fingerprint, prepared.params.module
        ),
    };
    let lookup_store = Arc::clone(&store);
    let lookup_namespace = namespace.clone();
    let id = prepared.id;
    let digest = prepared.digest;
    match run_blocking("deferred receipt lookup", move || {
        lookup_store.deferred_receipt_lookup(&lookup_namespace, id, &digest)
    })
    .await
    {
        Ok(Ok(DeferredReceiptLookup::Miss)) => {}
        Ok(Ok(DeferredReceiptLookup::Hit(hit))) => return response(receipt_reply(hit)),
        Ok(Ok(DeferredReceiptLookup::Refused(reason))) => return refusal(reason.code()),
        _ => return refusal("authorization_unavailable"),
    }
    if !targets.allows_new() {
        return refusal("authorization_unavailable");
    }
    let target = match targets.lookup(&prepared.params).await {
        Ok(Some(target)) => target,
        Ok(None) => return refusal("target_unknown"),
        Err(error) => return error,
    };
    if !target.deferrable {
        return refusal("not_deferrable");
    }
    if prepared.params.module == crate::subc::VAULT_MODULE_ID
        && !matches!(&source.principal, Principal::Reserved {module_id} if module_id == "claustrum")
    {
        return refusal("not_authorized");
    }
    match tokio::time::timeout(Duration::from_secs(5), authorizer.authorize(&source)).await {
        Ok(Ok(answer)) => match answer.outcome {
            RouteAuthorizeOutcome::Authorized => {}
            RouteAuthorizeOutcome::ProofRequired => return refusal("proof_required"),
            RouteAuthorizeOutcome::NotAuthorized
            | RouteAuthorizeOutcome::ClaimChanged
            | RouteAuthorizeOutcome::ScopeEnded
            | RouteAuthorizeOutcome::EpochChanged => return refusal("not_authorized"),
            _ => return refusal("authorization_unavailable"),
        },
        Ok(Err(error)) => {
            // A control-call refusal (especially route_authorize_not_permitted)
            // is our registration/transport fault, not a judgment of the caller.
            tracing::error!(target: "runtime", "deferred route authorization failed: {error}");
            return refusal("authorization_unavailable");
        }
        Err(_) => return refusal("authorization_unavailable"),
    }
    let admission = DeferredAdmission {
        request_id: uuid::Uuid::new_v4().to_string(),
        client_request_id: id,
        namespace,
        admission_context: serde_json::to_value(source).unwrap(),
        target_fingerprint: prepared.params.machine_fingerprint,
        machine_name: target.machine_name,
        pairing_id: target.pairing_id,
        surface: prepared.params.surface,
        module: prepared.params.module,
        name: prepared.params.name,
        mutating: target.mutating,
        request_body: prepared.body,
        deadline_ms: super::unix_now_ms().saturating_add(prepared.params.expires_in * 1000),
        digest,
    };
    match run_blocking("deferred admit", move || store.deferred_admit(&admission)).await {
        Ok(Ok(DeferredAdmitOutcome::Admitted(hit) | DeferredAdmitOutcome::Existing(hit))) => {
            response(receipt_reply(hit))
        }
        Ok(Ok(DeferredAdmitOutcome::Refused(reason))) => refusal(reason.code()),
        _ => refusal("authorization_unavailable"),
    }
}

pub(super) fn status_reply(row: Option<DeferredStatus>, request_id: &str, cancel: bool) -> Value {
    let Some(row) = row else {
        return json!({"request_id":request_id,"state":"unknown"});
    };
    let mut reply =
        json!({"request_id":row.request_id,"state":row.state,"stop_requested":row.stop_requested});
    if cancel {
        return reply;
    }
    reply["client_request_id"] = json!(row.client_request_id);
    if !matches!(
        row.state.as_str(),
        "queued" | "dispatching" | "sent" | "outcome_pending"
    ) {
        reply["outcome_kind"] = json!(row.outcome_kind);
        reply["outcome_code"] = json!(row.outcome_code);
        if let Some(body) = row.result_body {
            let json = (!row.result_binary)
                .then(|| fed_core::strict_json::parse(&body).ok())
                .flatten();
            if let Some(json) = json {
                reply["result"] = json;
            } else {
                reply["result_base64"] =
                    json!(base64::engine::general_purpose::STANDARD.encode(body));
            }
        } else {
            reply["result_size"] = json!(row.result_size);
        }
    }
    reply
}

async fn access(
    store: Arc<FedStore>,
    caller: &Caller,
    value: Value,
    cancel: bool,
) -> HandlerOutcome {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Params {
        request_id: String,
    }
    let params: Params = match serde_json::from_value(value) {
        Ok(params) => params,
        Err(_) => return refusal("invalid_params"),
    };
    if params.request_id.is_empty() {
        return refusal("invalid_params");
    }
    let namespace = if matches!(caller.principal, Some(Principal::Direct)) {
        None
    } else if let Some((namespace, _)) = identity(caller) {
        Some(namespace)
    } else {
        return refusal("not_authorized");
    };
    let request_id = params.request_id;
    let reply_id = request_id.clone();
    match run_blocking("deferred access", move || {
        if cancel {
            store.deferred_cancel(&request_id, namespace.as_deref())
        } else {
            store.deferred_status(&request_id, namespace.as_deref())
        }
    })
    .await
    {
        Ok(Ok(row)) => response(status_reply(row, &reply_id, cancel)),
        _ => refusal("authorization_unavailable"),
    }
}

fn decode_request(body: &[u8]) -> Result<Value, HandlerOutcome> {
    // Validate the original number lexemes before constructing Values: parsing
    // first would erase an inexact decimal that direct calls must refuse.
    let canonical =
        crate::forwarder::canonicalize_call_body(body).map_err(|_| refusal("invalid_params"))?;
    fed_core::strict_json::parse(&canonical.bytes).map_err(|_| refusal("invalid_params"))
}

pub async fn handle(
    store: Arc<FedStore>,
    runtime: Option<&RendezvousRuntime>,
    caller: &Caller,
    body: &[u8],
    handle: &ModuleHandle,
) -> HandlerOutcome {
    let value = match decode_request(body) {
        Ok(value) => value,
        Err(error) => return error,
    };
    let request = match super::deferred_catalog::request(value) {
        Ok(super::deferred_catalog::Request::Answer(answer)) => return response(answer),
        Ok(super::deferred_catalog::Request::Call(request)) => *request,
        Err(error) => return super::deferred_catalog::error_outcome(error),
    };
    let name = request.name.as_str();
    let outcome = match name {
        CALL_WHEN_ONLINE_TOOL => {
            // Params and claim failures take precedence even before the runtime
            // starts. A missing runtime otherwise behaves as an unknown target.
            struct Absent;
            #[async_trait::async_trait]
            impl Targets for Absent {
                async fn lookup(&self, _: &Submit) -> Result<Option<Target>, HandlerOutcome> {
                    Ok(None)
                }
            }
            let targets: &dyn Targets = runtime
                .map(|runtime| runtime as &dyn Targets)
                .unwrap_or(&Absent);
            submit(store, caller, request.arguments, targets, handle).await
        }
        CALL_STATUS_TOOL => access(store, caller, request.arguments, false).await,
        CALL_CANCEL_TOOL => access(store, caller, request.arguments, true).await,
        _ => unreachable!("tool names were checked before dispatch"),
    };
    if matches!(name, CALL_WHEN_ONLINE_TOOL | CALL_CANCEL_TOOL) {
        if let Some(runtime) = runtime {
            runtime.wake_deferred_activation();
        }
    }
    outcome
}

pub fn provider_role() -> subc_protocol::manifest::ProviderRole {
    use subc_protocol::manifest::{Concurrency, ExecutionMode, ProviderRole, Tool};
    let id_schema = json!({"type":"object","additionalProperties":false,"required":["request_id"],"properties":{"request_id":{"type":"string","minLength":1}}});
    let submit_schema = json!({"type":"object","additionalProperties":false,
        "required":["machine_fingerprint","surface","module","name","arguments","expires_in","client_request_id"],
        "properties":{"machine_fingerprint":{"type":"string","pattern":"^[0-9a-f]{32}$"},"surface":{"type":"string","enum":["tool","management"]},"module":{"type":"string","minLength":1},"name":{"type":"string","minLength":1},"arguments":{"type":"object"},"expires_in":{"type":"integer","minimum":61,"maximum":86400},"client_request_id":{"type":"string","format":"uuid"}}});
    ProviderRole::ToolProvider {tools: vec![
        Tool {name:CALL_WHEN_ONLINE_TOOL.into(),description:Some("Queues one bounded call to a paired computer until it is online; requires a claimed source and standing authority.".into()),execution_mode:ExecutionMode::Mutating,schema:submit_schema},
        Tool {name:CALL_STATUS_TOOL.into(),description:Some("Reads a deferred call in the caller's namespace; the direct operator may read any request.".into()),execution_mode:ExecutionMode::Pure,schema:id_schema.clone()},
        Tool {name:CALL_CANCEL_TOOL.into(),description:Some("Requests cancellation without claiming that a possibly-sent call never ran.".into()),execution_mode:ExecutionMode::Mutating,schema:id_schema},
    ],identity_scope:vec![],concurrency:Concurrency::ModuleManaged,emits_push:false,sub_supervises:false}
}

#[cfg(test)]
mod tests {
    /// Some model APIs (Moonshot's, for one) refuse a whole request when any
    /// tool property lacks a `type`, and core puts these tools in every plan.
    #[test]
    fn deferred_tool_schema_properties_all_declare_a_type() {
        let subc_protocol::manifest::ProviderRole::ToolProvider { tools, .. } = provider_role()
        else {
            panic!("deferred calls must be a tool provider");
        };
        for tool in tools {
            assert_eq!(tool.schema["type"], "object", "{}", tool.name);
            for (property, schema) in tool.schema["properties"].as_object().unwrap() {
                assert!(
                    schema["type"].is_string(),
                    "{}.{property} has no type",
                    tool.name
                );
            }
        }
    }

    #[test]
    fn deferred_tool_names_are_model_safe() {
        let subc_protocol::manifest::ProviderRole::ToolProvider { tools, .. } = provider_role()
        else {
            panic!("deferred calls must be a tool provider");
        };
        assert_eq!(
            tools
                .iter()
                .map(|tool| tool.name.as_str())
                .collect::<Vec<_>>(),
            [
                "federation_call_when_online",
                "federation_call_status",
                "federation_call_cancel"
            ]
        );
        for tool in tools {
            assert!(!tool.name.is_empty() && tool.name.len() <= 64);
            assert!(tool
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')));
        }
    }

    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use subc_protocol::scope::{ScopeAttributes, ScopeKind};

    struct Fixture {
        // Fields drop in declaration order; close SQLite before removing its directory.
        store: Arc<FedStore>,
        root: RemoveDir,
    }

    struct RemoveDir(std::path::PathBuf);

    impl Drop for RemoveDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("deferred-tools-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let descriptor = cortexkit_store::StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: root.join("store.db").to_string_lossy().into_owned(),
                },
            };
            Self {
                store: Arc::new(FedStore::open(&descriptor).unwrap()),
                root: RemoveDir(root),
            }
        }
        fn conn(&self) -> rusqlite::Connection {
            rusqlite::Connection::open(self.root.0.join("store.db")).unwrap()
        }
        fn counts(&self) -> (u64, u64) {
            let (calls, receipts): (i64, i64) = self.conn().query_row("SELECT (SELECT COUNT(*) FROM deferred_calls), (SELECT COUNT(*) FROM deferred_receipts)",[],|row|Ok((row.get(0)?,row.get(1)?))).unwrap();
            (calls.try_into().unwrap(), receipts.try_into().unwrap())
        }
    }
    fn caller(agent: &str) -> Caller {
        let mut attributes = ScopeAttributes::default();
        attributes.agent_id = Some(agent.into());
        attributes.delegates = true;
        let mut scope = ScopeStamp::new(
            Principal::Reserved {
                module_id: "prefrontal".into(),
            },
            "head",
            1,
            ScopeKind::Head,
        );
        scope.attributes = attributes;
        scope.owner_authorized = true;
        Caller {
            principal: Some(Principal::Reserved {
                module_id: "prefrontal".into(),
            }),
            scope: Some(scope),
        }
    }
    fn client_id() -> String {
        let mut bytes = *uuid::Uuid::new_v4().as_bytes();
        bytes[..6].copy_from_slice(&super::super::unix_now_ms().to_be_bytes()[2..]);
        bytes[6] = (bytes[6] & 0x0f) | 0x70;
        uuid::Uuid::from_bytes(bytes).to_string()
    }
    fn params() -> Value {
        json!({"machine_fingerprint":"0123456789abcdef0123456789abcdef","surface":"tool","module":"messages","name":"send","arguments":{"text":"hello"},"expires_in":3600,"client_request_id":client_id()})
    }
    struct Fake {
        allows_new: AtomicBool,
        present: AtomicBool,
        marked: AtomicBool,
        outcome: RouteAuthorizeOutcome,
        calls: AtomicUsize,
        barrier: Option<tokio::sync::Barrier>,
        error: bool,
    }
    impl Fake {
        fn new(outcome: RouteAuthorizeOutcome) -> Self {
            Self {
                allows_new: AtomicBool::new(true),
                present: AtomicBool::new(true),
                marked: AtomicBool::new(true),
                outcome,
                calls: AtomicUsize::new(0),
                barrier: None,
                error: false,
            }
        }
    }
    #[async_trait::async_trait]
    impl Targets for Fake {
        fn allows_new(&self) -> bool {
            self.allows_new.load(Ordering::SeqCst)
        }
        async fn lookup(&self, _: &Submit) -> Result<Option<Target>, HandlerOutcome> {
            Ok(self.present.load(Ordering::SeqCst).then(|| Target {
                pairing_id: "pairing".into(),
                machine_name: "Profile computer".into(),
                deferrable: self.marked.load(Ordering::SeqCst),
                mutating: true,
            }))
        }
    }
    #[async_trait::async_trait]
    impl Authorizer for Fake {
        async fn authorize(
            &self,
            source: &Source,
        ) -> Result<RouteAuthorizeResponse, ScopeCallError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(source.expected.agent_id, Some("sage".into()));
            assert_eq!(source.scope.scope_ref, "head");
            assert!(source
                .target
                .starts_with("fed:0123456789abcdef0123456789abcdef:"));
            if let Some(barrier) = &self.barrier {
                barrier.wait().await;
            }
            if self.error {
                return Err(ScopeCallError::Refused {
                    code: "route_authorize_not_permitted".into(),
                    message: "not declared".into(),
                });
            }
            Ok(serde_json::from_value(json!({"op":"route.authorize","outcome":self.outcome,"content_version":"v1","message":"fake"})).unwrap())
        }
    }
    fn value(outcome: HandlerOutcome) -> Value {
        match outcome {
            HandlerOutcome::Response(body) => serde_json::from_slice(&body).unwrap(),
            other => panic!("expected response, got {other:?}"),
        }
    }
    fn code(outcome: HandlerOutcome) -> String {
        match outcome {
            HandlerOutcome::Error { code, .. } => code,
            other => panic!("expected refusal, got {other:?}"),
        }
    }
    async fn send(f: &Fixture, p: Value, fake: &Fake) -> HandlerOutcome {
        submit(Arc::clone(&f.store), &caller("sage"), p, fake, fake).await
    }

    #[tokio::test]
    async fn deferred_submit_keeps_profile_name_without_registry_in_row_and_notice() {
        let f = Fixture::new();
        let fake = Fake::new(RouteAuthorizeOutcome::Authorized);
        let queued = value(send(&f, params(), &fake).await);
        let id = queued["request_id"].as_str().unwrap();
        assert_eq!(
            f.conn()
                .query_row("SELECT count(*) FROM rdv_registry_platform", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        f.store.deferred_cancel(id, None).unwrap();
        let stored: String = f
            .conn()
            .query_row(
                "SELECT machine_name FROM deferred_calls WHERE request_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        let row = f
            .store
            .deferred_delivery_next(super::super::unix_now_ms())
            .unwrap()
            .unwrap();
        let notice: Value = serde_json::from_slice(
            &super::super::deferred_delivery::post_body(&row)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            (
                stored.as_str(),
                super::super::deferred_delivery::notice_call(&notice["params"]["notice"])
                    ["machine_name"]
                    .as_str()
            ),
            ("Profile computer", Some("Profile computer"))
        );
    }

    #[tokio::test]
    async fn deferred_audit_submit_local_suspension_writes_nothing() {
        let f = Fixture::new();
        let fake = Fake::new(RouteAuthorizeOutcome::Authorized);
        fake.allows_new.store(false, Ordering::SeqCst);
        assert_eq!(
            code(send(&f, params(), &fake).await),
            "authorization_unavailable"
        );
        assert_eq!(f.counts(), (0, 0));
        fake.allows_new.store(true, Ordering::SeqCst);
        assert_eq!(value(send(&f, params(), &fake).await)["state"], "queued");
    }

    #[tokio::test]
    async fn deferred_submit_params_boundaries_and_direct_body() {
        let f = Fixture::new();
        let fake = Fake::new(RouteAuthorizeOutcome::Authorized);
        for expiry in [json!(0), json!(60), json!(86401), json!(61.5), json!("61")] {
            let mut p = params();
            p["expires_in"] = expiry;
            assert_eq!(code(send(&f, p, &fake).await), "invalid_params");
        }
        for field in [
            "machine_fingerprint",
            "surface",
            "module",
            "name",
            "arguments",
            "client_request_id",
        ] {
            let mut p = params();
            p[field] = Value::Null;
            assert_eq!(code(send(&f, p, &fake).await), "invalid_params", "{field}");
        }
        let raw =
            br#"{"name":"federation_call_when_online","arguments":{"n":18446744073709551617}}"#;
        assert_eq!(code(decode_request(raw).unwrap_err()), "invalid_params");
        let mut invalid_body = params();
        invalid_body["arguments"] = json!([]);
        assert_eq!(code(send(&f, invalid_body, &fake).await), "invalid_params");
        assert_eq!(f.counts(), (0, 0));
        for expiry in [61, 86400] {
            let mut p = params();
            p["expires_in"] = json!(expiry);
            let expected = prepare(p.clone()).unwrap().body;
            let reply = value(send(&f, p, &fake).await);
            let body: Vec<u8> = f
                .conn()
                .query_row(
                    "SELECT request_body FROM deferred_calls WHERE request_id=?1",
                    [reply["request_id"].as_str().unwrap()],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(body, expected);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"name":"send","arguments":{"text":"hello"}})
            );
        }
        let mut p = params();
        p["surface"] = json!("management");
        let prepared = prepare(p.clone()).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&prepared.body).unwrap(),
            json!({"method":"send","params":{"text":"hello"}})
        );
        assert_eq!(value(send(&f, p, &fake).await)["state"], "queued");
    }

    #[tokio::test]
    async fn deferred_submit_refusal_order_and_every_daemon_judgment_write_nothing() {
        let f = Fixture::new();
        let fake = Fake::new(RouteAuthorizeOutcome::Authorized);
        let mut bad = params();
        bad["expires_in"] = json!(0);
        assert_eq!(
            code(submit(Arc::clone(&f.store), &Caller::default(), bad, &fake, &fake).await),
            "invalid_params"
        );
        for caller in [
            Caller::default(),
            {
                let mut c = caller("sage");
                c.scope.as_mut().unwrap().owner_authorized = false;
                c
            },
            {
                let mut c = caller("sage");
                c.scope.as_mut().unwrap().attributes.delegates = false;
                c
            },
        ] {
            assert_eq!(
                code(submit(Arc::clone(&f.store), &caller, params(), &fake, &fake).await),
                "deferred_claim_required"
            );
        }
        let mut run = caller("sage");
        run.scope.as_mut().unwrap().attributes.run_id = Some("run".into());
        assert_eq!(
            code(submit(Arc::clone(&f.store), &run, params(), &fake, &fake).await),
            "deferred_run_claim"
        );
        fake.present.store(false, Ordering::SeqCst);
        let mut future = params();
        future["client_request_id"] = json!(uuid::Uuid::from_u128(
            ((super::super::unix_now_ms() + 600_000) as u128) << 80 | 0x70008000000000000000
        )
        .to_string());
        assert_eq!(code(send(&f, future, &fake).await), "request_id_expired");
        assert_eq!(code(send(&f, params(), &fake).await), "target_unknown");
        fake.present.store(true, Ordering::SeqCst);
        fake.marked.store(false, Ordering::SeqCst);
        let mut vault = params();
        vault["module"] = json!(crate::subc::VAULT_MODULE_ID);
        assert_eq!(code(send(&f, vault.clone(), &fake).await), "not_deferrable");
        fake.marked.store(true, Ordering::SeqCst);
        assert_eq!(code(send(&f, vault, &fake).await), "not_authorized");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
        for (outcome, expected) in [
            (RouteAuthorizeOutcome::NotAuthorized, "not_authorized"),
            (RouteAuthorizeOutcome::ClaimChanged, "not_authorized"),
            (RouteAuthorizeOutcome::ScopeEnded, "not_authorized"),
            (RouteAuthorizeOutcome::EpochChanged, "not_authorized"),
            (RouteAuthorizeOutcome::ProofRequired, "proof_required"),
            (
                RouteAuthorizeOutcome::TargetAbsent,
                "authorization_unavailable",
            ),
            (
                RouteAuthorizeOutcome::Indeterminate,
                "authorization_unavailable",
            ),
        ] {
            let fake = Fake::new(outcome);
            assert_eq!(code(send(&f, params(), &fake).await), expected);
            assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
            assert_eq!(f.counts(), (0, 0));
        }
        let mut fault = Fake::new(RouteAuthorizeOutcome::Authorized);
        fault.error = true;
        assert_eq!(
            code(send(&f, params(), &fault).await),
            "authorization_unavailable"
        );
        assert_eq!(f.counts(), (0, 0));
    }

    #[tokio::test]
    async fn deferred_submit_receipt_precedes_catalog_and_authority_and_digest_ignores_key_order() {
        let f = Fixture::new();
        let fake = Fake::new(RouteAuthorizeOutcome::Authorized);
        let mut p = params();
        p["arguments"] = serde_json::from_str(r#"{"z":1,"a":{"y":2,"x":3}}"#).unwrap();
        let first = value(send(&f, p.clone(), &fake).await);
        let mut retry = p.clone();
        retry["arguments"] = serde_json::from_str(r#"{"a":{"x":3,"y":2},"z":1}"#).unwrap();
        assert_eq!(
            prepare(p.clone()).unwrap().digest,
            prepare(retry.clone()).unwrap().digest
        );
        fake.marked.store(false, Ordering::SeqCst);
        assert_eq!(value(send(&f, retry.clone(), &fake).await), first);
        let denied = Fake::new(RouteAuthorizeOutcome::NotAuthorized);
        assert_eq!(value(send(&f, retry.clone(), &denied).await), first);
        assert_eq!(denied.calls.load(Ordering::SeqCst), 0);
        retry["name"] = json!("other");
        assert_eq!(code(send(&f, retry, &fake).await), "request_id_conflict");
        assert_eq!(f.counts(), (1, 1));
        f.conn().execute("DELETE FROM deferred_calls", []).unwrap();
        let pruned = value(send(&f, p, &fake).await);
        assert_eq!(pruned["request_id"], first["request_id"]);
        assert_eq!(pruned["state"], "pruned");
    }

    #[tokio::test]
    async fn deferred_submit_concurrent_receipt_recheck_same_and_different_digests() {
        for different in [false, true] {
            let f = Fixture::new();
            let mut fake = Fake::new(RouteAuthorizeOutcome::Authorized);
            fake.barrier = Some(tokio::sync::Barrier::new(2));
            let a = params();
            let mut b = a.clone();
            if different {
                b["name"] = json!("other");
            }
            let (a, b) = tokio::time::timeout(Duration::from_secs(30), async {
                tokio::join!(send(&f, a, &fake), send(&f, b, &fake))
            })
            .await
            .expect("both concurrent submits must finish");
            if different {
                match (a, b) {
                    (HandlerOutcome::Response(_), failure @ HandlerOutcome::Error { .. })
                    | (failure @ HandlerOutcome::Error { .. }, HandlerOutcome::Response(_)) => {
                        assert_eq!(code(failure), "request_id_conflict")
                    }
                    other => panic!("one admission and one conflict required: {other:?}"),
                }
            } else {
                assert_eq!(value(a), value(b));
            }
            assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
            assert_eq!(f.counts(), (1, 1));
        }
    }

    #[tokio::test]
    async fn deferred_submit_caps_refuse_without_adding_row_or_receipt() {
        let f = Fixture::new();
        let fake = Fake::new(RouteAuthorizeOutcome::Authorized);
        let namespace = identity(&caller("sage")).unwrap().0;
        f.conn().execute("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<1024)
            INSERT INTO deferred_receipts SELECT ?1, printf('receipt-%d',x), printf('request-%d',x), zeroblob(32),0,?2 FROM n",rusqlite::params![&namespace,i64::try_from(super::super::unix_now_ms()).unwrap()]).unwrap();
        assert_eq!(code(send(&f, params(), &fake).await), "receipts_full");
        assert_eq!(f.counts(), (0, 1024));
        f.conn()
            .execute("DELETE FROM deferred_receipts", [])
            .unwrap();
        let first = value(send(&f, params(), &fake).await);
        f.conn().execute("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<63)
            INSERT INTO deferred_calls (request_id,namespace,client_request_id,admission_context,target_fingerprint,pairing_id,surface,module,name,mutability,admitted_ms,deadline_ms,state,not_before_ms)
            SELECT printf('capacity-%d',x),namespace,client_request_id,admission_context,target_fingerprint,pairing_id,surface,module,name,mutability,admitted_ms,deadline_ms,state,not_before_ms FROM n,deferred_calls WHERE request_id=?1",[first["request_id"].as_str().unwrap()]).unwrap();
        assert_eq!(code(send(&f, params(), &fake).await), "capacity_full");
        assert_eq!(f.counts(), (64, 1));
    }

    #[tokio::test]
    async fn deferred_submit_flow_claim_admits_and_worker_namespace_ignores_attribution() {
        let f = Fixture::new();
        let mut flow = caller("sage");
        let attributes = &mut flow.scope.as_mut().unwrap().attributes;
        attributes.flow_id = Some("flow-1".into());
        attributes.flow_version = Some(1);
        attributes.flow_install_id = Some("install-1".into());
        attributes.flow_code_hash = Some("a".repeat(64));
        let scope = flow.scope.as_mut().unwrap();
        scope.project_id = Some("project-1".into());
        scope.root_key = Some(subc_protocol::scope::RootKey::new(
            subc_protocol::scope::RootKeyKind::Label,
            "root",
        ));
        let (namespace, _) = identity(&flow).unwrap();
        let legacy_claim = json!({"kind":"flow","flow_id":"flow-1","flow_version":1,
            "flow_install_id":"install-1","flow_code_hash":"a".repeat(64)});
        assert_eq!(namespace, canonical(&legacy_claim).to_string());
        let fake = Fake::new(RouteAuthorizeOutcome::Authorized);
        assert_eq!(
            value(submit(Arc::clone(&f.store), &flow, params(), &fake, &fake).await)["state"],
            "queued"
        );
        let source: String = f
            .conn()
            .query_row("SELECT admission_context FROM deferred_calls", [], |row| {
                row.get(0)
            })
            .unwrap();
        let mut stored: Value = serde_json::from_str(&source).unwrap();
        assert_eq!(stored["claim"]["agent_id"], "sage");
        assert_eq!(
            stored["origin"],
            json!({"principal":"reserved:prefrontal",
            "project":{"project_id":"project-1","root_key":{"kind":"label","key":"root"}}})
        );
        stored.as_object_mut().unwrap().remove("origin");
        assert!(serde_json::from_value::<Source>(stored)
            .unwrap()
            .origin
            .is_none());
        let mut worker = caller("sage");
        worker.scope.as_mut().unwrap().kind = ScopeKind::Worker;
        let namespace = identity(&worker).unwrap().0;
        worker.scope.as_mut().unwrap().attributes.on_behalf_of_agent = Some("other".into());
        assert_eq!(identity(&worker).unwrap().0, namespace);
    }

    #[tokio::test]
    async fn deferred_access_namespace_direct_unknown_and_cancel() {
        let f = Fixture::new();
        let fake = Fake::new(RouteAuthorizeOutcome::Authorized);
        let queued = value(send(&f, params(), &fake).await);
        let id = queued["request_id"].as_str().unwrap();
        let p = json!({"request_id":id});
        for cancel in [false, true] {
            assert_eq!(
                value(access(Arc::clone(&f.store), &caller("other"), p.clone(), cancel).await),
                json!({"request_id":id,"state":"unknown"})
            );
            assert_eq!(
                code(access(Arc::clone(&f.store), &Caller::default(), p.clone(), cancel).await),
                "not_authorized"
            );
        }
        let direct = Caller {
            principal: Some(Principal::Direct),
            scope: None,
        };
        let status = value(access(Arc::clone(&f.store), &caller("sage"), p.clone(), false).await);
        assert_eq!(status["state"], "queued");
        assert_eq!(status["stop_requested"], false);
        assert!(status.get("client_request_id").is_some());
        assert_eq!(
            status,
            value(access(Arc::clone(&f.store), &direct, p.clone(), false).await)
        );
        let cancelled = value(access(Arc::clone(&f.store), &caller("sage"), p.clone(), true).await);
        assert_eq!(
            cancelled,
            json!({"request_id":id,"state":"cancelled","stop_requested":true})
        );
        assert_eq!(
            cancelled,
            value(access(Arc::clone(&f.store), &direct, p.clone(), true).await)
        );
        let outbox: i64 = f
            .conn()
            .query_row("SELECT COUNT(*) FROM deferred_outbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(outbox, 1);
        f.conn().execute("DELETE FROM deferred_outbox", []).unwrap();
        f.conn().execute("DELETE FROM deferred_calls", []).unwrap();
        assert_eq!(
            value(access(Arc::clone(&f.store), &direct, p, false).await),
            json!({"request_id":id,"state":"unknown"})
        );
    }

    #[test]
    fn deferred_submit_tool_vectors_match_production_builders() {
        let p = json!({"machine_fingerprint":"0123456789abcdef0123456789abcdef","surface":"tool","module":"fixture-module","name":"send","arguments":{"z":1,"a":{"y":2,"x":3}},"expires_in":3600,"client_request_id":"01932dc6-4800-7000-8000-000000000001"});
        let request_id = "b49590e5-b528-43ca-8859-e0ea9f7ce130";
        let prepared = prepare(p.clone()).unwrap();
        let mut rows = vec![
            json!({"id":"tool_submit_request","request":{"name":CALL_WHEN_ONLINE_TOOL,"arguments":p},"fed_body":serde_json::from_slice::<Value>(&prepared.body).unwrap(),"receipt_digest":hex::encode(prepared.digest)}),
            json!({"id":"tool_submit_reply","reply":receipt_reply(crate::store::DeferredReceipt {request_id:request_id.into(),state:"queued".into()})}),
        ];
        for (name, cancel) in [(CALL_STATUS_TOOL, false), (CALL_CANCEL_TOOL, true)] {
            let row = DeferredStatus {
                request_id: request_id.into(),
                client_request_id: prepared.params.client_request_id.clone(),
                state: "cancelled".into(),
                stop_requested: true,
                outcome_kind: Some("never_ran".into()),
                outcome_code: Some("cancelled".into()),
                result_body: None,
                result_size: Some(0),
                result_binary: false,
            };
            rows.push(json!({"id":name,"request":{"name":name,"arguments":{"request_id":request_id}},"reply":status_reply(Some(row),request_id,cancel),"unknown_reply":status_reply(None,request_id,cancel)}));
        }
        for code in [
            "invalid_params",
            "deferred_claim_required",
            "deferred_run_claim",
            "request_id_conflict",
            "request_id_expired",
            "target_unknown",
            "not_deferrable",
            "not_authorized",
            "proof_required",
            "authorization_unavailable",
            "receipts_full",
            "capacity_full",
        ] {
            let HandlerOutcome::Error { code, message } = refusal(code) else {
                unreachable!()
            };
            rows.push(json!({"id":format!("submit_refusal_{code}"),"error":{"code":code,"message":message}}));
        }
        let modules = super::super::translate_and_validate_stored_catalog(
            &super::super::catalog_body_for_storage(
                &serde_json::to_vec(&json!({"modules":[{
                    "module_id":"fixture-module", "module_version":"1", "concurrency":"serial",
                    "tools":[{"name":"send", "execution_mode":"mutating", "schema":{}, "deferrable":true}]
                }]})).unwrap(),
                true,
            ),
        ).unwrap();
        let away = super::super::reexport::with_deferred_away_hint(
            HandlerOutcome::ErrorWithDetail {
                code: "fed_peer_away".into(),
                message:
                    "“fixture-computer” is away. Calls to its modules fail until it reconnects."
                        .into(),
                detail: json!({"machine":"fixture-computer", "away_since_ms":1_730_000_000_000_u64}),
            },
            &modules,
            "fixture-module",
            super::super::CallSurfaceKind::Tool,
            Some("send"),
        );
        let HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } = away
        else {
            unreachable!()
        };
        assert_eq!(
            detail,
            json!({
                "machine":"fixture-computer",
                "away_since_ms":1_730_000_000_000_u64,
                "hint":"federation_call_when_online"
            })
        );
        rows.push(json!({"id":"fed_peer_away_deferrable_hint", "error":{"code":code,"message":message,"detail":detail}}));
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, &row).unwrap();
            bytes.push(b'\n');
        }
        let sums = format!("{:x}  tools.jsonl\n", Sha256::digest(&bytes));
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/fed-deferred-tools-v2");
        if std::env::var_os("CALLOSUM_GENERATE_DEFERRED_TOOL_VECTORS").is_some() {
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join("tools.jsonl"), &bytes).unwrap();
            std::fs::write(root.join("SHA256SUMS"), &sums).unwrap();
        }
        assert_eq!(std::fs::read(root.join("tools.jsonl")).unwrap(), bytes);
        assert_eq!(
            std::fs::read_to_string(root.join("SHA256SUMS")).unwrap(),
            sums
        );
    }

    #[tokio::test]
    async fn deferred_submit_status_binary_and_pending_cancel_preserve_real_outcome() {
        let f = Fixture::new();
        let fake = Fake::new(RouteAuthorizeOutcome::Authorized);
        let queued = value(send(&f, params(), &fake).await);
        let id = queued["request_id"].as_str().unwrap();
        let p = json!({"request_id":id});
        for state in ["dispatching", "sent", "outcome_pending"] {
            f.conn()
                .execute(
                    "UPDATE deferred_calls SET state=?1,stop_requested=0,stop_reason=NULL",
                    [state],
                )
                .unwrap();
            assert_eq!(
                value(access(Arc::clone(&f.store), &caller("sage"), p.clone(), true).await),
                json!({"request_id":id,"state":state,"stop_requested":true})
            );
        }
        for (binary, body, is_json) in [
            (false, b"{\"ok\":true}".as_slice(), true),
            (true, b"{\"ok\":true}".as_slice(), false),
            (false, b"\xff".as_slice(), false),
        ] {
            f.conn().execute("UPDATE deferred_calls SET state='settled', outcome_kind='response', outcome_code='ok',result_body=?1,result_size=?2,result_binary=?3",rusqlite::params![body,i64::try_from(body.len()).unwrap(),binary]).unwrap();
            let reply =
                value(access(Arc::clone(&f.store), &caller("sage"), p.clone(), false).await);
            assert_eq!(reply["outcome_kind"], "response");
            assert_eq!(reply["outcome_code"], "ok");
            if is_json {
                assert_eq!(reply["result"], json!({"ok":true}));
                assert!(reply.get("result_base64").is_none());
            } else {
                assert_eq!(
                    reply["result_base64"],
                    base64::engine::general_purpose::STANDARD.encode(body)
                );
                assert!(reply.get("result").is_none());
            }
            let _ = access(Arc::clone(&f.store), &caller("sage"), p.clone(), true).await;
            assert_eq!(
                reply,
                value(access(Arc::clone(&f.store), &caller("sage"), p.clone(), false).await)
            );
        }
        f.conn()
            .execute(
                "UPDATE deferred_calls SET result_body=NULL,result_size=1048577",
                [],
            )
            .unwrap();
        assert_eq!(
            value(access(Arc::clone(&f.store), &caller("sage"), p, false).await)["result_size"],
            1048577
        );
    }
}
