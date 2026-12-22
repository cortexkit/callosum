//! Supervised daemon-e2e provider reporting daemon-authenticated scope facts,
//! caller principal and bind identity, and probing onward route authorization.
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use subc_client_rs::{
    BindDecision, ConsumerOptions, HandlerOutcome, ModuleHandler, RequestCtx, RouteBindRequest,
    RouteHandle, SubcConsumer,
};
use subc_protocol::{
    manifest::{
        CapabilityDeclarations, Concurrency, ExecutionMode, ManagementOperation,
        ManagementOperationKind, ModuleManifest, OperationDelivery, OperationPayload, ProviderRole,
        Tool,
    },
    scope::{ScopeSelector, SCOPE_FEDERATED_CAPABILITY},
    BindIdentity, RouteTarget,
};

struct Probe {
    binds: Mutex<HashMap<RouteHandle, RouteBindRequest>>,
    consumer: Arc<SubcConsumer>,
    journal: PathBuf,
    id: String,
}

#[async_trait::async_trait]
impl ModuleHandler for Probe {
    async fn on_bind(&self, req: &RouteBindRequest) -> BindDecision {
        self.binds.lock().unwrap().insert(req.handle, req.clone());
        BindDecision::accept()
    }

    async fn on_route_gone(&self, handle: &RouteHandle) {
        if let Some(bind) = self.binds.lock().unwrap().remove(handle) {
            if let Some(scope) = bind.scope {
                let surface = if matches!(bind.target, RouteTarget::ManagementSurface { .. }) {
                    "management"
                } else {
                    "tool"
                };
                std::fs::write(
                    self.journal
                        .join(format!("{}-{surface}-{}-gone", self.id, scope.scope_epoch)),
                    b"gone",
                )
                .unwrap();
            }
        }
    }

    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        let bind = self.binds.lock().unwrap()[&ctx.route_handle()].clone();
        if let Some((head, payload)) = ctx.request_payload().unwrap() {
            assert_eq!(head, json!({"method":"upload", "params":{"label":"scope"}}));
            std::fs::write(self.journal.join("upload"), payload).unwrap();
            std::fs::write(self.journal.join("upload-bind"), serde_json::to_vec(&json!({"identity": bind.identity, "principal": bind.principal, "scope": bind.scope})).unwrap()).unwrap();
            ctx.mark_binary_reply();
            return HandlerOutcome::Response(payload.to_vec());
        }
        let request: Value = serde_json::from_slice(&body).unwrap();
        if request["method"] == "watch" {
            let observed = serde_json::to_vec(&json!({"identity": bind.identity, "principal": bind.principal, "scope": bind.scope})).unwrap();
            ctx.emit(observed).await.unwrap();
            if request["params"]["two_notices"] == true {
                ctx.emit(br#"{"snapshot":2}"#.to_vec()).await.unwrap();
            }
            ctx.cancelled().await;
            return HandlerOutcome::Streamed;
        }
        if request["arguments"]["hold"] == true {
            std::fs::write(self.journal.join("entered"), b"entered").unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            while !self.journal.join("release").exists() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "held mutation was not released"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        let mut observed =
            json!({"identity": bind.identity, "principal": bind.principal, "scope": bind.scope});
        if let Some(module) = request["arguments"]["onward"].as_str() {
            let selector: ScopeSelector =
                serde_json::from_value(request["arguments"]["selector"].clone()).unwrap();
            let onward = self
                .consumer
                .open_route_scoped(
                    RouteTarget::ToolProvider {
                        module_id: module.into(),
                    },
                    BindIdentity::new("scope-probe-onward", "scope-probe-onward"),
                    selector,
                    Default::default(),
                )
                .await;
            observed["onward"] = match onward {
                Ok(handle) => {
                    let consumer = self.consumer.clone();
                    tokio::spawn(async move {
                        consumer.close_handle(&handle, Default::default()).await
                    })
                    .await
                    .unwrap()
                    .unwrap();
                    json!({"opened": true})
                }
                Err(error) => {
                    json!({"opened": false, "error": error.route_open_refusal().map(|body| body.code.clone())})
                }
            };
        }
        HandlerOutcome::Response(serde_json::to_vec(&observed).unwrap())
    }
}

fn manifest(id: &str) -> ModuleManifest {
    let mut manifest = ModuleManifest::builder(id, "1.0.0")
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        .capabilities(Some(CapabilityDeclarations {
            provides: if id != "legacy-probe" {
                vec![SCOPE_FEDERATED_CAPABILITY.into()]
            } else {
                vec![]
            },
            requires: vec![],
            must_never_reach: vec![],
        }))
        .provides(vec![
            ProviderRole::ToolProvider {
                tools: vec![
                    Tool {
                        name: "stamp".into(),
                        description: None,
                        execution_mode: ExecutionMode::Pure,
                        schema: json!({"type":"object"}),
                    },
                    Tool {
                        name: "mutate".into(),
                        description: None,
                        execution_mode: ExecutionMode::Mutating,
                        schema: json!({"type":"object"}),
                    },
                ],
                identity_scope: vec![],
                concurrency: Concurrency::ModuleManaged,
                emits_push: false,
                sub_supervises: false,
            },
            ProviderRole::ManagementSurface {
                operations: vec![
                    ManagementOperation {
                        name: "upload".into(),
                        description: None,
                        kind: ManagementOperationKind::Query,
                    },
                    ManagementOperation {
                        name: "watch".into(),
                        description: None,
                        kind: ManagementOperationKind::Query,
                    },
                ],
                config_schema: json!({"type":"object"}),
                observability: vec![],
                identity_scope: vec![],
                concurrency: Concurrency::ModuleManaged,
            },
        ])
        .build();
    manifest
        .operation_payload
        .insert("upload".into(), OperationPayload::new(1_048_576));
    manifest
        .operation_delivery
        .insert("watch".into(), OperationDelivery::Watch);
    if id == DECLARING_MODULE {
        declare_realtime_operations(&mut manifest);
    }
    manifest
}

/// The one id that serves realtime operations: a permission group can grant
/// any of them, but two reach a device only through this module's declaration.
const DECLARING_MODULE: &str = "declaring-probe";

fn declare_realtime_operations(manifest: &mut ModuleManifest) {
    let operations = [
        ("realtime.token", ManagementOperationKind::Query),
        ("realtime.call_started", ManagementOperationKind::Mutate),
        ("realtime.call_ended", ManagementOperationKind::Mutate),
        ("realtime.tool_call", ManagementOperationKind::Mutate),
        ("realtime.call_report", ManagementOperationKind::Mutate),
        ("realtime.watch", ManagementOperationKind::Query),
    ];
    for role in &mut manifest.provides {
        if let ProviderRole::ManagementSurface {
            operations: served, ..
        } = role
        {
            *served = operations
                .iter()
                .map(|(name, kind)| ManagementOperation {
                    name: (*name).into(),
                    description: None,
                    kind: kind.clone(),
                })
                .collect();
        }
    }
    // The daemon applies a module's own declarations only after it says this.
    manifest.hosts_third_party_code = Some(false);
    manifest.operation_payload.clear();
    manifest.operation_delivery = [("realtime.watch".into(), OperationDelivery::Watch)].into();
    let declared: Vec<_> = ["realtime.tool_call", "realtime.call_report"]
        .iter()
        .map(|name| json!({"surface":"management", "name":name, "audience":["phone", "app"]}))
        .collect();
    manifest.provider_declarations = Some(
        serde_json::from_value(json!({"callosum": {"version":1, "phone_operations":declared}}))
            .unwrap(),
    );
}

/// How long to wait before registering, from a file the test can change
/// between two restarts of the same configured module.
fn registration_delay(journal: &std::path::Path, id: &str) -> Duration {
    std::fs::read_to_string(journal.join(format!("{id}-registration-delay-ms")))
        .ok()
        .map_or(Duration::ZERO, |text| {
            Duration::from_millis(text.trim().parse().unwrap())
        })
}

struct ScopedCaller {
    consumer: Arc<SubcConsumer>,
    scope: ScopeSelector,
    run: ScopeSelector,
}

#[async_trait::async_trait]
impl ModuleHandler for ScopedCaller {
    async fn handle(&self, _ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        let request: Value = serde_json::from_slice(&body).unwrap();
        let module = request["arguments"]["module"].as_str().unwrap();
        let scope = if request["arguments"]["run"] == true {
            Some(self.run.clone())
        } else {
            (request["arguments"]["scoped"] == true).then(|| self.scope.clone())
        };
        match self
            .consumer
            .call(
                RouteTarget::ToolProvider {
                    module_id: module.into(),
                },
                BindIdentity::new("local-claim-stub", "local-claim-stub"),
                br#"{"name":"stamp","arguments":{}}"#.to_vec(),
                subc_client_rs::CallOptions {
                    scope,
                    ..Default::default()
                },
            )
            .await
        {
            Ok(body) => HandlerOutcome::Response(body),
            Err(error) => HandlerOutcome::Error {
                code: "fixture_call_failed".into(),
                message: error.to_string(),
            },
        }
    }
}

async fn serve_scope_caller(connection: &std::path::Path, id: &str, consumer: Arc<SubcConsumer>) {
    use subc_protocol::scope::{
        RootKey, RootKeyKind, ScopeAttributes, ScopeKind, ScopeRecord, ScopeRecordOutcome,
    };
    let scope = ScopeSelector::new(
        subc_protocol::Principal::Reserved {
            module_id: id.into(),
        },
        "stub-head",
        Some(1),
    );
    let run = ScopeSelector::new(scope.owner.clone(), "stub-run", Some(1));
    let (handle, serve) = subc_client_rs::serve_with_handle(
        connection,
        manifest(id),
        ScopedCaller {
            consumer,
            scope,
            run,
        },
    )
    .await
    .unwrap();
    let task = tokio::spawn(serve);
    let record = ScopeRecord::new("stub-head", 1, ScopeKind::Head).with_attributes(
        ScopeAttributes::new()
            .with_agent_id(Some("sage".into()))
            .with_delegates(true),
    );
    let journal = PathBuf::from(std::env::var_os("FED_SCOPE_JOURNAL").unwrap());
    let mut records = vec![record];
    if handle.daemon_supports("scope-federated/v2") {
        records.push(
            ScopeRecord::new("stub-run", 1, ScopeKind::Head)
                .with_workdir(Some(journal.to_string_lossy().into_owned()))
                .with_project_id(Some("fixture-project".into()))
                .with_root_key(Some(RootKey::new(RootKeyKind::Remote, "fixtures/scope")))
                .with_attributes(
                    ScopeAttributes::new()
                        .with_agent_id(Some("sage".into()))
                        .with_run_id(Some("run-1".into())),
                ),
        );
    }
    let count = records.len();
    let reply = handle.scope_sync(1, records).await.unwrap();
    assert_eq!(reply.results.len(), count);
    assert!(
        reply
            .results
            .iter()
            .all(|result| result.outcome != ScopeRecordOutcome::Refused),
        "origin stub must be a configured scope authority; scope results {:?}",
        reply.results
    );
    std::fs::write(journal.join("head-ready"), b"ready").unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    let connection = PathBuf::from(
        args.windows(2)
            .find(|pair| pair[0] == "--subc")
            .expect("--subc connection file")[1]
            .clone(),
    );
    // A supervised provider proves its launch nonce instead of impersonating a reserved id.
    let _ = subc_client_rs::launch_nonce();
    let id = std::env::var("FED_SCOPE_MODULE_ID").unwrap();
    let consumer = Arc::new(
        SubcConsumer::connect(&connection, ConsumerOptions::default())
            .await
            .unwrap(),
    );
    if id == "scope-origin" {
        serve_scope_caller(&connection, &id, consumer).await;
        return;
    }
    let journal = PathBuf::from(std::env::var_os("FED_SCOPE_JOURNAL").unwrap());
    tokio::time::sleep(registration_delay(&journal, &id)).await;
    let (_, serve) = subc_client_rs::serve_with_handle(
        &connection,
        manifest(&id),
        Probe {
            binds: Mutex::default(),
            consumer,
            journal,
            id,
        },
    )
    .await
    .unwrap();
    serve.await.unwrap();
}
