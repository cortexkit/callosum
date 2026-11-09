//! Supervised daemon-e2e provider reporting daemon-authenticated scope facts,
//! caller principal and bind identity, and probing onward route authorization.
use serde_json::{json, Value};
use std::{collections::HashMap, path::PathBuf, sync::Mutex, time::Duration};
use subc_client_rs::{
    BindDecision, ConsumerOptions, HandlerOutcome, ModuleHandler, RequestCtx, RouteBindRequest,
    RouteHandle, SubcConsumer,
};
use subc_protocol::{
    manifest::{
        CapabilityDeclarations, Concurrency, ExecutionMode, ModuleManifest, ProviderRole, Tool,
    },
    scope::{ScopeSelector, SCOPE_FEDERATED_CAPABILITY},
    BindIdentity, RouteTarget,
};

struct Probe {
    binds: Mutex<HashMap<RouteHandle, RouteBindRequest>>,
    consumer: SubcConsumer,
    journal: PathBuf,
}

#[async_trait::async_trait]
impl ModuleHandler for Probe {
    async fn on_bind(&self, req: &RouteBindRequest) -> BindDecision {
        self.binds.lock().unwrap().insert(req.handle, req.clone());
        BindDecision::accept()
    }

    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        let bind = self.binds.lock().unwrap()[&ctx.route_handle()].clone();
        let request: Value = serde_json::from_slice(&body).unwrap();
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
                    self.consumer
                        .close_handle(&handle, Default::default())
                        .await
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
    ModuleManifest::builder(id, "1.0.0")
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
        .provides(vec![ProviderRole::ToolProvider {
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
        }])
        .build()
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
    let consumer = SubcConsumer::connect(&connection, ConsumerOptions::default())
        .await
        .unwrap();
    let (_, serve) = subc_client_rs::serve_with_handle(
        &connection,
        manifest(&id),
        Probe {
            binds: Mutex::default(),
            consumer,
            journal: std::env::var_os("FED_SCOPE_JOURNAL").unwrap().into(),
        },
    )
    .await
    .unwrap();
    serve.await.unwrap();
}
