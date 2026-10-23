//! Daemon-e2e management module: a held watch observes each share mutation.
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use subc_client_rs::{serve_with_handle, HandlerOutcome, ModuleHandler, RequestCtx};
use subc_protocol::manifest::{
    Concurrency, ManagementOperation, ManagementOperationKind, ModuleManifest, OperationDelivery,
    ProviderRole,
};

struct Fixture(Arc<AtomicUsize>);
#[async_trait::async_trait]
impl ModuleHandler for Fixture {
    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
        if request["method"] == "messages.send" {
            let sent = self.0.fetch_add(1, Ordering::SeqCst) + 1;
            return HandlerOutcome::Response(
                serde_json::to_vec(&serde_json::json!({"sent":sent})).unwrap(),
            );
        }
        let mut interval = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                _ = ctx.cancelled() => return HandlerOutcome::Streamed,
                _ = interval.tick() => {
                    let body=serde_json::to_vec(&serde_json::json!({"sent":self.0.load(Ordering::SeqCst)})).unwrap();
                    if ctx.emit(body).await.is_err() { return HandlerOutcome::Streamed; }
                }
            }
        }
    }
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
    let mut manifest = ModuleManifest::builder("stub", "1.0.0")
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        .provides(vec![ProviderRole::ManagementSurface {
            operations: vec![
                ManagementOperation {
                    name: "messages.send".into(),
                    description: None,
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: "messages.watch".into(),
                    description: None,
                    kind: ManagementOperationKind::Query,
                },
            ],
            config_schema: serde_json::json!({"type":"object"}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        }])
        .build();
    manifest
        .operation_delivery
        .insert("messages.watch".into(), OperationDelivery::Watch);
    let (_handle, serve) = serve_with_handle(
        &connection,
        manifest,
        Fixture(Arc::new(AtomicUsize::new(0))),
    )
    .await
    .unwrap();
    serve.await.unwrap();
}
