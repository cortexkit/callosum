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
        if request["method"] != "messages.watch" {
            return HandlerOutcome::Response(
                serde_json::to_vec(&serde_json::json!({"done":request["method"]})).unwrap(),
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
    // With `SHARE_FIXTURE_DECLARES`, the module takes that id and declares, like
    // the real module does, what a phone's share sheet may call on it.
    let declaring = std::env::var("SHARE_FIXTURE_DECLARES").ok();
    let declared: Vec<_> = fed_core::profile::PHONE_SHARE_OPERATIONS
        .iter()
        .filter(|(module, _)| Some(*module) == declaring.as_deref())
        .map(|(_, name)| *name)
        .collect();
    let mut manifest = ModuleManifest::builder(declaring.as_deref().unwrap_or("stub"), "1.0.0")
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        .provides(vec![ProviderRole::ManagementSurface {
            operations: ["messages.send"]
                .iter()
                .chain(&declared)
                .map(|name| (*name, ManagementOperationKind::Mutate))
                .chain([("messages.watch", ManagementOperationKind::Query)])
                .map(|(name, kind)| ManagementOperation {
                    name: name.into(),
                    description: None,
                    kind,
                })
                .collect(),
            config_schema: serde_json::json!({"type":"object"}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        }])
        .build();
    manifest
        .operation_delivery
        .insert("messages.watch".into(), OperationDelivery::Watch);
    if !declared.is_empty() {
        manifest.hosts_third_party_code = Some(false);
        let operations: Vec<_> = declared
            .iter()
            .map(|name| {
                serde_json::json!({"surface":"management", "name":name, "audience":["phone"]})
            })
            .collect();
        manifest.provider_declarations = Some(
            serde_json::from_value(
                serde_json::json!({"callosum":{"version":1, "phone_operations":operations}}),
            )
            .unwrap(),
        );
    }
    let (_handle, serve) = serve_with_handle(
        &connection,
        manifest,
        Fixture(Arc::new(AtomicUsize::new(0))),
    )
    .await
    .unwrap();
    serve.await.unwrap();
}
