//! In-process tool provider whose catalog mode can be changed while serving.
use std::{path::Path, sync::Arc, time::Duration};

use serde_json::json;
use subc_client_rs::{serve_with_handle, HandlerOutcome, ModuleHandler, RequestCtx};
use subc_protocol::manifest::{Concurrency, ExecutionMode, ModuleManifest, ProviderRole, Tool};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

pub(crate) struct Journal {
    events: watch::Sender<(usize, usize)>,
    barrier: Option<Semaphore>,
}

impl Journal {
    pub(crate) fn counts(&self) -> (usize, usize) {
        *self.events.borrow()
    }

    pub(crate) fn release(&self) {
        self.barrier
            .as_ref()
            .expect("barrier not enabled")
            .add_permits(1);
    }

    pub(crate) async fn wait_entered(&self) {
        let mut events = self.events.subscribe();
        tokio::time::timeout(super::super::SETUP_TIMEOUT, async {
            while events.borrow_and_update().0 == 0 {
                events.changed().await.expect("journal closed");
            }
        })
        .await
        .expect("modeflip call did not enter");
    }
}

struct ModeFlipHandler(Arc<Journal>);

#[async_trait::async_trait]
impl ModuleHandler for ModeFlipHandler {
    async fn handle(&self, _ctx: RequestCtx, _body: Vec<u8>) -> HandlerOutcome {
        let (entered, completed) = self.0.counts();
        self.0.events.send_replace((entered + 1, completed));
        if let Some(barrier) = &self.0.barrier {
            // Keep the permit consumed so each release admits exactly one call.
            barrier.acquire().await.expect("barrier closed").forget();
        }
        let (entered, completed) = self.0.counts();
        self.0.events.send_replace((entered, completed + 1));
        HandlerOutcome::Response(b"mode-flip-ok".to_vec())
    }
}

pub(crate) fn provides(execution_mode: ExecutionMode) -> Vec<ProviderRole> {
    vec![ProviderRole::ToolProvider {
        tools: vec![Tool {
            name: "write".to_string(),
            description: Some("catalog mutability reclassification probe".to_string()),
            execution_mode,
            schema: json!({ "type": "object" }),
        }],
        identity_scope: vec![],
        concurrency: Concurrency::Serial,
        emits_push: false,
        sub_supervises: false,
    }]
}

fn manifest(execution_mode: ExecutionMode) -> ModuleManifest {
    ModuleManifest::builder("modeflip", "1.0.0")
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        .provides(provides(execution_mode))
        .build()
}

pub(crate) struct Registration {
    pub(crate) journal: Arc<Journal>,
    pub(crate) serve_task: tokio::task::JoinHandle<Result<(), subc_client_rs::SubcModuleError>>,
    updates: mpsc::Sender<(ExecutionMode, oneshot::Sender<()>)>,
    update_task: tokio::task::JoinHandle<()>,
}

impl Registration {
    pub(crate) async fn catalog_update(&self, mode: ExecutionMode) {
        let (done, ack) = oneshot::channel();
        self.updates
            .send((mode, done))
            .await
            .expect("provider alive");
        tokio::time::timeout(Duration::from_secs(5), ack)
            .await
            .expect("catalog update timed out")
            .expect("catalog update failed");
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.serve_task.abort();
        self.update_task.abort();
    }
}

pub(crate) async fn register(
    connection_file: &Path,
    mode: ExecutionMode,
    gated: bool,
) -> Registration {
    let (events, _) = watch::channel((0, 0));
    let journal = Arc::new(Journal {
        events,
        barrier: gated.then(|| Semaphore::new(0)),
    });
    let (provider, serve_future) = serve_with_handle(
        connection_file,
        manifest(mode),
        ModeFlipHandler(Arc::clone(&journal)),
    )
    .await
    .expect("register mode-flip provider");
    let serve_task = tokio::spawn(serve_future);
    let (updates, mut recv) = mpsc::channel::<(ExecutionMode, oneshot::Sender<()>)>(4);
    let update_task = tokio::spawn(async move {
        while let Some((mode, done)) = recv.recv().await {
            provider
                .catalog_update(provides(mode))
                .await
                .expect("publish catalog update");
            let _ = done.send(());
        }
    });
    Registration {
        journal,
        serve_task,
        updates,
        update_task,
    }
}
