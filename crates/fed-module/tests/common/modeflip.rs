//! In-process tool provider whose tool's read/mutate kind can be changed by
//! restarting it.
use std::{path::Path, sync::Arc, time::Duration};

use serde_json::json;
use subc_client_rs::{
    serve_with_handle, HandlerOutcome, ModuleHandle, ModuleHandler, RequestCtx, SubcModuleError,
};
use subc_protocol::manifest::{Concurrency, ExecutionMode, ModuleManifest, ProviderRole, Tool};
use tokio::sync::{watch, Semaphore};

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

    pub(crate) async fn wait_entered(&self, setup_timeout: Duration) {
        let mut events = self.events.subscribe();
        tokio::time::timeout(setup_timeout, async {
            while events.borrow_and_update().0 == 0 {
                events.changed().await.expect("journal closed");
            }
        })
        .await
        .expect("modeflip call did not enter");
    }
}

/// The fixed answer every caller gets unless it registers a response size.
const DEFAULT_RESPONSE: &[u8] = b"mode-flip-ok";

struct ModeFlipHandler {
    journal: Arc<Journal>,
    response: Vec<u8>,
}

#[async_trait::async_trait]
impl ModuleHandler for ModeFlipHandler {
    async fn handle(&self, _ctx: RequestCtx, _body: Vec<u8>) -> HandlerOutcome {
        let journal = &self.journal;
        journal.events.send_modify(|(entered, _)| *entered += 1);
        if let Some(barrier) = &journal.barrier {
            // Keep the permit consumed so each release admits exactly one call.
            barrier.acquire().await.expect("barrier closed").forget();
        }
        journal.events.send_modify(|(_, completed)| *completed += 1);
        HandlerOutcome::Response(self.response.clone())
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
    pub(crate) serve_task: tokio::task::JoinHandle<Result<(), SubcModuleError>>,
    response: Vec<u8>,
    _handle: ModuleHandle,
}

impl Registration {
    /// Stops this provider and registers it again with `mode`, keeping its
    /// journal so call counts run across both registrations. The daemon fixes a
    /// tool's read/mutate kind for the life of a registration and refuses an
    /// in-place catalog update that changes it, so a kind change takes a new
    /// HELLO. The daemon may still hold the old registration for a moment after
    /// its connection closes, so the new HELLO is retried until it is accepted.
    pub(crate) async fn restart(
        self,
        connection_file: &Path,
        mode: ExecutionMode,
        setup_timeout: Duration,
    ) -> Registration {
        let journal = Arc::clone(&self.journal);
        let response = self.response.clone();
        drop(self);
        let deadline = tokio::time::Instant::now() + setup_timeout;
        loop {
            match try_register(
                connection_file,
                mode,
                Arc::clone(&journal),
                response.clone(),
            )
            .await
            {
                Ok(registration) => return registration,
                Err(error) if tokio::time::Instant::now() < deadline => {
                    eprintln!("modeflip re-registration not accepted yet: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => panic!("re-register mode-flip provider: {error}"),
            }
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.serve_task.abort();
    }
}

pub(crate) async fn register(
    connection_file: &Path,
    mode: ExecutionMode,
    gated: bool,
) -> Registration {
    register_with_response_bytes(connection_file, mode, gated, None).await
}

/// `response_bytes: Some(n)` makes every call answer an `n`-byte body (the
/// default answer repeated and truncated), so a vector can control the size
/// of the terminal the serving ledger records. `None` answers exactly the
/// 12-byte `mode-flip-ok`.
pub(crate) async fn register_with_response_bytes(
    connection_file: &Path,
    mode: ExecutionMode,
    gated: bool,
    response_bytes: Option<usize>,
) -> Registration {
    let response = match response_bytes {
        None => DEFAULT_RESPONSE.to_vec(),
        Some(len) => DEFAULT_RESPONSE.iter().copied().cycle().take(len).collect(),
    };
    let (events, _) = watch::channel((0, 0));
    let journal = Arc::new(Journal {
        events,
        barrier: gated.then(|| Semaphore::new(0)),
    });
    try_register(connection_file, mode, journal, response)
        .await
        .expect("register mode-flip provider")
}

async fn try_register(
    connection_file: &Path,
    mode: ExecutionMode,
    journal: Arc<Journal>,
    response: Vec<u8>,
) -> Result<Registration, SubcModuleError> {
    let (handle, serve_future) = serve_with_handle(
        connection_file,
        manifest(mode),
        ModeFlipHandler {
            journal: Arc::clone(&journal),
            response: response.clone(),
        },
    )
    .await?;
    Ok(Registration {
        journal,
        serve_task: tokio::spawn(serve_future),
        response,
        _handle: handle,
    })
}
