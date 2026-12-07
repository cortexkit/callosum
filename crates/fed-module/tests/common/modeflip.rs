//! Daemon-supervised tool provider whose kind can change on restart.

use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use serde_json::{json, Value};
use subc_protocol::{manifest::ExecutionMode, FrameType};
use tokio::sync::{watch, Semaphore};

use super::forwarded_provider::{wait_pinned, Driver, ProviderLink, MODEFLIP};

pub(crate) struct Journal {
    events: watch::Sender<(usize, usize)>,
    barrier: Option<Semaphore>,
    mutating: AtomicBool,
    pub(crate) response_bytes: Option<usize>,
}

impl Journal {
    pub(crate) fn new(mode: ExecutionMode, gated: bool, response_bytes: Option<usize>) -> Self {
        let (events, _) = watch::channel((0, 0));
        Self {
            events,
            barrier: gated.then(|| Semaphore::new(0)),
            mutating: AtomicBool::new(mode == ExecutionMode::Mutating),
            response_bytes,
        }
    }

    pub(crate) fn counts(&self) -> (usize, usize) {
        *self.events.borrow()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<(usize, usize)> {
        self.events.subscribe()
    }

    pub(crate) fn release(&self) {
        self.barrier
            .as_ref()
            .expect("barrier not enabled")
            .add_permits(1);
    }

    pub(crate) async fn wait_entered(&self, setup_timeout: Duration) {
        let mut events = self.subscribe();
        tokio::time::timeout(setup_timeout, async {
            while events.borrow_and_update().0 == 0 {
                events.changed().await.expect("journal closed");
            }
        })
        .await
        .expect("modeflip call did not enter");
    }

    pub(crate) fn mutating(&self) -> bool {
        self.mutating.load(Ordering::Acquire)
    }

    pub(crate) async fn enter(&self) {
        self.events.send_modify(|(entered, _)| *entered += 1);
        if let Some(barrier) = &self.barrier {
            // Each release admits exactly one call, even across a restart.
            barrier.acquire().await.expect("barrier closed").forget();
        }
    }

    pub(crate) fn complete(&self) {
        self.events.send_modify(|(_, completed)| *completed += 1);
    }
}

pub(crate) struct Registration {
    pub(crate) journal: Arc<Journal>,
    link: ProviderLink,
}

impl Registration {
    pub(crate) async fn prepare(
        mode: ExecutionMode,
        gated: bool,
        response_bytes: Option<usize>,
    ) -> Self {
        let journal = Arc::new(Journal::new(mode, gated, response_bytes));
        let link = ProviderLink::start(MODEFLIP, Driver::ModeFlip(Arc::clone(&journal))).await;
        Self { journal, link }
    }

    pub(crate) fn module_config(&self) -> Value {
        self.link.module_config()
    }

    pub(crate) async fn wait_ready(&self, connection_file: &Path, budget: Duration) {
        wait_pinned(connection_file, MODEFLIP, None, budget).await;
    }

    /// Keep the journal and release barrier while the daemon replaces the
    /// provider process. The replacement asks the rig for its new kind.
    pub(crate) async fn restart(
        &self,
        connection_file: &Path,
        mode: ExecutionMode,
        budget: Duration,
    ) {
        let old = wait_pinned(connection_file, MODEFLIP, None, budget).await;
        self.journal
            .mutating
            .store(mode == ExecutionMode::Mutating, Ordering::Release);
        let mut control = super::connect_consumer(connection_file).await;
        let reply = super::control_rpc(
            &mut control,
            1,
            json!({"op":"supervisor.restart", "module_id":MODEFLIP}),
            budget,
        )
        .await;
        assert_eq!(
            reply.header.ty,
            FrameType::Response,
            "restart modeflip: {}",
            String::from_utf8_lossy(&reply.body)
        );
        wait_pinned(connection_file, MODEFLIP, Some(&old), budget).await;
    }
}
