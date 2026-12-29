use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::{sync::Notify, task::JoinHandle};

use crate::{recovery::RecoveryPoisonLatch, CoordinatorError};

const STOPPED: usize = 1 << (usize::BITS - 1);

/// Register work and fence it with the same atomic update. A blocking job owns
/// its registration, so cancelling its Tokio waiter cannot hide it from drain.
#[derive(Default)]
pub(crate) struct Work {
    state: AtomicUsize,
    changed: Notify,
    pub(crate) recovery_poison: Arc<RecoveryPoisonLatch>,
}

impl Work {
    pub(crate) fn with_recovery_poison(recovery_poison: Arc<RecoveryPoisonLatch>) -> Self {
        Self {
            recovery_poison,
            ..Self::default()
        }
    }

    fn register(self: &Arc<Self>) -> Result<Registration, CoordinatorError> {
        self.state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state < STOPPED - 1).then(|| state + 1)
            })
            .map_err(|_| CoordinatorError::Stopped)?;
        Ok(Registration(Arc::clone(self)))
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.state.load(Ordering::Acquire) & STOPPED != 0
    }

    pub(crate) fn stop(&self) {
        self.state.fetch_or(STOPPED, Ordering::AcqRel);
        self.changed.notify_waiters();
    }

    pub(crate) async fn stopping(&self) {
        loop {
            let changed = self.changed.notified();
            if self.is_stopped() {
                return;
            }
            changed.await;
        }
    }

    pub(crate) async fn drain(&self) {
        self.stop();
        loop {
            let changed = self.changed.notified();
            if self.state.load(Ordering::Acquire) == STOPPED {
                return;
            }
            changed.await;
        }
    }

    pub(crate) async fn blocking<T, F>(self: &Arc<Self>, work: F) -> Result<T, CoordinatorError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.blocking_tracked_by(None, work).await
    }

    pub(crate) async fn blocking_tracked_by<T, F>(
        self: &Arc<Self>,
        scope: Option<&Arc<Self>>,
        work: F,
    ) -> Result<T, CoordinatorError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let registration = self.register()?;
        let scoped_registration = scope.map(Self::register).transpose()?;
        let (answer, answered) = tokio::sync::oneshot::channel();
        // Each closure type handed to Tokio compiles another copy of its task
        // code into the app, over 100 KB in all. A box is one type for every work.
        let work: Box<dyn FnOnce() + Send> = Box::new(move || {
            let _ = answer.send(work());
        });
        tokio::task::spawn_blocking(move || {
            let _registration = registration;
            let _scoped_registration = scoped_registration;
            work();
        })
        .await
        .map_err(CoordinatorError::TaskFailed)?;
        Ok(answered.await.expect("work that ended has sent its answer"))
    }

    pub(crate) async fn run_origin_task<T, F>(
        self: &Arc<Self>,
        work: F,
    ) -> Result<T, CoordinatorError>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        self.spawn(work)?
            .await
            .map_err(CoordinatorError::TaskFailed)
    }

    pub(crate) async fn run_ordered<T>(
        self: &Arc<Self>,
        work: impl Future<Output = T>,
    ) -> Result<T, CoordinatorError> {
        let _registration = self.register()?;
        Ok(work.await)
    }

    pub(crate) fn spawn<T, F>(self: &Arc<Self>, work: F) -> Result<JoinHandle<T>, CoordinatorError>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        self.spawn_tracked_by(None, work)
    }

    pub(crate) fn spawn_tracked_by<T, F>(
        self: &Arc<Self>,
        scope: Option<&Arc<Self>>,
        work: F,
    ) -> Result<JoinHandle<T>, CoordinatorError>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let registration = self.register()?;
        let scoped_registration = scope.map(Self::register).transpose()?;
        Ok(tokio::spawn(async move {
            let _registration = registration;
            let _scoped_registration = scoped_registration;
            work.await
        }))
    }
}

struct Registration(Arc<Work>);

impl Drop for Registration {
    fn drop(&mut self) {
        if self.0.state.fetch_sub(1, Ordering::AcqRel) == STOPPED + 1 {
            self.0.changed.notify_waiters();
        }
    }
}
