//! One way to run synchronous work (store transactions, file reads, mutex-heavy
//! snapshots) on tokio's blocking pool and come back with a typed result.
//!
//! `tokio::task::spawn_blocking(..).await` yields a `JoinError` when the
//! closure panics, or when the runtime shuts down before the closure ran.
//! Unwrapping that error turns one bug inside a store call into a panic of the
//! awaiting task, which can be a peer manager or a management handler; it also
//! skips the fail-closed path the caller already has for an ordinary store
//! error. [`run_blocking`] instead returns [`BlockingTaskFailed`], logs it once
//! at ERROR (with the panic message when there is one), and leaves the caller
//! to answer with its usual refusal or ambiguous outcome, or to skip a
//! best-effort step.
//!
//! The closure still runs as a whole on one blocking thread, so a fenced store
//! write and the in-memory update that must accompany it stay together.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

/// Why a blocking-pool task produced no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockingFailure {
    /// The closure panicked; the payload's message, when it was a string.
    Panicked(String),
    /// The task was cancelled before it finished, which in practice means the
    /// runtime is shutting down.
    Cancelled,
}

/// The message of a caught panic, when it was a string.
pub fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&'static str>()
        .map(|message| (*message).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_owned())
}

/// A blocking-pool task that ended without returning. `label` names the work
/// (for example "roster publication") in logs and error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockingTaskFailed {
    pub label: &'static str,
    pub failure: BlockingFailure,
}

impl BlockingTaskFailed {
    fn from_panic(label: &'static str, payload: Box<dyn std::any::Any + Send>) -> Self {
        Self {
            label,
            failure: BlockingFailure::Panicked(panic_message(&*payload)),
        }
    }

    fn from_join(label: &'static str, error: tokio::task::JoinError) -> Self {
        if error.is_panic() {
            Self::from_panic(label, error.into_panic())
        } else {
            Self {
                label,
                failure: BlockingFailure::Cancelled,
            }
        }
    }

    fn log(&self) {
        match &self.failure {
            BlockingFailure::Panicked(message) => {
                tracing::error!(target: "blocking", task = self.label, error = message,
                    "a blocking task panicked");
            }
            BlockingFailure::Cancelled => {
                tracing::error!(target: "blocking", task = self.label,
                    "a blocking task was cancelled");
            }
        }
    }
}

impl fmt::Display for BlockingTaskFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.failure {
            BlockingFailure::Panicked(message) => {
                write!(f, "{} task panicked: {message}", self.label)
            }
            BlockingFailure::Cancelled => write!(f, "{} task was cancelled", self.label),
        }
    }
}

impl std::error::Error for BlockingTaskFailed {}

/// Run `work` on the blocking pool and await it. A panic or cancellation comes
/// back as [`BlockingTaskFailed`], already logged at ERROR, never as a panic of
/// the awaiting task.
pub async fn run_blocking<T, F>(label: &'static str, work: F) -> Result<T, BlockingTaskFailed>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    start_blocking(label, work).await
}

/// An eagerly started worker. Dropping the future detaches, but does not stop,
/// its synchronous work, just like dropping a Tokio blocking join handle.
pub type BlockingTask<T> = Pin<Box<dyn Future<Output = Result<T, BlockingTaskFailed>> + Send>>;

pub fn start_blocking<T, F>(label: &'static str, work: F) -> BlockingTask<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    start_blocking_guarded(label, work, || {})
}

/// Run an authority publication with a failure action on the blocking worker.
/// The action must fence the affected authority or request shutdown: a panic
/// may follow a durable commit, even if the awaiting caller was cancelled.
pub async fn run_blocking_guarded<T, F, H>(
    label: &'static str,
    work: F,
    on_panic: H,
) -> Result<T, BlockingTaskFailed>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
    H: FnOnce() + Send + 'static,
{
    start_blocking_guarded(label, work, on_panic).await
}

fn start_blocking_guarded<T, F, H>(label: &'static str, work: F, on_panic: H) -> BlockingTask<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
    H: FnOnce() + Send + 'static,
{
    #[cfg(any(test, feature = "fault-hooks"))]
    let inject_panic = fault::take(label);
    let dispatcher = tracing::dispatcher::get_default(Clone::clone);
    let span = tracing::Span::current();
    let joined = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatcher, || {
            let _entered = span.enter();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                #[cfg(any(test, feature = "fault-hooks"))]
                if inject_panic {
                    panic!("injected panic in the {label} blocking task");
                }
                work()
            }))
            .map_err(|payload| {
                let failed = BlockingTaskFailed::from_panic(label, payload);
                failed.log();
                on_panic();
                failed
            })
        })
    });
    Box::pin(async move {
        joined.await.map_err(|error| {
            let failed = BlockingTaskFailed::from_join(label, error);
            failed.log();
            failed
        })?
    })
}

/// Test seam: make the next [`run_blocking`] call with a given label panic
/// inside its blocking closure, before `work` runs.
///
/// The armed labels live in a thread-local and are read on the awaiting side,
/// before the closure is handed to the blocking pool. A `#[tokio::test]` on
/// the default current-thread runtime polls every task it spawns on its own
/// thread, so arming there reaches code the test drives, while tests running
/// in parallel on other threads never see each other's arming.
#[cfg(any(test, feature = "fault-hooks"))]
pub mod fault {
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local! {
        static ARMED: RefCell<HashMap<&'static str, usize>> = RefCell::new(HashMap::new());
    }

    /// Arm one injected panic for the next call labelled `label` on this
    /// thread. Arming twice panics the next two calls.
    pub fn arm_panic(label: &'static str) {
        ARMED.with(|armed| *armed.borrow_mut().entry(label).or_default() += 1);
    }

    /// How many armed panics for `label` have not fired yet on this thread.
    pub fn pending(label: &'static str) -> usize {
        ARMED.with(|armed| armed.borrow().get(label).copied().unwrap_or(0))
    }

    pub(super) fn take(label: &'static str) -> bool {
        ARMED.with(|armed| {
            let mut armed = armed.borrow_mut();
            match armed.get_mut(label) {
                Some(count) if *count > 0 => {
                    *count -= 1;
                    true
                }
                _ => false,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn run_blocking_returns_the_closure_value() {
        assert_eq!(run_blocking("value", || 7).await, Ok(7));
    }

    /// A panic in the closure becomes a typed error that keeps the panic text,
    /// instead of re-panicking in the awaiting task.
    #[tokio::test]
    async fn run_blocking_maps_a_closure_panic_to_a_typed_error_with_its_message() {
        let failed = run_blocking("string payload", || -> u8 {
            panic!("store invariant {}", 3)
        })
        .await
        .unwrap_err();
        assert_eq!(
            failed,
            BlockingTaskFailed {
                label: "string payload",
                failure: BlockingFailure::Panicked("store invariant 3".to_owned()),
            }
        );
        assert_eq!(
            failed.to_string(),
            "string payload task panicked: store invariant 3"
        );
        let failed = run_blocking("static payload", || -> u8 { panic!("static text") })
            .await
            .unwrap_err();
        assert_eq!(
            failed.failure,
            BlockingFailure::Panicked("static text".to_owned())
        );
    }

    /// The seam fires once per arming, inside the closure, and only for the
    /// label it was armed for.
    #[tokio::test]
    async fn armed_panic_fires_once_for_its_label_only() {
        fault::arm_panic("seam target");
        assert_eq!(run_blocking("other label", || 1).await, Ok(1));
        assert_eq!(fault::pending("seam target"), 1);
        let failed = run_blocking("seam target", || 1).await.unwrap_err();
        assert_eq!(
            failed.failure,
            BlockingFailure::Panicked("injected panic in the seam target blocking task".to_owned())
        );
        assert_eq!(fault::pending("seam target"), 0);
        assert_eq!(run_blocking("seam target", || 2).await, Ok(2));
    }
}
