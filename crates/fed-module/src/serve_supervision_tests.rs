use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

fn registration_handler() -> (
    Arc<FedModuleHandler>,
    tokio::sync::oneshot::Receiver<ConnectionEnd>,
) {
    let mut handler = tests::test_handler();
    let (teardown, connection_end) = RegistrationTeardown::new();
    Arc::get_mut(&mut handler.state)
        .unwrap()
        .registration_teardown = teardown;
    (Arc::new(handler), connection_end)
}

#[tokio::test(start_paused = true)]
async fn registration_hook_requests_teardown_once_and_waits_for_completion() {
    for end in [
        ConnectionEnd::Eof,
        ConnectionEnd::Reset,
        ConnectionEnd::Goodbye,
    ] {
        let (handler, connection_end) = registration_handler();
        let hook = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move { handler.on_connection_end(end).await }
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(30), connection_end)
                .await
                .expect("owner hook must request main's teardown")
                .unwrap(),
            end,
        );
        assert!(
            !hook.is_finished(),
            "hook returned before teardown finished"
        );
        // Neither a crossing local stop nor a repeated remote notification
        // may send another teardown request or release the first hook.
        handler.on_connection_end(ConnectionEnd::Closed).await;
        let duplicate = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move { handler.on_connection_end(end).await }
        });
        tokio::task::yield_now().await;
        assert!(!hook.is_finished());
        assert!(!duplicate.is_finished());
        finish_registration_teardown(None, &handler.state.registration_teardown);
        tokio::time::timeout(Duration::from_secs(30), async {
            hook.await.unwrap();
            duplicate.await.unwrap();
        })
        .await
        .expect("all owner hooks must observe completed teardown");
    }
}

#[tokio::test(start_paused = true)]
async fn registration_hook_returns_within_twenty_seconds_if_teardown_stalls() {
    let (handler, connection_end) = registration_handler();
    let hook = tokio::spawn({
        let handler = Arc::clone(&handler);
        async move { handler.on_connection_end(ConnectionEnd::Eof).await }
    });
    tokio::time::timeout(Duration::from_secs(30), connection_end)
        .await
        .expect("owner hook must request main's teardown")
        .unwrap();
    let started = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(21), hook)
        .await
        .expect("a stalled main must not hold the hook past its bound")
        .unwrap();
    assert_eq!(started.elapsed(), Duration::from_secs(20));
    assert!(!handler.state.registration_teardown.finished.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn registration_local_stop_returns_without_waiting_or_requesting_teardown() {
    let (handler, mut connection_end) = registration_handler();
    tokio::time::timeout(
        Duration::from_secs(1),
        handler.on_connection_end(ConnectionEnd::Closed),
    )
    .await
    .expect("local stop must leave teardown to the returning serve future");
    assert!(matches!(
        connection_end.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn registration_hook_observes_flushed_teardown_logs_before_returning() {
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::prelude::*;

    let root = tests::temp_dir("registration-teardown-log");
    let mut config = cortexkit_log::Config::in_dir("callosum", &root);
    config.spec = Some("trace".into());
    let (layer, log_handle) = cortexkit_log::layer(config).unwrap();
    assert!(!log_handle.fallback_active());
    let path = log_handle.path();
    let dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(layer));
    let _second = fed_module::rdv_control::test_log::second_subscriber();
    let (handler, connection_end) = registration_handler();
    let hook = tokio::spawn(
        {
            let handler = Arc::clone(&handler);
            async move {
                handler.on_connection_end(ConnectionEnd::Goodbye).await;
                let log = std::fs::read_to_string(path).unwrap();
                assert!(log.contains(r#"tearing down detail="registration connection closed""#));
                assert!(log.contains("teardown complete elapsed_ms=0"));
            }
        }
        .with_subscriber(dispatch.clone()),
    );
    tokio::time::timeout(Duration::from_secs(30), connection_end)
        .await
        .expect("owner hook must request main's teardown")
        .unwrap();
    assert!(!hook.is_finished());
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::info!(target: "callosum", detail = "registration connection closed", "tearing down");
        tracing::info!(target: "callosum", elapsed_ms = 0, "teardown complete");
    });
    assert_eq!(log_handle.swallowed_writes(), 0);
    finish_registration_teardown(Some(log_handle), &handler.state.registration_teardown);
    tokio::time::timeout(Duration::from_secs(30), hook)
        .await
        .expect("hook must return after the completed teardown's log writes")
        .unwrap();
    drop(dispatch);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn listener_panic_requests_process_shutdown() {
    let shutdown = CancellationToken::new();
    spawn_wan_listener(
        async { panic!("injected WAN listener panic") },
        shutdown.clone(),
    )
    .await
    .expect("listener supervisor must contain the panic");
    assert!(
        shutdown.is_cancelled(),
        "WAN listener panic must request process shutdown"
    );
}

async fn assert_teardown_awaits_owner(is_listener: bool) {
    fn delayed(seconds: u64, done: Arc<AtomicBool>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            done.store(true, Ordering::SeqCst);
        })
    }
    let done = Arc::new(AtomicBool::new(false));
    let owner = delayed(3, Arc::clone(&done));
    let tasks = if is_listener {
        ServeTasks {
            listener: Some(owner),
            rendezvous: None,
            background: vec![],
        }
    } else {
        ServeTasks {
            listener: None,
            rendezvous: Some(owner),
            background: vec![],
        }
    };
    tasks.join().await;
    assert!(
        done.load(Ordering::SeqCst),
        "teardown must await its listener or rendezvous owner"
    );
}

#[tokio::test(start_paused = true)]
async fn teardown_awaits_listener_completion() {
    assert_teardown_awaits_owner(true).await;
}

#[tokio::test(start_paused = true)]
async fn teardown_awaits_rendezvous_completion() {
    assert_teardown_awaits_owner(false).await;
}

#[tokio::test(start_paused = true)]
async fn stuck_serve_task_is_bounded_and_aborted() {
    let (dropped, gone) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _dropped = dropped;
        std::future::pending::<()>().await;
    });
    tokio::task::yield_now().await;
    tokio::time::timeout(
        Duration::from_secs(4),
        await_serve_task("stuck worker", task, Duration::from_secs(2)),
    )
    .await
    .expect("serve task shutdown must have a bound");
    assert!(
        gone.await.is_err(),
        "timed-out serve task must be aborted, not detached"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn second_sigterm_during_teardown_terminates_by_signal() {
    use std::os::unix::process::ExitStatusExt;
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", "serve_supervision::sigterm_child", "--nocapture"])
        .env("CALLOSUM_TEST_SIGTERM_CHILD", "1")
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(10), child.output())
        .await
        .expect("second SIGTERM must interrupt teardown immediately")
        .unwrap();
    assert_eq!(
        output.status.signal(),
        Some(signal_hook::consts::SIGTERM),
        "second SIGTERM must retain signal death, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn sigterm_child() {
    if std::env::var_os("CALLOSUM_TEST_SIGTERM_CHILD").is_none() {
        return;
    }
    let mut sigterm = sigterm_stream();
    assert!(sigterm.is_some());
    signal_hook::low_level::raise(signal_hook::consts::SIGTERM).unwrap();
    recv_sigterm(&mut sigterm).await;
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        signal_hook::low_level::raise(signal_hook::consts::SIGTERM).unwrap();
    });
    finish_teardown_or_sigterm(&mut sigterm, std::future::pending()).await;
    panic!("signal handling returned without terminating");
}

#[test]
fn serve_owns_the_share_upkeep_join_handle() {
    let source = crate::source_scan::code(include_str!("main.rs"));
    assert!(source.contains("let share_upkeep = spawn_share_maintenance("));
    assert!(source.contains("await_share_upkeep(share_upkeep"));
}

#[tokio::test(start_paused = true)]
async fn stalled_share_upkeep_does_not_report_completed_teardown() {
    let (release, blocked) = tokio::sync::oneshot::channel();
    let (finished, observe_finish) = tokio::sync::oneshot::channel();
    let upkeep = tokio::spawn(async move {
        blocked.await.unwrap();
        finished.send(()).unwrap();
    });

    assert!(!await_share_upkeep(upkeep, SERVE_SHUTDOWN_TIMEOUT).await);
    release.send(()).unwrap();
    observe_finish.await.unwrap();
    assert!(await_share_upkeep(tokio::spawn(async {}), SERVE_SHUTDOWN_TIMEOUT).await);
}
