use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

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
