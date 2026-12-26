use super::*;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn cancel_after_approval_reports_the_commit_result() {
    let f = Fixture::new();
    let service = setup(&f);
    let id = pending(&f);
    let held = service.confirms.clone().lock_owned().await;
    let cancel = CancellationToken::new();
    let task_service = service.clone();
    let task_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        task_service.confirm_cancellable_with(
            Some(&Principal::Direct),
            &json!({"params":{"window_id":id,"words":WORDS}}),
            |_| async { Ok(()) }, task_cancel.cancelled(),
        ).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        // The third owner is the approved request waiting for the commit lock.
        while Arc::strong_count(&service.confirms) < 3 {
            tokio::task::yield_now().await;
        }
    }).await.expect("confirmation must reach the approved commit phase");
    cancel.cancel();
    drop(held);
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(30), task)
        .await.unwrap().unwrap();
    assert_eq!(reply(outcome)["result"], "granted",
        "cancellation after approval must report the real commit result");
    assert_eq!(f.row(id).state, "granted");
}

#[tokio::test]
async fn dropped_confirmation_keeps_the_commit_lock() {
    let lock = Arc::new(Mutex::new(()));
    let guard = lock.clone().lock_owned().await;
    let started = Arc::new(tokio::sync::Notify::new());
    let signal = started.clone();
    let (release, wait) = std::sync::mpsc::channel();
    let task = tokio::spawn(commit_confirmation(guard, move || {
        signal.notify_one();
        wait.recv().unwrap();
    }));
    started.notified().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let still_locked = lock.try_lock().is_err();
    release.send(()).unwrap();
    let _finished = tokio::time::timeout(std::time::Duration::from_secs(30), lock.lock()).await.unwrap();
    assert!(still_locked, "a dropped request must not unlock its running profile commit");
}

#[tokio::test]
async fn cancel_before_approval_leaves_the_window_pending() {
    let f = Fixture::new();
    let service = setup(&f);
    let id = pending(&f);
    let outcome = service.confirm_cancellable_with(
        Some(&Principal::Direct), &json!({"params":{"window_id":id,"words":WORDS}}),
        |_| async { Ok(()) }, std::future::ready(()),
    ).await;
    assert_eq!(code(outcome), "fed_operator_confirmation_refused");
    assert_eq!(f.row(id).state, "pending");
}
