use super::*;
use fed_core::rdv::{parse_signed_payload_value, NoticeContext, NoticeFamily};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

fn notice_payloads() -> Vec<Value> {
    include_str!("../../../test-vectors/rdv-wire/device-approval-notices.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["frame"]["payload"].clone())
        .collect()
}

fn seen_rows(root: &Path) -> Vec<(String, bool)> {
    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    let mut stmt = conn.prepare("SELECT state_version, resolved FROM rdv_device_notice_seen ORDER BY length(state_version), state_version").unwrap();
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    rows
}

#[tokio::test]
async fn all_six_device_notices_participate_in_the_signed_cursor() {
    let (root, shared, runtime) = test_runtime("notice-cursor");
    let key = AccountSigningKeyPair::from_seed("notice-test", [33; 32]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_signed_value(
        &runtime,
        &shared,
        &key,
        &mut state,
        &mut sink,
        serde_json::json!({"type":"registry_snapshot", "server_seq":"100", "devices":[]}),
    )
    .await
    .unwrap();
    for payload in notice_payloads().into_iter().take(6) {
        let seq: u64 = payload["server_seq"].as_str().unwrap().parse().unwrap();
        deliver_signed_value(&runtime, &shared, &key, &mut state, &mut sink, payload)
            .await
            .unwrap();
        assert_eq!(state.server_cursor.expected_next, Some(seq + 1));
    }
    let acks: Vec<_> = sink
        .sent
        .iter()
        .filter_map(|frame| {
            let parsed =
                fed_core::rdv::parse_client_message(&message_bytes(frame.clone()).unwrap()).ok()?;
            match parsed {
                ClientMessage::DeviceApprovalAck(_)
                | ClientMessage::DeviceRemovalAck(_)
                | ClientMessage::DeviceMergeAck(_) => Some(parsed),
                _ => None,
            }
        })
        .collect();
    assert_eq!(acks.len(), 6);
    assert_eq!(shared.store.rdv_ack_outbox().unwrap().len(), 0);
    drop((runtime, shared));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn a_join_that_was_approved_here_is_answered_when_its_notice_arrives() {
    let (root, shared, runtime) = test_runtime("notice-join-approved-here");
    let key = AccountSigningKeyPair::from_seed("account-key", [7; 32]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    deliver_signed_value(
        &runtime,
        &shared,
        &key,
        &mut state,
        &mut sink,
        serde_json::json!({"type":"registry_snapshot", "server_seq":"100", "devices":[]}),
    )
    .await
    .unwrap();
    let device = DeviceKeypair::generate().unwrap().public();
    shared
        .store
        .rdv_join_approved_here("account", device, "approved")
        .unwrap();
    for (seq, enrollment) in [(101, "approved"), (102, "another")] {
        let mut row = registry_row(device, Vec::new());
        row.enrollment_id = enrollment.into();
        row.supersession_generation = Some(DecimalString::from(0));
        let joined = serde_json::to_value(SignedPayload::DeviceJoined(DeviceJoined {
            server_seq: DecimalString::from(seq),
            device: row,
            issued_at_ms: DecimalString::from(1),
            join_event_id: format!("join-{enrollment}"),
        }))
        .unwrap();
        deliver_signed_value(&runtime, &shared, &key, &mut state, &mut sink, joined)
            .await
            .unwrap();
    }
    let answered: Vec<_> = shared
        .store
        .rdv_ack_outbox()
        .unwrap()
        .into_iter()
        .map(|row| row.join_event_id)
        .collect();
    assert_eq!(answered, ["join-approved"]);
    assert_eq!(shared.store.rdv_join_notices().unwrap().len(), 2);
    drop((runtime, shared));
    fs::remove_dir_all(root).unwrap();
}

struct NoticeSink {
    root: PathBuf,
    fail: bool,
    observed_seen: Vec<usize>,
    sent: Vec<Message>,
}

impl Sink<Message> for NoticeSink {
    type Error = std::io::Error;
    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        let count = seen_rows(&self.root).len();
        self.observed_seen.push(count);
        if self.fail {
            return Err(std::io::Error::other(
                "simulated disconnect after durable processing",
            ));
        }
        self.sent.push(item);
        Ok(())
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

fn notice_state() -> SessionState {
    let mut state = SessionState::new();
    state.qr_binding = Some("notice-test-binding".into());
    state
}

#[tokio::test]
async fn declined_notice_ack_does_not_consume_a_client_sequence() {
    use cortexkit_fed_client::control::probes::write_notice_ack;

    let payload = parse_signed_payload_value(notice_payloads()[0].clone()).unwrap();
    let mut sink = RecordingSink::default();
    let mut state = notice_state();
    let previous = state.next_seq().unwrap();
    write_notice_ack(&mut sink, &mut state, payload.clone(), |_| async {
        Ok(false)
    })
    .await
    .unwrap();
    assert!(sink.sent.is_empty());
    write_notice_ack(&mut sink, &mut state, payload, |_| async { Ok(true) })
        .await
        .unwrap();
    let bytes = message_bytes(sink.sent[0].clone()).unwrap();
    let ClientMessage::DeviceApprovalAck(ack) = parse_client_message(&bytes).unwrap() else {
        panic!("expected device approval acknowledgement");
    };
    assert_eq!(
        ack.seq.as_str(),
        "2",
        "sequence {} was already sent",
        previous.as_str()
    );
}

#[tokio::test]
async fn receipt_follows_durable_notice_processing() {
    let (root, shared, runtime) = test_runtime("notice-order");
    let mut sink = NoticeSink {
        root: root.clone(),
        fail: false,
        observed_seen: Vec::new(),
        sent: Vec::new(),
    };
    let payload = parse_signed_payload_value(notice_payloads()[0].clone()).unwrap();
    crate::rdv_control::device_notices::handle(
        &mut sink,
        &shared,
        &mut notice_state(),
        payload.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        sink.observed_seen,
        vec![1],
        "receipt cannot reach the socket before the seen-mark commits"
    );

    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    conn.execute_batch("DELETE FROM rdv_device_notice_seen; CREATE TRIGGER fail_notice BEFORE INSERT ON rdv_device_notice_seen BEGIN SELECT RAISE(ABORT,'disk unavailable'); END;").unwrap();
    sink.sent.clear();
    sink.observed_seen.clear();
    assert!(crate::rdv_control::device_notices::handle(
        &mut sink,
        &shared,
        &mut notice_state(),
        payload
    )
    .await
    .is_err());
    assert!(
        sink.sent.is_empty(),
        "failed persistence must not acknowledge the notice"
    );
    assert!(sink.observed_seen.is_empty());
    drop(conn);
    drop((runtime, shared));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn commit_failure_after_warning_sends_no_ack_and_replay_warns_again() {
    let mark = install_test_logger();
    let (root, shared, runtime) = test_runtime("notice-log-commit");
    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    conn.execute_batch(
        "CREATE TABLE notice_commit_parent(id INTEGER PRIMARY KEY);
         CREATE TABLE notice_commit_child(
             id INTEGER REFERENCES notice_commit_parent(id) DEFERRABLE INITIALLY DEFERRED
         );
         CREATE TRIGGER fail_notice_commit AFTER INSERT ON rdv_device_notice_seen
         BEGIN INSERT INTO notice_commit_child VALUES (1); END;",
    )
    .unwrap();
    let mut value = notice_payloads()[0].clone();
    value["enrollment"]["device_name"] = serde_json::json!("notice-log-commit computer");
    let payload = parse_signed_payload_value(value).unwrap();
    let mut sink = RecordingSink::default();
    let mut state = notice_state();
    assert!(crate::rdv_control::device_notices::handle(
        &mut sink,
        &shared,
        &mut state,
        payload.clone()
    )
    .await
    .is_err());
    assert!(
        sink.sent.is_empty(),
        "a warning is not a receipt until its mark commits"
    );
    assert!(
        seen_rows(&root).is_empty(),
        "deferred commit failure rolls the mark back"
    );
    assert_eq!(
        test_log_since(mark)
            .iter()
            .filter(|line| line.contains("notice-log-commit computer"))
            .count(),
        1
    );
    conn.execute_batch("DROP TRIGGER fail_notice_commit; DROP TABLE notice_commit_child; DROP TABLE notice_commit_parent;").unwrap();
    crate::rdv_control::device_notices::handle(
        &mut sink,
        &shared,
        &mut notice_state(),
        payload.clone(),
    )
    .await
    .unwrap();
    crate::rdv_control::device_notices::handle(&mut sink, &shared, &mut notice_state(), payload)
        .await
        .unwrap();
    assert_eq!(sink.sent.len(), 2);
    assert_eq!(seen_rows(&root).len(), 1);
    assert_eq!(
        test_log_since(mark)
            .iter()
            .filter(|line| line.contains("notice-log-commit computer"))
            .count(),
        2,
        "a failed commit may duplicate a warning, but must not lose it"
    );
    drop(conn);
    drop((runtime, shared));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn replay_after_record_before_ack_is_reacked_but_logged_once() {
    let mark = install_test_logger();
    let (root, shared, runtime) = test_runtime("notice-reconnect");
    let mut value = notice_payloads()[0].clone();
    value["enrollment"]["device_name"] = serde_json::json!("notice-reconnect\n\u{1b} computer");
    let payload = parse_signed_payload_value(value).unwrap();
    let mut sink = NoticeSink {
        root: root.clone(),
        fail: true,
        observed_seen: Vec::new(),
        sent: Vec::new(),
    };
    assert!(crate::rdv_control::device_notices::handle(
        &mut sink,
        &shared,
        &mut notice_state(),
        payload.clone()
    )
    .await
    .is_err());
    assert_eq!(seen_rows(&root).len(), 1);
    sink.fail = false;
    crate::rdv_control::device_notices::handle(
        &mut sink,
        &shared,
        &mut notice_state(),
        payload.clone(),
    )
    .await
    .unwrap();
    crate::rdv_control::device_notices::handle(&mut sink, &shared, &mut notice_state(), payload)
        .await
        .unwrap();
    assert_eq!(
        sink.sent.len(),
        2,
        "each replay gets a receipt, with no durable ack outbox"
    );
    assert!(shared.store.rdv_ack_outbox().unwrap().is_empty());
    let logs: Vec<_> = test_log_since(mark)
        .into_iter()
        .filter(|line| line.contains("notice-reconnect"))
        .collect();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0], "a new device is waiting for approval; review it with `ck callosum devices list` name=\"notice-reconnect computer\"");
    assert!(!logs[0].contains('\n'));
    drop((runtime, shared));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn active_then_cancelled_logs_each_higher_version_and_acks_stale_state() {
    let mark = install_test_logger();
    let (root, shared, runtime) = test_runtime("notice-outcomes");
    let key = AccountSigningKeyPair::from_seed("notice-test", [34; 32]);
    let mut state = SessionState::new();
    let mut sink = RecordingSink::default();
    let mut value = notice_payloads()[1].clone();
    value["enrollment_id"] = serde_json::json!("01ARZ3NDEKTSV4RRFFQ69G5FB1");
    for (seq, version, outcome) in [
        (102, "2", "active"),
        (103, "10", "cancelled"),
        (104, "2", "active"),
        (105, "10", "cancelled"),
    ] {
        value["server_seq"] = serde_json::json!(seq.to_string());
        value["state_version"] = serde_json::json!(version);
        value["state"] = serde_json::json!(outcome);
        deliver_signed_value(
            &runtime,
            &shared,
            &key,
            &mut state,
            &mut sink,
            value.clone(),
        )
        .await
        .unwrap();
    }
    let logs: Vec<_> = test_log_since(mark)
        .into_iter()
        .filter(|line| {
            line.starts_with(
                "the approval of a device was resolved enrollment_id=01ARZ3NDEKTSV4RRFFQ69G5FB1 ",
            )
        })
        .collect();
    assert_eq!(logs.len(), 2);
    assert!(logs[0].contains("active"));
    assert!(logs[1].contains("cancelled"));
    assert_eq!(
        sink.sent.len(),
        4,
        "stale and repeated outcomes still get receipt acknowledgements"
    );
    assert_eq!(
        seen_rows(&root),
        vec![("2".into(), true), ("10".into(), true)]
    );
    drop((runtime, shared));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn removal_and_merge_logs_use_utc_times_without_implying_an_action() {
    let mark = install_test_logger();
    let (root, shared, runtime) = test_runtime("notice-operation-text");
    let mut removal = notice_payloads()[2].clone();
    removal["removal"]["device_name"] = serde_json::json!("notice-removal\ncomputer");
    let mut merge = notice_payloads()[4].clone();
    merge["merge"]["merge_id"] = serde_json::json!("01ARZ3NDEKTSV4RRFFQ69G5FB5");
    let mut sink = RecordingSink::default();
    let mut state = notice_state();
    for payload in [removal, merge] {
        crate::rdv_control::device_notices::handle(
            &mut sink,
            &shared,
            &mut state,
            parse_signed_payload_value(payload).unwrap(),
        )
        .await
        .unwrap();
    }
    let logs = test_log_since(mark);
    assert!(logs.iter().any(|line| line == "a device is scheduled for removal; cancel it with `ck callosum devices removal-cancel` if you didn't ask for this name=notice-removalcomputer detail=\"code 8770-3785-4794\" time=\"1970-01-03 00:00 UTC\""));
    assert!(logs.iter().any(|line| line
        == "an account merge is waiting merge_id=01ARZ3NDEKTSV4RRFFQ69G5FB5 time=\"1970-01-03 00:00 UTC\""));
    drop((runtime, shared));
    fs::remove_dir_all(root).unwrap();
}

fn mark_context(version: &str, resolved: bool) -> NoticeContext<'_> {
    NoticeContext {
        family: NoticeFamily::Approval,
        notice_id: "01ARZ3NDEKTSV4RRFFQ69G5FAX",
        operation_id: "01ARZ3NDEKTSV4RRFFQ69G5FAW",
        state_version: version,
        resolved,
    }
}

#[test]
fn resolved_drops_pending_marks_atomically_and_keeps_resolved_replay_mark() {
    let (root, shared, runtime) = test_runtime("notice-resolved-marks");
    let store = &shared.store;
    assert!(store
        .rdv_record_device_notice("binding", mark_context("1", false), 1000)
        .unwrap());
    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    conn.execute_batch("CREATE TRIGGER fail_resolved BEFORE INSERT ON rdv_device_notice_seen WHEN NEW.resolved = 1 BEGIN SELECT RAISE(ABORT,'disk unavailable'); END;").unwrap();
    assert!(store
        .rdv_record_device_notice("binding", mark_context("2", true), 1001)
        .is_err());
    assert_eq!(
        seen_rows(&root),
        vec![("1".into(), false)],
        "failed resolved insert must roll back pending cleanup"
    );
    conn.execute_batch("DROP TRIGGER fail_resolved;").unwrap();
    assert!(store
        .rdv_record_device_notice("binding", mark_context("2", true), 1002)
        .unwrap());
    assert_eq!(seen_rows(&root), vec![("2".into(), true)]);
    assert!(!store
        .rdv_record_device_notice("binding", mark_context("2", true), 1003)
        .unwrap());
    assert!(!store
        .rdv_record_device_notice("binding", mark_context("1", false), 1004)
        .unwrap());
    assert!(
        store
            .rdv_record_device_notice("other-account-binding", mark_context("1", false), 1004)
            .unwrap(),
        "another account's receipt state is independent"
    );
    drop(conn);
    drop((runtime, shared));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn local_seven_day_pruning_is_strict_at_the_receipt_time_boundary() {
    let (root, shared, runtime) = test_runtime("notice-mark-age");
    let store = &shared.store;
    const WEEK: u64 = 7 * 24 * 60 * 60 * 1000;
    assert!(store
        .rdv_record_device_notice("binding", mark_context("2", true), 1000)
        .unwrap());
    store.rdv_prune_device_notice_marks(1000 + WEEK).unwrap();
    assert_eq!(
        seen_rows(&root).len(),
        1,
        "exactly seven days is not older than seven days"
    );
    store.rdv_prune_device_notice_marks(1001 + WEEK).unwrap();
    assert!(seen_rows(&root).is_empty());
    assert!(
        store
            .rdv_record_device_notice("binding", mark_context("2", true), 1002 + WEEK)
            .unwrap(),
        "expired marks permit another presentation, never admission"
    );
    assert!(
        !store
            .rdv_record_device_notice("binding", mark_context("2", true), 999)
            .unwrap(),
        "a backwards clock doesn't change operation state"
    );
    drop((runtime, shared));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn account_deletion_computer_advertises_approval_but_not_deletion() {
    let mut state = SessionState::new();
    let (base, server) = mock_capabilities_server(200).await;
    let current = vec![
        "z-other".into(),
        FED_SERVE_CAPABILITY.into(),
        "alpha".into(),
    ];
    let request = maybe_announce_capabilities(
        &mut state,
        &current,
        &format!("{base}/v1/ws"),
        "device-token-test",
        &CancellationToken::new(),
    )
    .unwrap();
    let (_, body) = server.await.unwrap();
    request.await.unwrap();
    assert_eq!(
        body["capabilities"],
        serde_json::json!([
            "alpha",
            "approval-rows-v1",
            "device-approval-v1",
            "fed-serve",
            "z-other"
        ])
    );
}
