// Window polling, credential binding reuse, the deadline result and the
// failed-trial cost. Included from `qr_pairing_tests`, so its fixture and
// phone helpers are in scope.
use super::*;
use rusqlite::hooks::{AuthAction, Authorization};

/// Backdate the credential's modification time so its binding may be reused.
fn settle(path: &std::path::Path) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(10))
        .unwrap();
}

#[test]
fn trial_lookups_reuse_a_settled_credential_binding() {
    let fixture = Fixture::new();
    fixture.open();
    settle(&fixture.credential);
    let reads = credential_reads_for_test();
    for _ in 0..5 {
        assert!(fixture.store.qr_trial_window(now_ms()).unwrap().is_some());
    }
    assert_eq!(
        credential_reads_for_test() - reads,
        1,
        "a settled credential is read and parsed once"
    );
    // Same length, new account: only the file's stamp tells them apart.
    fixture.change_account("account-b", "11");
    let reads = credential_reads_for_test();
    for _ in 0..2 {
        assert!(
            fixture.store.qr_trial_window(now_ms()).unwrap().is_none(),
            "the rewritten credential unbinds the window"
        );
    }
    assert_eq!(
        credential_reads_for_test() - reads,
        2,
        "a credential written in the last two seconds is read on every lookup"
    );
}

#[test]
fn selecting_a_credential_derives_its_binding_again() {
    let fixture = Fixture::new();
    settle(&fixture.credential);
    fixture.store.qr_trial_window(now_ms()).unwrap();
    let reads = credential_reads_for_test();
    fixture.store.qr_trial_window(now_ms()).unwrap();
    assert_eq!(credential_reads_for_test(), reads, "the binding is reused");
    fixture
        .store
        .qr_select_credential(Some(&fixture.credential), now_ms())
        .unwrap();
    assert!(
        credential_reads_for_test() > reads,
        "selection must read the credential file again"
    );
}

#[test]
fn quarantine_poll_writes_only_when_its_window_is_due() {
    let fixture = Fixture::new();
    let id = fixture.open();
    assert!(fixture
        .store
        .qr_claim(id, fixture.phone, "192.0.2.1:3", now_ms())
        .unwrap());
    fixture.store.qr_pending(id, &[7; 32]).unwrap();
    let claimed_at = fixture.row(id).claimed_at_ms.unwrap();
    let writes = settling_writes_for_test();
    let commits = fixture.store.durable_transaction_commit_count();
    for _ in 0..10 {
        let row = fixture.store.qr_session_window(id, now_ms()).unwrap();
        assert_eq!(row.unwrap().state, "pending");
    }
    assert_eq!(
        settling_writes_for_test(),
        writes,
        "a poll with nothing due takes no write lock"
    );
    assert_eq!(fixture.store.durable_transaction_commit_count(), commits);
    let due = claimed_at + QR_PENDING_MS;
    let row = fixture.store.qr_session_window(id, due).unwrap().unwrap();
    assert_eq!(
        row.state, "expired",
        "the deadline still retires the window"
    );
    assert_eq!(row.psk, [0; 32]);
    assert_eq!(settling_writes_for_test(), writes + 1);
    let audited: i64 = rusqlite::Connection::open(&fixture.path)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM fed_audit WHERE tool = 'pair_qr' AND decision = 'expired'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(audited, 1, "retirement is audited once");
}

#[test]
fn watch_poll_reads_the_window_and_sources_and_retires_an_unbound_window() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let mut watch = QrWindowWatch::open(&fixture.path, id).unwrap();
    let writes = settling_writes_for_test();
    for _ in 0..5 {
        assert_eq!(watch.poll(now_ms()).unwrap().window.unwrap().state, "open");
    }
    let foreign =
        PublicKey::from_hex("d3337e4d4ee503a66976feb1fadf5bd21ba96fc2b1571b3e980d87cf49797510")
            .unwrap();
    assert!(
        !fixture
            .store
            .qr_claim_with_failed_trials(id, foreign, "192.0.2.9:3", now_ms(), 0)
            .unwrap()
            .claimed
    );
    let polled = watch.poll(now_ms()).unwrap();
    assert_eq!(polled.window.unwrap().state, "open");
    assert_eq!(polled.foreign_sources, vec!["192.0.2.9".to_string()]);
    assert_eq!(
        settling_writes_for_test(),
        writes,
        "polling an open window takes no write lock"
    );
    std::fs::remove_file(&fixture.credential).unwrap();
    assert_eq!(
        watch.poll(now_ms()).unwrap().window.unwrap().state,
        "expired",
        "losing the credential retires the window"
    );
    assert_eq!(settling_writes_for_test(), writes + 1);
    watch.poll(now_ms()).unwrap();
    assert_eq!(
        settling_writes_for_test(),
        writes + 1,
        "nothing is left to retire once the window is expired"
    );
}

#[test]
fn replacing_windows_audits_each_retired_window_in_id_order() {
    let fixture = Fixture::new();
    let first = fixture.open();
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    // A second active window, as a store from before the one-window index
    // could hold.
    conn.execute("DROP INDEX qr_one_active_window", []).unwrap();
    conn.execute(
        "INSERT INTO qr_pairing_windows
             (psk, device_class, expose_group, opened_at_ms, expires_at_ms, state, source)
         SELECT psk, device_class, expose_group, opened_at_ms, expires_at_ms, 'open', 'second'
         FROM qr_pairing_windows WHERE id = ?1",
        [first],
    )
    .unwrap();
    let second = conn.last_insert_rowid();
    conn.execute(
        "UPDATE qr_pairing_windows SET source = 'first' WHERE id = ?1",
        [first],
    )
    .unwrap();
    let before: i64 = conn
        .query_row("SELECT COALESCE(MAX(rowid), 0) FROM fed_audit", [], |row| {
            row.get(0)
        })
        .unwrap();
    fixture.open();
    let mut statement = conn
        .prepare(
            "SELECT detail FROM fed_audit WHERE rowid > ?1 AND decision = 'expired' ORDER BY rowid",
        )
        .unwrap();
    let sources: Vec<String> = statement
        .query_map([before], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|detail| {
            let detail: serde_json::Value = serde_json::from_str(&detail.unwrap()).unwrap();
            detail["source"].as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(sources, ["first", "second"]);
    for id in [first, second] {
        let (state, psk): (String, Vec<u8>) = conn
            .query_row(
                "SELECT state, psk FROM qr_pairing_windows WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, "expired");
        assert_eq!(psk, vec![0; 32], "a retired window keeps no PSK");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deadline_answers_with_a_grant_the_store_reports_late() {
    let fixture = Fixture::new();
    let id = fixture.open();
    let (mut phone, mut responder) = tokio::io::duplex(4096);
    let (mut state, msg) = first(&fixture);
    send_record(&mut phone, &msg).await;
    let accepted = crate::qr_pairing::accept(
        &mut responder,
        &fixture.local,
        &[],
        fixture.store.clone(),
        "192.0.2.1:3".parse().unwrap(),
        &TrialLimits::default(),
    )
    .await
    .unwrap();
    state
        .read_message(&record(&mut phone).await.unwrap(), &mut [])
        .unwrap();
    let words = confirmation_words(state.get_handshake_hash().try_into().unwrap()).join(" ");
    let mut transport = state.into_transport_mode().unwrap();
    // The operator's confirmation commits just as the deadline fires.
    assert_eq!(
        qr_cli_confirm(&fixture.path, id, &words, now_ms()).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    // The expiry's first read of the window is held up for longer than a
    // second, as by a busy store.
    let held = Arc::new(AtomicBool::new(false));
    let hold = held.clone();
    fixture
        .store
        .observe_sql_for_test(move |context| {
            if matches!(
                context.action,
                AuthAction::Read {
                    table_name: "qr_pairing_windows",
                    ..
                }
            ) && !hold.swap(true, Ordering::SeqCst)
            {
                std::thread::sleep(Duration::from_millis(1500));
            }
            Authorization::Allow
        })
        .unwrap();
    let pending = crate::qr_pairing::Pending {
        deadline: Instant::now(),
        ..accepted.pending.unwrap()
    };
    let task = tokio::spawn(crate::qr_pairing::quarantine(
        responder,
        accepted.noise,
        pending,
        fixture.store.clone(),
    ));
    let cipher = tokio::time::timeout(Duration::from_secs(10), record(&mut phone))
        .await
        .unwrap()
        .unwrap();
    assert!(held.load(Ordering::SeqCst), "the expiry was held up");
    let mut plain = vec![0; cipher.len()];
    let n = transport.read_message(&cipher, &mut plain).unwrap();
    assert_eq!(
        &plain[..n],
        fed_core::pairing::granted_frame(),
        "a phone the computer granted must not be told the window expired"
    );
    task.await.unwrap();
}

/// Exercise admission with a buffered message, including the refusal's code
/// and bytes, without using executor or store latency as evidence of work.
async fn refused_trial(
    fixture: &Fixture,
    limits: &TrialLimits,
    message: &[u8],
    source: &str,
) -> Vec<crate::qr_pairing::TrialWork> {
    let (mut phone, mut responder) = tokio::io::duplex(4096);
    send_record(&mut phone, message).await;
    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        crate::qr_pairing::accept(
            &mut responder,
            &fixture.local,
            &[],
            fixture.store.clone(),
            source.parse().unwrap(),
            limits,
        ),
    )
    .await
    .expect("QR admission must finish");
    assert!(matches!(
        outcome,
        Err(crate::qr_pairing::AcceptError::Refused { counter: None })
    ));
    drop(responder);
    let mut bytes = Vec::new();
    phone.read_to_end(&mut bytes).await.unwrap();
    assert!(bytes.is_empty(), "a refusal must send zero bytes");
    limits.take_work_trace()
}

#[tokio::test]
async fn first_failed_trial_from_a_64_does_the_same_expensive_work_as_a_later_one() {
    use crate::qr_pairing::TrialWork;
    use rusqlite::hooks::{AuthAction, Authorization};

    let fixture = Fixture::new();
    let limits = TrialLimits::with_work_trace();
    let reads = Arc::new(AtomicUsize::new(0));
    let writes = Arc::new(AtomicUsize::new(0));
    let (observed_reads, observed_writes) = (reads.clone(), writes.clone());
    fixture
        .store
        .observe_sql_for_test(move |context| {
            if matches!(
                context.action,
                AuthAction::Read {
                    table_name: "qr_pairing_windows",
                    ..
                }
            ) {
                observed_reads.fetch_add(1, Ordering::SeqCst);
            }
            if !matches!(
                context.action,
                AuthAction::Select | AuthAction::Read { .. } | AuthAction::Function { .. }
            ) {
                observed_writes.fetch_add(1, Ordering::SeqCst);
            }
            Authorization::Allow
        })
        .unwrap();
    // SQLite reports one read authorization per column, not per query. A
    // single lookup calibrates that count independently of admission's trace.
    assert!(fixture.store.qr_trial_window(now_ms()).unwrap().is_none());
    let reads_per_lookup = reads.swap(0, Ordering::SeqCst);
    assert!(reads_per_lookup > 0);

    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/fed-pairing-v1/responder.json"
    ))
    .unwrap();
    let wrong = hex::decode(corpus["cases"][0]["message1"].as_str().unwrap()).unwrap();
    // No window is open: first, later, and source-limited failures must all
    // perform one window read and both Noise trials, without any store write.
    // Rotate hosts within each /64 to exercise the shared limiter count too.
    for prefix in 0..3 {
        for host in 1..=8 {
            let source = format!("[2001:db8:{prefix:x}::{host:x}]:3");
            let work = refused_trial(&fixture, &limits, &wrong, &source).await;
            assert_eq!(
                work,
                [
                    TrialWork::PlainIkTrial,
                    TrialWork::WindowRead,
                    TrialWork::PairingTrial { dummy_psk: true },
                ],
                "expensive work for {source}"
            );
            assert_eq!(
                reads.swap(0, Ordering::SeqCst),
                reads_per_lookup,
                "exactly one window lookup for {source}"
            );
            assert_eq!(writes.load(Ordering::SeqCst), 0, "no writes for {source}");
        }
    }
}

#[test]
fn polling_an_ended_window_clears_an_account_list_that_lost_its_credential() {
    let fixture = Fixture::new();
    let id = fixture.open();
    qr_cli_decline(&fixture.path, id, now_ms()).unwrap();
    let mut watch = QrWindowWatch::open(&fixture.path, id).unwrap();
    std::fs::remove_file(&fixture.credential).unwrap();
    assert_eq!(
        watch.poll(now_ms()).unwrap().window.unwrap().state,
        "declined"
    );
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    let left: i64 = conn
        .query_row(
            "SELECT (SELECT COUNT(*) FROM qr_account_snapshot)
                  + (SELECT COUNT(*) FROM qr_account_devices)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        left, 0,
        "a poll must drop the account list a writer would drop, with no window to retire"
    );
}
