use super::*;
use crate::{
    runtime::{HealthState, RendezvousHealth},
    secret_source::SecretSource,
};
use cortexkit_fed_client::renewal::ReplacedBy;
use fed_core::{identity::DeviceKeypair, rdv::AccountSigningKeyPair};
use serde_json::json;
use tokio::time::{timeout, Duration};

const OWN_HEX: &str = "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13";
const AT_MS: u64 = 1_798_286_400_000;

fn temp_root(label: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "callosum-replacement-{label}-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn descriptor_for(root: &std::path::Path) -> cortexkit_store::StorageDescriptor {
    cortexkit_store::StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

fn seed_replacement(store: &FedStore, by: Option<&str>, at_ms: u64) -> Replacement {
    store
        .record_sign_out_of_removed_computer(
            "account",
            &Value::Null,
            at_ms + 1,
            Some(&crate::store::NewReplacement {
                own_x25519_hex: OWN_HEX.to_owned(),
                by: by.map(str::to_owned),
                at_ms,
                same_key: false,
                own_counts_since_ms: None,
            }),
        )
        .unwrap();
    store.replacement().unwrap().unwrap()
}

fn outcome_code(outcome: &HandlerOutcome) -> &str {
    match outcome {
        HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn a_report_that_a_newer_decision_overtook_is_not_repeated() {
    #[derive(Default)]
    struct Decided(std::sync::atomic::AtomicUsize);
    #[async_trait::async_trait]
    impl CopyService for Decided {
        async fn replaced(&self, _at_ms: u64, _same_key: bool) -> Result<(), CopyServiceError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(CopyServiceError::Superseded)
        }

        async fn account_told(&self, _counts_since_ms: u64) -> Result<(), CopyServiceError> {
            unreachable!("nobody has decided on this computer")
        }
    }

    let root = temp_root("copy-service-superseded");
    let store = Arc::new(FedStore::open(&descriptor_for(&root)).unwrap());
    let key = Arc::new(DeviceKeypair::generate().unwrap());
    let secrets = Arc::new(SecretSource::from_keypair(key, store.clone()));
    seed_replacement(&store, None, AT_MS);
    secrets
        .install_device_copy_facts(DeviceCopyFacts {
            system_id_hash: None,
            counts_since_ms: None,
        })
        .unwrap();
    assert!(
        secrets.device_copy_header().is_none(),
        "no header without a lasting id of the system"
    );
    let service = Decided::default();
    let report = report_copy_to_service(secrets, &service, Default::default());
    timeout(Duration::from_secs(600), report)
        .await
        .expect_err("the report goes on waiting for a new replacement");
    assert_eq!(service.0.load(std::sync::atomic::Ordering::Relaxed), 1);
    drop(store);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn device_copy_reports_existing_and_new_rows_and_tells_account_once() {
    use cortexkit_fed_client::device_copy::SameKeyReplacement;
    use tokio_util::sync::CancellationToken;

    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        Replaced(u64, bool),
        Told(u64),
    }
    struct Service {
        calls: tokio::sync::mpsc::UnboundedSender<Call>,
        fail_once: std::sync::atomic::AtomicBool,
        fail_told_once: std::sync::atomic::AtomicBool,
    }
    #[async_trait::async_trait]
    impl CopyService for Service {
        async fn replaced(&self, at_ms: u64, same_key: bool) -> Result<(), CopyServiceError> {
            self.calls.send(Call::Replaced(at_ms, same_key)).unwrap();
            if self
                .fail_once
                .swap(false, std::sync::atomic::Ordering::Relaxed)
            {
                Err(CopyServiceError::Unanswered("answer lost".into()))
            } else {
                Ok(())
            }
        }

        async fn account_told(&self, counts_since_ms: u64) -> Result<(), CopyServiceError> {
            self.calls.send(Call::Told(counts_since_ms)).unwrap();
            if self
                .fail_told_once
                .swap(false, std::sync::atomic::Ordering::Relaxed)
            {
                Err(CopyServiceError::Unanswered("answer lost".into()))
            } else {
                Ok(())
            }
        }
    }

    let root = temp_root("copy-service");
    let store = Arc::new(FedStore::open(&descriptor_for(&root)).unwrap());
    let key = Arc::new(DeviceKeypair::generate().unwrap());
    let secrets = Arc::new(SecretSource::from_keypair(key.clone(), store.clone()));
    let stop = CancellationToken::new();
    let (calls, mut recv) = tokio::sync::mpsc::unbounded_channel();
    let service = Service {
        calls,
        fail_once: true.into(),
        fail_told_once: true.into(),
    };
    let next = |mut rx: tokio::sync::mpsc::UnboundedReceiver<Call>| async move {
        let call = timeout(Duration::from_secs(30), rx.recv())
            .await
            .unwrap()
            .unwrap();
        (rx, call)
    };
    seed_replacement(&store, Some("Studio"), AT_MS);
    report_copy_to_service(secrets.clone(), &service, stop.clone()).await;
    assert!(matches!(
        recv.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    secrets
        .install_device_copy_facts(DeviceCopyFacts {
            system_id_hash: Some("f1".repeat(32)),
            counts_since_ms: Some(5),
        })
        .unwrap();
    let worker = report_copy_to_service(secrets.clone(), &service, stop.clone());
    let report = async {
        let (rx, call) = next(recv).await;
        assert_eq!(call, Call::Replaced(AT_MS, false));
        let (rx, call) = next(rx).await;
        assert_eq!(
            call,
            Call::Replaced(AT_MS, false),
            "a lost reply is retried"
        );
        secrets.account_contact_succeeded();
        secrets.account_contact_succeeded();
        let (rx, call) = next(rx).await;
        assert_eq!(call, Call::Told(5));
        let (rx, call) = next(rx).await;
        assert_eq!(call, Call::Told(5), "a lost reply is retried");

        assert!(!store.copy_not_told().unwrap());
        let by = SameKeyReplacement { at_ms: AT_MS + 1 };
        let earlier_sign_out = store.enrollment_field("removed_from_account").unwrap();
        secrets.sign_in_refused_as_copy(by).unwrap();
        secrets.sign_in_refused_as_copy(by).unwrap();
        assert_eq!(
            store.enrollment_field("removed_from_account").unwrap(),
            earlier_sign_out
        );
        let (mut rx, call) = next(rx).await;
        assert_eq!(call, Call::Replaced(AT_MS + 1, true));
        assert!(store.copy_not_told().unwrap());
        assert!(timeout(Duration::from_millis(100), rx.recv())
            .await
            .is_err());
        assert_eq!(
            response_json(handle_read(Some(store.clone()), None, &json!({"params":{}})).await)
                ["replacement"]["same_key"],
            true
        );
        store.reconcile_replacement_at_start(5).unwrap();
        assert_eq!(
            store.replacement().unwrap().unwrap().state,
            ReplacementState::Replaced
        );
        store.reconcile_replacement_at_start(6).unwrap();
        assert_eq!(
            store.replacement().unwrap().unwrap().state,
            ReplacementState::Kept
        );

        let token_path = root.join("credential.json");
        secrets.initialize_credential(&token_path).unwrap();
        let token = device_token_for(
            &key,
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "01ARZ3NDEKTSV4RRFFQ69G5FAW",
        );
        secrets
            .publish_sign_in(
                token,
                AccountSigningKeyPair::from_seed("pin", [11; 32]).pin(),
            )
            .unwrap();
        assert!(
            store.copy_not_told().unwrap(),
            "a sign-in alone tells nobody"
        );
        let before = store.durable_transaction_commit_count();
        secrets
            .sign_in_refused_as_copy(SameKeyReplacement { at_ms: AT_MS + 2 })
            .unwrap();
        assert_eq!(store.durable_transaction_commit_count(), before + 1);
        assert!(store
            .enrollment_field("removed_from_account")
            .unwrap()
            .is_some());
        assert!(secrets.token().is_err());
        assert!(!token_path.exists());
        let (_, call) = next(rx).await;
        assert_eq!(call, Call::Replaced(AT_MS + 2, true));
        stop.cancel();
    };
    tokio::join!(worker, report);
    drop((secrets, store));
    std::fs::remove_dir_all(root).ok();
}

fn refusal_reason(outcome: &HandlerOutcome) -> &Value {
    match outcome {
        HandlerOutcome::ErrorWithDetail { detail, .. } => &detail["reason"],
        other => panic!("expected a refusal with reason, got {other:?}"),
    }
}

fn response_json(outcome: HandlerOutcome) -> Value {
    match outcome {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        other => panic!("expected a reply, got {other:?}"),
    }
}

#[test]
fn question_and_health_summary_texts() {
    assert_eq!(
        question(Some("Studio")).english(),
        "Keep this computer as a new one? The Fonsos and sign-ins that Studio took over stay there."
    );
    assert_eq!(
        question(None).english(),
        "Keep this computer as a new one? The Fonsos and sign-ins that your other computer took over stay there."
    );
    assert_eq!(
        question(Some("Stu\u{200b}dio")).english(),
        question(Some("Studio")).english()
    );
    let long = question(Some(&"Very long computer name ".repeat(30)));
    let long = long.english();
    assert!(long.chars().count() <= 200, "{long}");
    assert!(long.starts_with("Keep this computer as a new one? "));
    assert!(long.ends_with(" took over stay there."));

    let named = Replacement {
        id: "a".repeat(32),
        by: Some("Studio".into()),
        at_ms: AT_MS,
        state: ReplacementState::Replaced,
        same_key: false,
    };
    let sentence = health_summary(&named).unwrap();
    assert_eq!(sentence, "This computer was replaced by another of your computers on 26 December. Its Fonsos work there now. To keep this one as a new computer, run ck callosum keep-as-new.");
    assert!(sentence.chars().count() <= 200);
    assert_eq!(
        health_summary(&Replacement {
            state: ReplacementState::Kept,
            ..named
        }),
        None
    );
    assert_eq!(day_and_month(1_704_067_200_000), (1, "January"));
    assert_eq!(day_and_month(1_803_859_200_000), (1, "March"));
    assert_eq!(day_and_month(1_798_761_599_000), (31, "December"));
}

#[tokio::test(flavor = "current_thread")]
async fn keep_checks_caller_params_id_and_confirmation() {
    let root = temp_root("keep");
    let store = Arc::new(FedStore::open(&descriptor_for(&root)).unwrap());
    let row = seed_replacement(&store, Some("Studio"), AT_MS);
    let id = row.id.clone();
    let value =
        |id: &str| json!({"method": crate::REPLACEMENT_KEEP_OPERATION, "params": {"id": id}});

    // Only a direct caller; a module or an unknown caller is refused with fed_not_authorized.
    for caller in [
        None,
        Some(Principal::Reserved {
            module_id: "prefrontal".into(),
        }),
    ] {
        let outcome = serve_keep(
            Some(Arc::clone(&store)),
            caller.as_ref(),
            &value(&id),
            |_| async { panic!("an unauthorized caller must not be prompted") },
            std::future::pending(),
        )
        .await;
        assert_eq!(outcome_code(&outcome), "fed_not_authorized", "{outcome:?}");
    }
    assert_eq!(
        store.replacement().unwrap().unwrap().state,
        ReplacementState::Replaced
    );

    // Malformed params never prompt and name fed_bad_request.
    for bad in [
        json!({"method": crate::REPLACEMENT_KEEP_OPERATION}),
        json!({"method": crate::REPLACEMENT_KEEP_OPERATION, "params": {}}),
        json!({"method": crate::REPLACEMENT_KEEP_OPERATION, "params": {"id": 1}}),
        json!({"method": crate::REPLACEMENT_KEEP_OPERATION, "params": {"id": id, "extra": 1}}),
    ] {
        let outcome = serve_keep(
            Some(Arc::clone(&store)),
            Some(&Principal::Direct),
            &bad,
            |_| async { panic!("malformed params must not prompt") },
            std::future::pending(),
        )
        .await;
        assert_eq!(outcome_code(&outcome), "fed_bad_request", "{bad}");
    }
    let bad_hex = serve_keep(
        Some(Arc::clone(&store)),
        Some(&Principal::Direct),
        &value("not-hex"),
        |_| async { panic!("bad id hex must not prompt") },
        std::future::pending(),
    )
    .await;
    assert_eq!(outcome_code(&bad_hex), "fed_bad_request");
    assert_eq!(refusal_reason(&bad_hex), &json!("invalid_id"));

    // Another id than the present one: fed_bad_request with a reason, nobody asked.
    let other_id = "0".repeat(32);
    assert_ne!(other_id, id);
    let wrong = serve_keep(
        Some(Arc::clone(&store)),
        Some(&Principal::Direct),
        &value(&other_id),
        |_| async { panic!("another id must not prompt") },
        std::future::pending(),
    )
    .await;
    assert_eq!(outcome_code(&wrong), "fed_bad_request");
    assert_eq!(refusal_reason(&wrong), &json!("not_current"));

    // Declining Verify-it's-you changes nothing and returns the service refusal code.
    let declined = serve_keep(
        Some(Arc::clone(&store)),
        Some(&Principal::Direct),
        &value(&id),
        |_| async { Err(OperatorConfirmError::Declined) },
        std::future::pending(),
    )
    .await;
    assert_eq!(
        outcome_code(&declined),
        crate::trust_confirmation::REFUSED,
        "{declined:?}"
    );
    assert_eq!(refusal_reason(&declined), &json!("declined"));
    assert_eq!(
        store.replacement().unwrap().unwrap().state,
        ReplacementState::Replaced
    );

    // The same call with a yes goes through and logs the one kept line with a fixed sentence.
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let asked_in = Arc::clone(&asked);
    let log = fed_base::test_log::CapturedLog::up_to(tracing::Level::INFO);
    let outcome = {
        let _guard = log.start();
        serve_keep(
            Some(Arc::clone(&store)),
            Some(&Principal::Direct),
            &value(&id),
            move |text| async move {
                asked_in.lock().unwrap().push(text.english().to_owned());
                Ok(())
            },
            std::future::pending(),
        )
        .await
    };
    let reply = response_json(outcome);
    assert_eq!(reply["replacement"]["state"], "kept");
    assert_eq!(reply["replacement"]["id"], json!(id));
    assert_eq!(reply["replacement"]["at_ms"], json!(AT_MS));
    assert_eq!(
        asked.lock().unwrap().as_slice(),
        &["Keep this computer as a new one? The Fonsos and sign-ins that Studio took over stay there.".to_owned()]
    );
    let kept_logs = log.records();
    assert_eq!(kept_logs.len(), 1, "exactly one log line when kept");
    assert_eq!(
        kept_logs[0].message,
        "this computer was kept as a new one after being replaced name=Studio"
    );

    // A second call for a row that is already kept answers with success and asks nobody.
    let log2 = fed_base::test_log::CapturedLog::up_to(tracing::Level::INFO);
    let again = {
        let _guard = log2.start();
        serve_keep(
            Some(Arc::clone(&store)),
            Some(&Principal::Direct),
            &value(&id),
            |_| async { panic!("already kept must not ask again") },
            std::future::pending(),
        )
        .await
    };
    assert_eq!(response_json(again), reply);
    assert!(log2.records().is_empty(), "already kept logs nothing");

    // Without a name, the question names "your other computer".
    let unnamed_store =
        Arc::new(FedStore::open(&descriptor_for(&temp_root("keep-noname"))).unwrap());
    let unnamed = seed_replacement(&unnamed_store, None, AT_MS);
    let text = Arc::new(std::sync::Mutex::new(String::new()));
    let text_in = Arc::clone(&text);
    let _ = serve_keep(
        Some(unnamed_store),
        Some(&Principal::Direct),
        &value(&unnamed.id),
        move |q| async move {
            *text_in.lock().unwrap() = q.english().to_owned();
            Err(OperatorConfirmError::Declined)
        },
        std::future::pending(),
    )
    .await;
    assert_eq!(
        text.lock().unwrap().as_str(),
        "Keep this computer as a new one? The Fonsos and sign-ins that your other computer took over stay there."
    );

    // An unreadable store is fed_not_ready, never a success or null.
    let read_store = Arc::clone(&store);
    read_store
        .observe_sql_for_test(|context| match context.action {
            rusqlite::hooks::AuthAction::Read {
                table_name: "replacements",
                ..
            } => rusqlite::hooks::Authorization::Deny,
            _ => rusqlite::hooks::Authorization::Allow,
        })
        .unwrap();
    let failed_read = handle_read(
        Some(Arc::clone(&store)),
        Some(&Principal::Reserved {
            module_id: "engram".into(),
        }),
        &json!({"method": crate::REPLACEMENT_READ_OPERATION, "params": {}}),
    )
    .await;
    assert_eq!(outcome_code(&failed_read), "fed_not_ready");
    let failed_keep = serve_keep(
        Some(Arc::clone(&store)),
        Some(&Principal::Direct),
        &value(&id),
        |_| async { panic!("unreadable store must not prompt") },
        std::future::pending(),
    )
    .await;
    assert_eq!(outcome_code(&failed_keep), "fed_not_ready");
    store
        .observe_sql_for_test(|_| rusqlite::hooks::Authorization::Allow)
        .unwrap();

    // With the store readable again, the same read goes through.
    let ok_read = response_json(
        handle_read(
            Some(Arc::clone(&store)),
            None,
            &json!({"method": crate::REPLACEMENT_READ_OPERATION, "params": {}}),
        )
        .await,
    );
    assert_eq!(ok_read, reply);

    drop((store, read_store));
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn watch_sends_at_once_then_only_changes_and_never_null_on_error() {
    let root = temp_root("watch");
    let store = Arc::new(FedStore::open(&descriptor_for(&root)).unwrap());
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
    let ended = tokio_util::sync::CancellationToken::new();
    let ended_in = ended.clone();
    let watch_store = Arc::clone(&store);
    let watch_task = tokio::spawn(async move {
        serve_watch(
            Some(watch_store),
            None,
            &json!({"method": crate::REPLACEMENT_WATCH_OPERATION, "params": {}}),
            move |bytes| {
                let tx = tx.clone();
                async move { tx.send(serde_json::from_slice(&bytes).unwrap()).is_ok() }
            },
            async move { ended_in.cancelled().await },
            Duration::from_millis(5),
            Duration::from_millis(60),
        )
        .await
    });

    assert_eq!(recv_notice(&mut rx).await, json!({"replacement": null}));

    let first = seed_replacement(&store, Some("Studio"), AT_MS);
    let replaced_notice = recv_notice(&mut rx).await;
    assert_eq!(replaced_notice["replacement"]["id"], json!(first.id));
    assert_eq!(replaced_notice["replacement"]["state"], "replaced");
    assert_eq!(replaced_notice["replacement"]["by"], "Studio");

    // Same replacement again: no change, no notice.
    seed_replacement(&store, Some("Studio"), AT_MS);
    assert!(timeout(Duration::from_millis(120), rx.recv())
        .await
        .is_err());

    store.keep_replacement(&first.id).unwrap();
    let kept_notice = recv_notice(&mut rx).await;
    assert_eq!(kept_notice["replacement"]["id"], json!(first.id));
    assert_eq!(kept_notice["replacement"]["state"], "kept");

    // Unchanged already-kept write raises no notice.
    store.keep_replacement(&first.id).unwrap();
    assert!(timeout(Duration::from_millis(120), rx.recv())
        .await
        .is_err());

    // Store failure during a watch ends it with fed_not_ready and never emits null.
    store
        .observe_sql_for_test(|context| match context.action {
            rusqlite::hooks::AuthAction::Read {
                table_name: "replacements",
                ..
            } => rusqlite::hooks::Authorization::Deny,
            _ => rusqlite::hooks::Authorization::Allow,
        })
        .unwrap();
    let end = timeout(Duration::from_secs(30), watch_task)
        .await
        .expect("watch ends when store cannot be read")
        .unwrap();
    assert_eq!(outcome_code(&end), "fed_not_ready");
    assert!(
        rx.try_recv().is_err(),
        "no null notice after a read failure"
    );

    // A watch that cannot read at all fails with fed_not_ready and emits nothing.
    let outcome = serve_watch(
        None,
        None,
        &json!({"method": crate::REPLACEMENT_WATCH_OPERATION, "params": {}}),
        |_| async { panic!("an unreadable store emits no body") },
        std::future::pending(),
        Duration::from_millis(5),
        Duration::from_millis(60),
    )
    .await;
    assert_eq!(outcome_code(&outcome), "fed_not_ready");

    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "current_thread")]
async fn sign_out_writes_row_and_sign_out_together_and_kept_survives() {
    use fed_base::test_log::CapturedLog;

    let root = temp_root("lifecycle");
    let desc = descriptor_for(&root.join("public-state"));
    std::fs::create_dir_all(root.join("public-state")).unwrap();
    let token_path = root.join("device-token.json");
    let keypair = Arc::new(DeviceKeypair::generate().unwrap());
    let pin = AccountSigningKeyPair::from_seed("pin", [9; 32]).pin();
    let store = Arc::new(FedStore::open(&desc).unwrap());
    store.record_public_key(keypair.public(), None).unwrap();

    let secrets = Arc::new(SecretSource::from_keypair(
        keypair.clone(),
        Arc::clone(&store),
    ));
    secrets.initialize_credential(&token_path).unwrap();
    let account = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

    // Plain removal (no member) is unchanged: sign-out record, no replacement row.
    let token1 = device_token_for(&keypair, account, "01ARZ3NDEKTSV4RRFFQ69G5FAW");
    secrets
        .publish_sign_in(token1.clone(), pin.clone())
        .unwrap();
    assert_eq!(token_account(&token1), Some(account.to_owned()));
    assert!(secrets.sign_out_removed_computer(&token1, None));
    assert!(store.replacement().unwrap().is_none());
    assert!(store
        .enrollment_field("removed_from_account")
        .unwrap()
        .is_some());
    assert!(!token_path.exists());

    // Learn a replacement; sign-out record, row and bearer removal land together.
    let token2 = device_token_for(&keypair, account, "01ARZ3NDEKTSV4RRFFQ69G5FAX");
    secrets
        .publish_sign_in(token2.clone(), pin.clone())
        .unwrap();
    assert!(store
        .enrollment_field("removed_from_account")
        .unwrap()
        .is_none());
    let replaced_by = ReplacedBy {
        name: Some("Studio".into()),
        at_ms: AT_MS,
    };
    let log = CapturedLog::up_to(tracing::Level::INFO);
    assert!({
        let _guard = log.start();
        secrets.sign_out_removed_computer(&token2, Some(&replaced_by))
    });
    assert!(store
        .enrollment_field("removed_from_account")
        .unwrap()
        .is_some());
    assert!(!token_path.exists());
    let row = store.replacement().unwrap().unwrap();
    assert_eq!(row.by.as_deref(), Some("Studio"));
    assert_eq!(row.at_ms, AT_MS);
    assert_eq!(row.state, ReplacementState::Replaced);
    assert_eq!(
        row.id,
        crate::store::replacement_id(&keypair.public().to_hex(), AT_MS)
    );

    let records = log.records();
    let learned: Vec<_> = records
        .iter()
        .filter(|r| {
            r.message
                .starts_with("this computer was replaced by another computer and signed out")
        })
        .collect();
    assert_eq!(learned.len(), 1, "one learned line: {records:?}");
    assert_eq!(
        learned[0].message,
        "this computer was replaced by another computer and signed out name=Studio"
    );
    assert!(
        !records
            .iter()
            .any(|r| r.message.contains("To add it again")),
        "a replaced computer is not told to sign back in"
    );
    assert_eq!(
        cortexkit_doctor::field_kind("name"),
        None,
        "the name travels only in a field no public report shows"
    );

    // Health while replaced is healthy with the replacement summary, not the removal line.
    let health = Arc::new(HealthState::default());
    health.attach_audit_store(&store);
    health.set_rendezvous(RendezvousHealth::DeviceRemoved);
    let (status, summary, metrics, _) = health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Ok);
    assert_eq!(
        summary.as_deref(),
        Some("This computer was replaced by another of your computers on 26 December. Its Fonsos work there now. To keep this one as a new computer, run ck callosum keep-as-new.")
    );
    assert_eq!(metrics["account"], "device_removed");
    // A fault still shows on a replaced computer.
    health.set_listen_failed(
        "0.0.0.0:7841",
        &std::io::Error::from(std::io::ErrorKind::AddrInUse),
    );
    let (faulty, fault, _, _) = health.report_async().await;
    assert_ne!(faulty, subc_protocol::session::HealthStatus::Ok);
    assert_ne!(fault, summary);

    // Restart from disk: both the row and the sign-out survive.
    drop((secrets, health, store));
    let store = Arc::new(FedStore::open(&desc).unwrap());
    assert_eq!(store.replacement().unwrap().unwrap().id, row.id);
    assert_eq!(
        store.replacement().unwrap().unwrap().state,
        ReplacementState::Replaced
    );
    assert!(store
        .enrollment_field("removed_from_account")
        .unwrap()
        .is_some());

    // A new sign-in clears the sign-out record but leaves the replacement `replaced`.
    let secrets = Arc::new(SecretSource::from_keypair(
        keypair.clone(),
        Arc::clone(&store),
    ));
    secrets.initialize_credential(&token_path).unwrap();
    let token3 = device_token_for(&keypair, account, "01ARZ3NDEKTSV4RRFFQ69G5FAY");
    secrets
        .publish_sign_in(token3.clone(), pin.clone())
        .unwrap();
    assert!(store
        .enrollment_field("removed_from_account")
        .unwrap()
        .is_none());
    assert_eq!(
        store.replacement().unwrap().unwrap().state,
        ReplacementState::Replaced
    );
    assert_eq!(store.replacement().unwrap().unwrap().id, row.id);

    // Keep it, then hear the same replacement again after another sign-in: stays kept.
    store.keep_replacement(&row.id).unwrap();
    let token4 = device_token_for(&keypair, account, "01ARZ3NDEKTSV4RRFFQ69G5FAZ");
    secrets
        .publish_sign_in(token4.clone(), pin.clone())
        .unwrap();
    let log = CapturedLog::up_to(tracing::Level::INFO);
    assert!({
        let _guard = log.start();
        secrets.sign_out_removed_computer(&token4, Some(&replaced_by))
    });
    assert_eq!(
        store.replacement().unwrap().unwrap().state,
        ReplacementState::Kept
    );
    assert_eq!(store.replacement().unwrap().unwrap().id, row.id);
    assert!(
        !log.records()
            .iter()
            .any(|r| r.message.starts_with("this computer was replaced by")),
        "hearing the same replacement again does not log it as learned anew"
    );

    drop((secrets, store));
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn failed_sign_out_or_failed_row_write_keeps_both_unwritten() {
    use rusqlite::hooks::{AuthAction, Authorization};

    for denied_table in ["replacements", "fed_enrollment_state"] {
        let root = temp_root("atomic");
        let desc = descriptor_for(&root.join("state"));
        std::fs::create_dir_all(root.join("state")).unwrap();
        let token_path = root.join("device-token.json");
        let keypair = Arc::new(DeviceKeypair::generate().unwrap());
        let pin = AccountSigningKeyPair::from_seed("pin", [7; 32]).pin();
        let store = Arc::new(FedStore::open(&desc).unwrap());
        let secrets = Arc::new(SecretSource::from_keypair(
            keypair.clone(),
            Arc::clone(&store),
        ));
        secrets.initialize_credential(&token_path).unwrap();
        let token = device_token_for(
            &keypair,
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "01ARZ3NDEKTSV4RRFFQ69G5FAW",
        );
        secrets.publish_sign_in(token.clone(), pin).unwrap();

        store
            .observe_sql_for_test(move |context| {
                if matches!(context.action, AuthAction::Insert { table_name } if table_name == denied_table) {
                    Authorization::Deny
                } else {
                    Authorization::Allow
                }
            })
            .unwrap();
        assert!(secrets.sign_out_removed_computer(
            &token,
            Some(&ReplacedBy {
                name: Some("Studio".into()),
                at_ms: AT_MS,
            })
        ));
        store
            .observe_sql_for_test(|_| Authorization::Allow)
            .unwrap();

        assert!(
            store.replacement().unwrap().is_none(),
            "row rolled back ({denied_table})"
        );
        assert!(
            store
                .enrollment_field("removed_from_account")
                .unwrap()
                .is_none(),
            "sign-out record rolled back ({denied_table})"
        );
        assert!(token_path.exists(), "bearer stays on disk ({denied_table})");

        // After a restart the bearer is back and a fresh sign-out writes both together.
        drop((secrets, store));
        let store = Arc::new(FedStore::open(&desc).unwrap());
        let secrets = Arc::new(SecretSource::from_keypair(keypair, Arc::clone(&store)));
        secrets.initialize_credential(&token_path).unwrap();
        assert_eq!(secrets.token().unwrap(), token);
        assert!(secrets.sign_out_removed_computer(
            &token,
            Some(&ReplacedBy {
                name: Some("Studio".into()),
                at_ms: AT_MS,
            })
        ));
        assert!(store.replacement().unwrap().is_some());
        assert!(store
            .enrollment_field("removed_from_account")
            .unwrap()
            .is_some());
        assert!(!token_path.exists());

        drop((secrets, store));
        std::fs::remove_dir_all(root).ok();
    }
}

fn token_account(token: &str) -> Option<String> {
    cortexkit_fed_client::enrollment::enrollment_account(token).ok()
}

async fn recv_notice(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Value>) -> Value {
    timeout(Duration::from_secs(30), rx.recv())
        .await
        .expect("watch notice within hang guard")
        .expect("watch still open")
}

fn device_token_for(keypair: &DeviceKeypair, account: &str, token_id: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    format!(
        "{}.seal",
        URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "account_id": account,
                "x25519_pubkey_hex": keypair.public().to_hex(),
                "token_id": token_id,
                "token_version": "1",
                "expires_at_ms": "1900000000000",
            }))
            .unwrap(),
        )
    )
}
