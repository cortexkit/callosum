use super::*;
use crate::subc::scripted_daemon::{register_module, reply};
use subc_protocol::{session::MODULE_RESTART_SELF_OP, FrameType};
use subc_transport::{read_frame, write_frame};

struct RestartModule;

#[async_trait::async_trait]
impl subc_client_rs::ModuleHandler for RestartModule {
    async fn handle(
        &self,
        _ctx: subc_client_rs::RequestCtx,
        _body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        unreachable!("only module control frames are sent in this test")
    }
}

#[tokio::test]
async fn effect_rollback_first_send_refusal_requests_one_restart_without_replaying() {
    let mut origin = Harness::new_at(
        temp_dir("effect-rollback-origin"),
        true,
        &[],
        false,
        PhoneHello::Params(params("peer", INC_B, &[FEATURE_EFFECTS_V1], 60_000)),
        None,
        None,
    )
    .await;
    let newer_dir = temp_dir("effect-rollback-newer");
    let _cleanup_newer = StoreDirectoryCleanup(newer_dir.clone());
    rusqlite::Connection::open(origin.root.join("store.db"))
        .unwrap()
        .execute(
            "VACUUM INTO ?1",
            [newer_dir.join("store.db").to_str().unwrap()],
        )
        .unwrap();
    let newer = FedStore::open(&descriptor(&newer_dir)).unwrap();
    let mut serving = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (serving_session, forwarder, retention, mut outputs) = serving_path(&mut serving);
    let (session, events, _, link) = origin.peer_session(None, None);
    // Let the real session deliver the reply instead of the harness's mock pump.
    origin.outbound = Arc::clone(&link.outbound);
    let evidence = Arc::clone(&session.shared.effect_rollback);
    let generation = session.admission_generation;
    let shutdown = session.shared.shutdown.clone();
    let session_task = tokio::spawn(session.run(events));
    let (handle, service, mut daemon) =
        register_module(&origin.root, RestartModule, &[MODULE_RESTART_SELF_OP], &[]).await;
    let registration = tokio::spawn(service);
    let mut restart_task = None;
    for copied_across_sessions in [true, false, false] {
        // The newer copy put its original call with a different claim in the
        // peer's ledger. The older process still thinks its number is new.
        let reused = EffectRef {
            incarnation: newer.effect_incarnation().into(),
            seq: newer.next_seq().unwrap(),
        };
        assert!(
            serving
                .store
                .ledger_admit_claim(
                    serving
                        .store
                        .ledger_test_peer_key(&serving.peer_fp)
                        .unwrap(),
                    &serving.peer_fp,
                    &reused,
                    1024,
                    100,
                    100_000,
                    0,
                    None,
                    &mut || true,
                    Some(&serde_json::json!({"kind":"agent","agent_id":"original"})),
                )
                .unwrap()
                .committed
        );
        let handler = origin.handler(true, 30_000);
        let caller = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        let inbound = origin.next_peer_call_frame(Duration::from_secs(30)).await;
        assert!(matches!(&inbound.header, FedHeader::Call { effect, .. } if effect == &reused));
        if copied_across_sessions {
            // Present the refusal to the shared waiter on a different session
            // from the one stamped on the send. It still settles the caller.
            origin
                .outbound
                .lock()
                .await
                .get_mut(&reused)
                .unwrap()
                .written_on = Arc::new(std::sync::OnceLock::from(generation + 1));
        }
        serving_session
            .on_frame(inbound, &forwarder, &retention, &mut outputs)
            .await;
        let refusal = timeout(Duration::from_secs(30), outputs.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame_error_code(&refusal), "fed_claim_mismatch");
        origin
            .send_terminal(&reused, refusal.kind, refusal.body)
            .await;
        let outcome = timeout(Duration::from_secs(30), caller)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(outcome, subc_client_rs::HandlerOutcome::Error { ref code, .. }
            if code == "fed_claim_mismatch")
        );
        assert_eq!(
            origin.store.send_log_get(&reused).unwrap().unwrap().state,
            "ambiguous"
        );
        if copied_across_sessions {
            assert!(timeout(Duration::ZERO, evidence.notified()).await.is_err());
        } else if restart_task.is_none() {
            restart_task = Some(tokio::spawn(effect_rollback::watch_evidence(
                Arc::clone(&evidence),
                handle.clone(),
                Arc::clone(&origin.store),
                shutdown.clone(),
            )));
            let request = timeout(Duration::from_secs(30), read_frame(&mut daemon))
                .await
                .expect("first-send refusal should request a restart")
                .unwrap()
                .unwrap();
            assert_eq!(request.header.ty, FrameType::Request);
            assert_eq!(
                request.body,
                br#"{"op":"module.restart_self","reason":"store_rolled_back"}"#
            );
            write_frame(
                &mut daemon,
                &reply(
                    FrameType::Response,
                    0,
                    0,
                    request.header.corr,
                    br#"{"op":"module.restart_self","state":"scheduled","at_ms":1}"#.to_vec(),
                ),
            )
            .await
            .unwrap();
        }
    }
    assert!(timeout(Duration::from_millis(100), read_frame(&mut daemon))
        .await
        .is_err());
    assert!(timeout(
        Duration::from_millis(50),
        origin.next_peer_call_frame(Duration::from_secs(30))
    )
    .await
    .is_err());
    shutdown.cancel();
    restart_task.unwrap().await.unwrap();
    session_task.await.unwrap();
    registration.abort();
    forwarder.shutdown();
    origin.cleanup();
    serving.cleanup();
}

#[tokio::test]
async fn effect_rollback_old_service_keeps_the_current_namespaces() {
    let root = temp_dir("effect-rollback-old-service");
    let _cleanup = StoreDirectoryCleanup(root.clone());
    let store = Arc::new(FedStore::open_for_serving(&descriptor(&root)).unwrap());
    let (incarnation, epoch) = (
        store.effect_incarnation().to_owned(),
        store.ledger_epoch().to_owned(),
    );
    let (handle, service, mut daemon) = register_module(&root, RestartModule, &[], &[]).await;
    let registration = tokio::spawn(service);
    let before = fed_core::time::now_ms();
    effect_rollback::attempt(&store, &handle).await;
    assert!(!store
        .reserve_effect_rollback_restart(fed_core::time::now_ms())
        .unwrap());
    assert_eq!(store.effect_incarnation(), incarnation);
    assert_eq!(store.ledger_epoch(), epoch);
    assert!(timeout(Duration::from_millis(50), read_frame(&mut daemon))
        .await
        .is_err());
    assert!(!registration.is_finished());
    registration.abort();

    drop(store);
    let restarted = FedStore::open_for_serving(&descriptor(&root)).unwrap();
    assert_ne!(restarted.effect_incarnation(), incarnation);
    assert_ne!(restarted.ledger_epoch(), epoch);
    assert!(!restarted
        .reserve_effect_rollback_restart(before + 59 * 60 * 1000)
        .unwrap());
    assert!(restarted
        .reserve_effect_rollback_restart(before - 1)
        .unwrap());
    assert!(restarted
        .reserve_effect_rollback_restart(before - 1 + 60 * 60 * 1000)
        .unwrap());
}
