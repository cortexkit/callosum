

    #[cfg(test)]
    use super::*;
    #[cfg(test)]
    use crate::subc::{LocalManagementCall, LocalVaultWatch, VaultWatch, VaultWatchEnd};
    #[cfg(test)]
    use cortexkit_claustrum_client::{WatchAction, WatchNotice, WatchTracker};
    #[cfg(test)]
    use serde_json::{json, Value};
    #[cfg(test)]
    use std::collections::VecDeque;
    #[cfg(test)]
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[cfg(test)]
    use std::sync::Mutex;
    #[cfg(test)]
    use tokio_util::sync::CancellationToken;
    #[cfg(test)]
    type Reply = (String, Result<Value, String>);
    #[cfg(test)]
    #[derive(Default)]
    struct ScriptVault {
        replies: Mutex<VecDeque<Reply>>,
        optional_keys: Mutex<std::collections::BTreeMap<String, (String, u64)>>,
        calls: Mutex<Vec<String>>,
        watches: Mutex<VecDeque<Result<ScriptWatch, String>>>,
        subscribes: AtomicUsize,
        subscribe_reads: Mutex<Vec<usize>>,
    }
    #[cfg(test)]
    struct ScriptWatch {
        events: mpsc::Receiver<Vec<u8>>,
        end: Option<VaultWatchEnd>,
        dropped: Arc<AtomicUsize>,
        delivered: Arc<AtomicUsize>,
    }
    #[cfg(test)]
    impl Drop for ScriptWatch {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }
    #[cfg(test)]
    #[async_trait::async_trait]
    impl VaultWatch for ScriptWatch {
        async fn next(&mut self) -> Option<Vec<u8>> {
            let event = self.events.recv().await;
            if event.is_some() {
                self.delivered.fetch_add(1, Ordering::SeqCst);
            }
            event
        }

        async fn closed(&mut self) -> VaultWatchEnd {
            self.end.take().expect("one terminal observation")
        }
    }
    #[cfg(test)]
    #[async_trait::async_trait]
    impl LocalManagementCall for ScriptVault {
        async fn call_management(
            &self,
            module: &str,
            body: Vec<u8>,
            deadline: Duration,
        ) -> Result<Vec<u8>, String> {
            assert_eq!(module, "claustrum");
            assert_eq!(deadline, crate::subc::VAULT_CALL_DEADLINE);
            let request: Value = serde_json::from_slice(&body).unwrap();
            if request["params"]["credential_id"]
                .as_str()
                .is_some_and(|id| id != crate::subc::MSGSIG_CREDENTIAL_ID)
            {
                let keys = self.optional_keys.lock().unwrap();
                let id = request["params"]["credential_id"].as_str().unwrap();
                let result = match keys.get(id) {
                    Some((public, version)) => match request["method"].as_str().unwrap() {
                        "credential.status" => json!({"record_version": version}),
                        "credential.public_key" => json!({"public_key_hex": public}),
                        other => panic!("unexpected optional-key method: {other}"),
                    },
                    None => json!({"last_error_code": "not_found"}),
                };
                return Ok(serde_json::to_vec(&json!({"result": result})).unwrap());
            }
            let method = request["method"].as_str().unwrap();
            assert_eq!(
                request,
                json!({"method": method, "params":
                    if method == "credential.list_scoped" { json!({}) }
                    else { json!({"credential_id":"signing:msgsig"}) }
                })
            );
            self.calls.lock().unwrap().push(method.to_string());
            let (expected, reply) = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| panic!("unexpected vault read: {method}"));
            assert_eq!(method, expected);
            reply.map(|result| serde_json::to_vec(&json!({"result": result})).unwrap())
        }
    }
    #[cfg(test)]
    #[async_trait::async_trait]
    impl LocalVaultWatch for ScriptVault {
        async fn subscribe_own_key_watch(&self) -> Result<Box<dyn VaultWatch>, String> {
            self.subscribes.fetch_add(1, Ordering::SeqCst);
            self.subscribe_reads
                .lock()
                .unwrap()
                .push(self.count("credential.public_key"));
            self.watches
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err("no more scripted watches".into()))
                .map(|watch| Box::new(watch) as Box<dyn VaultWatch>)
        }
    }
    #[cfg(test)]
    impl ScriptVault {
        fn reply(&self, method: &str, reply: Result<Value, String>) {
            self.replies
                .lock()
                .unwrap()
                .push_back((method.into(), reply));
        }

        fn full_read(&self, public: &str, version: u64) {
            self.reply("credential.status", Ok(json!({"record_version":version})));
            self.reply(
                "credential.public_key",
                Ok(json!({"public_key_hex":public})),
            );
            self.reply("credential.status", Ok(json!({"record_version":version})));
        }

        fn watch(
            &self,
            end: VaultWatchEnd,
        ) -> (mpsc::Sender<Vec<u8>>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
            let (tx, events) = mpsc::channel(32);
            let dropped = Arc::new(AtomicUsize::new(0));
            let delivered = Arc::new(AtomicUsize::new(0));
            self.watches.lock().unwrap().push_back(Ok(ScriptWatch {
                events,
                end: Some(end),
                dropped: dropped.clone(),
                delivered: delivered.clone(),
            }));
            (tx, dropped, delivered)
        }

        fn count(&self, method: &str) -> usize {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|m| *m == method)
                .count()
        }
    }
    #[cfg(test)]
    fn bytes(seq: u64, epoch: &str, view: &str, keys: &str) -> Vec<u8> {
        serde_json::to_vec(
            &json!({"kind":"changed", "epoch":epoch, "seq":seq, "view":view, "keys":keys}),
        )
        .unwrap()
    }
    #[cfg(test)]
    fn record(public: &str, version: u64) -> KeyRecord {
        KeyRecord::new([(
            MSGSIG_KIND.to_string(),
            fed_core::frame::VersionedKey::new(public, version),
        )])
        .unwrap()
    }
    #[cfg(test)]
    async fn settle() {
        // Each scripted operation is immediately ready; yielding lets the single
        // background task drain its inputs without advancing the paused clock.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    #[cfg(test)]
    fn start(
        vault: Arc<ScriptVault>,
    ) -> (
        Arc<VaultOwnKeyRecord>,
        CancellationToken,
        tokio::task::JoinHandle<()>,
    ) {
        let source = Arc::new(VaultOwnKeyRecord::default());
        let shutdown = CancellationToken::new();
        let task_source = source.clone();
        let task_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            run_own_key_record_refresh(&task_source, vault.as_ref(), &task_shutdown).await;
        });
        (source, shutdown, task)
    }
    #[cfg(test)]
    #[tokio::test]
    async fn bus_seal_key_is_announced_with_vault_generation_and_not_found_is_silent() {
        let vault = ScriptVault::default();
        let source = Arc::new(VaultOwnKeyRecord::default());
        let health = HealthState::default();
        health.set_own_key_record_source(source.clone());
        vault
            .optional_keys
            .lock()
            .unwrap()
            .insert("kem:bus-seal:1".into(), ("0011".into(), 17));
        vault.full_read("abcd", 7);
        source.refresh(&vault).await;
        assert_eq!(
            health.own_key_record(),
            Some(
                KeyRecord::new([
                    (
                        "msgsig_ed25519".into(),
                        fed_core::frame::VersionedKey::new("abcd", 7)
                    ),
                    (
                        "bus_seal_x25519".into(),
                        fed_core::frame::VersionedKey::new("0011", 17)
                    ),
                ])
                .unwrap()
            )
        );
        vault.optional_keys.lock().unwrap().clear();
        vault.full_read("abcd", 7);
        source.refresh(&vault).await;
        assert_eq!(health.own_key_record(), Some(record("abcd", 7)));
        assert_eq!(*source.last_bus_seal_failure.lock().unwrap(), None);
        assert!(vault.replies.lock().unwrap().is_empty());
    }

    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn fleet_keys_follow_watch_refresh_and_absence_is_silent() {
        let vault = Arc::new(ScriptVault::default());
        for _ in 0..4 {
            vault.full_read("abcd", 7);
        }
        let (tx, _, _) = vault.watch(VaultWatchEnd::Closed);
        let (source, shutdown, task) = start(vault.clone());
        settle().await;
        tx.send(bytes(1, "epoch", "view", "initial")).await.unwrap();
        settle().await;
        assert_eq!(source.current(), Some(record("abcd", 7)));
        {
            let mut keys = vault.optional_keys.lock().unwrap();
            keys.insert(
                crate::subc::FLEET_EPOCH_WRAP_CREDENTIAL_ID.into(),
                ("0011".into(), 11),
            );
            keys.insert(
                crate::subc::FLEET_RECORD_CREDENTIAL_ID.into(),
                ("2233".into(), 13),
            );
        }
        tx.send(bytes(2, "epoch", "view", "fleet-minted"))
            .await
            .unwrap();
        settle().await;
        let current = source.current().unwrap();
        assert_eq!(
            current.get(FLEET_EPOCH_WRAP_KIND),
            Some(&fed_core::frame::VersionedKey::new("0011", 11))
        );
        assert_eq!(
            current.get(FLEET_RECORD_KIND),
            Some(&fed_core::frame::VersionedKey::new("2233", 13))
        );
        vault.optional_keys.lock().unwrap().clear();
        tx.send(bytes(3, "epoch", "view", "fleet-absent"))
            .await
            .unwrap();
        settle().await;
        assert_eq!(source.current(), Some(record("abcd", 7)));
        assert_eq!(*source.last_epoch_wrap_failure.lock().unwrap(), None);
        assert_eq!(*source.last_fleet_record_failure.lock().unwrap(), None);
        shutdown.cancel();
        task.await.unwrap();
    }

    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn moved_held_keys_view_reads_once_and_announces_new_key() {
        let vault = Arc::new(ScriptVault::default());
        vault.full_read("abcd", 7);
        vault.full_read("abcd", 7);
        vault.full_read("beef", 8);
        let (tx, dropped, delivered) = vault.watch(VaultWatchEnd::Closed);
        let (source, shutdown, task) = start(vault.clone());
        let health = HealthState::default();
        health.set_own_key_record_source(source.clone());
        settle().await;
        tx.send(bytes(1, "epoch", "view", "old-held-keys"))
            .await
            .unwrap();
        settle().await;
        assert_eq!(source.current(), Some(record("abcd", 7)));
        let before = vault.calls.lock().unwrap().len();
        tx.send(bytes(2, "epoch", "view", "new-held-keys"))
            .await
            .unwrap();
        settle().await;
        assert_eq!(delivered.load(Ordering::SeqCst), 2);
        assert_eq!(
            vault.calls.lock().unwrap().len() - before,
            3,
            "one full read per key change"
        );
        assert_eq!(source.current(), Some(record("beef", 8)));
        assert_eq!(
            health.own_key_record(),
            Some(record("beef", 8)),
            "the next hello uses the new record"
        );
        shutdown.cancel();
        task.await.unwrap();
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            1,
            "shutdown cancels the watch"
        );
        assert!(tx.send(bytes(3, "epoch", "view", "other")).await.is_err());
        tokio::time::advance(OWN_KEY_RECORD_REFRESH * 2).await;
        assert_eq!(vault.count("credential.public_key"), 3);
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn unchanged_held_keys_view_does_not_read_the_vault() {
        let vault = Arc::new(ScriptVault::default());
        for _ in 0..6 {
            vault.full_read("abcd", 7);
        }
        let (tx, _, delivered) = vault.watch(VaultWatchEnd::Closed);
        let (_, shutdown, task) = start(vault.clone());
        tx.send(bytes(1, "epoch", "view", "keys")).await.unwrap();
        settle().await;
        let before = vault.calls.lock().unwrap().len();
        tx.send(bytes(2, "epoch", "token-refreshed", "keys"))
            .await
            .unwrap();
        settle().await;
        tx.send(bytes(4, "epoch", "token-refreshed", "keys"))
            .await
            .unwrap();
        settle().await;
        tx.send(bytes(5, "new-epoch", "view", "keys"))
            .await
            .unwrap();
        settle().await;
        assert_eq!(delivered.load(Ordering::SeqCst), 4);
        assert_eq!(
            vault.calls.lock().unwrap().len(),
            before,
            "unchanged held keys must not read the vault"
        );
        tokio::time::advance(OWN_KEY_RECORD_REFRESH * 3).await;
        settle().await;
        assert_eq!(
            vault.calls.lock().unwrap().len(),
            before,
            "an active watch has no timer poll"
        );
        shutdown.cancel();
        task.await.unwrap();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn zero_notice_close_reads_once_without_resubscribing() {
        for accepted in [false, true] {
            let vault = Arc::new(ScriptVault::default());
            vault.full_read("abcd", 7);
            vault.reply(
                "credential.list_scoped",
                Ok(if accepted {
                    json!({"credentials":[],"view":"view"})
                } else {
                    json!({"error":{"code":"not_found","class":"permanent"}})
                }),
            );
            vault.full_read("abcd", 7);
            let (tx, _, _) = vault.watch(VaultWatchEnd::Closed);
            drop(tx);
            let (_, shutdown, task) = start(vault.clone());
            settle().await;
            assert_eq!(
                vault.subscribes.load(Ordering::SeqCst),
                1,
                "zero-notice close must not re-subscribe"
            );
            assert!(
                !task.is_finished(),
                "closed watches must retain the fallback loop"
            );
            assert_eq!(vault.count("credential.list_scoped"), 1);
            assert_eq!(vault.count("credential.public_key"), 1);
            shutdown.cancel();
            task.await.unwrap();
        }
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn close_after_notices_resubscribes_exactly_once() {
        let vault = Arc::new(ScriptVault::default());
        for _ in 0..4 {
            vault.full_read("abcd", 7);
        }
        let (tx, _, _) = vault.watch(VaultWatchEnd::Closed);
        tx.send(bytes(1, "epoch", "view", "keys")).await.unwrap();
        drop(tx);
        let (next, _, delivered) = vault.watch(VaultWatchEnd::Closed);
        let (_, shutdown, task) = start(vault.clone());
        settle().await;
        assert_eq!(vault.subscribes.load(Ordering::SeqCst), 2);
        assert_eq!(vault.count("credential.public_key"), 3);
        next.send(bytes(1, "epoch", "view", "keys")).await.unwrap();
        settle().await;
        assert_eq!(delivered.load(Ordering::SeqCst), 1);
        assert_eq!(
            vault.count("credential.public_key"),
            4,
            "seq 1 re-reads even the same digest"
        );
        assert_eq!(vault.subscribes.load(Ordering::SeqCst), 2);
        shutdown.cancel();
        task.await.unwrap();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn unknown_method_keeps_sixty_second_reads_and_shutdown_stops_them() {
        let vault = Arc::new(ScriptVault::default());
        for _ in 0..3 {
            vault.full_read("abcd", 7);
        }
        let (tx, _, _) = vault.watch(VaultWatchEnd::UnknownMethod);
        drop(tx);
        let (_, shutdown, task) = start(vault.clone());
        settle().await;
        assert_eq!(vault.count("credential.public_key"), 1);
        for expected in [2, 3] {
            tokio::time::advance(Duration::from_secs(59)).await;
            settle().await;
            assert_eq!(vault.count("credential.public_key"), expected - 1);
            tokio::time::advance(Duration::from_secs(1)).await;
            settle().await;
            assert_eq!(
                vault.count("credential.public_key"),
                expected,
                "Fallback must keep the 60 s read"
            );
        }
        assert_eq!(vault.subscribes.load(Ordering::SeqCst), 1);
        shutdown.cancel();
        task.await.unwrap();
        tokio::time::advance(OWN_KEY_RECORD_REFRESH * 2).await;
        settle().await;
        assert_eq!(vault.count("credential.public_key"), 3);
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn failed_watch_read_clears_record_and_logs_warn_once_then_recovers() {
        let mark = crate::rdv_control::install_test_logger();
        let vault = Arc::new(ScriptVault::default());
        const FAILURE: &str = "own-key-watch-scripted-read-failure-91822";
        const VERSION: u64 = 9_182_201;
        vault.full_read("abcd", VERSION);
        vault.full_read("abcd", VERSION);
        for _ in 0..2 {
            vault.reply("credential.status", Err(FAILURE.into()));
        }
        vault.full_read("beef", VERSION);
        let (tx, _, delivered) = vault.watch(VaultWatchEnd::Closed);
        let (source, shutdown, task) = start(vault.clone());
        for (seq, keys) in [(1, "old"), (2, "new"), (3, "new"), (4, "new")] {
            tx.send(bytes(seq, "epoch", "view", keys)).await.unwrap();
            settle().await;
            if seq == 2 || seq == 3 {
                assert_eq!(source.current(), None);
            }
        }
        assert_eq!(delivered.load(Ordering::SeqCst), 4);
        assert_eq!(source.current(), Some(record("beef", VERSION)));
        let records = crate::rdv_control::test_records_since(mark);
        let failures: Vec<_> = records
            .iter()
            .filter(|r| r.message.contains(FAILURE))
            .collect();
        assert_eq!(failures.len(), 1, "a repeated failure logs once");
        assert_eq!(failures[0].level, tracing::Level::WARN);
        let tag = format!("(version Some({VERSION}))");
        let successes: Vec<_> = records
            .iter()
            .filter(|r| r.message.contains(&tag))
            .collect();
        assert_eq!(successes.len(), 2, "startup and recovery only");
        assert!(successes.iter().all(|r| r.level == tracing::Level::INFO));
        shutdown.cancel();
        task.await.unwrap();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn route_loss_recovers_once_then_falls_back_without_a_notice() {
        let vault = Arc::new(ScriptVault::default());
        vault.full_read("abcd", 7);
        vault.full_read("abcd", 7);
        for _ in 0..2 {
            let (tx, _, _) = vault.watch(VaultWatchEnd::RouteLost("route_closed".into()));
            drop(tx);
        }
        let (_, shutdown, task) = start(vault.clone());
        settle().await;
        assert!(!task.is_finished());
        assert_eq!(vault.subscribes.load(Ordering::SeqCst), 2);
        assert_eq!(vault.count("credential.public_key"), 2);
        shutdown.cancel();
        task.await.unwrap();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn failed_open_and_visible_refusal_and_invalid_notice_use_polling() {
        for mode in 0..3 {
            let vault = Arc::new(ScriptVault::default());
            vault.full_read("abcd", 7);
            vault.full_read("beef", 8);
            if mode == 0 {
                vault
                    .watches
                    .lock()
                    .unwrap()
                    .push_back(Err("vault unavailable".into()));
            } else {
                let (tx, _, _) = vault.watch(VaultWatchEnd::Refused("not_found".into()));
                if mode == 2 {
                    tx.send(b"invalid notice".to_vec()).await.unwrap();
                }
                drop(tx);
            }
            let (source, shutdown, task) = start(vault.clone());
            settle().await;
            tokio::time::advance(OWN_KEY_RECORD_REFRESH).await;
            settle().await;
            assert_eq!(source.current(), Some(record("beef", 8)));
            assert_eq!(
                vault.subscribes.load(Ordering::SeqCst),
                if mode == 0 { 2 } else { 1 }
            );
            shutdown.cancel();
            task.await.unwrap();
        }
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn confirming_list_transport_loss_gets_one_recovery_attempt() {
        let vault = Arc::new(ScriptVault::default());
        vault.full_read("abcd", 7);
        vault.reply("credential.list_scoped", Err("route_closed".into()));
        vault.full_read("abcd", 7);
        let (tx, _, _) = vault.watch(VaultWatchEnd::Closed);
        drop(tx);
        vault
            .watches
            .lock()
            .unwrap()
            .push_back(Err("still unavailable".into()));
        let (_, shutdown, task) = start(vault.clone());
        settle().await;
        assert_eq!(vault.subscribes.load(Ordering::SeqCst), 2);
        assert_eq!(vault.count("credential.list_scoped"), 1);
        assert_eq!(vault.count("credential.public_key"), 2);
        assert!(!task.is_finished());
        shutdown.cancel();
        task.await.unwrap();
    }
    #[cfg(test)]
    async fn tick() {
        tokio::time::advance(OWN_KEY_RECORD_REFRESH).await;
        settle().await;
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn route_loss_failed_reconnect_recovers_on_tick_and_stops_polling() {
        let vault = Arc::new(ScriptVault::default());
        for _ in 0..5 {
            vault.full_read("abcd", 7);
        }
        let (tx, _, _) = vault.watch(VaultWatchEnd::RouteLost("route_closed".into()));
        tx.send(bytes(1, "old-epoch", "view", "keys"))
            .await
            .unwrap();
        drop(tx);
        vault
            .watches
            .lock()
            .unwrap()
            .push_back(Err("vault restarting".into()));
        let (next, _, delivered) = vault.watch(VaultWatchEnd::Closed);
        let (_, shutdown, task) = start(vault.clone());
        settle().await;
        assert_eq!(vault.subscribes.load(Ordering::SeqCst), 2);
        assert_eq!(vault.count("credential.public_key"), 3);
        tick().await;
        assert_eq!(
            vault.subscribes.load(Ordering::SeqCst),
            3,
            "fallback must reopen on a later read tick"
        );
        assert_eq!(*vault.subscribe_reads.lock().unwrap(), vec![1, 3, 4]);
        next.send(bytes(1, "new-epoch", "view", "keys"))
            .await
            .unwrap();
        settle().await;
        assert_eq!(delivered.load(Ordering::SeqCst), 1);
        assert_eq!(vault.count("credential.public_key"), 5);
        for _ in 0..3 {
            tick().await;
        }
        assert_eq!(
            vault.count("credential.public_key"),
            5,
            "first notice returns to watch mode"
        );
        assert_eq!(vault.subscribes.load(Ordering::SeqCst), 3);
        shutdown.cancel();
        task.await.unwrap();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn retry_later_reopens_on_the_next_read_tick() {
        let vault = Arc::new(ScriptVault::default());
        vault.full_read("abcd", 7);
        vault.reply(
            "credential.list_scoped",
            Ok(json!({"credentials":[], "view":"view"})),
        );
        vault.full_read("abcd", 7);
        vault.full_read("abcd", 7);
        let (tx, _, _) = vault.watch(VaultWatchEnd::Closed);
        drop(tx);
        let (next, _, _) = vault.watch(VaultWatchEnd::Closed);
        let (_, shutdown, task) = start(vault.clone());
        settle().await;
        assert_eq!(vault.subscribes.load(Ordering::SeqCst), 1);
        tick().await;
        assert_eq!(vault.subscribes.load(Ordering::SeqCst), 2);
        assert_eq!(*vault.subscribe_reads.lock().unwrap(), vec![1, 2]);
        next.send(bytes(1, "epoch", "view", "keys")).await.unwrap();
        settle().await;
        tick().await;
        assert_eq!(vault.count("credential.public_key"), 3);
        shutdown.cancel();
        task.await.unwrap();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn unsupported_and_refused_watches_reopen_only_after_fifteen_minutes() {
        for end in [
            VaultWatchEnd::UnknownMethod,
            VaultWatchEnd::Refused("not_found".into()),
        ] {
            let vault = Arc::new(ScriptVault::default());
            for _ in 0..17 {
                vault.full_read("abcd", 7);
            }
            let (tx, _, _) = vault.watch(end);
            drop(tx);
            let (next, _, _) = vault.watch(VaultWatchEnd::Closed);
            let (_, shutdown, task) = start(vault.clone());
            settle().await;
            for expected in 2..=15 {
                tick().await;
                assert_eq!(vault.count("credential.public_key"), expected);
                assert_eq!(
                    vault.subscribes.load(Ordering::SeqCst),
                    1,
                    "no reopen before fifteen minutes"
                );
            }
            tokio::time::advance(Duration::from_secs(59)).await;
            settle().await;
            assert_eq!(vault.subscribes.load(Ordering::SeqCst), 1);
            tokio::time::advance(Duration::from_secs(1)).await;
            settle().await;
            assert_eq!(
                vault.subscribes.load(Ordering::SeqCst),
                2,
                "one reopen at fifteen minutes"
            );
            assert_eq!(*vault.subscribe_reads.lock().unwrap(), vec![1, 16]);
            next.send(bytes(1, "upgraded-epoch", "view", "keys"))
                .await
                .unwrap();
            settle().await;
            tick().await;
            assert_eq!(vault.count("credential.public_key"), 17);
            assert_eq!(vault.subscribes.load(Ordering::SeqCst), 2);
            shutdown.cancel();
            task.await.unwrap();
        }
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn fallback_makes_at_most_one_subscribe_after_each_ticks_read() {
        let vault = Arc::new(ScriptVault::default());
        vault.full_read("abcd", 7);
        vault
            .watches
            .lock()
            .unwrap()
            .push_back(Err("vault restarting".into()));
        let (_, shutdown, task) = start(vault.clone());
        settle().await;
        for expected in 2..=4 {
            vault.full_read("abcd", 7);
            vault.reply(
                "credential.list_scoped",
                Ok(json!({"credentials":[], "view":"view"})),
            );
            let (tx, _, _) = vault.watch(VaultWatchEnd::Closed);
            drop(tx);
            tick().await;
            assert_eq!(
                vault.subscribes.load(Ordering::SeqCst),
                expected,
                "no immediate retry inside a fallback tick"
            );
            settle().await;
            assert_eq!(vault.subscribes.load(Ordering::SeqCst), expected);
        }
        assert_eq!(*vault.subscribe_reads.lock().unwrap(), vec![1, 2, 3, 4]);
        shutdown.cancel();
        task.await.unwrap();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn fallback_logs_only_transitions_and_waits_for_a_notice_to_log_recovery() {
        const REASON: &str = "own-key-watch-log-transition-817399";
        let mark = crate::rdv_control::install_test_logger();
        let vault = Arc::new(ScriptVault::default());
        for _ in 0..6 {
            vault.full_read("abcd", 7);
        }
        for _ in 0..2 {
            vault.watches.lock().unwrap().push_back(Err(REASON.into()));
        }
        let (_silent, dropped, _) = vault.watch(VaultWatchEnd::Closed);
        vault.watches.lock().unwrap().push_back(Err(REASON.into()));
        let (next, _, _) = vault.watch(VaultWatchEnd::Closed);
        let (_, shutdown, task) = start(vault.clone());
        settle().await;
        let lines = || {
            crate::rdv_control::test_records_since(mark)
                .into_iter()
                .filter(|r| r.message.contains(REASON))
                .map(|r| {
                    assert_eq!(r.level, tracing::Level::INFO);
                    r.message
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(lines().len(), 1);
        for _ in 0..3 {
            tick().await;
            assert_eq!(
                lines().len(),
                1,
                "failed or unconfirmed reopen logs nothing"
            );
        }
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            1,
            "an unconfirmed watch does not stop reads"
        );
        tick().await;
        assert_eq!(lines().len(), 1, "opening alone is not a recovery");
        next.send(bytes(1, "epoch", "view", "keys")).await.unwrap();
        settle().await;
        let records = lines();
        assert_eq!(records.len(), 2, "one fallback and one recovery transition");
        assert!(records[0].contains("fell back to 60 s reads"));
        assert!(records[1].contains("watching the vault for key changes again"));
        tick().await;
        assert_eq!(lines().len(), 2);
        assert_eq!(vault.count("credential.public_key"), 6);
        shutdown.cancel();
        task.await.unwrap();
    }
    #[cfg(test)]
    fn notice(seq: u64, epoch: &str, view: &str, keys: &str) -> WatchNotice {
        WatchNotice::decode(&bytes(seq, epoch, view, keys)).unwrap()
    }
    #[cfg(test)]
    fn tracked() -> WatchTracker {
        let mut tracker = WatchTracker::default();
        tracker.notice(&notice(1, "epoch", "view", "keys"));
        tracker.inventory_read("view");
        tracker.keys_read("keys");
        tracker
    }
    #[cfg(test)]
    #[test]
    fn tracker_decision_table_matches_published_rows() {
        use WatchAction::*;
        let reread = |inventory, keys| Reread { inventory, keys };
        // These are the client's tracker_* contract rows, including observations
        // Callosum does not use for inventory because it announces only keys.
        let mut initial = WatchTracker::default();
        assert_eq!(
            initial.notice(&notice(1, "epoch", "view", "keys")),
            reread(true, true),
            "first notice"
        );
        let mut acknowledged = WatchTracker::default();
        acknowledged.inventory_read("view");
        acknowledged.keys_read("keys");
        assert_eq!(
            acknowledged.notice(&notice(1, "epoch", "view", "keys")),
            reread(true, false),
            "first notice with acknowledged keys"
        );
        assert_eq!(
            tracked().notice(&notice(2, "epoch", "view", "keys")),
            reread(false, false),
            "contiguous unchanged"
        );
        assert_eq!(
            tracked().notice(&notice(2, "epoch", "new-view", "keys")),
            reread(true, false),
            "view change"
        );
        assert_eq!(
            tracked().notice(&notice(2, "new-epoch", "view", "keys")),
            reread(true, false),
            "epoch change"
        );
        assert_eq!(
            tracked().notice(&notice(3, "epoch", "view", "keys")),
            reread(true, false),
            "sequence gap"
        );
        assert_eq!(
            tracked().notice(&notice(2, "epoch", "view", "new-keys")),
            reread(false, true),
            "keys only"
        );
        let mut pending = tracked();
        pending.notice(&notice(2, "epoch", "new-view", "keys"));
        assert_eq!(
            pending.notice(&notice(3, "epoch", "new-view", "keys")),
            reread(true, false),
            "unacknowledged view still requests a read"
        );
        let mut closed = tracked();
        assert_eq!(closed.closed(), ResubscribeAndReread, "close after notices");
        assert_eq!(closed.closed(), Stop, "duplicate close");
        let mut empty = WatchTracker::default();
        assert_eq!(empty.closed(), ReadListOnce, "zero notices");
        assert_eq!(empty.closed(), Stop, "duplicate empty close");
        for (accepted, expected) in [(true, RetryLater), (false, Stop)] {
            let mut confirm = WatchTracker::default();
            confirm.closed();
            assert_eq!(
                confirm.list_result(accepted),
                expected,
                "confirming list result"
            );
        }
        let mut lost = tracked();
        assert_eq!(lost.route_lost(), ReconnectAndReread, "route loss");
        assert_eq!(lost.route_lost(), Stop, "duplicate route loss");
        let mut confirming = WatchTracker::default();
        confirming.closed();
        assert_eq!(
            confirming.route_lost(),
            ReconnectAndReread,
            "confirming read transport loss"
        );
        assert_eq!(tracked().list_result(true), Stop, "unsolicited list result");
        assert_eq!(tracked().unknown_method(), Fallback, "unknown method");
        assert_eq!(tracked().refused(), Stop, "visible refusal");
        assert_eq!(
            closed.notice(&notice(2, "epoch", "new-view", "keys")),
            Stop,
            "notice after close"
        );
        closed.opened();
        assert_eq!(closed.closed(), ReadListOnce, "reopen forgets old notices");
        closed.opened();
        assert_eq!(
            closed.notice(&notice(2, "epoch", "view", "keys")),
            reread(true, false),
            "reopen forgets sequence, not acknowledged keys"
        );
    }
