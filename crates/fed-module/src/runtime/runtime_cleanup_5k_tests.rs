use super::*;
use std::io::Write;

#[derive(Clone, Default)]
struct LogBuffer(Arc<StdMutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuffer {
    fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync {
        let writer = self.clone();
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish()
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

fn runtime_fixture(label: &str) -> (PathBuf, Arc<Shared>, RendezvousRuntime, PublicKey) {
    let (root, shared) = catalog_test_shared(label, Vec::new());
    let runtime = RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    );
    let peer = DeviceKeypair::generate().unwrap().public();
    (root, shared, runtime, peer)
}

#[test]
fn epoch_push_refuses_unreadable_roster_without_rolling_back() {
    let logs = LogBuffer::default();
    tracing::subscriber::with_default(logs.subscriber(), || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (root, shared, runtime, peer) = runtime_fixture("epoch-roster-read-error");
                let original = shared
                    .store
                    .roster_commit(peer, test_org_member_entry(9, unix_now_ms()))
                    .unwrap();
                assert!(shared.roster.entry(peer).is_none());
                shared
                    .store
                    .fault_hooks()
                    .arm_times(FaultPoint::RosterRead, 1);
                let claims = || EpochPushClaims {
                    org: "org".into(),
                    account: "acct".into(),
                    new_epoch: 8,
                    reason: EpochPushReason::Compromised,
                };
                assert_eq!(
                    runtime.apply_epoch_push(peer, claims()).await,
                    EpochPushDisposition::Refused,
                    "an unreadable roster is not an absent predecessor"
                );
                assert!(shared.roster.entry(peer).is_none());
                assert_eq!(shared.store.roster_entry(peer).unwrap(), Some(original));
                let output = logs.text();
                assert!(output.contains("WARN"), "{output}");
                assert!(output.contains("roster fallback read failed"), "{output}");
                assert!(output.contains(&peer.fingerprint()), "{output}");
                assert!(output.contains("fault hook"), "{output}");

                assert_eq!(
                    runtime.apply_epoch_push(peer, claims()).await,
                    EpochPushDisposition::Refused,
                    "after recovery the durable epoch still rejects the rollback"
                );
                assert_eq!(
                    runtime
                        .apply_epoch_push(
                            peer,
                            EpochPushClaims {
                                new_epoch: 10,
                                ..claims()
                            },
                        )
                        .await,
                    EpochPushDisposition::Applied
                );
                shared.shutdown.cancel();
                drop((runtime, shared));
                std::fs::remove_dir_all(root).unwrap();
            });
    });
}

#[test]
fn org_grant_refuses_unreadable_roster_before_publishing() {
    let logs = LogBuffer::default();
    tracing::subscriber::with_default(logs.subscriber(), || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (root, shared, runtime, peer) = runtime_fixture("grant-roster-read-error");
                shared
                    .store
                    .fault_hooks()
                    .arm_times(FaultPoint::RosterRead, 1);
                assert_eq!(
                    runtime
                        .ingest_org_grant(
                            peer,
                            "org".into(),
                            "acct".into(),
                            1,
                            "grant".into(),
                            100,
                        )
                        .await,
                    EpochPushDisposition::Refused
                );
                assert!(shared.roster.entry(peer).is_none());
                assert!(shared.store.roster_entry(peer).unwrap().is_none());
                let output = logs.text();
                assert!(output.contains("refusing org grant"), "{output}");
                assert!(output.contains("fault hook"), "{output}");
                assert!(output.contains(&peer.fingerprint()), "{output}");
                shared.shutdown.cancel();
                drop((runtime, shared));
                std::fs::remove_dir_all(root).unwrap();
            });
    });
}

#[test]
fn reenrollment_logs_failed_read_and_keeps_pending_downgrade() {
    let logs = LogBuffer::default();
    tracing::subscriber::with_default(logs.subscriber(), || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (root, shared, runtime, peer) = runtime_fixture("reenrollment-read-error");
                let original = shared
                    .store
                    .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 7))
                    .unwrap();
                shared.roster.publish(peer, original.clone());
                shared
                    .store
                    .fault_hooks()
                    .arm_times(FaultPoint::RosterRead, 1);
                assert!(runtime.reset_reenrolled_peer(peer, "new-enrollment").await);
                let pending = shared.store.roster_entry(peer).unwrap().unwrap();
                assert_eq!(pending.provenance, Provenance::Local(LocalTrust::Pending));
                assert!(pending.roster_version > original.roster_version);
                assert_eq!(
                    pending.reenrollment_enrollment_id.as_deref(),
                    Some("new-enrollment")
                );
                assert_eq!(shared.roster.entry(peer), Some(pending));
                let output = logs.text();
                assert!(output.contains("WARN"), "{output}");
                assert!(
                    output.contains("re-enrollment roster read failed"),
                    "{output}"
                );
                assert!(output.contains("fault hook"), "{output}");
                assert!(output.contains(&peer.fingerprint()), "{output}");
                shared.shutdown.cancel();
                drop((runtime, shared));
                std::fs::remove_dir_all(root).unwrap();
            });
    });
}

#[tokio::test(start_paused = true)]
async fn retiring_peer_stops_pending_exposure_retry_without_writing() {
    let (root, shared, runtime, peer) = runtime_fixture("retire-exposure-retry");
    let peer_runtime =
        runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
    let admission = Arc::clone(&peer_runtime.admission);
    let read = exposure_entry("mod", "read");
    let write = exposure_entry("mod", "write");
    admission.lock_state().static_expose = vec![read.clone(), write.clone()].into();
    assert!(
        admission
            .reconcile_exposure(MemberExposureClaims::from_claim(
                Some(vec![read.clone(), write]),
                true,
            ))
            .await
    );
    let before = shared.store.exposure_record(peer).unwrap().unwrap();

    shared
        .store
        .fault_hooks()
        .arm_times(FaultPoint::ExposureCas, 1);
    assert!(
        !admission
            .reconcile_exposure(MemberExposureClaims::from_claim(Some(vec![read]), true))
            .await
    );
    assert_eq!(admission.exposure_retry_state(), (true, Some(2), 1));
    let attempts = admission.exposure_cas_attempts.load(Ordering::Relaxed);
    let task = admission
        .exposure_retry_task
        .lock()
        .unwrap()
        .take()
        .unwrap();

    // Retirement for a different admission must not cancel the currently
    // registered admission for this peer.
    runtime
        .peers
        .lock()
        .unwrap()
        .get_mut(&peer)
        .unwrap()
        .withdrawing = true;
    runtime.retire_peer_runtime(peer, &PeerAdmission::new());
    assert!(!admission.exposure_retry_shutdown.is_cancelled());
    assert_eq!(runtime.peers.lock().unwrap().len(), 1);

    runtime.retire_peer_runtime(peer, &admission);
    assert!(runtime.peers.lock().unwrap().is_empty());
    assert!(
        !shared.shutdown.is_cancelled(),
        "retirement must not cancel process shutdown"
    );
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("retired peer task did not finish")
        .unwrap();
    tokio::time::advance(EXPOSURE_RECOVERY_RETRY_CAP).await;
    assert_eq!(
        shared.store.exposure_record(peer).unwrap(),
        Some(before),
        "a retired retry must not write its retained narrowing"
    );
    assert_eq!(
        admission.exposure_cas_attempts.load(Ordering::Relaxed),
        attempts
    );
    assert!(!admission.exposure_retry_state().0);

    // A fresh admission for the same key has an independent retry lifetime.
    let replacement =
        runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
    assert!(!replacement.admission.exposure_retry_shutdown.is_cancelled());
    shared.shutdown.cancel();
    assert!(replacement.admission.exposure_retry_shutdown.is_cancelled());
    drop((replacement, peer_runtime, admission, runtime, shared));
    std::fs::remove_dir_all(root).unwrap();
}
