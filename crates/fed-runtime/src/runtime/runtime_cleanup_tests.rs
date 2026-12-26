use super::*;
use crate::subc::{LocalManagementCall, LocalVaultWatch, VaultWatch, VaultWatchEnd};
use cortexkit_claustrum_client::WatchTracker;
use std::sync::atomic::AtomicUsize;

struct DelayedWatchVault {
    subscribes: AtomicUsize,
    reads: AtomicUsize,
    dropped: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl LocalManagementCall for DelayedWatchVault {
    async fn call_management(
        &self,
        _module: &str,
        body: Vec<u8>,
        _deadline: Duration,
    ) -> Result<Vec<u8>, String> {
        // Count one signing-key attempt per refresh, independent of other key kinds.
        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
        if request["params"]["credential_id"] == crate::subc::MSGSIG_CREDENTIAL_ID {
            self.reads.fetch_add(1, Ordering::SeqCst);
        }
        Err("vault key unavailable".into())
    }
}

struct SilentWatch(Arc<AtomicUsize>);

impl Drop for SilentWatch {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl VaultWatch for SilentWatch {
    async fn next(&mut self) -> Option<Vec<u8>> {
        std::future::pending().await
    }

    async fn closed(&mut self) -> VaultWatchEnd {
        panic!("a silent watch has not closed")
    }
}

#[async_trait::async_trait]
impl LocalVaultWatch for DelayedWatchVault {
    async fn subscribe_own_key_watch(&self) -> Result<Box<dyn VaultWatch>, String> {
        self.subscribes.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;
        Ok(Box::new(SilentWatch(Arc::clone(&self.dropped))))
    }
}

async fn settle_watch() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

fn start_reopening_watch(
    retry_after: Duration,
) -> (Arc<DelayedWatchVault>, tokio::task::JoinHandle<()>) {
    let vault = Arc::new(DelayedWatchVault {
        subscribes: AtomicUsize::new(0),
        reads: AtomicUsize::new(0),
        dropped: Arc::new(AtomicUsize::new(0)),
    });
    let task_vault = Arc::clone(&vault);
    let task = tokio::spawn(async move {
        let source = VaultOwnKeyRecord::default();
        let mut tracker = WatchTracker::default();
        let fallback = OwnKeyWatchFallback {
            retry_after,
            reason: "watch unavailable".into(),
        };
        reopen_own_key_watch(&source, task_vault.as_ref(), &mut tracker, &fallback).await;
        panic!("a silent watch cannot finish fallback")
    });
    (vault, task)
}

#[tokio::test(start_paused = true)]
async fn delayed_silent_watch_reopens_on_every_read_tick() {
    let (vault, task) = start_reopening_watch(OWN_KEY_RECORD_REFRESH);
    settle_watch().await;
    tokio::time::advance(OWN_KEY_RECORD_REFRESH).await;
    settle_watch().await;
    assert_eq!(vault.subscribes.load(Ordering::SeqCst), 1);

    // Each subscribe takes one second, but the polling reads return immediately.
    // A read tick must replace the silent watch without leaving a polling gap.
    tokio::time::advance(Duration::from_secs(1)).await;
    settle_watch().await;
    for expected in 2..=3 {
        tokio::time::advance(Duration::from_secs(59)).await;
        settle_watch().await;
        assert_eq!(vault.dropped.load(Ordering::SeqCst), expected - 1);
        assert_eq!(vault.reads.load(Ordering::SeqCst), expected);
        assert_eq!(
            vault.subscribes.load(Ordering::SeqCst),
            expected,
            "subscribe latency must not skip the next read tick's reopen"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        settle_watch().await;
    }
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn delayed_silent_watch_preserves_long_retry_interval() {
    let (vault, task) = start_reopening_watch(Duration::from_secs(15 * 60));
    settle_watch().await;
    for _ in 0..15 {
        tokio::time::advance(OWN_KEY_RECORD_REFRESH).await;
        settle_watch().await;
    }
    assert_eq!(vault.subscribes.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    settle_watch().await;
    tokio::time::advance(Duration::from_secs(59)).await;
    settle_watch().await;
    assert_eq!(vault.dropped.load(Ordering::SeqCst), 1);
    assert_eq!(vault.reads.load(Ordering::SeqCst), 16);
    assert_eq!(vault.subscribes.load(Ordering::SeqCst), 1);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn discovered_peer_preserves_absent_and_explicit_pending_roster_shapes() {
    let (root, shared) = catalog_test_shared("discovered-roster-shapes", Vec::new());
    let router = AcceptRouter::new(Arc::clone(&shared.store));
    let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
    let peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
    let absent = runtime.add_peer_runtime(peer, PeerOrigin::RendezvousDiscovered);
    assert_eq!(absent.admission.roster_entry(), None);
    assert_eq!(shared.roster.entry(absent.peer.public_key), None);
    assert_eq!(
        shared.store.roster_entry(absent.peer.public_key).unwrap(),
        None
    );
    assert!(!absent.admission.effective_verified());

    let peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
    let pending_entry = RosterEntry::local(LocalTrust::Pending, 1);
    shared
        .store
        .roster_commit(peer.public_key, pending_entry.clone())
        .unwrap();
    let pending = runtime.add_peer_runtime(peer, PeerOrigin::RendezvousDiscovered);
    assert_eq!(pending.admission.roster_entry(), Some(pending_entry));
    assert!(!pending.admission.effective_verified());
    for peer in [&absent, &pending] {
        assert_eq!(
            PeerAdmission::membership_status_with_store(
                &shared.store,
                &peer.peer,
                &peer.admission,
                peer.origin,
            ),
            PeerMembershipStatus::Unpaired
        );
    }
    std::fs::remove_dir_all(root).ok();
}
