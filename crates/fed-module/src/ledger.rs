use std::{
    sync::{Arc, Mutex as StdMutex},
    time::Instant,
};

use crate::{
    forwarder::{
        AdmissionDecision, EffectAdmission, InboundCall, RingAdmission, TypedAdmissionResult,
    },
    store::{FedStore, LedgerAdmitDecision, LedgerAnswer},
};

/// Per-peer accumulator for time when a serving ledger is reachable.
///
/// The clock advances only while its owning session is active. Ledger writes can
/// accrue the elapsed time in their own transaction so each row is stamped at the
/// reachable-time value that was current when it was admitted or recorded.
pub struct LedgerReachability {
    store: Arc<FedStore>,
    peer_fp: String,
    state: StdMutex<ReachabilityState>,
}

struct ReachabilityState {
    active: bool,
    last_accounted: Instant,
}

impl LedgerReachability {
    pub fn new(store: Arc<FedStore>, peer_fp: String) -> Self {
        Self {
            store,
            peer_fp,
            state: StdMutex::new(ReachabilityState {
                active: true,
                last_accounted: Instant::now(),
            }),
        }
    }

    /// Run a ledger write with elapsed reachable time while holding the per-peer clock lock.
    /// The accounted instant advances only after the write commits successfully.
    pub fn accrue_within<T, E>(&self, f: impl FnOnce(u64) -> Result<T, E>) -> Result<T, E> {
        self.accrue_within_committed(f, |_| true)
    }

    pub fn accrue_within_committed<T, E>(
        &self,
        f: impl FnOnce(u64) -> Result<T, E>,
        committed: impl FnOnce(&T) -> bool,
    ) -> Result<T, E> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let elapsed_ms = if state.active {
            now.duration_since(state.last_accounted).as_millis() as u64
        } else {
            0
        };
        let result = f(elapsed_ms);
        if result.as_ref().is_ok_and(committed) && elapsed_ms > 0 {
            state.last_accounted = now;
        }
        result
    }

    pub fn checkpoint(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state.active {
            return;
        }
        let now = Instant::now();
        let elapsed_ms = now.duration_since(state.last_accounted).as_millis() as u64;
        if elapsed_ms == 0 {
            return;
        }
        match self
            .store
            .ledger_accrue_reachable_time(&self.peer_fp, elapsed_ms)
        {
            Ok(()) => state.last_accounted = now,
            Err(error) => log::error!(
                "serving ledger reachable-time update failed for {}: {}",
                self.peer_fp,
                error
            ),
        }
    }

    pub fn close(&self) {
        self.checkpoint();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.active = false;
    }
}

/// Serving-side retention helper for one authenticated peer.
///
/// Watermark updates are cheap point writes. Pruning runs on the peer runtime's
/// existing catalog tick so the serving ledger does not grow its own timer
/// surface.
pub struct LedgerRetention {
    store: Arc<FedStore>,
    peer_fp: String,
    retention_grace_ms: u64,
    reachability: Arc<LedgerReachability>,
}

impl LedgerRetention {
    pub fn new(store: Arc<FedStore>, peer_fp: String, retention_grace_ms: u64) -> Self {
        let reachability = Arc::new(LedgerReachability::new(Arc::clone(&store), peer_fp.clone()));
        Self::with_reachability(store, peer_fp, retention_grace_ms, reachability)
    }

    pub fn with_reachability(
        store: Arc<FedStore>,
        peer_fp: String,
        retention_grace_ms: u64,
        reachability: Arc<LedgerReachability>,
    ) -> Self {
        Self {
            store,
            peer_fp,
            retention_grace_ms,
            reachability,
        }
    }

    pub fn close_reachable_time(&self) {
        self.reachability.close();
    }

    pub fn note_watermark(&self, watermark: &fed_core::frame::EffectRef) {
        if let Err(error) = self
            .store
            .ledger_note_confirmed_watermark(&self.peer_fp, watermark)
        {
            log::error!(
                "serving ledger watermark update failed for {}:{}: {}",
                self.peer_fp,
                watermark.seq,
                error
            );
        }
    }

    /// Persist a call-carried watermark only when admission did not already fold
    /// it into the admitted-row transaction. The metadata read is the common path;
    /// refusals and replayed calls use the standalone write as a fallback.
    pub fn note_watermark_if_unconfirmed(&self, watermark: &fed_core::frame::EffectRef) {
        let already_confirmed = self
            .store
            .ledger_meta_get(&self.peer_fp, &watermark.incarnation)
            .ok()
            .flatten()
            .and_then(|meta| meta.confirmed_watermark_seq)
            .is_some_and(|seq| seq >= watermark.seq);
        if !already_confirmed {
            self.note_watermark(watermark);
        }
    }

    pub fn prune_due(&self) {
        self.reachability.checkpoint();
        let metas = match self.store.ledger_meta_for_peer(&self.peer_fp) {
            Ok(metas) => metas,
            Err(error) => {
                log::error!(
                    "serving ledger metadata scan failed for {}: {}",
                    self.peer_fp,
                    error
                );
                return;
            }
        };
        for entry in metas {
            let Some(watermark_seq) = entry.meta.confirmed_watermark_seq else {
                continue;
            };
            if let Err(error) = self.store.ledger_prune(
                &self.peer_fp,
                &entry.incarnation,
                watermark_seq,
                self.retention_grace_ms,
            ) {
                log::error!(
                    "serving ledger prune failed for {}:{} up to {}: {}",
                    self.peer_fp,
                    entry.incarnation,
                    watermark_seq,
                    error
                );
            }
        }
    }
}

/// Effects-v1 serving admission: durable dedup for mutating calls, the legacy
/// in-memory ring for pure calls, and one shared namespace so a ledgered effect
/// id cannot be replayed later as `mutating:false`.
pub trait LedgerQuotaObserver: Send + Sync + 'static {
    fn observe_reservation_driven_full(&self);
}

pub struct LedgerAdmission {
    store: Arc<FedStore>,
    inner: RingAdmission,
    max_rows_per_peer: u64,
    max_bytes_per_peer: u64,
    reachability: Option<Arc<LedgerReachability>>,
    quota_observer: Option<Arc<dyn LedgerQuotaObserver>>,
}

impl LedgerAdmission {
    pub fn new(store: Arc<FedStore>, max_rows_per_peer: u64, max_bytes_per_peer: u64) -> Self {
        Self {
            store,
            inner: RingAdmission::new(),
            max_rows_per_peer,
            max_bytes_per_peer,
            reachability: None,
            quota_observer: None,
        }
    }

    pub fn with_reachability(
        store: Arc<FedStore>,
        max_rows_per_peer: u64,
        max_bytes_per_peer: u64,
        reachability: Arc<LedgerReachability>,
    ) -> Self {
        Self {
            store,
            inner: RingAdmission::new(),
            max_rows_per_peer,
            max_bytes_per_peer,
            reachability: Some(reachability),
            quota_observer: None,
        }
    }

    pub fn with_quota_observer(mut self, observer: Arc<dyn LedgerQuotaObserver>) -> Self {
        self.quota_observer = Some(observer);
        self
    }

    fn admit_pure(&self, peer_fp: &str, call: &InboundCall) -> AdmissionDecision {
        match self.store.ledger_lookup(peer_fp, &call.effect) {
            Ok(LedgerAnswer::Recorded { kind, body }) => match recorded_kind(&kind) {
                Some(kind) => AdmissionDecision::ReplayRecorded { kind, body },
                None => AdmissionDecision::Refuse {
                    code: "fed_internal",
                    message: format!(
                        "unknown recorded outcome kind '{kind}' in the serving ledger"
                    ),
                },
            },
            Ok(LedgerAnswer::NotFound {
                ledger_complete: false,
            }) => AdmissionDecision::Refuse {
                code: "fed_seq_fenced",
                message: "effect id already exists in the serving ledger".to_string(),
            },
            Ok(LedgerAnswer::NotFound { .. }) => self.inner.admit(peer_fp, call),
            Ok(LedgerAnswer::Expired) => AdmissionDecision::Refuse {
                code: "fed_outcome_expired",
                message: "outcome expired from the serving ledger".to_string(),
            },
            Err(error) => AdmissionDecision::Refuse {
                code: "fed_internal",
                message: format!("serving ledger lookup failed: {error}"),
            },
        }
    }
}

impl EffectAdmission for LedgerAdmission {
    fn admit(&self, peer_fp: &str, call: &InboundCall) -> AdmissionDecision {
        self.admit_pure(peer_fp, call)
    }

    fn admit_ledgered(
        &self,
        peer_fp: &str,
        call: &InboundCall,
        reservation_bytes: u64,
        try_acquire: &mut dyn FnMut() -> bool,
    ) -> Result<TypedAdmissionResult, String> {
        let mut admit = |delta| {
            self.store.ledger_admit_typed(
                peer_fp,
                &call.effect,
                reservation_bytes,
                self.max_rows_per_peer,
                self.max_bytes_per_peer,
                delta,
                call.confirmed_watermark.as_ref(),
                try_acquire,
            )
        };
        let result = if let Some(reachability) = &self.reachability {
            reachability.accrue_within_committed(admit, |result| result.committed)
        } else {
            admit(0)
        }
        .map_err(|error| {
            format!(
                "serving ledger admission transaction failed for {}:{}: {error}",
                call.effect.incarnation, call.effect.seq
            )
        })?;

        let decision = match result.decision {
            LedgerAdmitDecision::Admit => AdmissionDecision::Admit,
            LedgerAdmitDecision::ReplayRecorded { kind, body } => match recorded_kind(&kind) {
                Some(kind) => AdmissionDecision::ReplayRecorded { kind, body },
                None => AdmissionDecision::Refuse {
                    code: "fed_internal",
                    message: format!(
                        "unknown recorded outcome kind '{kind}' in the serving ledger"
                    ),
                },
            },
            LedgerAdmitDecision::Expired => AdmissionDecision::Refuse {
                code: "fed_outcome_expired",
                message: "outcome expired from the serving ledger".to_string(),
            },
            LedgerAdmitDecision::Fenced => AdmissionDecision::Refuse {
                code: "fed_seq_fenced",
                message: "effect sequence is fenced by the serving ledger".to_string(),
            },
            LedgerAdmitDecision::LedgerFull { reservation_driven } => {
                if reservation_driven {
                    if let Some(observer) = &self.quota_observer {
                        observer.observe_reservation_driven_full();
                    }
                }
                AdmissionDecision::Refuse {
                    code: "fed_ledger_full",
                    message: "serving ledger quota is exhausted for this peer".to_string(),
                }
            }
            LedgerAdmitDecision::Busy => AdmissionDecision::Refuse {
                code: "fed_busy",
                message: "max_in_flight reached".to_string(),
            },
        };
        Ok(TypedAdmissionResult {
            decision,
            committed: result.committed,
        })
    }

    fn abandon_admitted(&self, peer_fp: &str, effect: &fed_core::frame::EffectRef) {
        self.store.abandon_admitted(peer_fp, effect);
    }

    fn settle(
        &self,
        peer_fp: &str,
        call: &InboundCall,
        outcome_kind: &str,
        body: &[u8],
    ) -> Result<(), String> {
        if matches!(call.mutating, Some(true)) {
            let result = if let Some(reachability) = &self.reachability {
                reachability.accrue_within(|delta| {
                    self.store
                        .ledger_record(peer_fp, &call.effect, outcome_kind, body, delta)
                })
            } else {
                self.store
                    .ledger_record(peer_fp, &call.effect, outcome_kind, body, 0)
            };
            result.map_err(|error| {
                format!(
                    "serving ledger outcome write failed for {}:{}: {error}",
                    call.effect.incarnation, call.effect.seq
                )
            })
        } else {
            self.inner
                .settle(peer_fp, call, outcome_kind, body)
                .map_err(|error| format!("ring settle failed unexpectedly: {error}"))
        }
    }
}

fn recorded_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "response" => Some("response"),
        "error" => Some("error"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forwarder::{
        CallSurfaceKind, DispatchOutcome, Forwarder, InboundCall, LocalDispatch,
    };
    use cortexkit_store::{StorageBackend, StorageDescriptor};
    use fed_core::{
        frame::{CallSurface, EffectRef},
        profile::Profile,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    const INCARNATION: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";

    struct CountingDispatch {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl LocalDispatch for CountingDispatch {
        async fn call(
            &self,
            _module: &str,
            _surface: CallSurfaceKind,
            _body: Vec<u8>,
        ) -> DispatchOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            DispatchOutcome::Response(b"dispatched".to_vec())
        }

        async fn cancel(&self, _module: &str) {}
    }

    fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "subc-federation".to_string(),
            storage_namespace: "default".to_string(),
            isolation: cortexkit_store::Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn temp_store(tag: &str) -> (Arc<FedStore>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "fed-ledger-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        (Arc::new(FedStore::open(&descriptor(&dir)).unwrap()), dir)
    }

    fn pure_call(effect: EffectRef) -> InboundCall {
        InboundCall {
            effect,
            module: "stub".to_string(),
            surface: CallSurface::Tool,
            mutating: Some(false),
            confirmed_watermark: None,
            peer_mgmt_v1: false,
            deadline_ms: 5_000,
            body: br#"{"name":"stub_echo","arguments":{}}"#.to_vec(),
        }
    }

    fn exposed_profile() -> Profile {
        let own = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public()
            .to_hex();
        Profile::parse(
            &format!(
                r#"{{
                    "device_key_path": "/tmp/fed.key",
                    "peers": [{{
                        "name": "peer",
                        "public_key_hex": "{peer}",
                        "verified": true,
                        "expose": [{{"module":"stub","tool":"stub_echo"}}],
                        "bind_identity": {{"project_root":"/a","harness":"h","session":"s"}}
                    }}]
                }}"#
            ),
            own,
        )
        .unwrap()
    }

    #[test]
    fn reachability_clock_advances_only_for_committed_typed_results() {
        let (store, dir) = temp_store("reachability-committed-bit");
        let reachability = LedgerReachability::new(store, "peer-fp".to_string());
        let before = reachability
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .last_accounted;
        std::thread::sleep(std::time::Duration::from_millis(2));
        let refused: Result<crate::store::LedgerAdmitResult, ()> = reachability
            .accrue_within_committed(
                |_| {
                    Ok(crate::store::LedgerAdmitResult {
                        decision: LedgerAdmitDecision::LedgerFull {
                            reservation_driven: true,
                        },
                        committed: false,
                    })
                },
                |result| result.committed,
            );
        assert!(refused.is_ok());
        let after_refusal = reachability
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .last_accounted;
        assert_eq!(after_refusal, before);

        std::thread::sleep(std::time::Duration::from_millis(2));
        let admitted: Result<crate::store::LedgerAdmitResult, ()> = reachability
            .accrue_within_committed(
                |_| {
                    Ok(crate::store::LedgerAdmitResult {
                        decision: LedgerAdmitDecision::Admit,
                        committed: true,
                    })
                },
                |result| result.committed,
            );
        assert!(admitted.is_ok());
        let after_commit = reachability
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .last_accounted;
        assert!(after_commit > before);
        drop(reachability);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn live_admitted_effect_is_fenced_when_replayed_as_pure_without_dispatch() {
        let (store, dir) = temp_store("live-admitted-pure");
        let effect = EffectRef {
            incarnation: INCARNATION.to_string(),
            seq: 7,
        };
        store.ledger_admit("peer-fp", &effect, 0, None).unwrap();

        let dispatch = Arc::new(CountingDispatch {
            calls: AtomicUsize::new(0),
        });
        let (out, mut incoming) = tokio::sync::mpsc::channel(1);
        let forwarder = Forwarder::new(
            Arc::clone(&dispatch),
            Arc::new(LedgerAdmission::new(Arc::clone(&store), 64, u64::MAX)),
            Arc::clone(&store),
            "peer-fp".to_string(),
            4,
            std::time::Duration::from_secs(1),
            true,
            u64::MAX,
            out,
        );
        let profile = exposed_profile();
        forwarder
            .on_call(&profile.peers[0], pure_call(effect))
            .await;

        let refusal = incoming.recv().await.unwrap();
        assert_eq!(refusal.kind, "error");
        let body: serde_json::Value = serde_json::from_slice(&refusal.body).unwrap();
        assert_eq!(body["code"], "fed_seq_fenced");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        drop(forwarder);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
}
