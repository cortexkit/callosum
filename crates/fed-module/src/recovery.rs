//! Origin-side effect-status recovery reconciliation (fed-wire §8.8).
//!
//! A new session can carry normal forwarded calls while this pass asks the peer's
//! serving ledger what happened to old `intent`/`sent` rows. Each durable answer
//! settles exactly one send-log row; rows with no answer stay unsettled for the
//! next reconnect.

use std::{collections::HashMap, sync::Arc, time::Duration};

use fed_core::{
    frame::{CallFrameKind, EffectRef, EffectStatusKind},
    session::{effect_status_header, OutboundFrame, SessionHandle},
};
use tokio::{
    sync::{oneshot, Mutex, OwnedMutexGuard},
    time::{sleep, timeout},
};

use crate::{
    runtime::{PeerAdmission, RecoveryOwner},
    store::{FedStore, SettlementTransition},
};

const EFFECT_STATUS_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
const EFFECT_STATUS_BUSY_RETRIES: usize = 3;
const EFFECT_STATUS_BUSY_BACKOFF: Duration = Duration::from_millis(100);

pub(crate) type PendingStatusQueries =
    Arc<Mutex<HashMap<EffectRef, oneshot::Sender<StatusQueryAnswer>>>>;

pub(crate) fn pending_status_queries() -> PendingStatusQueries {
    Arc::new(Mutex::new(HashMap::new()))
}

#[derive(Debug)]
pub(crate) enum StatusQueryAnswer {
    Recorded {
        ledger_epoch: String,
        kind: CallFrameKind,
        body: Vec<u8>,
        body_omitted: bool,
    },
    NotFound {
        ledger_epoch: String,
        ledger_complete: bool,
    },
    Expired {
        ledger_epoch: String,
    },
    Busy {
        ledger_epoch: String,
    },
}

impl StatusQueryAnswer {
    fn ledger_epoch(&self) -> &str {
        match self {
            Self::Recorded { ledger_epoch, .. }
            | Self::NotFound { ledger_epoch, .. }
            | Self::Expired { ledger_epoch }
            | Self::Busy { ledger_epoch } => ledger_epoch,
        }
    }

    pub(crate) fn from_wire(
        status: EffectStatusKind,
        k: Option<CallFrameKind>,
        body_omitted: bool,
        ledger_complete: bool,
        ledger_epoch: String,
        body: Vec<u8>,
    ) -> Option<Self> {
        Some(match status {
            EffectStatusKind::Recorded => Self::Recorded {
                ledger_epoch,
                kind: k?,
                body,
                body_omitted,
            },
            EffectStatusKind::NotFound => Self::NotFound {
                ledger_epoch,
                ledger_complete,
            },
            EffectStatusKind::Expired => Self::Expired { ledger_epoch },
            EffectStatusKind::Busy => Self::Busy { ledger_epoch },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconcileResult {
    Complete,
    Incomplete,
    SessionClosed,
}

#[derive(Debug)]
pub(crate) enum RecoverySettlement {
    Recorded { kind: CallFrameKind, body: Vec<u8> },
    NotSent,
    Ambiguous,
}

#[derive(Debug)]
enum StatusQueryError {
    NoResponse,
    WriteFailed,
    SessionClosed,
}

pub(crate) struct RecoveryPermit {
    _guard: OwnedMutexGuard<()>,
}

pub(crate) struct RecoveryContext {
    pub owner: Option<RecoveryOwner>,
    pub admission: Arc<PeerAdmission>,
}

impl RecoveryPermit {
    pub(crate) async fn acquire(lock: Arc<Mutex<()>>) -> Self {
        Self {
            _guard: lock.lock_owned().await,
        }
    }
}

pub(crate) async fn reconcile_peer(
    store: Arc<FedStore>,
    peer_fp: String,
    peer_ledger_epoch: String,
    handle: SessionHandle,
    pending: PendingStatusQueries,
    context: RecoveryContext,
    _permit: &RecoveryPermit,
) -> ReconcileResult {
    if let Some(owner) = context.owner.as_ref() {
        if !owner.matches_peer(&peer_fp) {
            log::error!("recovery owner peer does not match reconciliation target {peer_fp}");
            return ReconcileResult::Incomplete;
        }
        for effect in owner.effects() {
            match store.send_log_get(&effect) {
                Ok(None) => owner.resolve_vacuous(&effect),
                Ok(Some(row)) if row.state == "recorded" => {
                    let Some(kind) = row.outcome_kind.as_deref().and_then(|kind| match kind {
                        "response" => Some(CallFrameKind::Response),
                        "error" => Some(CallFrameKind::Error),
                        _ => None,
                    }) else {
                        return ReconcileResult::Incomplete;
                    };
                    let Some(body) = row.outcome_body else {
                        return ReconcileResult::Incomplete;
                    };
                    owner
                        .deliver(&effect, RecoverySettlement::Recorded { kind, body })
                        .await;
                }
                Ok(Some(row)) if row.state == "not_sent" => {
                    owner.deliver(&effect, RecoverySettlement::NotSent).await;
                }
                Ok(Some(row)) if row.state == "ambiguous" => {
                    owner.deliver(&effect, RecoverySettlement::Ambiguous).await;
                }
                Ok(Some(_)) => {}
                Err(error) => {
                    log::error!("send-log recovery registry probe failed: {error}");
                    return ReconcileResult::Incomplete;
                }
            }
        }
    }

    // The highest recorded row is a same-epoch tripwire against false complete misses.
    // Its outcome is already durable locally, so an omitted response body still
    // proves that the peer has the row; recovery never consumes the answer body.
    let sentinel = match store.send_log_recorded_sentinel_meta(&peer_fp, &peer_ledger_epoch) {
        Ok(sentinel) => sentinel,
        Err(error) => {
            log::error!("send-log sentinel scan failed for peer {peer_fp}: {error}");
            return ReconcileResult::Incomplete;
        }
    };
    if let Some((incarnation, seq)) = sentinel {
        let effect = EffectRef { incarnation, seq };
        let answer = match query_with_retries(&handle, &pending, &effect, &peer_ledger_epoch).await
        {
            Ok(answer) => answer,
            Err(result) => return result,
        };
        if answer.ledger_epoch() != peer_ledger_epoch {
            return ReconcileResult::Incomplete;
        }
        match answer {
            StatusQueryAnswer::Recorded { .. } | StatusQueryAnswer::Expired { .. } => {}
            StatusQueryAnswer::NotFound {
                ledger_complete: false,
                ..
            }
            | StatusQueryAnswer::Busy { .. } => return ReconcileResult::Incomplete,
            StatusQueryAnswer::NotFound {
                ledger_complete: true,
                ..
            } => {
                let reason = format!(
                    "same-epoch complete miss for recorded sentinel {}:{}",
                    effect.incarnation, effect.seq
                );
                if let Err(error) = store.poison_peer_epoch(&peer_fp, &peer_ledger_epoch, &reason) {
                    log::error!("failed to persist epoch poison for peer {peer_fp}: {error}");
                } else if let Some(owner) = context.owner.as_ref() {
                    owner.poison_epoch(&peer_ledger_epoch);
                }
                log::error!(
                    "FED_LEDGER_EPOCH_POISON peer={peer_fp} epoch={peer_ledger_epoch}: {reason}"
                );
                return ReconcileResult::Incomplete;
            }
        }
    }

    let rows = match store.send_log_unsettled_for_peer(&peer_fp) {
        Ok(rows) => rows,
        Err(error) => {
            log::error!("send-log recovery scan failed for peer {peer_fp}: {error}");
            return ReconcileResult::Incomplete;
        }
    };
    for row in rows {
        let effect = EffectRef {
            incarnation: row.incarnation.clone(),
            seq: row.seq,
        };
        let answer = match query_with_retries(&handle, &pending, &effect, &peer_ledger_epoch).await
        {
            Ok(answer) => answer,
            Err(result) => return result,
        };
        let answer_epoch_matches = answer.ledger_epoch() == peer_ledger_epoch;
        let (settled, settlement) = if !answer_epoch_matches {
            (
                settle_state(&store, &context.admission, &effect, "ambiguous"),
                RecoverySettlement::Ambiguous,
            )
        } else {
            match answer {
                StatusQueryAnswer::Recorded {
                    kind,
                    body,
                    body_omitted: false,
                    ..
                } => (
                    settle_recorded(&store, &context.admission, &effect, kind, &body),
                    RecoverySettlement::Recorded { kind, body },
                ),
                StatusQueryAnswer::Recorded {
                    body_omitted: true, ..
                } => return ReconcileResult::Incomplete,
                StatusQueryAnswer::Expired { .. } => (
                    settle_state(&store, &context.admission, &effect, "ambiguous"),
                    RecoverySettlement::Ambiguous,
                ),
                StatusQueryAnswer::NotFound {
                    ledger_complete, ..
                } => {
                    if store.is_peer_epoch_poisoned(&peer_fp, &peer_ledger_epoch) {
                        (
                            settle_state(&store, &context.admission, &effect, "ambiguous"),
                            RecoverySettlement::Ambiguous,
                        )
                    } else if ledger_complete
                        && row.peer_ledger_epoch.as_deref() == Some(peer_ledger_epoch.as_str())
                    {
                        (
                            settle_state(&store, &context.admission, &effect, "not_sent"),
                            RecoverySettlement::NotSent,
                        )
                    } else {
                        (
                            settle_state(&store, &context.admission, &effect, "ambiguous"),
                            RecoverySettlement::Ambiguous,
                        )
                    }
                }
                StatusQueryAnswer::Busy { .. } => return ReconcileResult::Incomplete,
            }
        };
        if !settled {
            return ReconcileResult::Incomplete;
        }
        if let Some(owner) = context.owner.as_ref() {
            owner.deliver(&effect, settlement).await;
        }
        advance_watermark(&store, &peer_fp, &handle).await;
    }

    match store.send_log_unsettled_for_peer(&peer_fp) {
        Ok(rows)
            if rows.is_empty()
                && context
                    .owner
                    .as_ref()
                    .is_none_or(|owner| owner.effects().is_empty()) =>
        {
            ReconcileResult::Complete
        }
        Ok(_) | Err(_) => ReconcileResult::Incomplete,
    }
}

async fn query_with_retries(
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    effect: &EffectRef,
    expected_ledger_epoch: &str,
) -> Result<StatusQueryAnswer, ReconcileResult> {
    for attempt in 1..=EFFECT_STATUS_BUSY_RETRIES {
        match query_effect_status(handle, pending, effect).await {
            Ok(answer) if answer.ledger_epoch() != expected_ledger_epoch => return Ok(answer),
            Ok(StatusQueryAnswer::Busy { .. }) if attempt < EFFECT_STATUS_BUSY_RETRIES => {
                sleep(EFFECT_STATUS_BUSY_BACKOFF * attempt as u32).await;
            }
            Ok(StatusQueryAnswer::Busy { .. }) => {
                log::warn!(
                    "effect_status stayed busy for {}:{} after {EFFECT_STATUS_BUSY_RETRIES} tries",
                    effect.incarnation,
                    effect.seq
                );
                return Err(ReconcileResult::Incomplete);
            }
            Ok(answer) => return Ok(answer),
            Err(StatusQueryError::NoResponse | StatusQueryError::WriteFailed) => {
                return Err(ReconcileResult::Incomplete);
            }
            Err(StatusQueryError::SessionClosed) => return Err(ReconcileResult::SessionClosed),
        }
    }
    Err(ReconcileResult::Incomplete)
}

async fn query_effect_status(
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    effect: &EffectRef,
) -> Result<StatusQueryAnswer, StatusQueryError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    pending.lock().await.insert(effect.clone(), reply_tx);

    let header = effect_status_header(&effect.incarnation, effect.seq);
    if handle
        .send(OutboundFrame {
            header_json: header,
            body: Vec::new(),
        })
        .await
        .is_err()
    {
        pending.lock().await.remove(effect);
        return Err(StatusQueryError::WriteFailed);
    }

    match timeout(EFFECT_STATUS_RESPONSE_TIMEOUT, reply_rx).await {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(_)) => Err(StatusQueryError::SessionClosed),
        Err(_) => {
            pending.lock().await.remove(effect);
            Err(StatusQueryError::NoResponse)
        }
    }
}

fn settle_recorded(
    store: &FedStore,
    admission: &PeerAdmission,
    effect: &EffectRef,
    kind: CallFrameKind,
    body: &[u8],
) -> bool {
    match store.send_log_settle(effect, kind.as_str(), body) {
        Ok(SettlementTransition::Applied) => {
            admission.record_origin_terminal(effect, body.len() as u64);
            true
        }
        Ok(SettlementTransition::AlreadyTerminal(_)) => {
            admission.release_origin_reservation(effect);
            true
        }
        Ok(SettlementTransition::Conflict) => {
            log::error!(
                "send-log recovery recorded settlement conflicted for {}:{}",
                effect.incarnation,
                effect.seq
            );
            false
        }
        Err(e) => {
            log::error!(
                "send-log recovery recorded settlement failed for {}:{}: {e}",
                effect.incarnation,
                effect.seq
            );
            false
        }
    }
}

fn settle_state(
    store: &FedStore,
    admission: &PeerAdmission,
    effect: &EffectRef,
    state: &str,
) -> bool {
    match store.send_log_settle_state(effect, state) {
        Ok(SettlementTransition::Applied | SettlementTransition::AlreadyTerminal(_)) => {
            admission.release_origin_reservation(effect);
            true
        }
        Ok(SettlementTransition::Conflict) => {
            log::error!(
                "send-log recovery {state} settlement conflicted for {}:{}",
                effect.incarnation,
                effect.seq
            );
            false
        }
        Err(e) => {
            log::error!(
                "send-log recovery {state} settlement failed for {}:{}: {e}",
                effect.incarnation,
                effect.seq
            );
            false
        }
    }
}

async fn advance_watermark(store: &FedStore, peer_fp: &str, handle: &SessionHandle) {
    match store.send_log_settled_watermark(peer_fp) {
        Ok(Some(watermark)) => {
            let _ = handle.set_watermark(watermark).await;
        }
        Ok(None) => {}
        Err(e) => log::error!("send-log recovery watermark advance failed for {peer_fp}: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::{
        frame::{encode_frame, FedFrame, FedHeader, FrameAssembler},
        identity::DeviceKeypair,
        session::{
            effect_status_result_header, exchange_hello, HelloParams, SessionDriver, SessionEvent,
            FEATURE_EFFECTS_V1,
        },
        transport::{initiate, respond, NoiseSession},
    };
    use tokio::{io::DuplexStream, time::timeout};

    const PEER_INCARNATION: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e";

    struct Harness {
        root: std::path::PathBuf,
        store: Arc<FedStore>,
        peer_fp: String,
        handle: SessionHandle,
        pending: PendingStatusQueries,
        recovery_lock: Arc<Mutex<()>>,
        admission: Arc<PeerAdmission>,
        peer_stream: DuplexStream,
        peer_noise: NoiseSession,
        peer_assembler: FrameAssembler,
        pump_task: tokio::task::JoinHandle<()>,
        driver_task: tokio::task::JoinHandle<()>,
    }

    impl Harness {
        async fn new() -> Self {
            let root = temp_dir("recovery");
            let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
            let alice = DeviceKeypair::generate().unwrap();
            let bob = DeviceKeypair::generate().unwrap();
            let peer_fp = bob.public().fingerprint();
            let (mut origin_stream, mut peer_stream) = tokio::io::duplex(1 << 20);
            let bob_pub = bob.public();
            let pinned = [alice.public()];
            let (origin_noise, peer_noise) = tokio::join!(
                initiate(&mut origin_stream, &alice, bob_pub),
                respond(&mut peer_stream, &bob, &pinned),
            );
            let (mut origin_noise, mut peer_noise) = (origin_noise.unwrap(), peer_noise.unwrap());
            let origin_params = params("origin", store.incarnation());
            let peer_params = params("peer", PEER_INCARNATION);
            let (origin_negotiated, peer_negotiated) = tokio::join!(
                exchange_hello(&mut origin_stream, &mut origin_noise, &origin_params),
                exchange_hello(&mut peer_stream, &mut peer_noise, &peer_params),
            );
            let (driver, handle, events) = SessionDriver::new(
                origin_stream,
                origin_noise,
                origin_negotiated.unwrap(),
                origin_params,
            );
            let driver_task = tokio::spawn(driver.run());
            let peer_negotiated = peer_negotiated.unwrap();
            let pending = pending_status_queries();
            let pump_task = spawn_status_pump(events, Arc::clone(&pending));
            let admission = PeerAdmission::new();
            Self {
                root,
                store,
                peer_fp,
                handle,
                pending,
                recovery_lock: Arc::new(Mutex::new(())),
                admission,
                peer_stream,
                peer_noise,
                peer_assembler: FrameAssembler::new(peer_negotiated.peer_max_body_bytes as usize),
                pump_task,
                driver_task,
            }
        }

        fn insert_unsettled(&self, seq: u64) -> EffectRef {
            self.insert_unsettled_state(seq, "intent")
        }

        fn insert_unsettled_state(&self, seq: u64, state: &str) -> EffectRef {
            assert!(matches!(state, "intent" | "sent"));
            let effect = EffectRef {
                incarnation: self.store.incarnation().to_string(),
                seq,
            };
            self.store
                .send_log_intent(
                    &self.peer_fp,
                    PEER_INCARNATION,
                    "peer-ledger-epoch",
                    &effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
            if state == "sent" {
                self.store.seed_legacy_sent(&effect).unwrap();
            }
            effect
        }

        fn spawn_recovery(&self) -> tokio::task::JoinHandle<ReconcileResult> {
            let store = Arc::clone(&self.store);
            let peer_fp = self.peer_fp.clone();
            let handle = self.handle.clone();
            let pending = Arc::clone(&self.pending);
            let lock = Arc::clone(&self.recovery_lock);
            let admission = Arc::clone(&self.admission);
            tokio::spawn(async move {
                let permit = RecoveryPermit::acquire(lock).await;
                reconcile_peer(
                    store,
                    peer_fp,
                    "peer-ledger-epoch".to_string(),
                    handle,
                    pending,
                    RecoveryContext {
                        owner: None,
                        admission,
                    },
                    &permit,
                )
                .await
            })
        }

        async fn next_status_query(&mut self) -> EffectRef {
            let frame = self.next_peer_frame(Duration::from_secs(1)).await;
            match frame.header {
                FedHeader::EffectStatus { effect } => {
                    assert!(frame.body.is_empty());
                    effect
                }
                other => panic!("expected effect_status, got {other:?}"),
            }
        }

        async fn next_peer_frame(&mut self, within: Duration) -> FedFrame {
            let mut plaintext = Vec::new();
            timeout(
                within,
                self.peer_noise
                    .recv_chunk(&mut self.peer_stream, &mut plaintext),
            )
            .await
            .expect("peer frame timed out")
            .unwrap();
            let mut frames = self.peer_assembler.feed(&plaintext).unwrap();
            assert_eq!(frames.len(), 1);
            frames.pop().unwrap()
        }

        async fn send_status(
            &mut self,
            effect: &EffectRef,
            status: EffectStatusKind,
            k: Option<CallFrameKind>,
            ledger_complete: bool,
            body: Vec<u8>,
        ) {
            self.send_status_at_epoch(
                effect,
                "peer-ledger-epoch",
                (status, k, false, ledger_complete),
                body,
            )
            .await;
        }

        async fn send_status_with_body_omitted(
            &mut self,
            effect: &EffectRef,
            status: EffectStatusKind,
            k: Option<CallFrameKind>,
            body_omitted: bool,
            ledger_complete: bool,
            body: Vec<u8>,
        ) {
            self.send_status_at_epoch(
                effect,
                "peer-ledger-epoch",
                (status, k, body_omitted, ledger_complete),
                body,
            )
            .await;
        }

        async fn send_status_at_epoch(
            &mut self,
            effect: &EffectRef,
            ledger_epoch: &str,
            status: (EffectStatusKind, Option<CallFrameKind>, bool, bool),
            body: Vec<u8>,
        ) {
            let (status, k, body_omitted, ledger_complete) = status;
            let header = effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                ledger_epoch,
                status,
                k,
                body_omitted,
                ledger_complete,
            );
            let frame = encode_frame(&header, &body);
            self.peer_noise
                .send_all(&mut self.peer_stream, &frame)
                .await
                .unwrap();
        }

        fn cleanup(self) {
            self.pump_task.abort();
            self.driver_task.abort();
            std::fs::remove_dir_all(&self.root).ok();
        }
    }

    fn spawn_status_pump(
        mut events: tokio::sync::mpsc::Receiver<SessionEvent>,
        pending: PendingStatusQueries,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    SessionEvent::Frame(frame) => {
                        if let FedHeader::EffectStatusResult {
                            effect,
                            status,
                            k,
                            body_omitted,
                            ledger_complete,
                            ledger_epoch,
                        } = frame.header
                        {
                            if let Some(answer) = StatusQueryAnswer::from_wire(
                                status,
                                k,
                                body_omitted,
                                ledger_complete,
                                ledger_epoch,
                                frame.body,
                            ) {
                                if let Some(reply) = pending.lock().await.remove(&effect) {
                                    let _ = reply.send(answer);
                                }
                            }
                        }
                    }
                    SessionEvent::Watermark(_) => {}
                    SessionEvent::Closed(_) => {
                        pending.lock().await.clear();
                        break;
                    }
                }
            }
        })
    }

    fn params(name: &str, incarnation: &str) -> HelloParams {
        HelloParams {
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            keepalive_interval_ms: 1_000,
            incarnation: incarnation.to_string(),
            ledger_epoch: format!("ledger-{name}"),
            device_name: name.to_string(),
            features: vec![FEATURE_EFFECTS_V1.to_string()],
            connection_attempt_id: None,
        }
    }

    fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "subc-federation-recovery-test".to_string(),
            storage_namespace: "default".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fed-recovery-{tag}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn concurrent_reconciliations_require_one_serial_barrier_per_peer() {
        let lock = Arc::new(Mutex::new(()));
        let first = RecoveryPermit::acquire(Arc::clone(&lock)).await;
        let (entered_tx, mut entered_rx) = oneshot::channel();
        let second = tokio::spawn(async move {
            let _permit = RecoveryPermit::acquire(lock).await;
            let _ = entered_tx.send(());
        });

        // A second reconciliation cannot begin its scan while the first owns the barrier.
        assert!(timeout(Duration::from_millis(50), &mut entered_rx)
            .await
            .is_err());
        drop(first);
        timeout(Duration::from_secs(1), entered_rx)
            .await
            .unwrap()
            .unwrap();
        second.await.unwrap();
    }

    #[test]
    fn status_answer_decodes_wire_variants() {
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                false,
                true,
                "peer-ledger-epoch".to_string(),
                b"ok".to_vec(),
            ),
            Some(StatusQueryAnswer::Recorded { body, .. }) if body == b"ok"
        ));
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::NotFound,
                None,
                false,
                false,
                "peer-ledger-epoch".to_string(),
                vec![],
            ),
            Some(StatusQueryAnswer::NotFound {
                ledger_complete: false,
                ..
            })
        ));
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::Expired,
                None,
                false,
                true,
                "peer-ledger-epoch".to_string(),
                vec![],
            ),
            Some(StatusQueryAnswer::Expired { .. })
        ));
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::Busy,
                None,
                false,
                true,
                "peer-ledger-epoch".to_string(),
                vec![],
            ),
            Some(StatusQueryAnswer::Busy { .. })
        ));
        assert!(StatusQueryAnswer::from_wire(
            EffectStatusKind::Recorded,
            None,
            false,
            true,
            "peer-ledger-epoch".to_string(),
            vec![]
        )
        .is_none());
    }

    #[tokio::test]
    async fn reconciliation_records_recorded_answers_and_advances_watermark() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(1);
        let task = harness.spawn_recovery();

        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status(
                &effect,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                b"ok".to_vec(),
            )
            .await;
        timeout(Duration::from_secs(1), task)
            .await
            .expect("recovery should finish")
            .unwrap();

        let row = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "recorded");
        assert_eq!(row.outcome_kind.as_deref(), Some("response"));
        assert_eq!(row.outcome_body.as_deref(), Some(&b"ok"[..]));
        assert_eq!(
            harness
                .store
                .send_log_settled_watermark(&harness.peer_fp)
                .unwrap(),
            Some(effect)
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn reconciliation_maps_complete_misses_to_not_sent() {
        for (seq, state) in [(1, "intent"), (2, "sent")] {
            let mut harness = Harness::new().await;
            let effect = harness.insert_unsettled_state(seq, state);
            assert_eq!(
                harness.store.send_log_get(&effect).unwrap().unwrap().state,
                state
            );
            let task = harness.spawn_recovery();

            assert_eq!(harness.next_status_query().await, effect);
            harness
                .send_status(&effect, EffectStatusKind::NotFound, None, true, Vec::new())
                .await;
            timeout(Duration::from_secs(1), task)
                .await
                .expect("recovery should finish")
                .unwrap();

            assert_eq!(
                harness.store.send_log_get(&effect).unwrap().unwrap().state,
                "not_sent",
                "{state} recovery must use the same complete-miss settlement"
            );
            harness.cleanup();
        }
    }

    #[tokio::test]
    async fn reconciliation_maps_incomplete_misses_to_ambiguous() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(1);
        let task = harness.spawn_recovery();

        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status(&effect, EffectStatusKind::NotFound, None, false, Vec::new())
            .await;
        timeout(Duration::from_secs(1), task)
            .await
            .expect("recovery should finish")
            .unwrap();

        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "ambiguous"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn recorded_sentinel_accepts_an_omitted_body_as_existence_proof() {
        let mut harness = Harness::new().await;
        let sentinel = harness.insert_unsettled(4);
        assert!(settle_recorded(
            &harness.store,
            &harness.admission,
            &sentinel,
            CallFrameKind::Response,
            b"recorded"
        ));
        let sentinel_reads_before = harness.store.send_log_sentinel_read_counts();
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, sentinel);
        harness
            .send_status_with_body_omitted(
                &sentinel,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                true,
                vec![],
            )
            .await;

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness.store.send_log_sentinel_read_counts(),
            (sentinel_reads_before.0, sentinel_reads_before.1 + 1),
            "recovery must re-read the metadata sentinel inside the recovery permit"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn recorded_body_omission_is_incomplete_and_never_settles_empty_bytes() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(4);
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status_with_body_omitted(
                &effect,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                true,
                vec![],
            )
            .await;

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Incomplete);
        // An omitted replay body cannot be corrupted into a recorded empty response.
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn same_epoch_complete_sentinel_miss_durably_poisons_the_epoch() {
        let mut harness = Harness::new().await;
        let sentinel = harness.insert_unsettled(5);
        assert!(settle_recorded(
            &harness.store,
            &harness.admission,
            &sentinel,
            CallFrameKind::Response,
            b"recorded"
        ));
        harness
            .store
            .age_send_log_settlement_for_test(&sentinel, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        assert_eq!(
            harness
                .store
                .send_log_compact(&harness.peer_fp, "peer-ledger-epoch", 1)
                .unwrap()
                .rows,
            1
        );
        assert!(
            harness
                .store
                .send_log_get(&sentinel)
                .unwrap()
                .unwrap()
                .body_compacted,
            "the highest same-epoch sentinel may lose its body without losing identity"
        );
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, sentinel);
        harness
            .send_status(&sentinel, EffectStatusKind::NotFound, None, true, vec![])
            .await;

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Incomplete);
        // Only recorded rows are sentinel-eligible, and a complete miss poisons durably.
        assert!(harness
            .store
            .is_peer_epoch_poisoned(&harness.peer_fp, "peer-ledger-epoch"));
        harness.cleanup();
    }

    #[tokio::test]
    async fn reconciliation_reports_session_closed_without_settling() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(6);
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness.handle.bye("test_session_close").await.unwrap();

        assert_eq!(
            timeout(Duration::from_secs(2), recovery)
                .await
                .expect("recovery should observe close")
                .unwrap(),
            ReconcileResult::SessionClosed
        );
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn mismatched_epoch_busy_is_classified_after_one_response() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(45);
        let task = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status_at_epoch(
                &effect,
                "different-ledger-epoch",
                (EffectStatusKind::Busy, None, false, false),
                vec![],
            )
            .await;

        // Epoch mismatch outranks Busy, so no retry is allowed after this one response.
        assert_eq!(task.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "ambiguous"
        );
        assert!(
            timeout(Duration::from_millis(100), harness.next_status_query())
                .await
                .is_err()
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn reconciliation_leaves_busy_rows_unsettled_after_three_tries() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(1);
        let task = harness.spawn_recovery();

        for _ in 0..3 {
            assert_eq!(harness.next_status_query().await, effect);
            harness
                .send_status(&effect, EffectStatusKind::Busy, None, true, Vec::new())
                .await;
        }
        timeout(Duration::from_secs(1), task)
            .await
            .expect("recovery should finish")
            .unwrap();

        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        harness.cleanup();
    }
}
