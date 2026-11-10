//! Session-scoped origin watches. A replacement session never inherits an open watch.

use super::*;
use std::future::Future;
use subc_client_rs::HandlerOutcome;

pub(super) struct OriginSession {
    handle: SessionHandle,
    cap: u64,
    negotiated: bool,
    state: StdMutex<OriginState>,
    sending: Mutex<()>,
    closed: CancellationToken,
}

#[derive(Default)]
struct OriginState {
    next: u64,
    entries: HashMap<u64, OriginEntry>,
}

struct OriginEntry {
    opened: bool,
    sender: mpsc::Sender<FedFrame>,
}

pub(super) struct SessionRegistration {
    link: PeerLinkHandle,
    generation: u64,
    session: Arc<OriginSession>,
}

impl SessionRegistration {
    pub(super) fn new(
        link: &PeerLinkHandle,
        generation: u64,
        handle: SessionHandle,
        negotiated: &NegotiatedSession,
    ) -> Self {
        let session = Arc::new(OriginSession {
            handle,
            negotiated: negotiated.peer_supports_subscriptions(),
            cap: if negotiated.peer_supports_subscriptions() {
                negotiated.peer_max_subscriptions.unwrap_or(0)
            } else {
                0
            },
            state: StdMutex::new(OriginState::default()),
            sending: Mutex::new(()),
            closed: CancellationToken::new(),
        });
        link.origin_subscriptions
            .lock()
            .unwrap()
            .insert(generation, Arc::clone(&session));
        Self {
            link: link.clone(),
            generation,
            session,
        }
    }
}

impl Drop for SessionRegistration {
    fn drop(&mut self) {
        self.session.closed.cancel();
        self.session.state.lock().unwrap().entries.clear();
        self.link
            .origin_subscriptions
            .lock()
            .unwrap()
            .remove(&self.generation);
    }
}

impl PeerLinkHandle {
    pub(super) fn origin_session(&self, generation: u64) -> Option<Arc<OriginSession>> {
        self.origin_subscriptions
            .lock()
            .unwrap()
            .get(&generation)
            .cloned()
    }
}

struct OriginWatch {
    session: Arc<OriginSession>,
    id: u64,
    frames: mpsc::Receiver<FedFrame>,
    finished: bool,
    cancelled: bool,
    sent: bool,
}

impl OriginWatch {
    async fn unsubscribe(&mut self) {
        if !self.cancelled {
            self.cancelled = true;
            if self
                .session
                .handle
                .send(subscription_frame("unsubscribe", self.id, None, Vec::new()))
                .await
                .is_err()
            {
                self.session.closed.cancel();
            }
        }
    }
}

impl Drop for OriginWatch {
    fn drop(&mut self) {
        if !self.sent {
            self.session.state.lock().unwrap().entries.remove(&self.id);
            return;
        }
        // A vanished local route must still release the peer's held request.
        // Keep its slot until the peer's terminal, rather than admitting above its cap.
        if !self.finished && !self.cancelled {
            let handle = self.session.handle.clone();
            let id = self.id;
            tokio::spawn(async move {
                let _ = handle
                    .send(subscription_frame("unsubscribe", id, None, Vec::new()))
                    .await;
            });
        }
    }
}

fn subscription_frame(
    kind: &str,
    id: u64,
    target: Option<(&str, &str)>,
    body: Vec<u8>,
) -> OutboundFrame {
    let mut header = serde_json::json!({"type":kind,"id":id});
    if let Some((module, op)) = target {
        header["module"] = module.into();
        header["op"] = op.into();
    }
    OutboundFrame {
        header_json: serde_json::to_vec(&header).unwrap(),
        body,
    }
}

pub(super) fn refusal(code: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

pub(super) fn end_outcome(reason: &str, body: &[u8]) -> HandlerOutcome {
    match reason {
        "completed" | "unsubscribed" => HandlerOutcome::Streamed,
        "module_error" => {
            let error: serde_json::Value =
                serde_json::from_slice(body).expect("fed-core validates module_error bodies");
            HandlerOutcome::ErrorWithDetail {
                code: error["code"].as_str().expect("validated error code").into(),
                message: error["message"].as_str().unwrap_or_default().into(),
                detail: error
                    .get("detail")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            }
        }
        // The wire vocabulary is open. Preserve even an unknown reason string,
        // but don't interpret its opaque body as a local protocol error body.
        _ => HandlerOutcome::ErrorWithDetail {
            code: "fed_subscription_ended".into(),
            message: "remote subscription ended".into(),
            detail: serde_json::json!({"reason":reason}),
        },
    }
}

impl OriginSession {
    pub(super) fn supported(&self) -> bool {
        self.negotiated
    }

    async fn open(
        self: &Arc<Self>,
        module: &str,
        op: &str,
        body: Vec<u8>,
    ) -> Result<OriginWatch, HandlerOutcome> {
        // Allocate and enqueue under one lock: concurrent providers must send
        // strictly increasing IDs on the same session, not just allocate them.
        let _sending = self.sending.lock().await;
        let (sender, frames) = mpsc::channel(32);
        let id = {
            let mut state = self.state.lock().unwrap();
            if self.closed.is_cancelled() || self.handle.is_closed() {
                return Err(end_outcome("session_closed", &[]));
            }
            if !self.supported() || self.cap == 0 {
                return Err(refusal(
                    "fed_subscription_unsupported",
                    "peer cannot serve subscriptions on this session",
                ));
            }
            if state.entries.len() as u64 >= self.cap {
                return Err(refusal(
                    "fed_subscription_limit",
                    "peer subscription cap reached",
                ));
            }
            state.next = state
                .next
                .checked_add(1)
                .filter(|id| *id <= fed_core::strict_json::MAX_SAFE_INT)
                .ok_or_else(|| {
                    refusal(
                        "fed_subscription_limit",
                        "session subscription ids exhausted",
                    )
                })?;
            let id = state.next;
            state.entries.insert(
                id,
                OriginEntry {
                    opened: false,
                    sender,
                },
            );
            id
        };
        let mut watch = OriginWatch {
            session: Arc::clone(self),
            id,
            frames,
            finished: false,
            cancelled: false,
            sent: false,
        };
        if self
            .handle
            .send(subscription_frame(
                "subscribe",
                id,
                Some((module, op)),
                body,
            ))
            .await
            .is_err()
        {
            return Err(end_outcome("session_closed", &[]));
        }
        watch.sent = true;
        Ok(watch)
    }

    /// Never await a local subscriber in the session's reader. A full local
    /// queue fences the session instead of silently dropping a notice.
    pub(super) fn deliver(&self, frame: FedFrame) -> bool {
        let (id, terminal, opens) = match &frame.header {
            FedHeader::Open { id } => (*id, false, true),
            FedHeader::SubscriptionRefused { id, .. } => (*id, true, false),
            FedHeader::Notice { id } | FedHeader::End { id, .. } => {
                (*id, matches!(&frame.header, FedHeader::End { .. }), false)
            }
            _ => return false,
        };
        let mut state = self.state.lock().unwrap();
        let Some(entry) = state.entries.get_mut(&id) else {
            return false;
        };
        if matches!(
            frame.header,
            FedHeader::Notice { .. } | FedHeader::End { .. }
        ) && !entry.opened
            || matches!(
                frame.header,
                FedHeader::Open { .. } | FedHeader::SubscriptionRefused { .. }
            ) && entry.opened
        {
            return false;
        }
        entry.opened |= opens;
        if matches!(
            entry.sender.try_send(frame),
            Err(mpsc::error::TrySendError::Full(_))
        ) {
            self.closed.cancel();
            self.handle.fence();
        }
        if terminal {
            state.entries.remove(&id);
        }
        true
    }
}

impl ReexportHandler {
    pub(super) async fn handle_origin_watch<E, EF>(
        &self,
        cancellation: CancellationToken,
        body: Vec<u8>,
        claim: Option<crate::claims::Claim>,
        mut emit: E,
    ) -> HandlerOutcome
    where
        E: FnMut(Vec<u8>) -> EF,
        EF: Future<Output = bool>,
    {
        if claim.is_some() {
            return refusal("fed_claim_unsupported", "watches don't carry claims yet");
        }
        if let Some(error) = self
            .admission
            .away_error(self.provider_generation, &self.peer_name)
        {
            return error;
        }
        let Some(permit) = self.admission.handler_permit(self.provider_generation) else {
            return refusal(
                "fed_partition",
                "re-export provider generation is not active",
            );
        };
        let Some(session) = self.session.origin_session(permit.facts.session_generation) else {
            return end_outcome("session_closed", &[]);
        };
        if session.supported() && session.cap == 0 {
            let _ = session.handle.bye("fed_limits_unsupported").await;
            return refusal(
                "fed_limits_unsupported",
                "peer omitted its serving subscription cap",
            );
        }
        let request: serde_json::Value = match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(_) => return refusal("fed_bad_call", "watch request must be a management request"),
        };
        let Some(op) = request
            .get("method")
            .and_then(serde_json::Value::as_str)
            .filter(|op| self.watch_ops.contains(*op))
        else {
            return refusal("fed_not_exposed", "operation is not an exposed watch");
        };
        let params =
            serde_json::to_vec(request.get("params").unwrap_or(&serde_json::json!({}))).unwrap();
        if params.len() as u64 > permit.facts.peer_max_body {
            return Self::body_too_large(params.len(), permit.facts.peer_max_body);
        }
        let mut watch = match session.open(&self.remote_module, op, params).await {
            Ok(watch) => watch,
            Err(error) => return error,
        };
        loop {
            tokio::select! {
                biased;
                frame = watch.frames.recv() => {
                    let Some(frame) = frame else { return end_outcome("session_closed", &[]); };
                    match frame.header {
                        FedHeader::Open { .. } => {},
                        FedHeader::Notice { .. } => {
                            if !watch.cancelled && !emit(frame.body).await { watch.unsubscribe().await; }
                        }
                        FedHeader::SubscriptionRefused { code, .. } => {
                            watch.finished = true;
                            return refusal(&code, "peer refused subscription");
                        }
                        FedHeader::End { reason, .. } => {
                            watch.finished = true;
                            return end_outcome(&reason, &frame.body);
                        }
                        _ => unreachable!(),
                    }
                }
                () = session.closed.cancelled() => { watch.finished = true; return end_outcome("session_closed", &[]); }
                () = cancellation.cancelled(), if !watch.cancelled => watch.unsubscribe().await,
                () = permit.force_cancel.cancelled(), if !watch.cancelled => watch.unsubscribe().await,
            }
        }
    }
}
