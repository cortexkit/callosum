//! Origin subscriptions belong to one transport, never to its successor.

use std::{
    collections::HashMap,
    fmt,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use fed_core::{
    frame::{FedFrame, FedHeader},
    session::{NegotiatedSession, OutboundFrame, SessionHandle, SessionSendError},
    strict_json::MAX_SAFE_INT,
};
use futures_util::Stream;
use tokio::{
    runtime::Handle,
    sync::{mpsc, Mutex as AsyncMutex},
    task::JoinHandle,
    time::timeout,
};

use crate::{coordinator::QUEUE_TIMEOUT, work::Work};

/// A watch refusal, abnormal end, or local interruption.
#[derive(Debug)]
pub enum WatchError {
    /// This session did not negotiate subscriptions.
    Unsupported,
    /// The peer advertised subscriptions but did not provide a serving cap.
    MissingServingLimit,
    /// The peer's subscription slots are exhausted.
    Limit,
    /// This session used every available subscription ID.
    IdExhausted,
    /// The watch could not enter the write queue before its deadline.
    WriteTimedOut,
    /// The writer refused the subscribe frame without sending it.
    Send(SessionSendError),
    /// This watch's transport closed before a terminal arrived.
    SessionClosed,
    /// Subscription state could not be read safely.
    StateUnavailable,
    /// The peer rejected the watch before opening it.
    Refused {
        /// The peer's wire error code.
        code: String,
    },
    /// The peer ended an open watch abnormally.
    Ended {
        /// The peer's reason, including reasons not known to this client.
        reason: String,
        /// The terminal body, without interpretation.
        body: Vec<u8>,
    },
}

impl fmt::Display for WatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("session did not negotiate subscriptions"),
            Self::MissingServingLimit => f.write_str("peer omitted its serving subscription cap"),
            Self::Limit => f.write_str("peer subscription cap reached"),
            Self::IdExhausted => f.write_str("session subscription IDs exhausted"),
            Self::WriteTimedOut => f.write_str("subscription write queue deadline elapsed"),
            Self::Send(error) => write!(f, "session refused subscribe: {error}"),
            Self::SessionClosed => f.write_str("watch session closed"),
            Self::StateUnavailable => f.write_str("subscription state unavailable"),
            Self::Refused { code } => write!(f, "peer refused subscription: {code}"),
            Self::Ended { reason, .. } => write!(f, "peer ended subscription: {reason}"),
        }
    }
}

impl std::error::Error for WatchError {}

/// Origin subscription state and reader hooks for one negotiated transport.
/// An owner providing its own reader and writer must report session closure.
pub struct WatchSession {
    handle: SessionHandle,
    cap: Option<u64>,
    negotiated: bool,
    state: Mutex<State>,
    sending: AsyncMutex<()>,
    work: Arc<Work>,
}

#[derive(Default)]
struct State {
    closed: bool,
    next: u64,
    entries: HashMap<u64, Entry>,
}

struct Entry {
    opened: bool,
    sender: mpsc::Sender<FedFrame>,
}

impl WatchSession {
    /// Attach watch state to an existing transport, using its single writer.
    pub fn new(handle: SessionHandle, negotiated: &NegotiatedSession) -> Arc<Self> {
        Self::with_work(handle, negotiated, Arc::default())
    }

    pub(crate) fn with_work(
        handle: SessionHandle,
        negotiated: &NegotiatedSession,
        work: Arc<Work>,
    ) -> Arc<Self> {
        Arc::new(Self {
            handle,
            cap: negotiated.peer_max_subscriptions.filter(|cap| *cap > 0),
            negotiated: negotiated.peer_supports_subscriptions(),
            state: Mutex::default(),
            sending: AsyncMutex::default(),
            work,
        })
    }

    /// Whether the peer can serve watches on this transport.
    pub fn supported(&self) -> bool {
        self.serving_limit().is_ok()
    }

    /// The negotiated cap, distinguishing lack of feature support from a
    /// peer that negotiated the feature without announcing a limit.
    pub fn serving_limit(&self) -> Result<u64, WatchError> {
        if !self.negotiated {
            return Err(WatchError::Unsupported);
        }
        self.cap.ok_or(WatchError::MissingServingLimit)
    }

    /// Reserve a slot and enqueue a subscribe using the peer's advertised cap.
    /// `body` is the watch operation's JSON parameter object, not a call envelope.
    pub async fn open(
        self: &Arc<Self>,
        module: &str,
        op: &str,
        body: Vec<u8>,
    ) -> Result<Watch, WatchError> {
        self.work
            .run_ordered(self.open_ordered(module, op, body))
            .await
            .map_err(|_| WatchError::SessionClosed)?
    }

    async fn open_ordered(
        self: &Arc<Self>,
        module: &str,
        op: &str,
        body: Vec<u8>,
    ) -> Result<Watch, WatchError> {
        // Allocation and queue order must agree; the peer requires increasing IDs.
        let _sending = self.sending.lock().await;
        let (sender, frames) = mpsc::channel(32);
        let id = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| WatchError::StateUnavailable)?;
            if state.closed || self.handle.is_closed() || self.work.is_stopped() {
                return Err(WatchError::SessionClosed);
            }
            let cap = self.serving_limit()?;
            if state.entries.len() as u64 >= cap {
                return Err(WatchError::Limit);
            }
            state.next = state
                .next
                .checked_add(1)
                .filter(|id| *id <= MAX_SAFE_INT)
                .ok_or(WatchError::IdExhausted)?;
            let id = state.next;
            state.entries.insert(
                id,
                Entry {
                    opened: false,
                    sender,
                },
            );
            id
        };
        let mut watch = Watch {
            session: Arc::clone(self),
            runtime: Handle::current(),
            id,
            frames,
            finished: false,
            cancelled: false,
            sent: false,
        };
        let frame = subscription_frame("subscribe", id, Some((module, op)), body);
        tokio::select! {
            biased;
            () = self.work.stopping() => return Err(WatchError::SessionClosed),
            result = timeout(QUEUE_TIMEOUT, self.handle.send(frame)) => {
                match result {
                    Ok(Ok(())) => watch.sent = true,
                    Ok(Err(SessionSendError::Closed)) => return Err(WatchError::SessionClosed),
                    Ok(Err(error)) => return Err(WatchError::Send(error)),
                    Err(_) => return Err(WatchError::WriteTimedOut),
                }
            }
        }
        Ok(watch)
    }

    /// Route `Open`, `SubscriptionRefused`, `Notice`, or `End` from this session.
    /// Returns `false` for a non-watch frame, unknown ID or invalid transition.
    /// A lagging local consumer fences the transport instead of dropping notices.
    pub fn deliver(&self, frame: FedFrame) -> bool {
        let (id, terminal, opened) = match &frame.header {
            FedHeader::Open { id } => (*id, false, false),
            FedHeader::SubscriptionRefused { id, .. } => (*id, true, false),
            FedHeader::Notice { id } => (*id, false, true),
            FedHeader::End { id, .. } => (*id, true, true),
            _ => return false,
        };
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let Some(entry) = state.entries.get_mut(&id) else {
            return false;
        };
        if entry.opened != opened {
            return false;
        }
        entry.opened = true;
        if matches!(
            entry.sender.try_send(frame),
            Err(mpsc::error::TrySendError::Full(_))
        ) {
            state.closed = true;
            state.entries.clear();
            self.handle.fence();
        } else if terminal {
            state.entries.remove(&id);
        }
        true
    }

    /// Report that no further frames can arrive on this transport. Streams
    /// without a terminal yield `SessionClosed` after any already-queued notices.
    pub fn close(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.closed = true;
            state.entries.clear();
        }
    }
}

/// A stream of exact notice bodies from a single session. A normal peer end
/// finishes the stream; an abnormal end or session loss yields one error item.
/// Dropping an unfinished watch requests unsubscribe without waiting for the peer.
pub struct Watch {
    session: Arc<WatchSession>,
    runtime: Handle,
    id: u64,
    frames: mpsc::Receiver<FedFrame>,
    finished: bool,
    cancelled: bool,
    sent: bool,
}

impl Watch {
    /// Request unsubscribe once, without releasing the slot. Keep polling for
    /// the peer's terminal; notices already in flight can still arrive.
    pub async fn unsubscribe(&mut self) {
        if let Some(send) = self.request_unsubscribe() {
            let _ = send.await;
        }
    }

    fn request_unsubscribe(&mut self) -> Option<JoinHandle<()>> {
        if !self.sent || self.finished || self.cancelled {
            return None;
        }
        self.cancelled = true;
        let session = Arc::clone(&self.session);
        let id = self.id;
        let _runtime = self.runtime.enter();
        session
            .work
            .clone()
            .spawn(async move {
                let active = session
                    .state
                    .lock()
                    .is_ok_and(|state| state.entries.contains_key(&id));
                if !active {
                    return;
                }
                let frame = subscription_frame("unsubscribe", id, None, Vec::new());
                if !matches!(
                    timeout(QUEUE_TIMEOUT, session.handle.send(frame)).await,
                    Ok(Ok(()))
                ) {
                    session.handle.fence();
                    session.close();
                }
            })
            .ok()
    }
}

impl Stream for Watch {
    type Item = Result<Vec<u8>, WatchError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.finished {
            return Poll::Ready(None);
        }
        let end = loop {
            match std::task::ready!(self.frames.poll_recv(cx)) {
                Some(FedFrame {
                    header: FedHeader::Open { .. },
                    ..
                }) => {}
                Some(FedFrame {
                    header: FedHeader::Notice { .. },
                    body,
                }) => {
                    return Poll::Ready(Some(Ok(body)));
                }
                Some(FedFrame {
                    header: FedHeader::SubscriptionRefused { code, .. },
                    ..
                }) => {
                    break Some(Err(WatchError::Refused { code }));
                }
                Some(FedFrame {
                    header: FedHeader::End { reason, .. },
                    body,
                }) => {
                    break match reason.as_str() {
                        "completed" | "unsubscribed" => None,
                        _ => Some(Err(WatchError::Ended { reason, body })),
                    };
                }
                None => break Some(Err(WatchError::SessionClosed)),
                Some(_) => unreachable!("the watch reader routes only subscription replies"),
            }
        };
        self.finished = true;
        Poll::Ready(end)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        if !self.sent {
            if let Ok(mut state) = self.session.state.lock() {
                state.entries.remove(&self.id);
            }
        } else {
            // Even without a local consumer the peer owns the slot until its terminal.
            self.request_unsubscribe();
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
        header_json: serde_json::to_vec(&header).expect("subscription header is serializable"),
        body,
    }
}
