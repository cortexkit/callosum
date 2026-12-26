//! Origin subscriptions belong to one transport, never to its successor.

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    future::{poll_fn, Future},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use fed_core::{
    frame::{FedFrame, FedHeader},
    session::{NegotiatedSession, OutboundFrame, SessionHandle, SessionSendError},
    strict_json::MAX_SAFE_INT,
};
use futures_util::Stream;
use tokio::{runtime::Handle, sync::Mutex as AsyncMutex, task::JoinHandle, time::timeout};

use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::{coordinator::QUEUE_TIMEOUT, work::Work};

/// How many notices of one watch may wait for the app, and how many bytes the
/// waiting notices of all watches of a session may have.
///
/// A phone gets everything at once that came in while its system had stopped the
/// app, and the session's reader hands on many frames before the app's tasks get
/// a turn. So there is room for much more than an app has open in normal use. If
/// it is used up all the same, the watch that holds the most of it ends.
const WAITING_NOTICES: usize = 1024;
const WAITING_BYTES: usize = 8 * 1024 * 1024;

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
    /// The peer ended an open watch abnormally, or this library did because the
    /// app read too slowly.
    Ended {
        /// The peer's reason, including reasons not known to this client.
        /// `lagged` means that notices are missing after the last one that you
        /// got. Either side can say it, and this library also does for notices
        /// that were waiting to be read, because it drops them if the watches of
        /// the connection hold too much together. Read the data once in full and
        /// open the watch again.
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

/// How a watch ended without an error, from [`Watch::end`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchEnd {
    /// The module on the computer was done and sent its last notice.
    Completed,
    /// The app asked for the end with [`Watch::unsubscribe`].
    Unsubscribed,
}

/// Origin subscription state and reader hooks for one negotiated transport.
/// An owner providing its own reader and writer must report session closure.
pub struct WatchSession {
    handle: SessionHandle,
    cap: Option<u64>,
    negotiated: bool,
    state: Mutex<State>,
    /// Locked after `state` if both are needed, and never while a task is woken.
    unread: Mutex<Unread>,
    closed: CancellationToken,
    retiring: CancellationToken,
    sending: AsyncMutex<()>,
    work: Arc<Work>,
}

#[derive(Default)]
struct State {
    next: u64,
    entries: HashMap<u64, Entry>,
}

struct Entry {
    opened: bool,
    unsubscribed: bool,
    runtime: Handle,
}

/// The frames that wait for the app.
#[derive(Default)]
struct Unread {
    /// All bytes in `queues`.
    bytes: usize,
    /// One queue for each [`Watch`] that the app has, also after the peer has
    /// ended it.
    queues: HashMap<u64, Queue>,
}

#[derive(Default)]
struct Queue {
    /// The peer's acknowledgement survives dropping unread notices.
    pending_open: bool,
    frames: VecDeque<FedFrame>,
    bytes: usize,
    /// This side gave the watch up and takes no more frames for it. Its entry in
    /// [`State`] stays until the peer's end, because the watch counts against
    /// the peer's limit that long.
    gave_up: bool,
    reader: Option<Waker>,
}

/// What a frame did to the queues.
#[derive(Default)]
struct Queued {
    /// The watches that this side gave up to make room.
    gave_up: Vec<u64>,
    wake: Vec<Waker>,
}

impl Unread {
    /// Add a frame to the queue of its watch. A watch that the app has dropped
    /// has no queue and needs none.
    fn push(&mut self, id: u64, frame: FedFrame) -> Queued {
        let mut done = Queued::default();
        let size = frame.body.len();
        let Some(queue) = self.queues.get_mut(&id).filter(|queue| !queue.gave_up) else {
            return done;
        };
        if matches!(frame.header, FedHeader::Open { .. }) {
            queue.pending_open = true;
            done.wake.extend(queue.reader.take());
            return done;
        }
        if queue.frames.len() >= WAITING_NOTICES || size > WAITING_BYTES {
            // No other watch is to blame. The app can still read what waits.
            queue.gave_up = true;
            done.gave_up.push(id);
            done.wake.extend(queue.reader.take());
            return done;
        }
        while self.bytes + size > WAITING_BYTES {
            let Some((&largest, queue)) = self
                .queues
                .iter_mut()
                .max_by_key(|(&id, queue)| (queue.bytes, std::cmp::Reverse(id)))
            else {
                break;
            };
            self.bytes -= std::mem::take(&mut queue.bytes);
            queue.frames = VecDeque::new();
            queue.gave_up = true;
            done.gave_up.push(largest);
            done.wake.extend(queue.reader.take());
            if largest == id {
                return done;
            }
        }
        if let Some(queue) = self.queues.get_mut(&id) {
            self.bytes += size;
            queue.bytes += size;
            queue.frames.push_back(frame);
            done.wake.extend(queue.reader.take());
        }
        done
    }

    /// The next frame for the app, or `None` if the watch lags. If neither is
    /// there yet, the task is woken when it is.
    fn poll_next(&mut self, id: u64, cx: &Context<'_>) -> Poll<Option<FedFrame>> {
        let Some(queue) = self.queues.get_mut(&id) else {
            return Poll::Pending;
        };
        if std::mem::take(&mut queue.pending_open) {
            return Poll::Ready(Some(FedFrame {
                header: FedHeader::Open { id },
                body: Vec::new(),
            }));
        }
        if let Some(frame) = queue.frames.pop_front() {
            queue.bytes -= frame.body.len();
            self.bytes -= frame.body.len();
            return Poll::Ready(Some(frame));
        }
        if queue.gave_up {
            return Poll::Ready(None);
        }
        queue.reader = Some(cx.waker().clone());
        Poll::Pending
    }

    fn remove(&mut self, id: u64) {
        if let Some(queue) = self.queues.remove(&id) {
            self.bytes -= queue.bytes;
        }
    }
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
            unread: Mutex::default(),
            closed: CancellationToken::new(),
            retiring: CancellationToken::new(),
            sending: AsyncMutex::default(),
            work,
        })
    }

    /// Whether the peer can serve watches on this transport.
    pub fn supported(&self) -> bool {
        self.serving_limit().is_ok()
    }

    pub(crate) fn stop_admission(&self) {
        self.retiring.cancel();
    }

    pub(crate) async fn retiring(&self) {
        self.retiring.cancelled().await;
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
        let id = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| WatchError::StateUnavailable)?;
            if self.closed.is_cancelled()
                || self.retiring.is_cancelled()
                || self.handle.is_closed()
                || self.work.is_stopped()
            {
                return Err(WatchError::SessionClosed);
            }
            let mut unread = self
                .unread
                .lock()
                .map_err(|_| WatchError::StateUnavailable)?;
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
                    unsubscribed: false,
                    runtime: Handle::current(),
                },
            );
            unread.queues.insert(id, Queue::default());
            id
        };
        let mut watch = Watch {
            session: Arc::clone(self),
            id,
            closed: Box::pin(self.closed.clone().cancelled_owned()),
            finished: false,
            sent: false,
            opening: Opening::Waiting,
            early: None,
            end: None,
        };
        let frame = subscription_frame("subscribe", id, Some((module, op)), body);
        tokio::select! {
            biased;
            () = self.retiring.cancelled() => return Err(WatchError::SessionClosed),
            () = self.closed.cancelled() => return Err(WatchError::SessionClosed),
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
    ///
    /// Never waits, because one slow watch must not hold up the session's other
    /// frames. If the app leaves too much unread, a watch ends with
    /// [`WatchError::Ended`] and the reason `lagged`. If one watch has too many
    /// notices waiting, that is this watch, and the app can still read them. If
    /// all watches of the session together have too many bytes waiting, it is the
    /// one with the most, and its notices that wait are dropped.
    pub fn deliver(self: &Arc<Self>, frame: FedFrame) -> bool {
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
        if self.closed.is_cancelled() {
            return false;
        }
        let Some(entry) = state.entries.get_mut(&id) else {
            return false;
        };
        if entry.opened != opened {
            return false;
        }
        let queued = {
            let Ok(mut unread) = self.unread.lock() else {
                return false;
            };
            unread.push(id, frame)
        };
        entry.opened = true;
        if terminal {
            state.entries.remove(&id);
        }
        for id in queued.gave_up {
            // The peer has already ended a watch without an entry.
            if let Some(entry) = state.entries.get_mut(&id) {
                self.send_unsubscribe(id, entry);
            }
        }
        drop(state);
        queued.wake.into_iter().for_each(Waker::wake);
        true
    }

    /// Ask the peer once to end this watch, in the background.
    fn send_unsubscribe(self: &Arc<Self>, id: u64, entry: &mut Entry) -> Option<JoinHandle<()>> {
        if std::mem::replace(&mut entry.unsubscribed, true) {
            return None;
        }
        let session = Arc::clone(self);
        let _runtime = entry.runtime.enter();
        self.work
            .spawn(async move {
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

    /// Report that no further frames can arrive on this transport. Streams
    /// without a terminal yield `SessionClosed` after any already-queued notices.
    pub fn close(&self) {
        // This wakes the watches without the map, which can be poisoned.
        self.closed.cancel();
        if let Ok(mut state) = self.state.lock() {
            state.entries.clear();
        }
    }
}

/// A stream of exact notice bodies from a single session. A normal peer end
/// finishes the stream, and [`Watch::end`] then says which end it was; an
/// abnormal end or session loss yields one error item.
/// Dropping an unfinished watch requests unsubscribe without waiting for the peer.
/// That request is sent in the background, so a watch opened right after the drop
/// can reach the peer first, while the old one still counts against its limit. To
/// replace a watch, await [`Watch::unsubscribe`] on the old one before opening the
/// new one.
pub struct Watch {
    session: Arc<WatchSession>,
    id: u64,
    closed: Pin<Box<WaitForCancellationFutureOwned>>,
    finished: bool,
    sent: bool,
    opening: Opening,
    /// A notice that [`Watch::opened`] took from the queue, for the stream.
    early: Option<Vec<u8>>,
    end: Option<WatchEnd>,
}

/// What the peer answered to the subscribe, as far as it has been read. An
/// error is kept so that each call of [`Watch::opened`] gives the same answer.
enum Opening {
    Waiting,
    Open,
    Refused(String),
    SessionClosed,
}

enum Event {
    Open,
    Notice(Vec<u8>),
    Finished(Result<WatchEnd, WatchError>),
}

impl Watch {
    /// Wait until the computer has opened the watch.
    ///
    /// Use it to tell a watch that is open but has nothing to report from one
    /// that the computer hasn't answered yet. It isn't required: the stream
    /// gives every notice whether or not this is called, and this takes none
    /// away. The future can be dropped and called again at any time.
    ///
    /// The computer answers within about 90 seconds: that long it waits for a
    /// module that is starting again. "Open" means that the module has the
    /// request, not that it works on it. To find a module that hangs, call one of
    /// its queries with a time limit.
    ///
    /// If the computer refuses the watch, or the session closes first, this
    /// returns the error that the stream would have given; the stream is then
    /// finished. It can be called again and gives the same answer, also after
    /// the watch has ended. If the watch opened but then lagged, the opening
    /// still succeeds and the stream reports `lagged`.
    pub async fn opened(&mut self) -> Result<(), WatchError> {
        match &self.opening {
            Opening::Waiting => {}
            Opening::Open => return Ok(()),
            Opening::Refused(code) => return Err(WatchError::Refused { code: code.clone() }),
            Opening::SessionClosed => return Err(WatchError::SessionClosed),
        }
        match poll_fn(|cx| self.poll_event(cx)).await {
            Event::Open => {}
            Event::Notice(body) => self.early = Some(body),
            Event::Finished(result) => {
                result?;
            }
        }
        Ok(())
    }

    /// How the watch ended, once the stream has returned `None`.
    ///
    /// It is `None` while the watch runs, and also after an error: the error
    /// itself then says why the watch ended.
    pub fn end(&self) -> Option<WatchEnd> {
        self.end
    }

    /// Request unsubscribe once, without releasing the slot. Keep polling for
    /// the peer's terminal; notices already in flight can still arrive.
    pub async fn unsubscribe(&mut self) {
        if let Some(send) = self.request_unsubscribe() {
            let _ = send.await;
        }
    }

    fn request_unsubscribe(&mut self) -> Option<JoinHandle<()>> {
        if !self.sent || self.finished {
            return None;
        }
        let mut state = self.session.state.lock().ok()?;
        let entry = state.entries.get_mut(&self.id)?;
        self.session.send_unsubscribe(self.id, entry)
    }
}

impl Watch {
    /// The next thing the peer said about this watch. Not to be polled again
    /// after [`Event::Finished`].
    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Event> {
        // Deliver already-queued notices and the peer's terminal before
        // reporting transport loss. Only an empty, still-open queue needs
        // the independent wakeup.
        let next = self.session.unread.lock().ok();
        let next = next.map(|mut unread| unread.poll_next(self.id, cx));
        let next = next.unwrap_or_else(|| {
            // Notices may be missing without a trace, so nothing more can be
            // read on this session.
            self.session.handle.fence();
            self.session.close();
            Poll::Pending
        });
        let (frame, gave_up) = match next {
            Poll::Ready(frame) => {
                let gave_up = frame.is_none();
                (frame, gave_up)
            }
            Poll::Pending => {
                std::task::ready!(self.closed.as_mut().poll(cx));
                (None, false)
            }
        };
        let was_waiting = matches!(self.opening, Opening::Waiting);
        if was_waiting {
            self.opening = Opening::Open;
        }
        let result = match frame {
            Some(FedFrame {
                header: FedHeader::Open { .. },
                ..
            }) => return Poll::Ready(Event::Open),
            Some(FedFrame {
                header: FedHeader::Notice { .. },
                body,
            }) => return Poll::Ready(Event::Notice(body)),
            Some(FedFrame {
                header: FedHeader::SubscriptionRefused { code, .. },
                ..
            }) => {
                self.opening = Opening::Refused(code.clone());
                Err(WatchError::Refused { code })
            }
            Some(FedFrame {
                header: FedHeader::End { reason, .. },
                body,
            }) => match reason.as_str() {
                "completed" => Ok(WatchEnd::Completed),
                "unsubscribed" => Ok(WatchEnd::Unsubscribed),
                _ => Err(WatchError::Ended { reason, body }),
            },
            None if gave_up => Err(WatchError::Ended {
                reason: "lagged".into(),
                body: Vec::new(),
            }),
            None => {
                if was_waiting {
                    self.opening = Opening::SessionClosed;
                }
                Err(WatchError::SessionClosed)
            }
            Some(_) => unreachable!("the watch reader routes only subscription replies"),
        };
        self.finished = true;
        self.end = result.as_ref().ok().copied();
        Poll::Ready(Event::Finished(result))
    }
}

impl Stream for Watch {
    type Item = Result<Vec<u8>, WatchError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(body) = self.early.take() {
            return Poll::Ready(Some(Ok(body)));
        }
        if self.finished {
            return Poll::Ready(None);
        }
        loop {
            match std::task::ready!(self.poll_event(cx)) {
                Event::Open => {}
                Event::Notice(body) => return Poll::Ready(Some(Ok(body))),
                Event::Finished(result) => return Poll::Ready(result.err().map(Err)),
            }
        }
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
        if let Ok(mut unread) = self.session.unread.lock() {
            unread.remove(self.id);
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

#[cfg(test)]
mod tests {
    use super::*;
    use fed_core::{
        identity::DeviceKeypair,
        session::{
            exchange_hello, HelloParams, SessionDriver, FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1,
        },
        transport::{initiate, respond},
    };
    use futures_util::{FutureExt, StreamExt};
    use std::{panic::AssertUnwindSafe, time::Duration};

    const GUARD: Duration = Duration::from_secs(30);

    async fn watch_session() -> (Arc<WatchSession>, impl Sized) {
        let guard = GUARD;
        let (mut local, mut remote) = tokio::io::duplex(1 << 16);
        let ours = Arc::new(DeviceKeypair::generate().unwrap());
        let theirs = Arc::new(DeviceKeypair::generate().unwrap());
        let pins = [ours.public()];
        let (local_noise, remote_noise) = timeout(guard, async {
            tokio::join!(
                initiate(&mut local, ours, theirs.public()),
                respond(&mut remote, theirs, &pins),
            )
        })
        .await
        .unwrap();
        let (mut local_noise, mut remote_noise) = (local_noise.unwrap(), remote_noise.unwrap());
        let params = |name: &str| HelloParams {
            features: [FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1]
                .map(str::to_owned)
                .to_vec(),
            max_subscriptions: 2,
            max_body_bytes: fed_core::profile::DEFAULT_MAX_BODY_BYTES,
            max_in_flight: fed_core::profile::DEFAULT_MAX_IN_FLIGHT,
            keepalive_interval_ms: fed_core::profile::DEFAULT_KEEPALIVE_MS,
            incarnation: "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e".into(),
            ledger_epoch: "watch-test-epoch".into(),
            device_name: name.to_owned(),
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        };
        let (local_params, remote_params) = (params("local"), params("remote"));
        let (negotiated, peer_hello) = timeout(guard, async {
            tokio::join!(
                exchange_hello(&mut local, &mut local_noise, &local_params),
                exchange_hello(&mut remote, &mut remote_noise, &remote_params),
            )
        })
        .await
        .unwrap();
        let negotiated = negotiated.unwrap();
        peer_hello.unwrap();
        let (driver, handle, events) =
            SessionDriver::new(local, local_noise, negotiated.clone(), local_params);
        let session = WatchSession::new(handle, &negotiated);
        (session, (driver, events, remote))
    }

    async fn open_watch(session: &Arc<WatchSession>) -> Watch {
        session
            .open("module", "watch", b"{}".to_vec())
            .await
            .unwrap()
    }

    fn frame(header: FedHeader, body: &[u8]) -> FedFrame {
        FedFrame {
            header,
            body: body.to_vec(),
        }
    }

    #[tokio::test]
    async fn opened_waits_for_the_open_and_keeps_the_notice_that_came_with_it() {
        let (session, _transport) = watch_session().await;
        let mut watch = open_watch(&session).await;
        assert!(
            watch.opened().now_or_never().is_none(),
            "opened before the computer answered"
        );
        assert!(session.deliver(frame(FedHeader::Open { id: 1 }, b"")));
        assert!(session.deliver(frame(FedHeader::Notice { id: 1 }, b"first")));
        for _ in 0..2 {
            watch.opened().now_or_never().unwrap().unwrap();
        }
        assert_eq!(
            watch.next().now_or_never().unwrap().unwrap().unwrap(),
            b"first"
        );
    }

    #[tokio::test]
    async fn opened_keeps_a_notice_that_came_before_the_open() {
        let (session, _transport) = watch_session().await;
        let mut watch = open_watch(&session).await;
        // `deliver` refuses this order, so the queue is filled directly.
        for header in [FedHeader::Notice { id: 1 }, FedHeader::Open { id: 1 }] {
            let queued = session
                .unread
                .lock()
                .unwrap()
                .push(1, frame(header, b"early"));
            assert!(queued.gave_up.is_empty());
        }
        watch.opened().now_or_never().unwrap().unwrap();
        assert_eq!(
            watch.next().now_or_never().unwrap().unwrap().unwrap(),
            b"early"
        );
        assert!(watch.next().now_or_never().is_none());
    }

    #[tokio::test]
    async fn opened_gives_the_refusal_that_the_stream_gives() {
        let (session, _transport) = watch_session().await;
        for use_opened in [false, true] {
            let mut watch = open_watch(&session).await;
            assert!(session.deliver(frame(
                FedHeader::SubscriptionRefused {
                    id: watch.id,
                    code: "fed_not_exposed".into(),
                },
                b"",
            )));
            for _ in 0..2 {
                let error = if use_opened {
                    watch.opened().now_or_never().unwrap().unwrap_err()
                } else if let Some(Err(error)) = watch.next().now_or_never().unwrap() {
                    error
                } else {
                    break;
                };
                assert!(matches!(error, WatchError::Refused { code } if code == "fed_not_exposed"));
            }
            assert!(watch.next().now_or_never().unwrap().is_none());
            assert_eq!(watch.end(), None);
        }
    }

    #[tokio::test]
    async fn opened_reports_a_session_that_closed_first() {
        let (session, _transport) = watch_session().await;
        let mut watch = open_watch(&session).await;
        session.close();
        for _ in 0..2 {
            assert!(matches!(
                watch.opened().now_or_never().unwrap(),
                Err(WatchError::SessionClosed)
            ));
        }
        assert!(watch.next().now_or_never().unwrap().is_none());
    }

    #[tokio::test]
    async fn a_finished_watch_says_which_end_it_was() {
        let (session, _transport) = watch_session().await;
        for (reason, end) in [
            ("completed", Some(WatchEnd::Completed)),
            ("unsubscribed", Some(WatchEnd::Unsubscribed)),
            ("lagged", None),
        ] {
            let mut watch = open_watch(&session).await;
            let id = watch.id;
            assert!(session.deliver(frame(FedHeader::Open { id }, b"")));
            assert!(session.deliver(frame(FedHeader::Notice { id }, b"last")));
            assert!(session.deliver(frame(
                FedHeader::End {
                    id,
                    reason: reason.into(),
                },
                b"",
            )));
            assert!(watch.next().now_or_never().unwrap().unwrap().is_ok());
            assert_eq!(watch.end(), None, "ended before its last notice was read");
            match watch.next().now_or_never().unwrap() {
                None => assert!(end.is_some()),
                Some(Err(WatchError::Ended { reason, .. })) => assert_eq!(reason, "lagged"),
                item => panic!("unexpected item {item:?}"),
            }
            assert_eq!(watch.end(), end);
        }
    }

    #[tokio::test]
    async fn many_notices_at_once_all_reach_the_app() {
        let (session, _transport) = watch_session().await;
        let mut watch = open_watch(&session).await;
        let id = watch.id;
        assert!(session.deliver(frame(FedHeader::Open { id }, b"")));
        for n in 0..500_u32 {
            assert!(session.deliver(frame(FedHeader::Notice { id }, &n.to_be_bytes())));
        }
        for n in 0..500_u32 {
            let body = watch.next().await.unwrap().unwrap();
            assert_eq!(body, n.to_be_bytes());
        }
        assert!(watch.next().now_or_never().is_none(), "the watch goes on");
    }

    const LARGE: usize = 256 * 1024;

    /// Open watches that the computer has opened, too.
    async fn opened_watches<const N: usize>(session: &Arc<WatchSession>) -> [Watch; N] {
        let mut watches = Vec::new();
        for _ in 0..N {
            let watch = open_watch(session).await;
            assert!(session.deliver(frame(FedHeader::Open { id: watch.id }, b"")));
            watches.push(watch);
        }
        watches.try_into().ok().unwrap()
    }

    fn notice(session: &Arc<WatchSession>, watch: &Watch, body: &[u8]) {
        assert!(session.deliver(frame(FedHeader::Notice { id: watch.id }, body)));
    }

    fn next(watch: &mut Watch) -> Option<Result<Vec<u8>, WatchError>> {
        watch.next().now_or_never().expect("the watch has an item")
    }

    fn assert_lagged(watch: &mut Watch) {
        let item = next(watch);
        assert!(
            matches!(&item, Some(Err(WatchError::Ended { reason, .. })) if reason == "lagged"),
            "{item:?}"
        );
        assert!(next(watch).is_none());
        assert_eq!(watch.end(), None);
    }

    /// The watch that nobody reads ends; the session and its other watches stay.
    #[tokio::test]
    async fn only_the_watch_that_is_not_read_ends() {
        // With too many notices, those that wait can still be read. Those that
        // take too many bytes are dropped.
        for (body, fit, kept) in [
            (Vec::new(), WAITING_NOTICES, WAITING_NOTICES),
            (vec![0; LARGE], WAITING_BYTES / LARGE, 0),
        ] {
            let (session, _transport) = watch_session().await;
            let [mut unread, mut other] = opened_watches(&session).await;
            for _ in 0..=fit {
                notice(&session, &unread, &body);
            }
            // One that was on its way is dropped and breaks nothing.
            notice(&session, &unread, b"late");

            for _ in 0..2 {
                unread.opened().now_or_never().unwrap().unwrap();
            }
            for _ in 0..kept {
                assert_eq!(next(&mut unread).unwrap().unwrap(), body);
            }
            assert_lagged(&mut unread);

            assert!(!session.handle.is_closed());
            notice(&session, &other, b"here");
            assert_eq!(next(&mut other).unwrap().unwrap(), b"here");

            // The watch counts until the peer has ended it, and it is asked to.
            let entries = || session.state.lock().unwrap().entries.len();
            assert!(session.state.lock().unwrap().entries[&unread.id].unsubscribed);
            assert_eq!(entries(), 2);
            let reason = "unsubscribed".into();
            let end = FedHeader::End {
                id: unread.id,
                reason,
            };
            assert!(session.deliver(frame(end, b"")));
            assert_eq!(entries(), 1);
        }
    }

    #[tokio::test]
    async fn the_watch_with_the_most_unread_bytes_makes_room() {
        let (session, _transport) = watch_session().await;
        let [mut less, mut more] = opened_watches(&session).await;
        let half = WAITING_BYTES / LARGE / 2;
        for _ in 0..half - 1 {
            notice(&session, &less, &[1; LARGE]);
        }
        for _ in 0..=half {
            notice(&session, &more, &[2; LARGE]);
        }
        // The watch that needs the room isn't the one that has to give it.
        notice(&session, &less, &[3; LARGE]);
        assert_lagged(&mut more);
        for _ in 0..half - 1 {
            assert_eq!(next(&mut less).unwrap().unwrap(), [1; LARGE]);
        }
        assert_eq!(next(&mut less).unwrap().unwrap(), [3; LARGE]);
        assert_eq!(session.unread.lock().unwrap().bytes, 0);
        assert!(less.next().now_or_never().is_none(), "the watch goes on");
    }

    #[tokio::test]
    async fn a_watch_that_the_computer_has_ended_makes_room_too() {
        let (session, _transport) = watch_session().await;
        let [mut done, mut other] = opened_watches(&session).await;
        for _ in 0..WAITING_BYTES / LARGE {
            notice(&session, &done, &[0; LARGE]);
        }
        let (id, reason) = (done.id, "completed".into());
        assert!(session.deliver(frame(FedHeader::End { id, reason }, b"")));
        notice(&session, &other, b"here");
        assert_eq!(next(&mut other).unwrap().unwrap(), b"here");
        assert_lagged(&mut done);
    }

    #[tokio::test]
    async fn notices_of_a_dropped_watch_take_no_room() {
        let (session, _transport) = watch_session().await;
        let [dropped, mut other] = opened_watches(&session).await;
        let id = dropped.id;
        for _ in 0..WAITING_BYTES / LARGE {
            notice(&session, &dropped, &[0; LARGE]);
        }
        drop(dropped);
        assert!(session.deliver(frame(FedHeader::Notice { id }, &[0; LARGE])));
        assert_eq!(session.unread.lock().unwrap().bytes, 0);
        notice(&session, &other, b"here");
        assert_eq!(next(&mut other).unwrap().unwrap(), b"here");
    }

    #[tokio::test]
    async fn a_reader_is_woken_by_the_next_notice_and_by_the_end_of_its_watch() {
        let (session, _transport) = watch_session().await;
        let [mut watch] = opened_watches(&session).await;
        let id = watch.id;
        let (item, mut items) = tokio::sync::mpsc::channel(1);
        let reader = tokio::spawn(async move {
            while let Some(next) = watch.next().await {
                item.send(next).await.unwrap();
            }
        });
        // Let the reader find its queue empty each time.
        tokio::task::yield_now().await;
        assert!(session.deliver(frame(FedHeader::Notice { id }, b"here")));
        let got = timeout(GUARD, items.recv()).await.expect("a notice");
        assert_eq!(got.unwrap().unwrap(), b"here");
        tokio::task::yield_now().await;
        // Too large for the whole room, so there is nothing to wait for.
        let body = vec![0; WAITING_BYTES + 1];
        assert!(session.deliver(frame(FedHeader::Notice { id }, &body)));
        let got = timeout(GUARD, items.recv()).await.expect("the end");
        assert!(matches!(got, Some(Err(WatchError::Ended { .. }))));
        timeout(GUARD, reader).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_watch_ends_with_its_session_after_a_panic_in_the_queues() {
        let (session, _transport) = watch_session().await;
        let [mut watch] = opened_watches(&session).await;
        assert!(std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _unread = session.unread.lock().unwrap();
            panic!("poison the queues");
        }))
        .is_err());
        assert!(!session.deliver(frame(FedHeader::Notice { id: watch.id }, b"lost")));
        assert!(matches!(
            session.open("module", "watch", b"{}".to_vec()).await,
            Err(WatchError::StateUnavailable)
        ));
        assert!(matches!(
            next(&mut watch),
            Some(Err(WatchError::SessionClosed))
        ));
        assert!(next(&mut watch).is_none());
    }

    #[tokio::test]
    async fn close_wakes_watch_even_after_state_lock_panics() {
        let guard = GUARD;
        let (session, _transport) = watch_session().await;
        let mut watch = open_watch(&session).await;
        assert!(std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _state = session.state.lock().unwrap();
            panic!("poison watch state");
        }))
        .is_err());
        assert!(matches!(
            session.open("module", "watch", b"{}".to_vec()).await,
            Err(WatchError::StateUnavailable)
        ));
        let (ready, waiting) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            ready.send(()).unwrap();
            assert!(matches!(
                watch.next().await,
                Some(Err(WatchError::SessionClosed))
            ));
            assert!(watch.next().await.is_none());
        });
        timeout(guard, waiting).await.unwrap().unwrap();
        session.close();
        timeout(guard, reader)
            .await
            .expect("watch did not wake on close")
            .unwrap();
    }
}
