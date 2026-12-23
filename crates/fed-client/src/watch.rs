//! Origin subscriptions belong to one transport, never to its successor.

use std::{
    collections::HashMap,
    fmt,
    future::{poll_fn, Future},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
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
    sync::{mpsc, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::timeout,
};

use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::{coordinator::QUEUE_TIMEOUT, work::Work};

/// How many notices of one watch may wait for the app, and how many bytes the
/// waiting notices of all watches of a session may have.
///
/// A phone gets everything at once that came in while its system had stopped the
/// app, and the session's reader hands on many frames before the app's tasks get
/// a turn. So there is room for much more than an app has open in normal use.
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
        /// `lagged` means that notices are missing after the last one, on either
        /// side: read the data once in full and open the watch again.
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
    waiting_bytes: Arc<Semaphore>,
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
    /// `None` after this side gave the watch up. The entry stays until the
    /// peer's end, because the watch counts against the peer's limit that long.
    sender: Option<mpsc::Sender<Waiting>>,
    gave_up: Arc<AtomicBool>,
    unsubscribed: bool,
    runtime: Handle,
}

/// A frame that waits for the app. The permit holds its share of the bytes.
type Waiting = (FedFrame, OwnedSemaphorePermit);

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
            waiting_bytes: Arc::new(Semaphore::new(WAITING_BYTES)),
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
        let (sender, frames) = mpsc::channel(WAITING_NOTICES);
        let gave_up = Arc::new(AtomicBool::new(false));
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
                    sender: Some(sender),
                    gave_up: Arc::clone(&gave_up),
                    unsubscribed: false,
                    runtime: Handle::current(),
                },
            );
            id
        };
        let mut watch = Watch {
            session: Arc::clone(self),
            id,
            frames,
            gave_up,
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
    /// frames. If the app leaves too much unread, only that watch ends, with
    /// [`WatchError::Ended`] and the reason `lagged` after the notices that wait.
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
        entry.opened = true;
        if let Some(sender) = &entry.sender {
            if !self.queue(sender, frame) {
                // The flag must be set before the queue closes, because the app
                // looks at it when it finds the queue empty and closed.
                entry.gave_up.store(true, Ordering::Release);
                entry.sender = None;
                if !terminal {
                    self.send_unsubscribe(id, entry);
                }
            }
        }
        if terminal {
            state.entries.remove(&id);
        }
        true
    }

    /// Whether the frame found room. A watch that the app has dropped needs none.
    fn queue(&self, sender: &mpsc::Sender<Waiting>, frame: FedFrame) -> bool {
        let Some(room) = u32::try_from(frame.body.len()).ok().and_then(|bytes| {
            Arc::clone(&self.waiting_bytes)
                .try_acquire_many_owned(bytes)
                .ok()
        }) else {
            return false;
        };
        !matches!(
            sender.try_send((frame, room)),
            Err(mpsc::error::TrySendError::Full(_))
        )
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
        // Watch senders can remain in a poisoned map. Wake their receivers
        // independently of the map so none waits for those senders to drop.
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
    frames: mpsc::Receiver<Waiting>,
    gave_up: Arc<AtomicBool>,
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
    /// the watch has ended.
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
        let frame = match self.frames.poll_recv(cx) {
            Poll::Ready(waiting) => waiting.map(|(frame, _room)| frame),
            Poll::Pending => {
                std::task::ready!(self.closed.as_mut().poll(cx));
                None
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
            None if self.gave_up.load(Ordering::Acquire) => Err(WatchError::Ended {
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
        let sender = session.state.lock().unwrap().entries[&1].sender.clone();
        for header in [FedHeader::Notice { id: 1 }, FedHeader::Open { id: 1 }] {
            assert!(session.queue(sender.as_ref().unwrap(), frame(header, b"early")));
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

    /// The watch that nobody reads ends; the session and its other watches stay.
    #[tokio::test]
    async fn only_the_watch_that_is_not_read_ends() {
        for (body, fit) in [
            (Vec::new(), WAITING_NOTICES - 1),
            (vec![0; 256 * 1024], WAITING_BYTES / (256 * 1024)),
        ] {
            let (session, _transport) = watch_session().await;
            let mut unread = open_watch(&session).await;
            let mut other = open_watch(&session).await;
            for id in [unread.id, other.id] {
                assert!(session.deliver(frame(FedHeader::Open { id }, b"")));
            }
            for _ in 0..=fit {
                assert!(session.deliver(frame(FedHeader::Notice { id: unread.id }, &body)));
            }
            // One that was on its way is dropped and breaks nothing.
            assert!(session.deliver(frame(FedHeader::Notice { id: unread.id }, b"late")));

            for _ in 0..fit {
                assert_eq!(unread.next().await.unwrap().unwrap(), body);
            }
            assert!(matches!(
                unread.next().await,
                Some(Err(WatchError::Ended { reason, .. })) if reason == "lagged"
            ));
            assert!(unread.next().await.is_none());

            assert!(!session.handle.is_closed());
            assert!(session.deliver(frame(FedHeader::Notice { id: other.id }, b"here")));
            assert_eq!(other.next().await.unwrap().unwrap(), b"here");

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
