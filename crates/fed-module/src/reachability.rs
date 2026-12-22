//! What the listener tells the WAN mapping lifecycle: whether an externally
//! requested reachability probe arrived, and whether a device is connected from
//! outside through the router's port mapping.

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
};

use fed_core::rdv::is_global_unicast;

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot,
    time::Instant,
};

pub const PROBE_MAGIC: &[u8; 8] = b"CKPROBE\0";
pub const PROBE_NONCE_BYTES: usize = 24;
pub const PROBE_PREFACE_BYTES: usize = PROBE_MAGIC.len() + PROBE_NONCE_BYTES;

struct ArmedProbe {
    nonce: [u8; PROBE_NONCE_BYTES],
    armed_at: Instant,
    tx: oneshot::Sender<()>,
}

/// Shared by a listener and its mapping lifecycle: the one outside probe that is
/// expected to arrive, and the count of sessions that use the mapping.
#[derive(Clone, Default)]
pub struct ProbeWatch {
    armed: Arc<Mutex<Option<ArmedProbe>>>,
    outside: OutsideSessions,
}

/// Counts the live inbound sessions that came in from outside through the
/// router's port mapping. Deleting the mapping can cut each of them.
#[derive(Clone, Default)]
pub(crate) struct OutsideSessions {
    live: Arc<AtomicUsize>,
    /// Listener tests can only connect over loopback.
    #[cfg(test)]
    count_loopback: bool,
}

/// One counted session; dropping it ends the count.
pub(crate) struct OutsideSession {
    live: Arc<AtomicUsize>,
}

impl OutsideSessions {
    /// Count a session from `remote` if it came through the mapping. The
    /// mapping forwards IPv4 only, so that is a public IPv4 address, also when
    /// a dual-stack listener reports it as an IPv4-mapped IPv6 address. A
    /// public IPv6 address doesn't count: devices on the local network have
    /// one too, and it never passes through the mapping.
    pub(crate) fn enter(&self, remote: SocketAddr) -> Option<OutsideSession> {
        let ip = remote.ip().to_canonical();
        let outside = matches!(ip, IpAddr::V4(_)) && is_global_unicast(ip);
        #[cfg(test)]
        let outside = outside || (self.count_loopback && ip.is_loopback());
        if !outside {
            return None;
        }
        self.live.fetch_add(1, Ordering::SeqCst);
        Some(OutsideSession {
            live: Arc::clone(&self.live),
        })
    }

    pub(crate) fn any(&self) -> bool {
        self.live.load(Ordering::SeqCst) > 0
    }
}

impl Drop for OutsideSession {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A session's stream together with its place in [`OutsideSessions`], so the
/// session counts exactly as long as its connection is open.
pub(crate) struct CountedStream<S> {
    inner: S,
    _outside: Option<OutsideSession>,
}

impl<S> CountedStream<S> {
    pub(crate) fn new(inner: S, outside: Option<OutsideSession>) -> Self {
        Self {
            inner,
            _outside: outside,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// One armed attribution window. Awaiting it resolves when the listener sees
/// the matching knock. Dropping it ends the window, so a caller that is
/// cancelled or times out mid-probe can never leave the listener's only slot
/// armed: nothing else expires an arm, and a stuck slot would refuse every
/// later probe until the process restarts.
pub struct ProbeArm {
    watch: ProbeWatch,
    nonce: [u8; PROBE_NONCE_BYTES],
    knocked: oneshot::Receiver<()>,
}

impl Future for ProbeArm {
    type Output = Result<(), oneshot::error::RecvError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.knocked).poll(cx)
    }
}

impl ProbeArm {
    /// Whether the matching knock has already arrived, without waiting.
    pub fn try_recv(&mut self) -> Result<(), oneshot::error::TryRecvError> {
        self.knocked.try_recv()
    }
}

impl Drop for ProbeArm {
    fn drop(&mut self) {
        self.watch.disarm(&self.nonce);
    }
}

impl ProbeWatch {
    /// A watch whose listener counts loopback connections as outside ones.
    #[cfg(test)]
    pub(crate) fn counting_loopback() -> Self {
        Self {
            outside: OutsideSessions {
                count_loopback: true,
                ..OutsideSessions::default()
            },
            ..Self::default()
        }
    }

    pub(crate) fn outside_sessions(&self) -> &OutsideSessions {
        &self.outside
    }

    /// Arms one nonce. A listener cannot attribute overlapping probe windows.
    /// The window stays open until the returned arm is dropped or the
    /// matching knock arrives.
    pub fn arm(
        &self,
        nonce: [u8; PROBE_NONCE_BYTES],
        armed_at: Instant,
    ) -> Result<ProbeArm, String> {
        let (tx, rx) = oneshot::channel();
        let mut armed = self
            .armed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if armed.is_some() {
            return Err("a reachability probe is already armed for this listener".to_string());
        }
        *armed = Some(ArmedProbe {
            nonce,
            armed_at,
            tx,
        });
        Ok(ProbeArm {
            watch: self.clone(),
            nonce,
            knocked: rx,
        })
    }

    /// Ends this nonce's attribution window without disturbing a later arm.
    pub fn disarm(&self, nonce: &[u8; PROBE_NONCE_BYTES]) {
        let mut armed = self
            .armed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if armed.as_ref().is_some_and(|probe| &probe.nonce == nonce) {
            *armed = None;
        }
    }

    /// Consumes and signals an armed probe only when both magic and nonce match.
    pub(crate) fn match_preface(&self, preface: &[u8; PROBE_PREFACE_BYTES]) -> bool {
        if &preface[..PROBE_MAGIC.len()] != PROBE_MAGIC {
            return false;
        }
        let mut armed = self
            .armed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(probe) = armed.as_ref() else {
            return false;
        };
        if !nonce_matches(&preface[PROBE_MAGIC.len()..], &probe.nonce) {
            return false;
        }
        let probe = armed.take().expect("armed probe was checked");
        let elapsed = Instant::now().saturating_duration_since(probe.armed_at);
        let _ = probe.tx.send(());
        tracing::debug!(target: "reachability",
            "attributed WAN reachability probe after {}ms",
            elapsed.as_millis()
        );
        true
    }
}

/// Compares a received nonce with the armed one in time that does not depend
/// on where the first differing byte is, so response timing cannot be used to
/// guess the nonce byte by byte. The fold visits every byte; `black_box` keeps
/// the optimizer from turning it back into an early-exit comparison.
fn nonce_matches(received: &[u8], armed: &[u8; PROBE_NONCE_BYTES]) -> bool {
    if received.len() != armed.len() {
        return false;
    }
    let difference = received.iter().zip(armed).fold(0u8, |acc, (left, right)| {
        acc | std::hint::black_box(left ^ right)
    });
    std::hint::black_box(difference) == 0
}

/// Replays bytes consumed for probe attribution before delegating to the
/// original stream, preserving the Noise responder's exact input.
pub(crate) struct PrefixedStream<S> {
    prefix: [u8; PROBE_PREFACE_BYTES],
    consumed: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn new(prefix: [u8; PROBE_PREFACE_BYTES], inner: S) -> Self {
        Self {
            prefix,
            consumed: 0,
            inner,
        }
    }

    /// Hands back the raw stream once the replayed prefix is exhausted. The
    /// only caller runs after a completed Noise handshake, whose first message
    /// is at least 96 bytes, so the 32-byte prefix is always consumed by then;
    /// the assertion states that invariant rather than trusting it silently.
    pub(crate) fn into_inner(self) -> S {
        debug_assert_eq!(
            self.consumed,
            self.prefix.len(),
            "prefix must be fully replayed before the stream is handed off"
        );
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.consumed < self.prefix.len() && buf.remaining() > 0 {
            let count = (self.prefix.len() - self.consumed).min(buf.remaining());
            let start = self.consumed;
            buf.put_slice(&self.prefix[start..start + count]);
            self.consumed += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_probe_arm_is_refused_until_the_window_ends() {
        let watch = ProbeWatch::default();
        let now = Instant::now();
        let first = [1; PROBE_NONCE_BYTES];
        let second = [2; PROBE_NONCE_BYTES];
        let _rx = watch.arm(first, now).unwrap();
        assert!(watch.arm(second, now).is_err());
        watch.disarm(&first);
        assert!(watch.arm(second, now).is_ok());
    }

    #[test]
    fn only_public_ipv4_sessions_count_and_only_while_they_live() {
        let sessions = OutsideSessions::default();
        for local in [
            "192.168.3.9:50000",
            "10.0.0.9:50000",
            "100.64.3.4:50000",
            "127.0.0.1:50000",
            "[::ffff:192.168.3.9]:50000",
            "[fe80::1]:50000",
            "[2a00:1450:4001:81b::200e]:50000",
        ] {
            let session = sessions.enter(local.parse().unwrap());
            assert!(session.is_none() && !sessions.any(), "{local}");
        }
        let first = sessions.enter("8.8.8.8:50000".parse().unwrap());
        let second = sessions.enter("[::ffff:8.8.4.4]:50000".parse().unwrap());
        assert!(first.is_some() && second.is_some() && sessions.any());
        drop(first);
        assert!(sessions.any());
        drop(CountedStream::new((), second));
        assert!(!sessions.any());
    }
}
