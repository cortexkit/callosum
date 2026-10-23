//! Listener-side attribution for externally requested WAN reachability probes.

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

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

/// One serialized reachability attribution slot shared by a listener and its
/// mapping lifecycle.
#[derive(Clone, Default)]
pub struct ProbeWatch {
    armed: Arc<Mutex<Option<ArmedProbe>>>,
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
}
