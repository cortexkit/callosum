//! How the two hellos cross (fed-wire §6), with the second key exchange inside
//! them (fed-wire §3.11). This is the one implementation, for every session
//! kind and for both sides.
//!
//! The accepting side sends its hello first, without waiting. The dialing side
//! reads that one completely before it writes its own, so that its hello can
//! answer the offer in it.

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::{sleep_until, Instant},
};
use zeroize::Zeroizing;

use super::{
    link_kem::{self, LinkKemError},
    HelloError, HelloParams, HelloWriteFence, FEATURE_SHARE_V1, RECIPIENT_TOMBSTONED_BYE,
};
use crate::{
    frame::{checked_frame_lengths, encode_frame, FedHeader, FrameAssembler, HelloHeader},
    transport::{
        read_outer_record, write_preframed_outer_record, NoiseSession, TransportError,
        MAX_PLAINTEXT,
    },
};

#[cfg(test)]
#[path = "hello_exchange_tests.rs"]
mod tests;

/// Which first frame the dialing side requires from its peer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PeerRequirement {
    Ordinary,
    LeafBridge,
    /// A serving cap for subscriptions, if they are negotiated.
    SubscriptionCap,
    /// The feature `share-v1`. Without it the dialing side sends nothing.
    ServesShares,
}

/// Both hellos have crossed and, if they carried the second key exchange, both
/// directions already use its keys.
pub(super) struct ExchangedHellos {
    pub(super) theirs: HelloHeader,
    /// Plaintext behind the peer's hello in the same Noise message.
    pub(super) behind: Vec<u8>,
    pub(super) quantum_safe: bool,
}

/// Run this side's half, by its Noise role, until `deadline`.
pub(super) async fn exchange_hellos<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    ours: &HelloParams,
    our_hello: &[u8],
    require: PeerRequirement,
    deadline: Instant,
    before_send: impl Future<Output = Result<Option<HelloWriteFence>, HelloError>>,
) -> Result<ExchangedHellos, HelloError> {
    let exchange = async {
        if noise.is_initiator() {
            dial(
                stream,
                noise,
                ours,
                our_hello,
                require,
                deadline,
                before_send,
            )
            .await
        } else {
            accept(stream, noise, ours, our_hello, deadline, before_send).await
        }
    };
    tokio::select! {
        biased;
        () = sleep_until(deadline) => Err(HelloError::Timeout),
        result = exchange => result,
    }
}

/// The dialing side: read the peer's hello, then write ours.
///
/// A protocol refusal before our hello is encrypted may send a `bye` in its
/// place (fed-wire §6). An outdated outbound hello closes silently instead.
async fn dial<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    ours: &HelloParams,
    our_hello: &[u8],
    require: PeerRequirement,
    deadline: Instant,
    before_send: impl Future<Output = Result<Option<HelloWriteFence>, HelloError>>,
) -> Result<ExchangedHellos, HelloError> {
    // An ordinary dialer may be hearing that its pairing ended while offline.
    // Share sessions and leaf bridges still require a responder hello.
    let may_hear_removal = matches!(
        require,
        PeerRequirement::Ordinary | PeerRequirement::SubscriptionCap
    );
    let first = read_first_frame(stream, noise, may_hear_removal, deadline)
        .await
        .map_err(|error| match error {
            FirstFrameError::Transport(error) => HelloError::Transport(error),
            FirstFrameError::Unreadable(what) => HelloError::Protocol { what, deadline },
            FirstFrameError::Timeout => HelloError::Timeout,
        })?;
    let mut theirs = match first.header {
        FedHeader::Hello(theirs) => theirs,
        FedHeader::Bye { code, .. } if code == RECIPIENT_TOMBSTONED_BYE => {
            return Err(HelloError::PeerBye { code });
        }
        FedHeader::Bye { .. } => {
            return Err(HelloError::Protocol {
                what: "unexpected goodbye in place of responder hello".into(),
                deadline,
            });
        }
        _ => unreachable!("the assembler refuses every other first frame"),
    };
    if require == PeerRequirement::ServesShares
        && !theirs.features.iter().any(|f| f == FEATURE_SHARE_V1)
    {
        return Err(HelloError::ShareUnsupported);
    }
    // Switched off, this side reads the hello as a version without the
    // exchange does: the member is unknown and ignored.
    let offer = theirs.link_kem.take().filter(|_| ours.quantum_safe_link);
    let answer = offer
        .map(|offer| link_kem::answer(&offer, &noise.handshake_hash()))
        .transpose()
        .map_err(|error| match error {
            LinkKemError::Malformed => HelloError::LimitsUnsupported {
                what: error.to_string(),
                deadline,
            },
            LinkKemError::Unavailable => HelloError::Internal {
                what: error.to_string(),
                bye_by: Some(deadline),
            },
        })?;
    // The local check must follow the entire peer hello, not just the handshake.
    let fence = before_send.await?;
    // Encrypting advances the send counter even if the stream takes no bytes.
    let member = answer.as_ref().map(|answer| answer.member.as_str());
    let records = hello_records(noise, our_hello, member)?;
    write_hello_records(stream, &records, fence).await?;
    let quantum_safe = answer.is_some();
    if let Some(answer) = answer {
        noise.use_link_keys(&answer.keys);
    }
    Ok(ExchangedHellos {
        theirs,
        behind: first.behind,
        quantum_safe,
    })
}

/// The accepting side: write our hello while already reading the peer's.
///
/// A dialer of an older version sends its hello at once. The reader must run
/// while the writer is blocked, because neither direction of the stream is
/// guaranteed to buffer a whole hello.
async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    noise: &mut NoiseSession,
    ours: &HelloParams,
    our_hello: &[u8],
    deadline: Instant,
    before_send: impl Future<Output = Result<Option<HelloWriteFence>, HelloError>>,
) -> Result<ExchangedHellos, HelloError> {
    // None of the failures here gets a bye: this side can't know which key
    // the dialing side reads with (fed-wire §3.11).
    let offer = ours
        .quantum_safe_link
        .then(link_kem::Offer::generate)
        .transpose()
        .map_err(|error| HelloError::Internal {
            what: error.to_string(),
            bye_by: None,
        })?;
    // The accepting side checks before sending first, without waiting to read.
    let fence = before_send.await?;
    // Encrypted ahead of the exchange, so the receive half has `noise` alone.
    let member = offer.as_ref().map(link_kem::Offer::member);
    let records = hello_records(noise, our_hello, member.as_ref().map(|text| text.as_str()))?;
    drop(member);
    let (mut reader, mut writer) = tokio::io::split(stream);
    let send = write_hello_records(&mut writer, &records, fence);
    let receive = async {
        let first = read_first_frame(&mut reader, noise, true, deadline)
            .await
            .map_err(|error| match error {
                FirstFrameError::Transport(error) => HelloError::Transport(error),
                FirstFrameError::Unreadable(what) => HelloError::Unreadable { what },
                FirstFrameError::Timeout => HelloError::Timeout,
            })?;
        match first.header {
            FedHeader::Hello(theirs) => Ok((theirs, first.behind)),
            FedHeader::Bye { code, .. } => Err(HelloError::PeerBye { code }),
            _ => unreachable!("the assembler refuses every other first frame"),
        }
    };
    let ((), (mut theirs, behind)) = tokio::try_join!(send, receive)?;
    let quantum_safe = match (offer, theirs.link_kem.take()) {
        (_, None) => false,
        (None, Some(_)) => {
            return Err(HelloError::Unreadable {
                what: "hello answers an offer of link_kem that was not made".into(),
            });
        }
        (Some(offer), Some(answer)) => {
            let keys = offer
                .accept(&answer, &noise.handshake_hash())
                .map_err(|error| HelloError::Unreadable {
                    what: error.to_string(),
                })?;
            // Before anything else in the hello is judged: the dialing side
            // already uses the new keys, so a refusal must, too.
            noise.use_link_keys(&keys);
            true
        }
    };
    Ok(ExchangedHellos {
        theirs,
        behind,
        quantum_safe,
    })
}

/// Our hello as encrypted Noise records, with `link_kem` as its last member if
/// it has one. The plaintext is wiped, because that member carries a secret.
fn hello_records(
    noise: &mut NoiseSession,
    hello: &[u8],
    link_kem: Option<&str>,
) -> Result<Vec<Vec<u8>>, HelloError> {
    let frame = hello_frame(hello, link_kem)?;
    let mut records = Vec::new();
    for chunk in frame.chunks(MAX_PLAINTEXT) {
        let mut record = Vec::new();
        noise.encrypt_outer_record_into(chunk, &mut record)?;
        records.push(record);
    }
    Ok(records)
}

/// The wire frame of our hello, in a buffer that is wiped.
pub(super) fn hello_frame(
    hello: &[u8],
    link_kem: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, HelloError> {
    let Some(member) = link_kem else {
        return encode_frame(hello, &[])
            .map(Zeroizing::new)
            .map_err(HelloError::Encode);
    };
    let open = hello
        .strip_suffix(b"}")
        .expect("our hello is a JSON object with members");
    let parts = [open, br#","link_kem":"#, member.as_bytes(), b"}"];
    let header_len = parts.iter().map(|part| part.len()).sum();
    let (declared, _) = checked_frame_lengths(header_len, 0).map_err(HelloError::Encode)?;
    // One buffer of the final size: growing it would leave unwiped copies.
    let mut frame = Zeroizing::new(Vec::with_capacity(8 + header_len));
    frame.extend_from_slice(&declared.to_le_bytes());
    for part in parts {
        frame.extend_from_slice(part);
    }
    frame.extend_from_slice(&0u32.to_le_bytes());
    Ok(frame)
}

/// Runs only inside the future that [`exchange_hellos`] races against the
/// hello deadline.
async fn write_hello_records<W: AsyncWrite + Unpin>(
    writer: &mut W,
    records: &[Vec<u8>],
    fence: Option<HelloWriteFence>,
) -> Result<(), HelloError> {
    let mut writer = HelloWriter {
        writer,
        fence,
        stale: false,
    };
    for record in records {
        if let Err(error) = write_preframed_outer_record(&mut writer, record).await {
            return Err(if writer.stale {
                HelloError::StaleAnnouncement
            } else {
                error.into()
            });
        }
    }
    Ok(())
}

struct HelloWriter<'a, W> {
    writer: &'a mut W,
    fence: Option<HelloWriteFence>,
    stale: bool,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for HelloWriter<'_, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // The entire poll, not just a revision check before it, is fenced.
        // This writer is used only by the deadline-bounded hello exchange.
        let mut poll = || Pin::new(&mut *this.writer).poll_write(cx, bytes);
        let result = match &this.fence {
            Some(fence) => match fence(&mut poll) {
                Some(result) => result,
                None => {
                    this.stale = true;
                    return Poll::Ready(Err(io::Error::other("outbound hello is stale")));
                }
            },
            None => poll(),
        };
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            this.fence = None;
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().writer).poll_shutdown(cx)
    }
}

/// The first frame a peer sent on this session.
struct FirstFrame {
    header: FedHeader,
    /// Plaintext behind it in the same Noise message.
    behind: Vec<u8>,
}

enum FirstFrameError {
    Transport(TransportError),
    /// The peer sent something other than the frame it had to send.
    Unreadable(String),
    Timeout,
}

/// Read the peer's hello or, with `accept_bye`, a `bye` in its place. Reads
/// record by record and none beyond the one the frame ends in, because the
/// next record may need another key.
async fn read_first_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    noise: &mut NoiseSession,
    accept_bye: bool,
    deadline: Instant,
) -> Result<FirstFrame, FirstFrameError> {
    // Reject other headers before buffering any body.
    let mut assembler = FrameAssembler::hello_only(accept_bye);
    loop {
        // A stream that is always ready may not yield between records.
        if Instant::now() >= deadline {
            return Err(FirstFrameError::Timeout);
        }
        let ciphertext = read_outer_record(reader)
            .await
            .map_err(|error| match error {
                TransportError::OversizeRecord { .. } => {
                    FirstFrameError::Unreadable(error.to_string())
                }
                error => FirstFrameError::Transport(error),
            })?;
        let plaintext = Zeroizing::new(
            noise
                .decrypt_message(&ciphertext)
                .map_err(FirstFrameError::Transport)?,
        );
        let (consumed, frame) = assembler
            .feed_hello(&plaintext)
            .map_err(|error| FirstFrameError::Unreadable(error.to_string()))?;
        if let Some(frame) = frame {
            return Ok(FirstFrame {
                header: frame.header,
                behind: plaintext[consumed..].to_vec(),
            });
        }
    }
}
