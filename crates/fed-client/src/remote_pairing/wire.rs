use std::io::ErrorKind;

use fed_core::{
    remote_pair::{Decoder, Frame, Mode, Participant, ReceivedFrame, Session},
    session::send_standalone_frame_bounded,
    transport::{NoiseSession, RecordReader, TransportError},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

use super::PairingFailure;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub(super) struct Wire {
    pub(super) noise: NoiseSession,
    stream: Box<dyn Io>,
    records: RecordReader,
    decoder: Decoder,
    rest: Vec<u8>,
    partial: bool,
    scope: Session,
}

impl Wire {
    pub(super) fn new(
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        noise: NoiseSession,
        scope: Session,
    ) -> Self {
        Self {
            noise,
            stream: Box::new(stream),
            records: RecordReader::new(),
            decoder: Decoder::new(),
            rest: Vec::new(),
            partial: false,
            scope,
        }
    }

    pub(super) fn mode(&self) -> Mode {
        match self.scope {
            Session::Ceremony(mode) => mode,
            _ => unreachable!("only ceremonies have exchange roles"),
        }
    }

    pub(super) async fn send(
        &mut self,
        frame: Frame,
        deadline: Instant,
    ) -> Result<(), PairingFailure> {
        debug_assert!(frame.allowed_from(self.scope, Participant::Device));
        self.send_encoded(&frame.encode(), deadline).await
    }

    /// Send a frame that is already encoded. The phone's proof is one: this
    /// protocol has no [`Frame`] for the Android form.
    pub(super) async fn send_encoded(
        &mut self,
        frame: &[u8],
        deadline: Instant,
    ) -> Result<(), PairingFailure> {
        send_standalone_frame_bounded(&mut self.stream, &mut self.noise, frame, deadline)
            .await
            .map_err(|_| PairingFailure::Transport)
    }

    pub(super) async fn receive(&mut self) -> Result<Option<Frame>, PairingFailure> {
        loop {
            if !self.rest.is_empty() {
                let (count, frame) = self
                    .decoder
                    .feed(&self.rest)
                    .map_err(|_| PairingFailure::Protocol)?;
                self.rest.drain(..count);
                self.partial = frame.is_none();
                match frame {
                    Some(ReceivedFrame::Frame(frame))
                        if frame.allowed_from(self.scope, Participant::Target) =>
                    {
                        return Ok(Some(frame))
                    }
                    Some(_) => return Err(PairingFailure::Protocol),
                    None => {}
                }
            }
            match self
                .records
                .recv_chunk(&mut self.noise, &mut self.stream, &mut self.rest)
                .await
            {
                Ok(_) => {}
                Err(TransportError::WsClosed { .. }) => return self.eof(),
                Err(TransportError::Io(error)) if error.kind() == ErrorKind::UnexpectedEof => {
                    return self.eof()
                }
                Err(TransportError::Io(_)) => return Err(PairingFailure::Transport),
                Err(_) => return Err(PairingFailure::Protocol),
            }
        }
    }

    fn eof(&self) -> Result<Option<Frame>, PairingFailure> {
        if self.partial {
            Err(PairingFailure::Protocol)
        } else {
            Ok(None)
        }
    }

    pub(super) fn has_buffered_frame_bytes(&self) -> bool {
        self.partial || !self.rest.is_empty()
    }
}
