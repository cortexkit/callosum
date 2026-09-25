#![allow(dead_code)]
//! Dial-only fed-wire peer. Noise, header serialization and record I/O belong to fed-core.

use std::{collections::VecDeque, path::Path, time::Duration};

use fed_core::{
    frame::{
        encode_frame, CallSurface, EffectRef, FedFrame, FedHeader, FrameAssembler, HelloHeader,
    },
    identity::{DeviceKeypair, PublicKey},
    session::{
        bye_header, call_header, catalog_header, effect_status_header, encode_hello,
        exchange_hello, keepalive_header, HelloParams, NegotiatedSession,
    },
    transport::{initiate, NoiseSession},
};
use serde_json::Value;
use tokio::{net::TcpStream, time::Instant};

#[derive(Debug)]
pub(crate) enum ReadOutcome {
    Frame(Box<FedFrame>),
    Bye(String),
    Eof,
    Silence,
}

pub(crate) struct ConformancePeer {
    stream: TcpStream,
    noise: NoiseSession,
    assembler: FrameAssembler,
    queued: VecDeque<FedFrame>,
    pub(crate) negotiated: Option<NegotiatedSession>,
    pub(crate) ours: HelloParams,
    send_keepalives: bool,
    next_keepalive: Instant,
}

impl ConformancePeer {
    /// The listener readiness poll is the caller's responsibility before each first dial.
    pub(crate) async fn dial(
        address: &str,
        key_path: &Path,
        server_key_hex: &str,
        ours: HelloParams,
    ) -> Self {
        let mut stream = TcpStream::connect(address).await.expect("fed TCP dial");
        let key = DeviceKeypair::load(key_path).expect("peer private key");
        let server_key = PublicKey::from_hex(server_key_hex).expect("pinned server public key");
        let noise = initiate(&mut stream, &key, server_key)
            .await
            .expect("Noise IK initiator");
        let next_keepalive = Instant::now() + Duration::from_millis(ours.keepalive_interval_ms);
        Self {
            stream,
            noise,
            assembler: FrameAssembler::new(ours.max_body_bytes as usize),
            queued: VecDeque::new(),
            negotiated: None,
            ours,
            send_keepalives: false,
            next_keepalive,
        }
    }

    pub(crate) async fn hello(&mut self) -> &NegotiatedSession {
        self.negotiated = Some(
            exchange_hello(&mut self.stream, &mut self.noise, &self.ours)
                .await
                .expect("fed hello"),
        );
        self.negotiated.as_ref().unwrap()
    }

    /// For a caller-authored hello, do not call exchange_hello: it would send a second hello.
    pub(crate) async fn raw_hello(&mut self, header: &[u8], timeout: Duration) -> ReadOutcome {
        self.send_frame(header, &[]).await;
        self.read(timeout).await
    }

    pub(crate) async fn ordinary_raw_hello(&mut self, timeout: Duration) -> ReadOutcome {
        let header = encode_hello(&self.ours, &Default::default());
        self.raw_hello(&header, timeout).await
    }

    pub(crate) fn limits_and_features(&self) -> (u64, u64, &[String]) {
        let session = self.negotiated.as_ref().expect("negotiated hello required");
        (
            session.peer_max_body_bytes,
            session.peer_max_in_flight,
            &session.peer_features,
        )
    }

    pub(crate) async fn send_plaintext(&mut self, bytes: &[u8]) {
        self.noise
            .send_all(&mut self.stream, bytes)
            .await
            .expect("Noise record write");
    }

    pub(crate) async fn send_frame(&mut self, header: &[u8], body: &[u8]) {
        self.send_plaintext(&encode_frame(header, body)).await;
    }

    #[allow(clippy::too_many_arguments)] // Keep each controllable call-header field explicit.
    pub(crate) async fn call(
        &mut self,
        seq: u64,
        module: &str,
        surface: Option<&CallSurface>,
        mutating: Option<bool>,
        watermark: Option<&EffectRef>,
        deadline_ms: u64,
        body: &Value,
    ) {
        let header = call_header(
            &self.ours.incarnation,
            seq,
            module,
            surface,
            mutating,
            watermark,
            deadline_ms,
        );
        self.send_frame(&header, &serde_json::to_vec(body).unwrap())
            .await;
    }

    pub(crate) async fn catalog(&mut self, generation: u64, body: &Value) {
        self.send_frame(
            &catalog_header(generation),
            &serde_json::to_vec(body).unwrap(),
        )
        .await;
    }

    pub(crate) async fn effect_status(&mut self, seq: u64) {
        self.send_frame(&effect_status_header(&self.ours.incarnation, seq), &[])
            .await;
    }

    pub(crate) async fn bye(&mut self, code: &str) {
        self.send_frame(&bye_header(code, "peer closing"), &[])
            .await;
    }

    pub(crate) async fn keepalive(&mut self, watermark: Option<&EffectRef>) {
        self.send_frame(&keepalive_header(watermark), &[]).await;
        self.next_keepalive =
            Instant::now() + Duration::from_millis(self.ours.keepalive_interval_ms);
    }

    /// Enable while dispatches are held; disabling it deliberately withholds keepalives.
    pub(crate) fn keepalives_during_hold(&mut self, enabled: bool) {
        self.send_keepalives = enabled;
        self.next_keepalive =
            Instant::now() + Duration::from_millis(self.ours.keepalive_interval_ms);
    }

    /// Send only a short body fragment following an arbitrary declared header, then
    /// read for a typed refusal before sending more. Stop immediately on a close.
    pub(crate) async fn partial_body_until_close(
        &mut self,
        header: &[u8],
        first: &[u8],
        rest: &[u8],
        timeout: Duration,
    ) -> ReadOutcome {
        assert!(!first.is_empty() && !rest.is_empty());
        let mut prefix = Vec::with_capacity(4 + header.len() + 4 + first.len());
        prefix.extend_from_slice(&(header.len() as u32).to_le_bytes());
        prefix.extend_from_slice(header);
        prefix.extend_from_slice(&((first.len() + rest.len()) as u32).to_le_bytes());
        prefix.extend_from_slice(first);
        self.send_plaintext(&prefix).await;
        match self.read(timeout).await {
            close @ (ReadOutcome::Bye(_) | ReadOutcome::Eof) => close,
            other => {
                self.send_plaintext(rest).await;
                other
            }
        }
    }

    /// Each inbound post-hello byte is decrypted by C1; the fed-core assembler
    /// handles framing across transport record boundaries and multiple frames.
    pub(crate) async fn read(&mut self, timeout: Duration) -> ReadOutcome {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(frame) = self.queued.pop_front() {
                return match frame.header {
                    FedHeader::Bye { code, .. } => ReadOutcome::Bye(code),
                    _ => ReadOutcome::Frame(Box::new(frame)),
                };
            }
            let mut plaintext = Vec::new();
            let received = if self.send_keepalives {
                tokio::select! {
                    result = tokio::time::timeout_at(deadline, self.noise.recv_chunk(&mut self.stream, &mut plaintext)) => result,
                    _ = tokio::time::sleep_until(self.next_keepalive) => {
                        self.keepalive(None).await;
                        continue;
                    }
                }
            } else {
                tokio::time::timeout_at(
                    deadline,
                    self.noise.recv_chunk(&mut self.stream, &mut plaintext),
                )
                .await
            };
            match received {
                Err(_) => return ReadOutcome::Silence,
                Ok(Err(_)) => return ReadOutcome::Eof,
                Ok(Ok(_)) => self
                    .queued
                    .extend(self.assembler.feed(&plaintext).expect("fed frame parse")),
            }
        }
    }

    pub(crate) fn hello_frame(outcome: ReadOutcome) -> HelloHeader {
        match outcome {
            ReadOutcome::Frame(frame) if matches!(frame.header, FedHeader::Hello(_)) => {
                let FedHeader::Hello(hello) = frame.header else {
                    unreachable!()
                };
                hello
            }
            other => panic!("expected peer hello, got {other:?}"),
        }
    }
}
