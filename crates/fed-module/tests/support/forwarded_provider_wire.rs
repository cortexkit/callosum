//! Test-only protocol between a daemon-supervised provider and its rig.

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};

pub(crate) const CONTROL_ENV: &str = "CALLOSUM_TEST_PROVIDER_CONTROL";
pub(crate) const TOKEN_ENV: &str = "CALLOSUM_TEST_PROVIDER_TOKEN";
pub(crate) const MODULE_ENV: &str = "CALLOSUM_TEST_PROVIDER_MODULE";
pub(crate) const CLASS: &str = "class-probe";
pub(crate) const LEAF: &str = "leaf-probe";
pub(crate) const MODEFLIP: &str = "modeflip";
pub(crate) const ROUTE_RECORDER: &str = "route-sample-probe";

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Request {
    pub(crate) token: String,
    pub(crate) event: Event,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Event {
    ModeFlipConfig,
    ModeFlipEntered,
    ModeFlipCompleted,
    ClassStamp(String),
    LeafOpened,
    LeafCancelled,
    RecordedRequest(Vec<u8>),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reply {
    Ack,
    ModeFlipConfig {
        mutating: bool,
        response_bytes: Option<usize>,
    },
}

pub(crate) async fn write<T: Serialize>(
    stream: &mut TcpStream,
    message: &T,
) -> std::io::Result<()> {
    let mut body = serde_json::to_vec(message)?;
    body.push(b'\n');
    stream.write_all(&body).await
}

pub(crate) async fn read<T: for<'de> Deserialize<'de>>(
    stream: &mut TcpStream,
) -> std::io::Result<T> {
    let mut line = Vec::new();
    BufReader::new(stream).read_until(b'\n', &mut line).await?;
    serde_json::from_slice(&line).map_err(std::io::Error::from)
}
