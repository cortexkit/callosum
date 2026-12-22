//! The app under test, on a pipe instead of stdin and stdout. This crate's
//! tests and the tests against a real daemon share it.

use std::{sync::Arc, time::Duration};

use fed_app_stdio::Device;
use serde_json::Value;
use tokio::{
    io::{
        duplex, split, AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, ReadHalf,
        WriteHalf,
    },
    task::JoinHandle,
    time::timeout,
};

/// A hang guard for things that should happen. Longer than the app's own
/// default limit, so that its error arrives and says what went wrong.
const WAIT: Duration = Duration::from_secs(45);

pub(crate) struct App {
    pub(crate) input: WriteHalf<DuplexStream>,
    output: Lines<BufReader<ReadHalf<DuplexStream>>>,
    running: JoinHandle<std::io::Result<()>>,
}

impl App {
    pub(crate) fn start(device: Arc<Device>) -> Self {
        let (ours, theirs) = duplex(1 << 16);
        let (reader, writer) = split(theirs);
        let (output, input) = split(ours);
        Self {
            input,
            output: BufReader::new(output).lines(),
            running: tokio::spawn(fed_app_stdio::run(device, reader, writer)),
        }
    }

    pub(crate) async fn send(&mut self, line: impl std::fmt::Display) {
        let line = format!("{line}\n");
        self.input.write_all(line.as_bytes()).await.unwrap();
    }

    pub(crate) async fn next(&mut self) -> Value {
        let line = timeout(WAIT, self.output.next_line())
            .await
            .expect("no answer")
            .unwrap()
            .expect("the output ended");
        serde_json::from_str(&line).unwrap()
    }

    pub(crate) async fn ask(&mut self, line: impl std::fmt::Display) -> Value {
        self.send(line).await;
        self.next().await
    }

    /// End the input and return the lines still to come.
    pub(crate) async fn end(mut self) -> Vec<Value> {
        self.input.shutdown().await.unwrap();
        let mut rest = Vec::new();
        while let Some(line) = timeout(WAIT, self.output.next_line())
            .await
            .expect("the app didn't end with its input")
            .unwrap()
        {
            rest.push(serde_json::from_str(&line).unwrap());
        }
        timeout(WAIT, self.running)
            .await
            .expect("the app didn't return")
            .unwrap()
            .unwrap();
        rest
    }
}

/// Sort lines that may come in any order by their id.
pub(crate) fn by_id<const N: usize>(mut lines: [Value; N]) -> [Value; N] {
    lines.sort_by_key(|line| line["id"].to_string());
    lines
}
