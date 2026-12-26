//! The request loop: one line in, its answers out, many at once.

use std::{
    collections::HashMap,
    io,
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex},
};

use cortexkit_fed_client::ChangeOrder;
use fed_core::profile::DEFAULT_MAX_BODY_BYTES;
use futures_util::FutureExt;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::mpsc,
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    calls::{CallTurn, ChangeOrders},
    device::Device,
    pair::{self, Question},
    protocol::{self, BadLine, Fault, Op, Replies},
};

/// The largest call body the library sends, and room for the rest of the line.
const LONGEST_LINE: usize = DEFAULT_MAX_BODY_BYTES as usize + 64 * 1024;

struct Entry {
    /// Ends the request, and with it everything it waits for.
    end: CancellationToken,
    kind: Kind,
}

/// What other requests can do to a running one.
#[derive(Clone)]
enum Kind {
    Watch,
    Pair(Question),
    Other,
}

/// Requests that haven't had their last line, by their id as JSON text.
type Running = Arc<Mutex<HashMap<String, Entry>>>;

/// Answer request lines from `reader` on `writer` until the input ends, then
/// end the watches, close the connections and return. Requests still running
/// at that point get their last line before this returns.
pub async fn run<R, W>(device: Arc<Device>, reader: R, writer: W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (lines, queue) = mpsc::channel(64);
    let mut output = tokio::spawn(write_lines(writer, queue));
    let mut server = Server {
        device,
        lines,
        running: Running::default(),
        change_orders: ChangeOrders::default(),
        stopping: CancellationToken::new(),
        watches: JoinSet::new(),
        others: JoinSet::new(),
    };
    let (input, written) = tokio::select! {
        input = server.read(reader) => (input, None),
        written = &mut output => (Ok(()), Some(written)),
    };
    server.finish().await;
    let written = match written {
        Some(written) => written,
        None => output.await,
    };
    written.map_err(io::Error::other)??;
    input
}

async fn write_lines<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut queue: mpsc::Receiver<Value>,
) -> io::Result<()> {
    while let Some(line) = queue.recv().await {
        let mut bytes = line.to_string().into_bytes();
        bytes.push(b'\n');
        writer.write_all(&bytes).await?;
        writer.flush().await?;
    }
    writer.shutdown().await
}

struct Server {
    device: Arc<Device>,
    lines: mpsc::Sender<Value>,
    running: Running,
    change_orders: ChangeOrders,
    stopping: CancellationToken,
    watches: JoinSet<()>,
    others: JoinSet<()>,
}

impl Server {
    async fn read(&mut self, reader: impl AsyncRead + Unpin) -> io::Result<()> {
        let mut reader = BufReader::new(reader);
        let mut line = Vec::new();
        loop {
            match next_line(&mut reader, &mut line).await? {
                Line::End => return Ok(()),
                Line::Whole => match protocol::parse(&line) {
                    Ok((id, op)) => self.start(id, op).await,
                    Err(BadLine { id, fault }) => {
                        // A parse error must not look like the last line of a
                        // request that the server already accepted.
                        let id = if running(&self.running).contains_key(&id.to_string()) {
                            Value::Null
                        } else {
                            id
                        };
                        self.replies(id).finish(Err(fault)).await;
                    }
                },
                Line::TooLong => {
                    let fault = Fault::new(
                        "line_too_long",
                        format!("a line can have at most {LONGEST_LINE} bytes"),
                    );
                    self.replies(Value::Null).finish(Err(fault)).await;
                }
            }
            // Finished requests need no more care; don't let them pile up.
            while self.watches.try_join_next().is_some() {}
            while self.others.try_join_next().is_some() {}
        }
    }

    fn replies(&self, id: Value) -> Replies {
        Replies::new(id, self.lines.clone())
    }

    async fn start(&mut self, id: Value, op: Op) {
        let key = id.to_string();
        let end = self.stopping.child_token();
        let kind = match op {
            Op::Watch(_) => Kind::Watch,
            Op::Pair { .. } => Kind::Pair(Question::default()),
            _ => Kind::Other,
        };
        let entry = Entry {
            end: end.clone(),
            kind: kind.clone(),
        };
        if !admit(&self.running, &key, entry) {
            // Answering under this id would look like the other request's
            // last line.
            let fault = Fault::new(
                "id_in_use",
                "another request with the same id is still running",
            );
            return self.replies(Value::Null).finish(Err(fault)).await;
        }
        let turn = match &op {
            Op::Call { target, order, .. } => Some(
                self.change_orders.reserve(
                    order
                        .clone()
                        .unwrap_or_else(|| ChangeOrder::InTurn(target.module.clone())),
                ),
            ),
            _ => None,
        };
        let request = Request {
            device: self.device.clone(),
            running: self.running.clone(),
            replies: self.replies(id),
            end,
            key,
        };
        let tasks = if matches!(kind, Kind::Watch) {
            &mut self.watches
        } else {
            &mut self.others
        };
        tasks.spawn(request.run(op, kind, turn));
    }

    async fn finish(mut self) {
        self.stopping.cancel();
        // Let the computer hear the end of each watch while there's still a
        // connection to tell it on.
        while self.watches.join_next().await.is_some() {}
        self.device.close().await;
        while self.others.join_next().await.is_some() {}
    }
}

fn running(requests: &Running) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
    requests
        .lock()
        .expect("the request table's lock was poisoned")
}

/// Note a request as running, unless its id is taken.
fn admit(requests: &Running, key: &str, entry: Entry) -> bool {
    let mut requests = running(requests);
    if requests.contains_key(key) {
        return false;
    }
    requests.insert(key.to_owned(), entry);
    true
}

struct Request {
    device: Arc<Device>,
    running: Running,
    replies: Replies,
    end: CancellationToken,
    key: String,
}

impl Request {
    async fn run(self, op: Op, kind: Kind, turn: Option<CallTurn>) {
        // A request that panics still owes its last line.
        let result = AssertUnwindSafe(self.answer(op, kind, turn))
            .catch_unwind()
            .await
            .unwrap_or_else(|_| Err(Fault::new("internal", "this request failed in the program")));
        // Free the id first: whoever reads the last line may use it again at once.
        running(&self.running).remove(&self.key);
        self.replies.finish(result).await;
    }

    async fn answer(&self, op: Op, kind: Kind, turn: Option<CallTurn>) -> Result<Value, Fault> {
        match op {
            Op::Join(request) => self.device.join(request, &self.replies, &self.end).await,
            Op::Pair { code, addresses } => {
                let Kind::Pair(question) = kind else {
                    unreachable!("a pair request is noted as one")
                };
                self.end
                    .run_until_cancelled(pair::pair(
                        &self.device,
                        code,
                        addresses,
                        &question,
                        &self.replies,
                    ))
                    .await
                    .unwrap_or_else(|| Err(crate::device::stopped()))
            }
            Op::PairConfirm { pair, accepted } => self.pair_confirm(&pair, accepted),
            Op::Catalog => self.device.catalog(&self.end).await,
            Op::Call {
                target, timeout, ..
            } => {
                self.device
                    .call(
                        target,
                        turn.expect("each call has an order"),
                        timeout,
                        &self.end,
                    )
                    .await
            }
            Op::Watch(target) => self.device.watch(target, &self.end, &self.replies).await,
            Op::Unwatch { watch } => self.unwatch(&watch),
        }
    }

    fn pair_confirm(&self, pair: &Value, accepted: bool) -> Result<Value, Fault> {
        match running(&self.running).get(&pair.to_string()) {
            Some(Entry {
                kind: Kind::Pair(question),
                ..
            }) if question.answer(accepted) => Ok(json!({})),
            _ => Err(Fault::new(
                "nothing_to_confirm",
                "no pair request with this id is waiting for a confirmation",
            )),
        }
    }

    fn unwatch(&self, watch: &Value) -> Result<Value, Fault> {
        match running(&self.running).get(&watch.to_string()) {
            Some(Entry {
                end,
                kind: Kind::Watch,
            }) => {
                end.cancel();
                Ok(json!({}))
            }
            _ => Err(Fault::new(
                "unknown_watch",
                "no watch with this id is running",
            )),
        }
    }
}

enum Line {
    Whole,
    TooLong,
    End,
}

/// Read one line without its line break. A last line without a line break
/// counts, and one that's too long is skipped to its end.
async fn next_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
) -> io::Result<Line> {
    line.clear();
    let mut too_long = false;
    let mut any = false;
    loop {
        let chunk = reader.fill_buf().await?;
        let end = chunk.iter().position(|byte| *byte == b'\n');
        let part = &chunk[..end.unwrap_or(chunk.len())];
        if chunk.is_empty() && !any {
            return Ok(Line::End);
        }
        any = true;
        too_long |= line.len() + part.len() > LONGEST_LINE;
        if !too_long {
            line.extend_from_slice(part);
        }
        let done = end.is_some() || chunk.is_empty();
        let used = part.len() + usize::from(end.is_some());
        reader.consume(used);
        if done {
            return Ok(if too_long { Line::TooLong } else { Line::Whole });
        }
    }
}
