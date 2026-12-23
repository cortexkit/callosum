//! The JSON lines: reading a request, and writing its events and last line.
//!
//! A request can hold secrets (a sign-in token, the text of a pairing code),
//! so no message here repeats any part of a line, and the request types have
//! no `Debug`.

use std::time::Duration;

use cortexkit_fed_client::ChangeOrder;
use fed_core::profile::{MAX_DEADLINE_MS, MIN_DEADLINE_MS};
use serde_json::{json, Map, Value};
use tokio::sync::mpsc;

const DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// How long `catalog` and `watch`, which take no time limit, wait for the
/// computer and its catalog.
pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_millis(DEFAULT_TIMEOUT_MS);

pub(crate) enum Op {
    Join(Join),
    Pair {
        code: String,
        addresses: Vec<String>,
    },
    PairConfirm {
        pair: Value,
        accepted: bool,
    },
    Catalog,
    Call {
        target: Target,
        /// The order that the request names. Without one, a change goes after
        /// the earlier ones to the same module.
        order: Option<ChangeOrder>,
        timeout: Duration,
    },
    Watch(Target),
    Unwatch {
        watch: Value,
    },
}

pub(crate) struct Join {
    pub(crate) control_url: String,
    pub(crate) account_id: String,
    pub(crate) account_token: String,
    pub(crate) device_name: String,
    pub(crate) signin_context: Option<String>,
}

/// What a call or a watch asks of a module.
pub(crate) struct Target {
    pub(crate) module: String,
    pub(crate) method: String,
    pub(crate) params: Map<String, Value>,
}

/// Whether a change ran on the computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ran {
    Yes,
    No,
    Unknown,
}

/// The `error` of a last line.
#[derive(Debug)]
pub(crate) struct Fault {
    code: String,
    message: String,
    /// Why there is no connection to the computer.
    reason: Option<&'static str>,
    /// Boxed to keep results with this error small.
    detail: Option<Box<Value>>,
    ran: Option<Ran>,
}

impl Fault {
    pub(crate) fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            reason: None,
            detail: None,
            ran: None,
        }
    }

    pub(crate) fn with_reason(mut self, reason: Option<&'static str>) -> Self {
        self.reason = reason;
        self
    }

    pub(crate) fn with_detail(mut self, detail: Option<Value>) -> Self {
        self.detail = detail.map(Box::new);
        self
    }

    pub(crate) fn with_ran(mut self, ran: Option<Ran>) -> Self {
        self.ran = ran;
        self
    }

    fn into_json(self) -> Value {
        let mut error = json!({"code": self.code, "message": self.message});
        if let Some(reason) = self.reason {
            error["reason"] = reason.into();
        }
        if let Some(detail) = self.detail {
            error["detail"] = *detail;
        }
        if let Some(ran) = self.ran {
            error["ran"] = match ran {
                Ran::Yes => "yes",
                Ran::No => "no",
                Ran::Unknown => "unknown",
            }
            .into();
        }
        error
    }
}

/// A line that can't be carried out, with its `id` if it had a usable one.
pub(crate) struct BadLine {
    pub(crate) id: Value,
    pub(crate) fault: Fault,
}

/// Writes the lines that answer one request.
#[derive(Clone)]
pub(crate) struct Replies {
    id: Value,
    lines: mpsc::Sender<Value>,
}

impl Replies {
    pub(crate) fn new(id: Value, lines: mpsc::Sender<Value>) -> Self {
        Self { id, lines }
    }

    pub(crate) async fn event(&self, event: Value) {
        self.send(json!({"id": self.id, "event": event})).await;
    }

    pub(crate) async fn finish(&self, result: Result<Value, Fault>) {
        self.send(match result {
            Ok(ok) => json!({"id": self.id, "ok": ok}),
            Err(fault) => json!({"id": self.id, "error": fault.into_json()}),
        })
        .await;
    }

    async fn send(&self, line: Value) {
        // Only a failed output closes the channel, and that ends the program.
        let _ = self.lines.send(line).await;
    }
}

/// Parse one request line into its `id` and what it asks for.
pub(crate) fn parse(line: &[u8]) -> Result<(Value, Op), BadLine> {
    let Ok(Value::Object(mut members)) = fed_core::strict_json::parse(line) else {
        return Err(BadLine {
            id: Value::Null,
            fault: Fault::new(
                "bad_json",
                "the line isn't one JSON object without repeated members",
            ),
        });
    };
    let id = match members.remove("id") {
        Some(id @ (Value::String(_) | Value::Number(_))) => id,
        _ => {
            return Err(BadLine {
                id: Value::Null,
                fault: bad_request("a request needs an `id`, a string or a number"),
            })
        }
    };
    match op(members) {
        Ok(op) => Ok((id, op)),
        Err(fault) => Err(BadLine { id, fault }),
    }
}

fn bad_request(message: impl Into<String>) -> Fault {
    Fault::new("bad_request", message)
}

fn op(mut members: Map<String, Value>) -> Result<Op, Fault> {
    let name = match members.remove("op") {
        Some(Value::String(name)) => name,
        _ => return Err(bad_request("a request needs an `op`, a string")),
    };
    let mut members = Members {
        given: members,
        taken: Vec::new(),
    };
    let op = match name.as_str() {
        "join" => Op::Join(Join {
            control_url: members.text("control_url")?,
            account_id: members.text("account_id")?,
            account_token: members.text("account_token")?,
            device_name: members.text("device_name")?,
            signin_context: members.optional_text("signin_context")?,
        }),
        "pair" => Op::Pair {
            code: members.text("code")?,
            addresses: members.addresses()?,
        },
        "pair_confirm" => Op::PairConfirm {
            pair: members.id("pair")?,
            accepted: match members.take("accepted") {
                Some(Value::Bool(accepted)) => accepted,
                _ => return Err(bad_request("`accepted` must be true or false")),
            },
        },
        "catalog" => Op::Catalog,
        "call" => Op::Call {
            target: members.target()?,
            order: members.order()?,
            timeout: members.timeout()?,
        },
        "watch" => Op::Watch(members.target()?),
        "unwatch" => Op::Unwatch {
            watch: members.id("watch")?,
        },
        _ => {
            return Err(Fault::new(
                "unknown_op",
                "the op must be join, pair, pair_confirm, catalog, call, watch or unwatch",
            ))
        }
    };
    members.finish()?;
    Ok(op)
}

struct Members {
    given: Map<String, Value>,
    taken: Vec<&'static str>,
}

impl Members {
    fn take(&mut self, name: &'static str) -> Option<Value> {
        self.taken.push(name);
        self.given.remove(name)
    }

    fn optional_text(&mut self, name: &'static str) -> Result<Option<String>, Fault> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(_) => Err(bad_request(format!("`{name}` must be a string"))),
        }
    }

    fn text(&mut self, name: &'static str) -> Result<String, Fault> {
        self.optional_text(name)?
            .filter(|text| !text.is_empty())
            .ok_or_else(|| bad_request(format!("`{name}` is missing or empty")))
    }

    fn target(&mut self) -> Result<Target, Fault> {
        Ok(Target {
            module: self.text("module")?,
            method: self.text("method")?,
            params: match self.take("params") {
                Some(Value::Object(params)) => params,
                _ => return Err(bad_request("`params` must be an object")),
            },
        })
    }

    fn order(&mut self) -> Result<Option<ChangeOrder>, Fault> {
        match self.take("order") {
            None => Ok(None),
            Some(Value::String(name)) => Ok(Some(ChangeOrder::InTurn(name))),
            Some(order) if order == json!({"now": true}) => Ok(Some(ChangeOrder::Now)),
            Some(_) => Err(bad_request("`order` must be a string or {\"now\": true}")),
        }
    }

    fn addresses(&mut self) -> Result<Vec<String>, Fault> {
        let refused = || bad_request("`addresses` must be a list of texts like 192.0.2.1:9444");
        match self.take("addresses") {
            None => Ok(Vec::new()),
            Some(Value::Array(addresses)) => addresses
                .into_iter()
                .map(|address| match address {
                    Value::String(address) if !address.is_empty() => Ok(address),
                    _ => Err(refused()),
                })
                .collect(),
            Some(_) => Err(refused()),
        }
    }

    fn timeout(&mut self) -> Result<Duration, Fault> {
        let ms = match self.take("timeout_ms") {
            None => Some(DEFAULT_TIMEOUT_MS),
            Some(ms) => ms.as_u64(),
        };
        ms.filter(|ms| (MIN_DEADLINE_MS..=MAX_DEADLINE_MS).contains(ms))
            .map(Duration::from_millis)
            .ok_or_else(|| {
                bad_request(format!(
                    "`timeout_ms` must be a whole number from {MIN_DEADLINE_MS} to {MAX_DEADLINE_MS}"
                ))
            })
    }

    fn id(&mut self, name: &'static str) -> Result<Value, Fault> {
        match self.take(name) {
            Some(id @ (Value::String(_) | Value::Number(_))) => Ok(id),
            _ => Err(bad_request(format!(
                "`{name}` must be the id of a request, a string or a number"
            ))),
        }
    }

    /// Refuse members nothing asked for. Their names aren't repeated: a
    /// mistake in the caller can put a secret there.
    fn finish(self) -> Result<(), Fault> {
        if self.given.is_empty() {
            return Ok(());
        }
        let known = if self.taken.is_empty() {
            "none".to_owned()
        } else {
            self.taken.join(", ")
        };
        Err(Fault::new(
            "unknown_member",
            format!("besides `id` and `op`, this op takes: {known}"),
        ))
    }
}
