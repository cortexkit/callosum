//! Reading the computer's catalog, calling its modules and watching them.

use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use cortexkit_fed_client::{
    classify_call, AppliedCatalog, CallMutability, CoordinatorError, MutationVerdict,
    OperationDelivery, OperationKind, OriginCallError, OriginRequest, OriginSession, Terminal,
    ToolExecutionMode, WatchError,
};
use fed_core::{
    frame::{CallFrameKind, CallSurface},
    profile::MIN_DEADLINE_MS,
};
use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::time::{sleep_until, timeout_at, Instant};
use tokio_util::sync::CancellationToken;

use crate::{
    device::{stopped, Device},
    protocol::{Fault, Ran, Replies, Target, DEFAULT_TIMEOUT},
    routes::{Computer, Link},
};

/// How long an ended watch waits for the computer to confirm its end.
const WATCH_END: Duration = Duration::from_secs(5);

impl Device {
    pub(crate) async fn catalog(&self, stopping: &CancellationToken) -> Result<Value, Fault> {
        let (_, catalog) = self
            .ready(Instant::now() + DEFAULT_TIMEOUT, stopping)
            .await?;
        let modules: Vec<_> = catalog
            .modules
            .iter()
            .map(|module| {
                let operations: Vec<_> = module
                    .operations
                    .iter()
                    .map(|operation| {
                        json!({
                            "name": operation.name,
                            "kind": match operation.kind {
                                OperationKind::Query => "read",
                                OperationKind::Mutate => "change",
                            },
                            "watch": operation.delivery == OperationDelivery::Watch,
                        })
                    })
                    .collect();
                let tools: Vec<_> = module
                    .tools
                    .iter()
                    .map(|tool| {
                        json!({
                            "name": tool.name,
                            "kind": match tool.execution_mode {
                                ToolExecutionMode::Pure => "read",
                                ToolExecutionMode::Mutating
                                | ToolExecutionMode::Unfenceable => "change",
                            },
                        })
                    })
                    .collect();
                json!({"module": module.module_id, "operations": operations, "tools": tools})
            })
            .collect();
        Ok(json!({ "modules": modules }))
    }

    pub(crate) async fn call(
        &self,
        target: Target,
        timeout: Duration,
        stopping: &CancellationToken,
    ) -> Result<Value, Fault> {
        let until = Instant::now() + timeout;
        loop {
            // Until the catalog is there, nobody knows whether this is a
            // change, so an error up to here also says that nothing ran.
            let (session, catalog) = self
                .ready(until, stopping)
                .await
                .map_err(|fault| fault.with_ran(Some(Ran::No)))?;
            let (surface, kind) = classify(&catalog, &target.module, &target.method);
            let left = until.saturating_duration_since(Instant::now());
            let deadline_ms = u64::try_from(left.as_millis())
                .unwrap_or(u64::MAX)
                .max(MIN_DEADLINE_MS);
            let body = request_body(&surface, &target);
            if kind == CallMutability::Pure {
                match self
                    .engine
                    .call_unary(&session, &target.module, surface, body, deadline_ms)
                    .await
                {
                    Ok(terminal) => return reply(terminal, None),
                    // Neither was sent: the session closed first, or a newer
                    // catalog no longer calls this a read.
                    Err(OriginCallError::SessionClosed | OriginCallError::MutationRequired) => {}
                    Err(error) => return Err(self.call_fault(&error)),
                }
            } else {
                match self
                    .engine
                    .call_mutating_with_verdict(
                        &session,
                        &target.module,
                        OriginRequest::Unary { surface, body },
                        deadline_ms,
                    )
                    .await
                {
                    Ok((terminal, verdict)) => {
                        return reply(
                            terminal,
                            Some(match verdict {
                                MutationVerdict::Ran => Ran::Yes,
                                MutationVerdict::DidNotRun => Ran::No,
                                MutationVerdict::Unknown => Ran::Unknown,
                            }),
                        )
                    }
                    // Not sent: a newer catalog calls this a read.
                    Err(OriginCallError::NotMutating) => {}
                    Err(error) => {
                        return Err(self.call_fault(&error).with_ran(Some(ran(&error))));
                    }
                }
            }
        }
    }

    pub(crate) async fn watch(
        &self,
        target: Target,
        end: &CancellationToken,
        replies: &Replies,
    ) -> Result<Value, Fault> {
        let until = Instant::now() + DEFAULT_TIMEOUT;
        let body = Value::Object(target.params).to_string().into_bytes();
        let mut watch = loop {
            // The end of this watch also ends its wait for the computer.
            let session = match self.ready(until, end).await {
                Ok((session, _)) => session,
                Err(_) if end.is_cancelled() => return Ok(json!({"ended": "unsubscribed"})),
                Err(fault) => return Err(fault),
            };
            match session
                .open_watch(&target.module, &target.method, body.clone())
                .await
            {
                Ok(watch) => break watch,
                Err(WatchError::SessionClosed) if Instant::now() < until => {}
                Err(error) => return Err(self.watch_fault(error)),
            }
        };
        let mut give_up = None;
        loop {
            let item = tokio::select! {
                biased;
                () = end.cancelled(), if give_up.is_none() => {
                    watch.unsubscribe().await;
                    give_up = Some(Instant::now() + WATCH_END);
                    continue;
                }
                item = watch.next() => item,
                () = sleep_until(give_up.unwrap_or_else(Instant::now)), if give_up.is_some() => None,
            };
            let reason = match item {
                Some(Ok(body)) => {
                    let Ok(notice) = serde_json::from_slice::<Value>(&body) else {
                        return Err(Fault::new(
                            "notice_not_json",
                            "the module sent a notice that isn't JSON; the watch was ended",
                        ));
                    };
                    replies.event(json!({ "notice": notice })).await;
                    continue;
                }
                // The library reports a finished stream and our own
                // `unwatch` the same way.
                None if give_up.is_some() => "unsubscribed".to_owned(),
                None => "completed".to_owned(),
                Some(Err(WatchError::Ended { reason, body })) if reason == "module_error" => {
                    return Err(module_fault(&body));
                }
                Some(Err(WatchError::Ended { reason, .. })) => reason,
                Some(Err(WatchError::SessionClosed)) => "session_closed".to_owned(),
                Some(Err(error)) => return Err(self.watch_fault(error)),
            };
            return Ok(json!({ "ended": reason }));
        }
    }

    /// Wait for a connection to the computer that has a catalog.
    async fn ready(
        &self,
        until: Instant,
        stopping: &CancellationToken,
    ) -> Result<(OriginSession, AppliedCatalog), Fault> {
        let mut computer = self.routes.computer();
        let connected = AtomicBool::new(false);
        let wait = async {
            loop {
                let current = computer.borrow_and_update().clone();
                let link = match current {
                    Computer::NotPaired => {
                        return Err(Fault::new(
                            "not_paired",
                            "this device isn't paired with a computer",
                        ))
                    }
                    Computer::Removed => {
                        return Err(Fault::new(
                            "computer_removed",
                            "the account's device list doesn't offer the paired computer",
                        ))
                    }
                    Computer::Changing => None,
                    Computer::Linked(link) => Some(link),
                };
                tokio::select! {
                    changed = computer.changed() => changed.map_err(|_| stopped())?,
                    ready = ready_on(link, &connected) => return ready.map_err(|error| self.link_fault(&error)),
                }
            }
        };
        tokio::select! {
            biased;
            () = stopping.cancelled() => Err(stopped()),
            ready = timeout_at(until, wait) => ready.unwrap_or_else(|_| {
                Err(if connected.load(Ordering::Relaxed) {
                    Fault::new("catalog_not_ready",
                        "the computer is connected but didn't send its catalog in time")
                } else {
                    self.unreachable("the computer couldn't be reached in time")
                })
            }),
        }
    }

    /// A failure of the computer's connection, which also says why there is
    /// none and how the account connection is doing.
    fn unreachable(&self, what: &str) -> Fault {
        let account = *self.account_state.borrow();
        Fault::new("computer_unreachable", format!("{what}; {account}"))
            .with_reason(self.routes.away_reason())
    }

    fn link_fault(&self, error: &CoordinatorError) -> Fault {
        match error {
            CoordinatorError::Stopped => stopped(),
            CoordinatorError::PoisonedEpoch => Fault::new(
                "computer_record_conflict",
                "the computer's record of changes contradicts this device's",
            ),
            CoordinatorError::Terminal(_) => {
                Fault::new("account_ended", "the account no longer accepts this device")
            }
            other => self.unreachable(&other.to_string()),
        }
    }

    fn call_fault(&self, error: &OriginCallError) -> Fault {
        let code = match error {
            OriginCallError::Deadline => "timeout",
            OriginCallError::OutcomeUnknown { .. } => "no_answer",
            OriginCallError::NotSent => "not_sent",
            OriginCallError::SessionClosed => return self.unreachable(&error.to_string()),
            OriginCallError::BodyTooLarge => "params_too_large",
            OriginCallError::Coordinator(CoordinatorError::Stopped) => return stopped(),
            _ => "call_failed",
        };
        Fault::new(code, error.to_string())
    }

    fn watch_fault(&self, error: WatchError) -> Fault {
        let code = match &error {
            WatchError::Refused { code } => code.clone(),
            WatchError::SessionClosed => return self.unreachable(&error.to_string()),
            WatchError::Limit => "too_many_watches".into(),
            WatchError::Unsupported | WatchError::MissingServingLimit => {
                "watch_not_supported".into()
            }
            _ => "watch_failed".into(),
        };
        Fault::new(code, error.to_string())
    }
}

async fn ready_on(
    link: Option<Link>,
    connected: &AtomicBool,
) -> Result<(OriginSession, AppliedCatalog), CoordinatorError> {
    let Some(link) = link else {
        return std::future::pending().await;
    };
    loop {
        let session = link.session().await?;
        connected.store(true, Ordering::Relaxed);
        // The wait fails only when this session closes or can't be read any
        // more; the link then brings the next one.
        if let Ok(catalog) = session.wait_for_catalog_change(None).await {
            return Ok((session, catalog));
        }
        connected.store(false, Ordering::Relaxed);
    }
}

/// Decide from the catalog how to call `method`: as a management operation,
/// or else as a tool. A name the catalog doesn't list counts as a change, as
/// the library requires.
fn classify(catalog: &AppliedCatalog, module: &str, method: &str) -> (CallSurface, CallMutability) {
    let (mut tools, mut operations) = (HashMap::new(), HashMap::new());
    if let Some(module) = catalog.modules.iter().find(|m| m.module_id == module) {
        for tool in &module.tools {
            tools.insert(tool.name.clone(), tool.execution_mode);
        }
        for operation in &module.operations {
            operations.insert(operation.name.clone(), operation.kind);
        }
    }
    for surface in [CallSurface::Management, CallSurface::Tool] {
        let kind = classify_call(&surface, Some(method), &tools, &operations);
        if kind != CallMutability::Unlisted {
            return (surface, kind);
        }
    }
    (CallSurface::Management, CallMutability::Unlisted)
}

fn request_body(surface: &CallSurface, target: &Target) -> Vec<u8> {
    match surface {
        CallSurface::Tool => json!({"name": target.method, "arguments": target.params}),
        _ => json!({"method": target.method, "params": target.params}),
    }
    .to_string()
    .into_bytes()
}

fn reply(terminal: Terminal, ran: Option<Ran>) -> Result<Value, Fault> {
    if terminal.kind != CallFrameKind::Response {
        return Err(module_fault(&terminal.body).with_ran(ran));
    }
    // Don't go by the terminal's binary flag: a reply that was lost with its
    // connection and fetched again always has it, even when it's JSON.
    serde_json::from_slice::<Value>(&terminal.body)
        .map(|reply| json!({ "reply": reply }))
        .map_err(|_| Fault::new("reply_not_json", "the module's reply isn't JSON").with_ran(ran))
}

/// A module's own error, or one the computer gave in its place.
fn module_fault(body: &[u8]) -> Fault {
    let error: Value = serde_json::from_slice(body).unwrap_or_default();
    match error["code"].as_str().filter(|code| !code.is_empty()) {
        Some(code) => Fault::new(code, error["message"].as_str().unwrap_or_default())
            .with_detail(error.get("detail").filter(|d| !d.is_null()).cloned()),
        None => Fault::new("unreadable_error", "the module's error couldn't be read"),
    }
}

/// Whether a change ran, when the library answers with an error instead of a
/// verdict. Only errors it documents as coming before the send say no.
fn ran(error: &OriginCallError) -> Ran {
    match error {
        OriginCallError::NotSent
        | OriginCallError::CatalogNotReady
        | OriginCallError::InvalidCatalog(_)
        | OriginCallError::MutationRequired
        | OriginCallError::NotMutating
        | OriginCallError::SurfaceUnsupported
        | OriginCallError::FramingUnsupported
        | OriginCallError::InvalidHead
        | OriginCallError::PayloadUnsupported
        | OriginCallError::PayloadTooLarge
        | OriginCallError::BodyTooLarge
        | OriginCallError::InvalidDeadline
        | OriginCallError::Deadline
        | OriginCallError::SessionClosed
        | OriginCallError::Coordinator(
            CoordinatorError::Stopped
            | CoordinatorError::EffectsUnsupported
            | CoordinatorError::RecoveryRequired
            | CoordinatorError::SessionReplaced
            | CoordinatorError::PoisonedEpoch
            | CoordinatorError::WriteTimedOut
            | CoordinatorError::Send(_),
        ) => Ran::No,
        OriginCallError::OutcomeUnknown { .. }
        | OriginCallError::StateUnavailable
        | OriginCallError::BodyOmitted
        | OriginCallError::Ambiguous
        | OriginCallError::Coordinator(_) => Ran::Unknown,
    }
}
