use std::{
    collections::BTreeSet,
    future::Future,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{
    bucket_key, fingerprint,
    result::{ResultRecord, State},
    Record,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, value::RawValue, Value};
use subc_client_rs::{HandlerOutcome, RequestCtx};
use subc_protocol::Principal;

use super::{
    protocol::{check_deny, check_revoke, decode_held, fits_kind, id_hex, Meta},
    status::{StatusReader, StatusRequest},
    Fence, FleetCarrier, FleetLease, Guard, GuardRoute, Guards, APPROVALS_MODULE, CALL_TIMEOUT,
    ENTORHINAL_MODULE,
};
use crate::{
    blocking::run_blocking,
    store::{DebtResync, FleetDenyWrite, FleetReportWrite, QueuedDeny},
};

pub const KEYBOOK_READ: &str = "callosum.fleet_keybook_read";
pub const KEYBOOK_WATCH: &str = "callosum.fleet_keybook_watch";
pub const REPORT: &str = "callosum.fleet_result_report";
pub const REVOKE_SIGN: &str = "callosum.fleet_revoke_sign";
pub const DENY_SIGN: &str = "callosum.fleet_deny_sign";
pub const RESYNC: &str = "callosum.fleet_resync";
pub const STATUS: &str = "callosum.fleet_record_status";
pub const STATUS_WATCH: &str = "callosum.fleet_record_status_watch";
pub const COMPUTERS_READ: &str = "callosum.fleet_computers_read";
pub const RECOVERY_STATUS: &str = "callosum.permission_recovery_status";

#[derive(Debug)]
pub(super) struct Error {
    code: &'static str,
    pub message: String,
    /// Sent as `detail.reason`.
    reason: Option<String>,
}
impl Error {
    pub(super) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            reason: None,
        }
    }
    pub(super) fn not_ready() -> Self {
        Self::new("fed_not_ready", "the current fleet is unavailable")
    }
    pub(super) fn denied() -> Self {
        Self::new(
            "fed_not_authorized",
            "the caller is not authorized for this fleet operation",
        )
    }
    pub(super) fn bad(message: impl Into<String>) -> Self {
        Self::new("fed_bad_request", message)
    }
    /// The vault has said that it will never sign this record.
    fn never_signed(reason: String) -> Self {
        Self {
            reason: Some(reason),
            ..Self::bad("the vault doesn't sign this record")
        }
    }
    pub(super) fn backend(error: impl std::fmt::Display) -> Self {
        tracing::warn!(target: "runtime", %error, "fleet records lookup or write failed");
        Self::new("fed_not_ready", "fleet records are temporarily unavailable")
    }
    fn outcome(self) -> HandlerOutcome {
        let (code, message) = (self.code.into(), self.message);
        match self.reason {
            Some(reason) => HandlerOutcome::ErrorWithDetail {
                code,
                message,
                detail: json!({"reason":reason}),
            },
            None => HandlerOutcome::Error { code, message },
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResyncRequest {
    request: Option<String>,
    #[serde(default, deserialize_with = "non_null")]
    hold: Option<String>,
}

impl ResyncRequest {
    fn name(self) -> Result<Option<String>, Error> {
        let is_plain = |c: u8| c.is_ascii_alphanumeric() || b"-_.".contains(&c);
        match self.request {
            Some(name) if !(1..=64).contains(&name.len()) || !name.bytes().all(is_plain) => Err(
                Error::bad("request must be 1 to 64 characters of A-Z a-z 0-9 - _ ."),
            ),
            name => Ok(name),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeRequest {
    record: Box<RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DenyRequest {
    pub record: Box<RawValue>,
    pub payload_b64url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReportRequest {
    pub record_id: String,
    pub record_digest: String,
    pub seq: u64,
    pub state: State,
    #[serde(default, deserialize_with = "non_null")]
    pub reason: Option<String>,
    #[serde(default, deserialize_with = "non_null")]
    pub superseded_by: Option<String>,
}

fn non_null<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

pub(super) fn params<T: DeserializeOwned>(body: &[u8]) -> Result<T, Error> {
    #[derive(Deserialize)]
    struct Request<T> {
        params: T,
    }
    serde_json::from_slice::<Request<T>>(body)
        .map(|request| request.params)
        .map_err(|error| Error::bad(error.to_string()))
}

fn body(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("JSON values serialize")
}

pub async fn handle(
    carrier: Option<&Arc<FleetCarrier>>,
    caller: Option<&Principal>,
    method: &str,
    request: &[u8],
    ctx: &RequestCtx,
) -> HandlerOutcome {
    handle_registered(carrier, caller, None, method, request, ctx).await
}

pub async fn handle_registered(
    carrier: Option<&Arc<FleetCarrier>>,
    caller: Option<&Principal>,
    route: Option<&GuardRoute>,
    method: &str,
    request: &[u8],
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let result = handle_request(carrier, caller, route, method, request, ctx).await;
    match result {
        Ok(Some(reply)) => HandlerOutcome::Response(body(&reply)),
        Ok(None) => HandlerOutcome::Streamed,
        Err(error) => error.outcome(),
    }
}

/// Who reads the key book.
#[derive(Clone)]
enum Reader {
    Guard(Guard),
    /// Approvals while it isn't a guard. The route ends with its process.
    Approvals,
    /// Agents and Projects, which takes a permission that a person has just
    /// signed as their yes to an installation, so that nobody confirms twice.
    /// It never gets the second keys, because a tap isn't a check.
    AgentsAndProjects,
}

/// What a watch sends.
enum Watched {
    KeyBook(Reader, Option<GuardRoute>),
    Status(StatusReader, Vec<super::status::Lookup>),
}

enum BookSend {
    Overtaken,
    Sent,
    Closed,
}

#[derive(Default)]
struct BookWake(tokio::sync::Notify);

impl Wake for BookWake {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

const BOOK_SCOPE_FIELDS: [&str; 3] = ["fleet_id", "hold", "membership"];

#[derive(Clone)]
struct BookStamp {
    fields: [Option<Value>; 3],
    generation: u64,
}

async fn handle_request(
    carrier: Option<&Arc<FleetCarrier>>,
    caller: Option<&Principal>,
    route: Option<&GuardRoute>,
    method: &str,
    request: &[u8],
    ctx: &RequestCtx,
) -> Result<Option<Value>, Error> {
    if method == RECOVERY_STATUS {
        return super::recovery_status::read(carrier, caller, request)
            .await
            .map(Some);
    }
    if matches!(
        method,
        super::RECOVERY_HOLD
            | super::RECOVERY_START
            | super::RECOVERY_PREVIEW
            | super::RECOVERY_OVERRIDE
    ) {
        return super::recovery_request::refuse(caller, route, method, request);
    }
    if matches!(method, STATUS | STATUS_WATCH) {
        let reader = match caller {
            Some(Principal::Direct) => StatusReader::All,
            Some(Principal::Reserved { module_id }) if module_id == APPROVALS_MODULE => {
                StatusReader::All
            }
            Some(Principal::Reserved { module_id }) => {
                // The check of the key book and the result report: `module_id`
                // comes from a route principal that proved a launch nonce, and
                // `guards` holds only live nonce-verified `fleet-guard/v1` spawns.
                let guard = carrier
                    .and_then(|carrier| carrier.guards.borrow().get(module_id).cloned())
                    .ok_or_else(Error::denied)?;
                StatusReader::Guard(guard)
            }
            _ => return Err(Error::denied()),
        };
        let carrier = carrier.ok_or_else(Error::not_ready)?;
        let records = params::<StatusRequest>(request)?.validate()?;
        return if method == STATUS {
            carrier.status(&reader, records).await.map(Some)
        } else {
            watch(carrier, ctx, Watched::Status(reader, records))
                .await
                .map(|()| None)
        };
    }

    if method == COMPUTERS_READ {
        if !matches!(caller, Some(Principal::Direct)) {
            return Err(Error::denied());
        }
        let carrier = carrier.ok_or_else(Error::not_ready)?;
        // A struct without fields would also take an empty array.
        if !params::<serde_json::Map<String, Value>>(request)?.is_empty() {
            return Err(Error::bad("params must be an empty object"));
        }
        return carrier.computers_read().await.map(Some);
    }

    let Some(Principal::Reserved { module_id }) = caller else {
        return Err(Error::denied());
    };
    let carrier = carrier.ok_or_else(Error::not_ready)?;
    let guard = carrier.guards.borrow().get(module_id).cloned();
    if matches!(method, KEYBOOK_READ | KEYBOOK_WATCH) {
        let reader = match guard {
            Some(guard) => Reader::Guard(guard),
            None if module_id == APPROVALS_MODULE => Reader::Approvals,
            None if module_id == ENTORHINAL_MODULE => Reader::AgentsAndProjects,
            None => return Err(Error::denied()),
        };
        let _: Empty = params(request)?;
        return if method == KEYBOOK_READ {
            let carrier = carrier.clone();
            run_blocking("fleet key book", move || carrier.book_for(&reader))
                .await
                .map_err(Error::backend)?
                .map(|(book, _)| Some(book))
        } else {
            watch(carrier, ctx, Watched::KeyBook(reader, route.cloned()))
                .await
                .map(|()| None)
        };
    }
    let guard = guard.ok_or_else(Error::denied)?;

    if method == RESYNC {
        let mut resync = params::<ResyncRequest>(request)?;
        let hold = resync.hold.take();
        let name = resync.name()?;
        if let Some(hold) = hold {
            if !id_hex(&hold, 32) {
                return Err(Error::bad("hold must be 32 lowercase hexadecimal digits"));
            }
            let name = name.ok_or_else(|| Error::bad("hold requires a named request"))?;
            let route = route.ok_or_else(Error::denied)?.clone();
            carrier.acknowledge_hold(guard, route, hold, name).await?;
        } else {
            carrier.resync_guard(guard, route.cloned(), name).await?;
        }
        return Ok(Some(json!({})));
    }

    let lease = carrier.active().ok_or_else(Error::not_ready)?;
    match method {
        REPORT => {
            carrier.report(&lease, &guard, params(request)?).await?;
            Ok(Some(json!({"queued":true})))
        }
        REVOKE_SIGN => {
            let RevokeRequest { record: raw } = params(request)?;
            let (record, id) = check_revoke(
                &raw,
                &guard.module,
                &carrier.machine,
                &lease.id,
                fed_core::time::now_ms(),
            )
            .map_err(Error::bad)?;
            let bytes = record
                .canonical_bytes()
                .map_err(|error| Error::bad(error.code()))?;
            let key = id.clone();
            let worker = carrier.clone();
            run_blocking("queue fleet revoke", move || {
                worker.with_live(&lease, &guard, || {
                    worker
                        .store
                        .fleet_queue_revoke(
                            &lease.id,
                            &key,
                            &fingerprint(&bytes),
                            &guard.module,
                            &bytes,
                        )
                        .map_err(Error::backend)
                })
            })
            .await
            .map_err(Error::backend)??;
            carrier.signal();
            carrier.queued_record();
            Ok(Some(json!({"queued":true,"record_id":id})))
        }
        DENY_SIGN => {
            let id = carrier.queue_deny(lease, guard, params(request)?).await?;
            Ok(Some(json!({"queued":true,"record_id":id})))
        }
        _ => Err(Error::bad("unknown fleet operation")),
    }
}

impl FleetCarrier {
    async fn resync_guard(
        self: &Arc<Self>,
        guard: Guard,
        route: Option<GuardRoute>,
        name: Option<String>,
    ) -> Result<(), Error> {
        let carrier = self.clone();
        run_blocking("resync fleet guard", move || {
            let fence = carrier.fence.lock().map_err(|_| Error::not_ready())?;
            let live = carrier.guards.borrow();
            if live.get(&guard.module) != Some(&guard) {
                return Err(Error::denied());
            }
            let fleet = fence
                .answer
                .as_ref()
                .and_then(Option::as_deref)
                .ok_or_else(Error::not_ready)?;
            let _route = route
                .as_ref()
                .map(|route| route.check(&guard))
                .transpose()?;
            let resync = if _route.is_some() && guard.acknowledges_holds {
                carrier
                    .store
                    .permission_recovery_debt_resync(
                        fleet,
                        &guard.debt_guard(),
                        name.as_deref(),
                        false,
                    )
                    .map_err(Error::backend)?
            } else {
                // Legacy callers can still ask ordinary questions. They cannot
                // establish the request name to answer after a recovery.
                if carrier
                    .store
                    .ordinary_catch_up_debts(fleet)
                    .map_err(Error::backend)?
                    .is_some_and(|debts| debts.contains(&guard.module))
                {
                    return Err(Error::not_ready());
                }
                DebtResync::Ordinary
            };
            match resync {
                DebtResync::Ordinary => {
                    let lease = carrier
                        .active()
                        .filter(|lease| lease.id == fleet)
                        .ok_or_else(Error::not_ready)?;
                    carrier
                        .store
                        .fleet_resync_guard(&lease.id, &guard.module)
                        .map_err(Error::backend)?;
                }
                DebtResync::NewQuestion => {}
                DebtResync::Repeat => return Ok(()),
                DebtResync::Refused => return Err(Error::not_ready()),
                DebtResync::Unnamed => {
                    carrier.recut();
                    return Err(Error::not_ready());
                }
            }
            // Clear the old answers before the new delivery pass can use this question.
            carrier.name_resync(&guard, name);
            carrier.recut();
            carrier.signal();
            Ok(())
        })
        .await
        .map_err(Error::backend)?
    }

    fn with_live<T>(
        &self,
        lease: &FleetLease,
        guard: &Guard,
        action: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        // Writes for one guard are ordered by the fence, so a report from a
        // replaced spawn that passes the check below is written before any
        // report from its successor.
        self.while_current(lease, || {
            if self.is_live(guard) {
                action()
            } else {
                Err(Error::denied())
            }
        })
        .unwrap_or_else(|| Err(Error::not_ready()))
    }

    /// Whether this reader's book has the second keys, or a refusal if the
    /// process that asked isn't the registered guard any more.
    fn takes_taps(&self, reader: &Reader) -> Result<bool, Error> {
        match reader {
            Reader::Guard(guard) => {
                let guards = self.guards.borrow();
                if !same_spawn(&guards, guard) {
                    return Err(Error::denied());
                }
                Ok(guards[&guard.module].takes_taps)
            }
            Reader::Approvals => Ok(*self.approvals_takes_taps.borrow()),
            Reader::AgentsAndProjects => Ok(false),
        }
    }

    fn book_for(&self, reader: &Reader) -> Result<(Value, u64), Error> {
        let takes_taps = self.takes_taps(reader)?;
        let takes_own_apps = match reader {
            Reader::Guard(_) => true,
            Reader::Approvals => *self.approvals_takes_own_apps.borrow(),
            Reader::AgentsAndProjects => false,
        };
        // Held until the rows are read, so that they and the fleet belong to
        // the same moment, and a change of the fleet is seen as one.
        let fence = self.fence.lock().map_err(|_| Error::not_ready())?;
        let mut book = self
            .book()
            .map(|book| book.wire(takes_taps, takes_own_apps))
            .map_err(Error::backend)?;
        book["box_id"] = json!(self.machine);
        for (field, value) in self.book_scope(&fence) {
            book[field] = value;
        }
        if matches!(reader, Reader::AgentsAndProjects) {
            if let Some(removal) = self.store.own_removal().map_err(Error::backend)? {
                let mut row = json!({"at_ms": removal.at_ms});
                if let Some(asked_here) = removal.asked_here {
                    let by = if asked_here {
                        "this_computer"
                    } else {
                        "other_device"
                    };
                    row["by"] = by.into();
                }
                book["removed_from_account"] = row;
            }
        }
        Ok((book, fence.book_generation))
    }

    fn book_scope(&self, fence: &super::Fence) -> serde_json::Map<String, Value> {
        let fleet = fence.answer.as_ref().and_then(|answer| answer.as_deref());
        let Ok(scope) = self.store.fleet_book_permissions(fleet) else {
            // An unreadable hold is not the absence of a hold or of a fleet.
            return serde_json::Map::new();
        };
        let Some(membership) = scope.membership else {
            // Outside the account, even a missing vault answer is authoritative.
            return [("fleet_id".into(), Value::Null)].into_iter().collect();
        };
        let mut book = serde_json::Map::new();
        book.insert("membership".into(), json!(membership));
        if let Some(answer) = &fence.answer {
            book.insert("fleet_id".into(), json!(answer));
        }
        if let Some(hold) = scope.hold {
            book.insert("hold".into(), json!(hold));
        }
        book
    }

    fn with_current_book<T>(
        &self,
        reader: &Reader,
        route: Option<&GuardRoute>,
        offered: &BookStamp,
        act: impl FnOnce(
            &Fence,
            &Guards,
            Option<&Guard>,
            &serde_json::Map<String, Value>,
        ) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        let fence = self.fence.lock().map_err(|_| Error::not_ready())?;
        let live = self.guards.borrow();
        let guard = match reader {
            Reader::Guard(guard) if same_spawn(&live, guard) => Some(guard),
            Reader::Guard(_) => return Err(Error::denied()),
            _ => None,
        };
        let attested = guard.zip(route);
        let _route = if let Some((guard, route)) = attested {
            if live[&guard.module].recovery_registration != guard.recovery_registration {
                return Err(Error::denied());
            }
            Some(route.check(guard)?)
        } else {
            None
        };
        let current = self.book_scope(&fence);
        if fence.book_generation != offered.generation
            || BOOK_SCOPE_FIELDS.map(|field| current.get(field))
                != offered.fields.each_ref().map(Option::as_ref)
        {
            return Ok(None);
        }
        act(&fence, &live, attested.map(|(guard, _)| guard), &current).map(Some)
    }

    async fn hand_off_book(
        self: &Arc<Self>,
        reader: &Reader,
        route: Option<&GuardRoute>,
        book: &(Value, u64),
        emit: impl Future<Output = bool> + Send + 'static,
    ) -> Result<BookSend, Error> {
        let stamp = BookStamp {
            fields: BOOK_SCOPE_FIELDS.map(|field| book.0.get(field).cloned()),
            generation: book.1,
        };
        let mut emit = Box::pin(emit);
        let mut pending = None;
        let wake = Arc::new(BookWake::default());
        loop {
            let (carrier, reader, route, stamp) =
                (self.clone(), reader.clone(), route.cloned(), stamp.clone());
            let waker = Waker::from(wake.clone());
            let next = run_blocking("poll current fleet key book emit", move || {
                carrier.with_current_book(
                    &reader,
                    route.as_ref(),
                    &stamp,
                    |fence, live, guard, scope| {
                        if let Some(guard) = guard.filter(|_| pending.is_none()) {
                            pending = carrier.begin_guard_book(fence, live, guard, scope)?;
                        }
                        // Finish the handoff and publish its marker before a resync
                        // can obtain the fleet fence. A stalled transport releases
                        // the fence and wakes us for another poll.
                        let result = match emit.as_mut().poll(&mut Context::from_waker(&waker)) {
                            Poll::Pending => None,
                            Poll::Ready(false) => Some(BookSend::Closed),
                            Poll::Ready(true) => Some(carrier.finish_book_emit(
                                fence,
                                guard,
                                scope,
                                pending.as_ref(),
                            )?),
                        };
                        Ok((emit, pending, result))
                    },
                )
            })
            .await
            .map_err(Error::backend)??;
            match next {
                None => return Ok(BookSend::Overtaken),
                Some((_, _, Some(result))) => return Ok(result),
                Some((next_emit, next_pending, None)) => {
                    emit = next_emit;
                    pending = next_pending;
                    wake.0.notified().await;
                }
            }
        }
    }

    fn finish_book_emit(
        &self,
        fence: &Fence,
        guard: Option<&Guard>,
        scope: &serde_json::Map<String, Value>,
        pending: Option<&super::recovery_ack::BookEmit>,
    ) -> Result<BookSend, Error> {
        if self.book_scope(fence) != *scope {
            return Ok(BookSend::Overtaken);
        }
        if let Some(pending) = pending {
            pending.sent();
        } else if let (Some(guard), Some(fleet), Some(membership)) = (
            guard.filter(|guard| guard.acknowledges_holds && !scope.contains_key("hold")),
            scope.get("fleet_id").and_then(Value::as_str),
            scope.get("membership").and_then(Value::as_str),
        ) {
            if !self
                .store
                .permission_recovery_debt_book(fleet, membership, &guard.debt_guard())
                .map_err(Error::backend)?
            {
                return Ok(BookSend::Overtaken);
            }
        }
        Ok(BookSend::Sent)
    }

    #[cfg(test)]
    pub(super) async fn hand_off_guard_book_for_test(
        self: &Arc<Self>,
        guard: Guard,
        route: &GuardRoute,
        before: impl Future<Output = ()>,
        emit: impl Future<Output = bool> + Send + 'static,
    ) -> Result<bool, Error> {
        let reader = Reader::Guard(guard);
        let carrier = self.clone();
        let book_reader = reader.clone();
        let book = run_blocking("test fleet key book watch", move || {
            carrier.book_for(&book_reader)
        })
        .await
        .map_err(Error::backend)??;
        before.await;
        Ok(matches!(
            self.hand_off_book(&reader, Some(route), &book, emit)
                .await?,
            BookSend::Sent
        ))
    }

    /// Keep a guard's deny until it is signed and published. Returns its id.
    async fn queue_deny(
        self: &Arc<Self>,
        lease: FleetLease,
        guard: Guard,
        request: DenyRequest,
    ) -> Result<String, Error> {
        let payload = URL_SAFE_NO_PAD
            .decode(&request.payload_b64url)
            .map_err(|_| Error::bad("payload_b64url is not unpadded base64url"))?;
        let (record, id) = check_deny(
            &request.record,
            &payload,
            &guard.module,
            &self.machine,
            &lease.id,
            fed_core::time::now_ms(),
        )
        .map_err(Error::bad)?;
        let bytes = record
            .canonical_bytes()
            .map_err(|error| Error::bad(error.code()))?;
        let key = bucket_key(&record).map_err(|error| Error::bad(error.to_string()))?;
        let (carrier, deny_id) = (self.clone(), id.clone());
        let queued = run_blocking("queue fleet deny", move || {
            carrier.with_live(&lease, &guard, || {
                carrier
                    .store
                    .fleet_queue_deny(FleetDenyWrite {
                        fleet: &lease.id,
                        id: &deny_id,
                        digest: &fingerprint(&bytes),
                        issuer: &guard.module,
                        record: &bytes,
                        payload: &payload,
                        lost_by_hub: carrier.hub_lacks(&key) == Some(true),
                    })
                    .map_err(Error::backend)
            })
        })
        .await
        .map_err(Error::backend)??;
        match queued {
            QueuedDeny::Added => {
                self.signal();
                self.queued_record();
            }
            QueuedDeny::Known => {}
            QueuedDeny::NeverSigned(code) => return Err(Error::never_signed(code)),
            QueuedDeny::IdTaken => return Err(Error::bad("record_id_in_use")),
        }
        Ok(id)
    }

    /// Whether `guard` is still the registered spawn of its module.
    pub(super) fn is_live(&self, guard: &Guard) -> bool {
        self.guards.borrow().get(&guard.module) == Some(guard)
    }

    pub(super) async fn report(
        self: &Arc<Self>,
        lease: &FleetLease,
        guard: &Guard,
        request: ReportRequest,
    ) -> Result<(), Error> {
        let ReportRequest {
            record_id,
            record_digest,
            seq,
            state,
            reason,
            superseded_by,
        } = request;
        let answer = ResultRecord {
            fleet_id: lease.id.clone(),
            record_id,
            record_digest,
            machine_id: self.machine.clone(),
            guard: guard.module.clone(),
            state,
            reason,
            superseded_by,
            revision: 0,
            at_ms: (self.report_time)(),
        };
        let answer_bytes = Record::Result(answer.clone())
            .canonical_bytes()
            .map_err(|error| Error::bad(error.code()))?;
        let incarnation = guard.token();
        // A delivery stores its receipt and then stops being in flight, so
        // looking in the other order can miss both.
        let in_flight =
            self.in_flight_record(lease, guard, &answer.record_id, &answer.record_digest);
        let local = if in_flight.is_some() {
            in_flight
        } else {
            let carrier = self.clone();
            let fleet = lease.id.clone();
            let id = answer.record_id.clone();
            let digest = answer.record_digest.clone();
            let issuer = guard.module.clone();
            let token = incarnation.clone();
            let takes_shown = guard.takes_shown;
            run_blocking("fleet report receipt", move || {
                let receipt = carrier
                    .store
                    .fleet_record_for_report(&fleet, &id, &digest, &issuer, &token)
                    .map_err(Error::backend)?;
                // A guard restoring its checked records may be trusted to name
                // what it held. A locally unverified grant is not one of them.
                if receipt.is_none()
                    && takes_shown
                    && carrier
                        .store
                        .fleet_record_from_bucket(&fleet, &id, &digest)
                        .map_err(Error::backend)?
                        .is_some_and(|seen| {
                            seen.outcome == "signer_unknown"
                                && matches!(Record::decode(&seen.record), Ok(Record::Grant(_)))
                        })
                {
                    return Err(Error::denied());
                }
                Ok(receipt)
            })
            .await
            .map_err(Error::backend)??
        };
        let record = if let Some(record) = local {
            record
        } else {
            let found = tokio::select! {
                biased;
                () = lease.cancelled.cancelled() => return Err(Error::not_ready()),
                result = tokio::time::timeout(CALL_TIMEOUT, self.held_record(lease, guard, &answer)) => result.ok().flatten(),
            };
            found.ok_or_else(Error::denied)?
        };
        let kind = Record::decode(&record).map_err(Error::backend)?.kind();
        if !fits_kind(&answer, kind) {
            return Err(Error::bad("record_invalid"));
        }
        let carrier = self.clone();
        let lease = lease.clone();
        let guard = guard.clone();
        let queued = run_blocking("fleet report commit", move || {
            carrier.with_live(&lease, &guard, || {
                carrier
                    .store
                    .fleet_write_report(FleetReportWrite {
                        answer: &answer,
                        answer_bytes: &answer_bytes,
                        record: &record,
                        seq: Some(seq),
                        incarnation: &incarnation,
                    })
                    .map_err(Error::backend)
            })
        })
        .await
        .map_err(Error::backend)??;
        self.signal();
        self.want_records();
        if queued {
            self.queued_publication();
        }
        Ok(())
    }

    async fn held_record(
        &self,
        lease: &FleetLease,
        guard: &Guard,
        answer: &ResultRecord,
    ) -> Option<Vec<u8>> {
        let mut params = json!({});
        let mut cursors = BTreeSet::new();
        loop {
            let reply = self
                .caller
                .call(guard, "fleet.records_held", params)
                .await
                .ok()?;
            for entry in reply["containers_b64url"].as_array()? {
                let Some((_, record)) = decode_held(entry) else {
                    continue;
                };
                let Some(meta) = Meta::from_record(&record) else {
                    continue;
                };
                if meta.fleet == lease.id
                    && meta.issuer == guard.module
                    && meta.id == answer.record_id
                    && meta.addressed_to(&self.machine)
                {
                    let canonical = record.canonical_bytes().ok()?;
                    if fingerprint(&canonical) == answer.record_digest {
                        return Some(canonical);
                    }
                }
            }
            let cursor = reply["next_cursor"].as_str()?;
            if !cursors.insert(cursor.to_owned()) {
                return None;
            }
            params = json!({"cursor":cursor});
        }
    }
}

async fn watch(
    carrier: &Arc<FleetCarrier>,
    ctx: &RequestCtx,
    watched: Watched,
) -> Result<(), Error> {
    let mut pairing = carrier.store.management_signals.subscribe_pairing();
    let mut guards = carrier.guards.clone();
    let mut approvals_takes_taps = carrier.approvals_takes_taps.clone();
    let mut approvals_takes_own_apps = carrier.approvals_takes_own_apps.clone();
    let mut changes = carrier.changed.subscribe();
    let mut standing = carrier
        .store
        .management_signals
        .subscribe_shared_permissions();
    let ended = crate::devices_watch::until_ended(carrier.runtime.as_ref(), ctx);
    tokio::pin!(ended);
    let mut last: Option<(crate::watch_snapshot::Reply, u64)> = None;
    loop {
        // Seen before the read, so that a change during it wakes the loop again.
        guards.borrow_and_update();
        approvals_takes_taps.borrow_and_update();
        approvals_takes_own_apps.borrow_and_update();
        let read = async {
            match &watched {
                Watched::Status(reader, records) => carrier
                    .status(reader, records.clone())
                    .await
                    .map(|value| (value, 0)),
                Watched::KeyBook(reader, _) => {
                    let (carrier, reader) = (carrier.clone(), reader.clone());
                    run_blocking("fleet key book watch", move || carrier.book_for(&reader))
                        .await
                        .map_err(Error::backend)?
                }
            }
        };
        let value =
            tokio::select! { biased; () = &mut ended => return Ok(()), result = read => result? };
        let reply = crate::watch_snapshot::Reply::new(&value.0);
        match &watched {
            Watched::KeyBook(reader, route) => {
                // A new answer of the vault makes the same book worth sending
                // again, because a guard acknowledges a hold for one answer.
                // Without a group there is nothing to acknowledge.
                let is_known = last.as_ref().is_some_and(|(book, generation)| {
                    *book == reply && (*generation == value.1 || !value.0["fleet_id"].is_string())
                });
                if !is_known {
                    let bytes = reply.to_vec();
                    let ctx = ctx.clone();
                    let send = carrier.hand_off_book(reader, route.as_ref(), &value, async move {
                        ctx.emit(bytes).await.is_ok()
                    });
                    let sent = tokio::select! {
                        biased;
                        () = &mut ended => return Ok(()),
                        result = send => result?,
                    };
                    match sent {
                        BookSend::Closed => return Ok(()),
                        BookSend::Overtaken => {
                            // Send the newest book even if it equals the one before the overtaken offer.
                            last = None;
                            continue;
                        }
                        BookSend::Sent => last = Some((reply, value.1)),
                    }
                } else if let (Reader::Guard(guard), Some(_)) = (reader, route) {
                    let live = carrier.guards.borrow();
                    if !same_spawn(&live, guard)
                        || live[&guard.module].recovery_registration != guard.recovery_registration
                    {
                        return Err(Error::denied());
                    }
                }
            }
            Watched::Status(reader, _) => {
                reader.check_live(&carrier.guards.borrow())?;
                if last.as_ref().is_none_or(|(body, _)| *body != reply) {
                    tokio::select! { biased; () = &mut ended => return Ok(()), sent = ctx.emit(reply.to_vec()) => if sent.is_err() { return Ok(()); } }
                    last = Some((reply, 0));
                }
            }
        }
        drop(value);
        tokio::select! {
            biased;
            () = &mut ended => return Ok(()),
            _ = pairing.changed() => {},
            result = guards.changed() => if result.is_err() { return Ok(()); },
            result = approvals_takes_taps.changed() => if result.is_err() { return Ok(()); },
            result = approvals_takes_own_apps.changed() => if result.is_err() { return Ok(()); },
            _ = changes.changed() => {},
            _ = standing.changed() => {},
        }
    }
}

pub(super) fn same_spawn(guards: &super::Guards, guard: &Guard) -> bool {
    guards
        .get(&guard.module)
        .is_some_and(|live| live.pin == guard.pin)
}

pub(super) fn validate_lookup(id: &str, digest: &str) -> bool {
    id_hex(id, 32) && id_hex(digest, 64)
}
