use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use serde_json::{Map, Value};
use subc_control::RouteTargetPin;
use tokio::{sync::watch, time::Instant};
use uuid::Uuid;

use super::{management::Error, Fence, FleetCarrier, Guard, Guards};
use crate::{
    blocking::run_blocking,
    store::{RecoveryGuardAck, RecoveryGuardAckWrite},
};

pub(super) const ACK_WAIT: Duration = Duration::from_secs(5);
pub(super) type Books = BTreeMap<String, Arc<GuardBook>>;

/// A management route with a daemon-attested local opener. Construct only
/// from the daemon's own-caller claim, never from a current catalog lookup.
#[derive(Clone)]
pub struct GuardRoute {
    module: String,
    pin: RouteTargetPin,
    open: Arc<Mutex<bool>>,
}

impl GuardRoute {
    pub fn from_own_caller(module: String, pin: RouteTargetPin) -> Self {
        Self {
            module,
            pin,
            open: Arc::new(Mutex::new(true)),
        }
    }

    pub fn close(&self) {
        if let Ok(mut open) = self.open.lock() {
            *open = false;
        }
    }

    pub(super) fn check(&self, guard: &Guard) -> Result<MutexGuard<'_, bool>, Error> {
        let open = self.check_caller(&guard.module)?;
        if self.pin != guard.pin {
            return Err(Error::denied());
        }
        Ok(open)
    }

    pub(super) fn check_caller(&self, module: &str) -> Result<MutexGuard<'_, bool>, Error> {
        let open = self.open.lock().map_err(|_| Error::denied())?;
        if !*open || self.module != module {
            return Err(Error::denied());
        }
        Ok(open)
    }
}

#[derive(Clone, PartialEq, Eq)]
struct BookScope {
    fleet: String,
    token: String,
    membership: String,
    generation: u64,
    registration: Uuid,
}

#[derive(Clone, Copy, Default)]
struct Progress {
    pending: usize,
    sent: bool,
}

pub(super) struct GuardBook {
    scope: BookScope,
    progress: watch::Sender<Progress>,
}

enum AckAttempt {
    Recorded,
    Emitting(Arc<GuardBook>, watch::Receiver<Progress>),
}

/// A watch can be cancelled while the send is waiting. Wake acknowledgments
/// even if cancellation drops the send future without its final scope check.
pub(super) struct BookEmit(Arc<GuardBook>);

impl BookEmit {
    pub(super) fn sent(&self) {
        self.0.progress.send_modify(|progress| progress.sent = true);
    }
}

impl Drop for BookEmit {
    fn drop(&mut self) {
        self.0
            .progress
            .send_modify(|progress| progress.pending -= 1);
    }
}

fn live_registration(live: &Guards, guard: &Guard) -> Option<Uuid> {
    let current = live.get(&guard.module)?;
    (current.pin == guard.pin && current.recovery_registration == guard.recovery_registration)
        .then_some(current.recovery_registration)
        .flatten()
}

impl FleetCarrier {
    /// Called under the fleet fence and a live registry borrow immediately
    /// before the watch gives the book to its transport.
    pub(super) fn begin_guard_book(
        &self,
        fence: &Fence,
        live: &Guards,
        guard: &Guard,
        scope: &Map<String, Value>,
    ) -> Result<Option<BookEmit>, Error> {
        let Some(registration) = guard.recovery_registration else {
            return Ok(None);
        };
        if live_registration(live, guard) != Some(registration) {
            return Err(Error::denied());
        }
        let (Some(fleet), Some(token), Some(membership)) = (
            scope.get("fleet_id").and_then(Value::as_str),
            scope.get("hold").and_then(Value::as_str),
            scope.get("membership").and_then(Value::as_str),
        ) else {
            return Ok(None);
        };
        let scope = BookScope {
            fleet: fleet.into(),
            token: token.into(),
            membership: membership.into(),
            generation: fence.book_generation,
            registration,
        };
        let mut books = self.recovery_books.lock().map_err(|_| Error::not_ready())?;
        books.retain(|module, book| {
            live.get(module)
                .and_then(|guard| guard.recovery_registration)
                == Some(book.scope.registration)
        });
        let book = books.entry(guard.module.clone()).or_insert_with(|| {
            Arc::new(GuardBook {
                scope: scope.clone(),
                progress: watch::Sender::default(),
            })
        });
        if book.scope != scope {
            *book = Arc::new(GuardBook {
                scope,
                progress: watch::Sender::default(),
            });
        }
        // Several watches can emit the same book. A failed or closed watch
        // must not erase a successful delivery to the same registration.
        book.progress.send_modify(|progress| progress.pending += 1);
        Ok(Some(BookEmit(Arc::clone(book))))
    }

    pub(super) async fn acknowledge_hold(
        self: &Arc<Self>,
        guard: Guard,
        route: GuardRoute,
        token: String,
        request: String,
    ) -> Result<(), Error> {
        let deadline = Instant::now() + ACK_WAIT;
        let carrier = Arc::clone(self);
        let first = run_blocking("acknowledge fleet hold", move || {
            let result = carrier.try_ack_hold(&guard, &route, &token, &request, None);
            (result, guard, route, token, request)
        })
        .await
        .map_err(Error::backend)?;
        let (result, guard, route, token, request) = first;
        let AckAttempt::Emitting(book, mut progress) = result? else {
            return Ok(());
        };
        let sent = tokio::time::timeout_at(
            deadline,
            progress.wait_for(|progress| progress.sent || progress.pending == 0),
        )
        .await
        .map_err(|_| Error::not_ready())?
        .map_err(|_| Error::not_ready())?
        .sent;
        if !sent {
            return Err(Error::not_ready());
        }
        let carrier = Arc::clone(self);
        run_blocking("acknowledge emitted fleet hold", move || {
            carrier.try_ack_hold(&guard, &route, &token, &request, Some((&book, deadline)))
        })
        .await
        .map_err(Error::backend)??;
        Ok(())
    }

    fn try_ack_hold(
        &self,
        guard: &Guard,
        route: &GuardRoute,
        token: &str,
        request: &str,
        waited: Option<(&Arc<GuardBook>, Instant)>,
    ) -> Result<AckAttempt, Error> {
        let fence = self.fence.lock().map_err(|_| Error::not_ready())?;
        let live = self.guards.borrow();
        let _route = route.check(guard)?;
        let registration = live_registration(&live, guard).ok_or_else(Error::denied)?;
        if waited.is_none() {
            if let Some(fleet) = fence.answer.as_ref().and_then(Option::as_deref) {
                self.store
                    .permission_recovery_debt_resync(
                        fleet,
                        &guard.debt_guard(),
                        Some(request),
                        true,
                    )
                    .map_err(Error::backend)?;
            }
        }
        let book = self
            .checked_guard_book(&fence, &guard.module, registration, token)?
            .ok_or_else(Error::not_ready)?;
        if waited.is_some_and(|(expected, deadline)| {
            !Arc::ptr_eq(&book, expected) || Instant::now() >= deadline
        }) {
            return Err(Error::not_ready());
        }
        let progress = book.progress.subscribe();
        if !progress.borrow().sent {
            return if waited.is_none() && progress.borrow().pending != 0 {
                Ok(AckAttempt::Emitting(book, progress))
            } else {
                Err(Error::not_ready())
            };
        }
        let run = self.ack_run(registration);
        let ack = book.scope.ack(guard, &run);
        let resync = self.active().is_some_and(|lease| {
            !lease.cancelled.is_cancelled()
                && lease.generation == fence.generation
                && lease.id == ack.fleet
        });
        match self
            .store
            .permission_recovery_ack_guard(&ack, resync)
            .map_err(Error::backend)?
        {
            RecoveryGuardAckWrite::StaleBook => return Err(Error::not_ready()),
            RecoveryGuardAckWrite::AlreadyRecorded => {}
            RecoveryGuardAckWrite::Recorded => {
                if resync {
                    self.name_resync(guard, Some(request.to_owned()));
                    self.recut();
                }
                self.signal();
            }
        }
        Ok(AckAttempt::Recorded)
    }

    fn checked_guard_book(
        &self,
        fence: &Fence,
        module: &str,
        registration: Uuid,
        token: &str,
    ) -> Result<Option<Arc<GuardBook>>, Error> {
        let books = self.recovery_books.lock().map_err(|_| Error::not_ready())?;
        Ok(books
            .get(module)
            .filter(|book| {
                book.scope.registration == registration
                    && book.scope.token == token
                    && book.scope.generation == fence.book_generation
                    && fence.answer.as_ref().and_then(Option::as_deref) == Some(&book.scope.fleet)
            })
            .cloned())
    }

    fn ack_run(&self, registration: Uuid) -> String {
        format!("{}:{registration}", self.recovery_run)
    }

    #[cfg(test)]
    pub(super) fn guard_ack_waiting(&self, module: &str) -> bool {
        self.recovery_books
            .lock()
            .unwrap()
            .get(module)
            .is_some_and(|book| book.progress.receiver_count() > 0)
    }

    /// Use from a blocking thread without the fleet fence held. The caller
    /// must still revalidate its complete guard check before relying on it.
    pub fn permission_recovery_guard_acknowledged(
        &self,
        fleet: &str,
        token: &str,
        guard: &Guard,
    ) -> bool {
        let Ok(fence) = self.fence.lock() else {
            return false;
        };
        let live = self.guards.borrow();
        let Some(current) = live
            .get(&guard.module)
            .filter(|current| current.pin == guard.pin)
        else {
            return false;
        };
        let Some(registration) = current.recovery_registration else {
            return false;
        };
        let Ok(Some(book)) = self.checked_guard_book(&fence, &current.module, registration, token)
        else {
            return false;
        };
        book.scope.fleet == fleet
            && book.progress.borrow().sent
            && self
                .store
                .permission_recovery_has_guard_ack(
                    &book.scope.ack(guard, &self.ack_run(registration)),
                )
                .unwrap_or(false)
    }
}

impl BookScope {
    fn ack<'a>(&'a self, guard: &'a Guard, run: &'a str) -> RecoveryGuardAck<'a> {
        RecoveryGuardAck {
            fleet: &self.fleet,
            membership: &self.membership,
            token: &self.token,
            module: &guard.module,
            incarnation: &guard.pin.incarnation,
            spawn: guard.pin.spawn,
            carrier_run: run,
        }
    }
}
