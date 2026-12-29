//! One-shot departure from a computer whose pin the app has hidden.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use fed_core::{
    frame::{CallFrameKind, CallSurface},
    profile::{MAX_DEADLINE_MS, MIN_DEADLINE_MS},
    rdv::lower_pubkey_initiates,
    session::{HelloError, RECIPIENT_TOMBSTONED_BYE},
    strict_json,
};
use serde_json::{json, Value};
use tokio::time::{timeout_at, Instant};
use tokio_util::sync::CancellationToken;

use crate::{
    leaf_session::LeafExit, work::Work, ClientCoordinator, ClientStore, CoordinatorError,
    LeafDialConfig, LeafSessionError, MutationVerdict, OriginCallError, OriginRequest,
    OriginSession, Terminal,
};

const MODULE: &str = "callosum";
const METHOD: &str = "callosum.phone_leave";

/// What one departure attempt established. No outcome starts a retry.
#[derive(Debug)]
#[non_exhaustive]
pub enum LeaveComputerOutcome {
    /// The computer returned the recorded empty success object.
    Confirmed,
    /// The computer recorded a refusal because this pairing ID is no longer current.
    PairingChanged,
    /// The authenticated computer said it no longer admits this phone. This
    /// does not tell whether this attempt ran or caused the removal.
    RemovedByComputer,
    /// The current session or catalog does not support this mutation. Nothing was sent.
    Unsupported,
    /// The departure was not dispatched.
    Failed(LeaveComputerError),
    /// There is no proof that the departure succeeded or that it did not run.
    /// Do not treat this as permission to send another mutation.
    Unknown(LeaveComputerError),
}

/// Why a departure could not be confirmed.
#[derive(Debug)]
#[non_exhaustive]
pub enum LeaveComputerError {
    /// The original pairing ID was not 1–128 printable ASCII bytes.
    InvalidPairingId,
    /// `deadline_ms` is outside the normal call deadline range.
    InvalidDeadline,
    /// The caller's budget elapsed before the mutation started.
    Deadline,
    /// The coordinator was not configured with [`ClientCoordinator::with_proof`].
    ProofRequired,
    /// The caller requested cancellation. A queued mutation may already have run.
    Cancelled,
    /// The peer is busy, the coordinator stopped, or its work failed.
    Coordinator(CoordinatorError),
    /// An ordinary leaf session could not be established.
    Dial(LeafSessionError),
    /// Catalog readiness, mutation queueing, or durable settlement failed.
    Call(OriginCallError),
    /// The peer returned a terminal other than a confirmed departure or pairing change.
    Terminal {
        /// The unmodified peer terminal.
        terminal: Terminal,
        /// What the terminal and durable settlement proved about dispatch.
        verdict: MutationVerdict,
    },
}

/// Tracks only a departure's own tasks, while they are still owned by the
/// coordinator for shutdown. Join them before releasing the peer reservation.
#[derive(Default)]
pub(crate) struct DepartureDial {
    pub(crate) work: Arc<Work>,
    removed: AtomicBool,
}

impl DepartureDial {
    pub(crate) fn note_removal(&self) {
        self.removed.store(true, Ordering::Release);
    }

    pub(crate) fn removed(&self) -> bool {
        self.removed.load(Ordering::Acquire)
    }
}

impl<S: ClientStore> ClientCoordinator<S> {
    /// Tell a hidden, still-pinned computer to remove this phone's original pairing.
    ///
    /// Save `pairing_id` while paired. Pass that exact computer-local ID, not
    /// a fresh lookup, a device ID, or an account ID. First close and join the
    /// normal link and keep the pin out of the UI and normal traffic. Until
    /// departure completes or the app's 30-day expiry, leave the pin in the
    /// store without tombstoning it, keep the app proof configured, and retain
    /// the send log that lets ordinary recovery settle earlier mutations. This
    /// call does not change local trust. The computer verifies the app proof
    /// to decide whether the caller is a genuine release build of the phone app.
    ///
    /// One ordinary leaf dial uses relay only when the phone's public key
    /// sorts before the computer's, and direct only when it sorts after. The
    /// helper sends at most one mutation on the authenticated session, and only
    /// when its current catalog lists the operation as a unary mutation. The
    /// session is never exposed to the app.
    /// It refuses to open while the coordinator has another link or attempt
    /// for the peer. `deadline_ms` budgets setup and the call together and uses
    /// the normal wire bounds; verdict handling and cleanup can finish later.
    ///
    /// Cancel with `cancel` and await this call before re-pair, expiry, or
    /// sign-out. Dropping the future requests cancellation, but is not a join.
    /// Serialize those actions and removal attempts across coordinator
    /// instances, too. Cancellation cannot recall a mutation already sent.
    pub async fn leave_computer(
        self: &Arc<Self>,
        config: &LeafDialConfig,
        pairing_id: &str,
        deadline_ms: u64,
        cancel: &CancellationToken,
    ) -> LeaveComputerOutcome {
        use LeaveComputerError as Error;
        use LeaveComputerOutcome::{Failed, Unknown};

        if !(1..=128).contains(&pairing_id.len())
            || !pairing_id.bytes().all(|byte| (b' '..=b'~').contains(&byte))
        {
            return Failed(Error::InvalidPairingId);
        }
        if !(MIN_DEADLINE_MS..=MAX_DEADLINE_MS).contains(&deadline_ms) {
            return Failed(Error::InvalidDeadline);
        }
        if self.proof.is_none() {
            return Failed(Error::ProofRequired);
        }
        if cancel.is_cancelled() {
            return Failed(Error::Cancelled);
        }
        let phone = config.identity.public_key();
        let mut config = config.clone();
        if lower_pubkey_initiates(phone, config.peer) {
            config.direct = Default::default();
        } else if lower_pubkey_initiates(config.peer, phone) {
            config.relay = None;
        } else {
            return Failed(Error::Dial(LeafSessionError::NoCandidates));
        }
        let reservation = match self.reserve_departure_leaf(config.peer) {
            Ok(reservation) => reservation,
            Err(error) => return Failed(Error::Coordinator(error)),
        };
        let deadline = Instant::now() + Duration::from_millis(deadline_ms);
        let engine = Arc::clone(self);
        let pairing_id = pairing_id.to_owned();
        let cancel = cancel.child_token();
        let _cancel_on_drop = cancel.clone().drop_guard();
        let task = self.work.spawn(async move {
            let _reservation = reservation;
            let departure = Arc::new(DepartureDial::default());
            let outcome = engine
                .try_departure(&config, &pairing_id, deadline, &cancel, &departure)
                .await;
            departure.work.drain().await;
            outcome
        });
        match task {
            Ok(task) => task.await.unwrap_or_else(|error| {
                Unknown(Error::Coordinator(CoordinatorError::TaskFailed(error)))
            }),
            Err(error) => Failed(Error::Coordinator(error)),
        }
    }

    async fn try_departure(
        &self,
        config: &LeafDialConfig,
        pairing_id: &str,
        deadline: Instant,
        cancel: &CancellationToken,
        departure: &Arc<DepartureDial>,
    ) -> LeaveComputerOutcome {
        use LeaveComputerError as Error;
        use LeaveComputerOutcome::{Failed, RemovedByComputer};

        let opened = tokio::select! {
            biased;
            () = cancel.cancelled() => return Failed(Error::Cancelled),
            result = timeout_at(deadline, self.dial_leaf_attempt(config, &config.direct, None, Some(departure))) => result,
        };
        let (session, routed) = match opened {
            Ok(Ok(opened)) => opened,
            Ok(Err(LeafSessionError::Hello(HelloError::PeerBye { code })))
                if code == RECIPIENT_TOMBSTONED_BYE =>
            {
                return RemovedByComputer
            }
            // An authenticated goodbye after hello can end setup during recovery.
            _ if departure.removed() => return RemovedByComputer,
            Ok(Err(error)) => return Failed(Error::Dial(error)),
            Err(_) => return Failed(Error::Deadline),
        };
        let session = DepartureSession(session);
        let outcome = self
            .send_departure(&session.0, pairing_id, deadline, cancel, &departure.work)
            .await;
        drop(session);
        if matches!(routed.await, Ok(LeafExit::RemovedByComputer))
            && !matches!(
                outcome,
                LeaveComputerOutcome::Confirmed
                    | LeaveComputerOutcome::PairingChanged
                    | Failed(Error::Cancelled)
                    | LeaveComputerOutcome::Unknown(Error::Cancelled)
            )
        {
            return RemovedByComputer;
        }
        outcome
    }

    async fn send_departure(
        &self,
        session: &OriginSession,
        pairing_id: &str,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: &Arc<Work>,
    ) -> LeaveComputerOutcome {
        use LeaveComputerError as Error;
        use LeaveComputerOutcome::{Failed, Unknown};

        tokio::select! {
            biased;
            () = cancel.cancelled() => return Failed(Error::Cancelled),
            () = self.work.stopping() => return Failed(Error::Coordinator(CoordinatorError::Stopped)),
            ready = timeout_at(deadline, session.wait_for_catalog_change(None)) => match ready {
                Ok(Ok(_)) => {},
                Ok(Err(error)) => return Failed(Error::Call(error)),
                Err(_) => return Failed(Error::Deadline),
            },
        }
        let remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if remaining_ms < MIN_DEADLINE_MS {
            return Failed(Error::Deadline);
        }
        let input = OriginRequest::Unary {
            surface: CallSurface::Management,
            body: json!({"method": METHOD, "params": {"pairing_id": pairing_id}})
                .to_string()
                .into_bytes(),
        };
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => return Unknown(Error::Cancelled),
            verdict = self.call_listed_mutation_with_verdict(session, MODULE, input, remaining_ms, scope) => verdict,
        };
        departure_outcome(result)
    }
}

struct DepartureSession(OriginSession);

impl Drop for DepartureSession {
    fn drop(&mut self) {
        self.0.close();
    }
}

fn departure_outcome(
    result: Result<(Terminal, MutationVerdict), OriginCallError>,
) -> LeaveComputerOutcome {
    use LeaveComputerError as Error;
    use LeaveComputerOutcome::{Confirmed, Failed, PairingChanged, Unknown, Unsupported};

    let (terminal, verdict) = match result {
        Ok(result) => result,
        Err(
            OriginCallError::NotMutating
            | OriginCallError::SurfaceUnsupported
            | OriginCallError::Coordinator(CoordinatorError::EffectsUnsupported),
        ) => return Unsupported,
        Err(error) if error.verdict() == MutationVerdict::DidNotRun => {
            return Failed(Error::Call(error))
        }
        Err(error) => return Unknown(Error::Call(error)),
    };
    if verdict == MutationVerdict::Ran && !terminal.binary {
        if let Ok(Value::Object(body)) = strict_json::parse(&terminal.body) {
            match terminal.kind {
                CallFrameKind::Response if body.is_empty() => return Confirmed,
                CallFrameKind::Error
                    if body.get("code").and_then(Value::as_str) == Some("pairing_changed")
                        && body.get("message").is_some_and(Value::is_string) =>
                {
                    return PairingChanged
                }
                _ => {}
            }
        }
    }
    let error = Error::Terminal { terminal, verdict };
    if verdict == MutationVerdict::DidNotRun {
        Failed(error)
    } else {
        Unknown(error)
    }
}
