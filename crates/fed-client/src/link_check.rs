//! Checking on request whether a connection still works.

use std::{sync::Arc, time::Duration};

use fed_core::{session::EchoError, time::LastHeard};

use crate::OriginSession;

/// How long the computer has to answer an echo request while no long frame
/// arrives from it.
pub(crate) const ECHO_WAIT: Duration = Duration::from_millis(1500);
/// How long a check may take at most. If parts of a long frame still arrive
/// then, the connection works.
pub(crate) const ECHO_LIMIT: Duration = Duration::from_secs(10);

/// What a check of a connection led to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkCheck {
    /// The other side answered, or a large reply was still arriving at the end
    /// of the check. The connection stays.
    Kept,
    /// There is no working connection. A new attempt has begun, or begins as
    /// soon as the one already under way fails.
    Dialing,
    /// The link connects no more: it has ended for good, or your app closed it.
    /// [`ReconnectingSession::status`](crate::ReconnectingSession::status) tells
    /// which.
    Ended,
}

/// How long ago the computer was heard on a session, sleep included.
#[derive(Clone)]
pub(crate) struct Liveness {
    pub(crate) last_heard: Arc<LastHeard>,
    /// Silence after which the computer has given the session up as well.
    pub(crate) stale_after: Duration,
}

/// Whether the computer proves that `session` still works.
pub(crate) async fn session_works(session: &OriginSession) -> bool {
    if session
        .liveness
        .as_ref()
        .is_some_and(|liveness| liveness.last_heard.age() > liveness.stale_after)
    {
        return false;
    }
    match session.handle.echo(ECHO_WAIT, ECHO_LIMIT).await {
        Ok(()) => true,
        // An older computer can't prove anything, so a new connection is the
        // only way to know.
        Err(error @ (EchoError::Unsupported | EchoError::Unanswered)) => {
            tracing::debug!(target: "fed_client", %error, "checked leaf session gets replaced");
            false
        }
        Err(EchoError::Replaced | EchoError::Closed) => false,
    }
}
