use super::*;

#[derive(Debug)]
/// Why a rendezvous control session stopped.
pub enum ControlError {
    /// There is no local enrollment yet, rather than a broken credential.
    NotEnrolled,
    /// The local credential file or the token in it cannot be used. Retrying
    /// cannot fix it, so it counts as a deterministic refusal.
    LocalCredential(String),
    /// A control frame or socket operation violated the protocol.
    Protocol(String),
    /// The socket could not reach the service through the computer's proxy.
    Proxy(cortexkit_tls::proxy::ProxyError),
    /// The authenticated body could not be decoded.
    SignedPayloadParse(MessageError),
    /// A rendezvous message could not be encoded or decoded.
    Message(fed_core::rdv::MessageError),
    /// The server used a different signing key from the pinned one.
    AccountKeyMismatch,
    /// The received tombstone must be delivered again.
    TombstoneNotDurable,
    /// The snapshot could not be applied durably.
    RegistrySnapshotNotDurable,
    /// The registry change could not be applied durably.
    RegistryDeltaNotDurable,
    /// The serving host could not durably mark its roster for resync.
    RosterResyncNotDurable,
    /// The server sequence needs a fresh snapshot barrier.
    SequenceViolation,
    /// The blocking persistence or serving operation failed.
    Store(crate::StoreError),
    /// The blocking worker did not complete normally.
    Worker(tokio::task::JoinError),
    /// Writing the control frame exceeded its deadline.
    ControlWriteTimeout,
    /// The service stopped answering the WebSocket heartbeat.
    ControlPongStale,
    /// The service permanently refused the candidate advertisement.
    CandidateUpdateRefused(String),
    /// The service said the bearer expired.
    CredentialExpired,
    /// The account is gone; the session must not retry with its credential.
    Terminal(TerminalReason),
    /// The service refused this device: close 4001 (revoked), a close 4003
    /// other than credential expiry, or HTTP 401 or 403 on the upgrade.
    /// The label is built from the code alone, never from server text.
    ServerRefused(&'static str),
    /// This library and the service share no version of their protocol (HTTP
    /// 426 on the upgrade). [`OlderSide::Us`] means that the app needs an update.
    NoCommonVersion(OlderSide),
    /// A signed control frame failed verification against the pinned account
    /// key. The frame is dropped and the session closes.
    BadSignature(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DeterministicRefusalReason {
    SignedPayload(MessageError),
    CandidateUpdate(String),
    LocalCredential(String),
    ServerRefused(&'static str),
    NoCommonVersion,
    BadSignature,
}

#[derive(Debug, Default)]
pub struct ConsecutiveDeterministicRefusal {
    reason: Option<DeterministicRefusalReason>,
    count: usize,
}

impl ConsecutiveDeterministicRefusal {
    pub fn observe(&mut self, error: &ControlError) -> bool {
        let reason = match error {
            ControlError::SignedPayloadParse(error) => {
                Some(DeterministicRefusalReason::SignedPayload(error.clone()))
            }
            ControlError::CandidateUpdateRefused(message) => {
                Some(DeterministicRefusalReason::CandidateUpdate(message.clone()))
            }
            ControlError::LocalCredential(message) => {
                Some(DeterministicRefusalReason::LocalCredential(message.clone()))
            }
            ControlError::ServerRefused(label) => {
                Some(DeterministicRefusalReason::ServerRefused(label))
            }
            ControlError::NoCommonVersion(_) => Some(DeterministicRefusalReason::NoCommonVersion),
            // Verification detail can vary between frames; any repeated bad
            // signature is the same operator-visible problem.
            ControlError::BadSignature(_) => Some(DeterministicRefusalReason::BadSignature),
            _ => None,
        };
        let Some(reason) = reason else {
            self.reason = None;
            self.count = 0;
            return false;
        };

        if self.reason.as_ref() == Some(&reason) {
            self.count += 1;
        } else {
            self.reason = Some(reason);
            self.count = 1;
        }
        self.count >= DETERMINISTIC_REFUSAL_THRESHOLD
    }

    pub fn reset(&mut self) {
        self.reason = None;
        self.count = 0;
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "rendezvous control store: {error}"),
            Self::Worker(error) => write!(f, "blocking control work failed: {error}"),
            Self::CredentialExpired => write!(
                f,
                "rendezvous device credential expired; replace the credential"
            ),
            Self::Terminal(TerminalReason::AccountDeleted) => {
                write!(f, "the rendezvous account was deleted")
            }
            Self::Terminal(reason) => write!(f, "rendezvous credential stopped: {reason:?}"),
            Self::NotEnrolled => write!(f, "this computer is not enrolled"),
            Self::LocalCredential(e) => write!(f, "{e}"),
            Self::ServerRefused(label) => write!(f, "rendezvous refused this device: {label}"),
            Self::NoCommonVersion(OlderSide::Us) => {
                write!(f, "rendezvous no longer speaks this program's version")
            }
            Self::NoCommonVersion(OlderSide::Them) => {
                write!(f, "rendezvous doesn't speak this program's version yet")
            }
            Self::BadSignature(e) => write!(f, "bad signed rendezvous message: {e}"),
            Self::Protocol(e) => write!(f, "{e}"),
            Self::Proxy(error) => f.write_str(crate::internet::proxy_failure(error)),
            Self::SignedPayloadParse(e) => write!(f, "signed payload parse: {e}"),
            Self::Message(e) => write!(f, "{e}"),
            Self::AccountKeyMismatch => write!(f, "account signing key mismatch"),
            Self::TombstoneNotDurable => {
                write!(
                    f,
                    "tombstone append was not durable; reconnecting for redelivery"
                )
            }
            Self::RegistrySnapshotNotDurable => write!(
                f,
                "authoritative registry snapshot application failed; reconnecting for replay"
            ),
            Self::RegistryDeltaNotDurable => write!(
                f,
                "authoritative registry delta application failed; reconnecting for replay"
            ),
            Self::RosterResyncNotDurable => write!(
                f,
                "mandatory org roster resync mark failed; reconnecting fail-closed"
            ),
            Self::SequenceViolation => {
                write!(f, "rendezvous server sequence requires a fresh barrier")
            }
            Self::ControlWriteTimeout => {
                write!(f, "rendezvous control websocket write timed out")
            }
            Self::ControlPongStale => {
                write!(f, "rendezvous control websocket pong became stale")
            }
            Self::CandidateUpdateRefused(message) => {
                write!(f, "rendezvous refused candidate_update: {message}")
            }
        }
    }
}

impl std::error::Error for ControlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Proxy(error) => Some(error),
            _ => None,
        }
    }
}
