//! The account-scoped rendezvous control WebSocket. This connection is
//! independent of the encrypted sessions between devices.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt,
    sync::{Arc, LazyLock},
    time::Duration,
};

use async_trait::async_trait;
use fed_core::{
    identity::{CloudSigner, IdentityProvider, PublicKey},
    profile::RendezvousConfig,
    rdv::{
        canonical_json, parse_server_message,
        parse_signed_payload_value_tolerating_oversized_snapshot_rows, prove_hello_context,
        verify_payload_signature, AccountSigningKeyPin, Candidate, CandidateUpdate, ChallengeBody,
        ClientMessage, ConnectAccept, ConnectRequest, DecimalString, DeviceJoinedAck,
        EnvelopeVerificationError, Hello, HelloPopContext, LanCandidate, LocalTombstoneRecord,
        MessageError, PublicCandidate, RawSignedEnvelope, Refusal, RegistryRow, RelayOpen,
        ServerMessage, SignedPayload, TombstoneAck,
    },
    session::OlderSide,
};
use futures_util::{FutureExt, Sink, SinkExt, Stream, StreamExt};
use rand::Rng;
use serde::Deserialize;
use serde_json::Value;
use tokio::{
    sync::watch,
    time::{sleep, sleep_until, Instant},
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        client::IntoClientRequest,
        http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL},
        protocol::frame::coding::CloseCode,
        Message,
    },
};
use tokio_util::sync::CancellationToken;

use crate::renewal::{CheckOutcome, Renewal, TerminalReason, Withdrawal};

mod check;
pub(crate) mod engine;
mod error;
mod peer_online;
mod registry;
mod relay;
mod signaling;
pub(crate) mod state;
pub(crate) mod wire;

pub use engine::{
    ControlClient, ControlCredential, ControlCredentials, ControlHooks, ControlStatus,
};
pub use error::ControlError;
pub use registry::{
    account_binding_for_pin, RegistryMirror, RegistryStore, RegistryUpdate, RegistryUpdateView,
};
pub use relay::{
    relay_control_channel, RelayControlError, RelayControlHandle, RelayControlReceiver,
    RelayGrantReceipt, RelayGrantTicket,
};
#[cfg(test)]
pub(crate) use relay::{
    relay_control_channel_with_clock, send_relay_open as test_send_relay_open,
    GrantRoute as TestGrantRoute, PendingRelayGrants as TestPendingRelayGrants,
};
pub use wire::decode_device_token_account_id;

use check::{CheckGate, ANSWER_STALENESS, CHECK_WAIT};
use error::*;
use peer_online::PeerOnline;
pub(crate) use peer_online::Seen;
use relay::*;
use signaling::*;
use state::*;
use wire::*;

use fed_core::rdv::message::{MAX_LAN_CANDIDATES, MAX_PUBLIC_CANDIDATES};

// Allow a TCP/TLS upgrade over a slow uplink, but require the already-upgraded
// service to send its challenge promptly.
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_CHALLENGE_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_BARRIER_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const CONTROL_PING_INTERVAL: Duration = Duration::from_secs(30);
const CONTROL_PONG_STALENESS: Duration = Duration::from_secs(10);
const CONTROL_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const CONTROL_BACKOFF_CAP: Duration = Duration::from_secs(60);
// A duplicate device key evicts its old socket within the jittered backoff cap.
// A connection that lasts beyond that cycle resets the backoff.
const CONTROL_HEALTHY_SESSION: Duration = Duration::from_secs(300);
const RDV_SUBPROTOCOL: &str = "rdv-v1";
/// The number in [`RDV_SUBPROTOCOL`].
const RDV_VERSION: u64 = 1;
const ACK_OUTBOX_POLL_INTERVAL: Duration = Duration::from_secs(300);
const ACK_OUTBOX_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const REJECTED_TOKEN_POLL_INTERVAL: Duration = Duration::from_secs(5);
const PENDING_APPROVAL_POLL_INTERVAL: Duration = Duration::from_secs(60);
// Only candidate_update refreshes the service's 24-hour candidate TTL.
const CANDIDATE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const CANDIDATE_UPDATE_RETRY_DEFAULT: Duration = Duration::from_secs(30);
const CANDIDATE_UPDATE_RETRY_FLOOR: Duration = Duration::from_secs(1);
const SELF_ROW_ECHO_TIMEOUT: Duration = Duration::from_secs(3);
const PENDING_RELAY_TTL: Duration = Duration::from_secs(60);
const REQUEST_RETRY_TTL: Duration = Duration::from_secs(60);
const CONNECT_RETRY_PACE: Duration = Duration::from_millis(6_000);
const UNANSWERED_REQUEST_BACKOFF_CAP: Duration = Duration::from_secs(15 * 60);
const MAX_CONNECT_RETRY_PEERS: usize = 50;
const SERVER_CURSOR_WINDOW: usize = 4096;
const DETERMINISTIC_REFUSAL_THRESHOLD: usize = 3;

/// View of a serving host's current candidate advertisement. The control engine
/// stamps its sequence and applies the wire candidate count limits.
pub trait CandidateAdvertisement: Clone + Send + Sync {
    /// The listen port and the candidate lists in publication order.
    fn advertisement(&self) -> (u16, &[LanCandidate], &[PublicCandidate]);
}

impl CandidateAdvertisement for () {
    fn advertisement(&self) -> (u16, &[LanCandidate], &[PublicCandidate]) {
        (0, &[], &[])
    }
}

async fn blocking_control_unit<T: Send + 'static>(
    operation: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ControlError> {
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(ControlError::Worker)
}

#[cfg(feature = "test-probes")]
#[doc(hidden)]
pub mod probes {
    pub use super::engine::{
        backoff_after_session, handle_server_message, handle_signed_payload, is_dial_only_row,
        negotiated_rdv_subprotocol, process_control_message, registry_self_row_capabilities,
        resume_after_credential_expired, run_authenticated_control_session, write_join_acks,
        write_notice_ack, ControlSessionContext, ControlSocketLiveness,
    };
    pub use super::error::ConsecutiveDeterministicRefusal;
    pub use super::registry::QR_BINDING_COMPUTATIONS;
    pub use super::relay::{
        edit_relay_ticket_for_test, relay_ticket_for_test, route_relay_grant_with, send_relay_open,
        GrantRoute, PendingRelayGrants, RelayOpenRequest,
    };
    pub use super::signaling::{
        flush_pending_candidates, lower_pubkey_initiates, mint_offer_nonce,
        retry_pending_candidates, send_candidate_update, send_connect_request,
        send_next_connect_retry, unanswered_request_retry_delay,
    };
    pub use super::state::{CursorAction, FrameDigest, SessionState};
    pub use super::wire::{
        authenticate_signed_payload, control_connect_error, log_dropped_registry_rows,
        message_bytes, parse_control_signed_payload, send_client_message, verify_signed_payload,
        write_control_message, DeviceTokenClaims, ParsedSignedPayload,
    };
    pub const CONTROL_BACKOFF_INITIAL: super::Duration = super::CONTROL_BACKOFF_INITIAL;
    pub const CONTROL_CONNECT_TIMEOUT: super::Duration = super::CONTROL_CONNECT_TIMEOUT;
    pub const CONTROL_CHALLENGE_TIMEOUT: super::Duration = super::CONTROL_CHALLENGE_TIMEOUT;
    pub const CONTROL_BACKOFF_CAP: super::Duration = super::CONTROL_BACKOFF_CAP;
    pub const CONTROL_HEALTHY_SESSION: super::Duration = super::CONTROL_HEALTHY_SESSION;
    pub const CONTROL_PING_INTERVAL: super::Duration = super::CONTROL_PING_INTERVAL;
    pub const CONTROL_PONG_STALENESS: super::Duration = super::CONTROL_PONG_STALENESS;
    pub const CONTROL_WRITE_TIMEOUT: super::Duration = super::CONTROL_WRITE_TIMEOUT;
    pub const ACK_OUTBOX_POLL_INTERVAL: super::Duration = super::ACK_OUTBOX_POLL_INTERVAL;
    pub const CANDIDATE_KEEPALIVE_INTERVAL: super::Duration = super::CANDIDATE_KEEPALIVE_INTERVAL;
    pub const CONNECT_RETRY_PACE: super::Duration = super::CONNECT_RETRY_PACE;
    pub const PENDING_RELAY_TTL: super::Duration = super::PENDING_RELAY_TTL;
    pub const REQUEST_RETRY_TTL: super::Duration = super::REQUEST_RETRY_TTL;
    pub const RDV_SUBPROTOCOL: &str = super::RDV_SUBPROTOCOL;
    pub const SELF_ROW_ECHO_TIMEOUT: super::Duration = super::SELF_ROW_ECHO_TIMEOUT;
    pub const DETERMINISTIC_REFUSAL_THRESHOLD: usize = super::DETERMINISTIC_REFUSAL_THRESHOLD;
    pub const SERVER_CURSOR_WINDOW: usize = super::SERVER_CURSOR_WINDOW;
    pub const UNANSWERED_REQUEST_BACKOFF_CAP: super::Duration =
        super::UNANSWERED_REQUEST_BACKOFF_CAP;
}
