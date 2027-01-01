//! Client side of callosum's peer protocol, for devices that dial peers without
//! serving requests.
//!
//! `daemon-host` is for trusted hosts only; it exposes raw relay setup and
//! registry transactions that skip the leaf client's checks on which peers are
//! paired, revoked or allowed to open a relay. It also exposes `internet`, the
//! settings for connections to the internet.
//!
//! `own-networks` is for apps on computers; it adds `own_networks`, which
//! reads the networks that the computer is in.
//!
//! `store-tests` is for an app's own tests only; it adds `store_rules`, the
//! tests that the app's store must pass.

#![forbid(unsafe_code)]

pub mod account_deletion;
pub mod added_computer;
pub mod approvals;
pub mod capabilities;
pub mod control;
mod coordinator;
pub mod device_copy;
pub mod device_name;
/// Shared dial and hello mechanisms for hosts that own their session driver.
pub mod dial;
pub mod enrollment;
#[cfg(feature = "daemon-host")]
pub mod internet;
#[cfg(not(feature = "daemon-host"))]
mod internet;
mod leaf_dialer;
mod leaf_session;
mod leave_computer;
mod link_check;
mod link_status;
mod origin;
#[cfg(feature = "own-networks")]
mod own_networks;
pub mod proof;
pub mod qr_pairing;
mod race;
mod recovery;
mod relay_pipe;
pub mod remote_pairing;
pub mod renewal;
mod routed;
mod store;
#[cfg(any(test, feature = "store-tests"))]
pub mod store_rules;
mod terminal;
mod watch;
mod work;

/// Verifies the list of signing keys that [`enrollment::SigningKeyList`] returns.
pub use cortexkit_trust;

pub use coordinator::{
    check_feature_stability, ClientCoordinator, CoordinatorError, OriginSession,
};
pub use cortexkit_tls::proxy::{Provided as ProvidedProxy, ProxyError};
pub use fed_core::app_version::{AppVersion, BadAppVersion};
pub use fed_core::catalog::{WireExecutionMode as ToolExecutionMode, WireOpKind as OperationKind};
pub use fed_core::causes::Cause;
pub use fed_core::cpair::MachineId;
pub use fed_core::session::OlderSide;
pub use internet::provide_proxy;
pub use leaf_dialer::{LeafDialConfig, ReconnectingSession, TargetRelayPairing};
pub use leaf_session::LeafSessionError;
pub use leave_computer::{LeaveComputerError, LeaveComputerOutcome};
pub use link_check::LinkCheck;
pub use link_status::{AwayReason, LinkStatus};
pub use origin::{
    classify_call, AppliedCatalog, AppliedModule, AppliedOperation, AppliedTool, CallMutability,
    ChangeOrder, OperationDelivery, OriginCallError, OriginRequest, UnknownCause,
};
#[cfg(feature = "own-networks")]
pub use own_networks::own_networks;
pub use recovery::{
    advance_watermark, follow_live_effect, pending_status_queries, reconcile_live_effect,
    reconcile_peer, route_status_reply, Asked, LiveFollowUp, LiveReconcile, PendingStatusQueries,
    ReconcileResult, RecoveryAccounting, RecoveryContext, RecoveryPermit, RecoveryPoisonLatch,
    RecoverySettlement, RecoveryWaiters, StatusQueryAnswer, EFFECT_STATUS_CONCURRENT_LIMIT,
    EFFECT_STATUS_RATE_PER_SECOND,
};
#[cfg(feature = "daemon-host")]
pub use relay_pipe::{initiate_relay_noise, open_relay_pipe};
pub use relay_pipe::{map_relay_noise_error, RelayCarrier, RelayDialError, RelayPipeStage};
pub use store::{
    credential_pin_digest, read_epoch_watermark, ClientStore, CredentialStore, PeerEpoch,
    SendLogRow, SendLogState, SettlementTransition, StoreError, StoreIdentity,
    UnrecordedSettlement,
};
pub use terminal::{
    ledgered_terminal_disposition, nonsettling_terminal, settles_on_live_session,
    LedgeredTerminalDisposition, MutationVerdict, Terminal,
};
pub use watch::{Watch, WatchEnd, WatchError, WatchSession};

/// A computer named in a cause. Use its machine ID if you have it, otherwise
/// use its fingerprint. A display name is optional.
#[derive(Clone, Debug)]
pub struct CauseTarget<'a> {
    id: std::borrow::Cow<'a, str>,
    name: Option<&'a str>,
}

impl<'a> CauseTarget<'a> {
    pub fn new(id: impl Into<std::borrow::Cow<'a, str>>, name: Option<&'a str>) -> Self {
        Self {
            id: id.into(),
            name,
        }
    }

    pub fn from_public_key(key: &fed_core::identity::PublicKey, name: Option<&'a str>) -> Self {
        Self::new(key.fingerprint(), name)
    }

    fn value(&self) -> fed_core::causes::Value {
        fed_core::causes::target(&self.id, self.name)
    }
}

#[cfg(test)]
extern crate self as cortexkit_fed_client;

#[cfg(test)]
#[path = "exactly_once_tests/mod.rs"]
mod exactly_once;

#[cfg(test)]
#[path = "../../fed-module/tests/support/hybrid_tls.rs"]
mod hybrid_tls;

#[cfg(feature = "test-probes")]
#[doc(hidden)]
pub mod test_probes {
    pub use crate::recovery::{
        advance_watermark, owned_row_action, settle_recorded, settle_state, EffectStatusQueryPacer,
        OwnedRowAction, TestRecoveryProbe,
    };
    pub use crate::relay_pipe::{
        connect_relay_carrier_with_ready_deadline, known_close_reason, relay_pipe_url,
        relay_pop_deadline, relay_setup_deadline, relay_websocket_config, setup_stage_deadline,
        RELAY_CONNECT_TIMEOUT, RELAY_POP_TIMEOUT,
    };
}
