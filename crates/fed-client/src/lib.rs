//! Client-side federation for devices that dial peers without serving requests.

#![forbid(unsafe_code)]

pub mod control;
mod coordinator;
pub mod enrollment;
mod leaf_session;
mod origin;
mod recovery;
pub mod renewal;
mod store;
mod terminal;
mod watch;
mod work;

pub use coordinator::{
    check_feature_stability, ClientCoordinator, CoordinatorError, OriginMutation, OriginSession,
};
pub use leaf_session::LeafSessionError;
pub use origin::{classify_call, CallMutability, OriginCallError, OriginRequest};
pub use recovery::{
    pending_status_queries, reconcile_peer, route_status_reply, PendingStatusQueries,
    ReconcileResult, RecoveryAccounting, RecoveryContext, RecoveryPermit, RecoverySettlement,
    RecoveryWaiters, StatusQueryAnswer, EFFECT_STATUS_CONCURRENT_LIMIT,
    EFFECT_STATUS_RATE_PER_SECOND,
};
pub use store::{
    credential_pin_digest, read_epoch_watermark, ClientStore, CredentialStore, PeerEpoch,
    SendLogRow, SendLogState, SettlementTransition, StoreError, StoreIdentity,
    UnrecordedSettlement,
};
pub use terminal::{
    ledgered_terminal_disposition, nonsettling_terminal, LedgeredTerminalDisposition, Terminal,
};
pub use watch::{Watch, WatchError, WatchSession};

#[cfg(feature = "test-probes")]
#[doc(hidden)]
pub mod test_probes {
    pub use crate::recovery::{
        advance_watermark, owned_row_action, settle_recorded, settle_state, EffectStatusQueryPacer,
        OwnedRowAction, TestRecoveryProbe,
    };
}
