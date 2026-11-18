//! Client-side federation for devices that dial peers without serving requests.

#![forbid(unsafe_code)]

mod coordinator;
mod origin;
mod recovery;
mod store;
mod terminal;
mod work;

pub use coordinator::{
    check_feature_stability, ClientCoordinator, CoordinatorError, OriginMutation, OriginSession,
};
pub use origin::{classify_call, CallMutability, OriginCallError, OriginRequest};
pub use recovery::{
    pending_status_queries, reconcile_peer, PendingStatusQueries, ReconcileResult,
    RecoveryAccounting, RecoveryContext, RecoveryPermit, RecoverySettlement, RecoveryWaiters,
    StatusQueryAnswer, EFFECT_STATUS_CONCURRENT_LIMIT, EFFECT_STATUS_RATE_PER_SECOND,
};
pub use store::{
    read_epoch_watermark, ClientStore, PeerEpoch, SendLogRow, SendLogState, SettlementTransition,
    StoreError, StoreIdentity, UnrecordedSettlement,
};
pub use terminal::{
    ledgered_terminal_disposition, nonsettling_terminal, LedgeredTerminalDisposition, Terminal,
};

#[cfg(feature = "test-probes")]
#[doc(hidden)]
pub mod test_probes {
    pub use crate::recovery::{
        advance_watermark, owned_row_action, settle_recorded, settle_state, EffectStatusQueryPacer,
        OwnedRowAction, TestRecoveryProbe,
    };
}
