use std::{pin::Pin, sync::Arc};

use async_trait::async_trait;
use fed_core::{
    frame::{CallFrameKind, CallSurface},
    remote_pair_batch::{
        EmptyReply, OfferAcceptParams, OfferReportParams, OfferWatchParams, OfferWatchReply,
    },
};
use futures_util::{Stream, StreamExt};
use serde::Serialize;

use crate::{ChangeOrder, ClientCoordinator, ClientStore, OriginRequest, OriginSession};

const MODULE: &str = "callosum";
const WATCH: &str = "callosum.remote_pairing_offer_watch";
const ACCEPT: &str = "callosum.remote_pairing_offer_accept";
const REPORT: &str = "callosum.remote_pairing_offer_report";
const CALL_DEADLINE_MS: u64 = 10_000;

/// A batch operation failed on the device's authenticated route to the confirmer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchChannelError {
    /// The route was closed or the operation's result was lost.
    Closed,
    /// The peer refused the operation.
    Refused,
    /// A message did not match the batch wire contract.
    Protocol,
}

impl std::fmt::Display for BatchChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "remote pairing batch channel: {self:?}")
    }
}

impl std::error::Error for BatchChannelError {}

/// The ordered watch from one authenticated confirmer channel. Do not reconnect
/// or replay the watch on a successor channel.
pub type BatchWatch =
    Pin<Box<dyn Stream<Item = Result<OfferWatchReply, BatchChannelError>> + Send>>;

/// Transport for the device-facing operations on an authenticated confirmer.
/// Desktop apps implement this for their local route to the daemon. The runner
/// supplies the capability from the local open reply in all three params types.
/// Implementations must reject invalid wire payloads before yielding typed notices.
#[async_trait]
pub trait BatchChannel: Send + Sync {
    /// Open the offer watch. The first state may arrive later, after the person
    /// approves on the confirming computer.
    async fn watch(&self, params: OfferWatchParams) -> Result<BatchWatch, BatchChannelError>;

    /// Send the complete accept partition; success is the empty-object reply.
    async fn accept(&self, params: OfferAcceptParams) -> Result<(), BatchChannelError>;

    /// Submit one completed exchange; verdicts arrive only on the watch.
    async fn report(&self, params: OfferReportParams) -> Result<(), BatchChannelError>;
}

pub(super) struct PairedChannel<S> {
    pub(super) engine: Arc<ClientCoordinator<S>>,
    pub(super) session: OriginSession,
}

impl<S: ClientStore> PairedChannel<S> {
    async fn admitted(&self) -> bool {
        match self.session.leaf_peer {
            Some(peer) => {
                self.engine.leaf_peer_admitted(peer).await && self.session.accepting_calls()
            }
            None => false,
        }
    }

    async fn mutate(
        &self,
        method: &str,
        params: impl Serialize + Send,
    ) -> Result<(), BatchChannelError> {
        if !self.admitted().await {
            return Err(BatchChannelError::Closed);
        }
        #[derive(Serialize)]
        struct Call<'a, P> {
            method: &'a str,
            params: P,
        }
        let body = serde_json::to_vec(&Call { method, params })
            .map_err(|_| BatchChannelError::Protocol)?;
        let request = OriginRequest::Unary {
            surface: CallSurface::Management,
            body,
        };
        let order = ChangeOrder::InTurn(MODULE.to_owned());
        let terminal = self
            .engine
            .call_mutating(&self.session, MODULE, request, order, CALL_DEADLINE_MS)
            .await
            .map_err(|_| BatchChannelError::Closed)?;
        if terminal.kind != CallFrameKind::Response {
            return Err(BatchChannelError::Refused);
        }
        if terminal.binary || serde_json::from_slice::<EmptyReply>(&terminal.body).is_err() {
            return Err(BatchChannelError::Protocol);
        }
        Ok(())
    }
}

#[async_trait]
impl<S: ClientStore> BatchChannel for PairedChannel<S> {
    async fn watch(&self, params: OfferWatchParams) -> Result<BatchWatch, BatchChannelError> {
        if params.capability.is_some() || !self.admitted().await {
            return Err(BatchChannelError::Refused);
        }
        let body = serde_json::to_vec(&params).map_err(|_| BatchChannelError::Protocol)?;
        let watch = self
            .session
            .open_watch(MODULE, WATCH, body)
            .await
            .map_err(|_| BatchChannelError::Closed)?;
        let session = self.session.clone();
        Ok(Box::pin(
            watch
                .take_until(async move { session.watches.retiring().await })
                .map(|body| {
                    let body = body.map_err(|_| BatchChannelError::Closed)?;
                    serde_json::from_slice(&body).map_err(|_| BatchChannelError::Protocol)
                }),
        ))
    }

    async fn accept(&self, params: OfferAcceptParams) -> Result<(), BatchChannelError> {
        if params.capability.is_some() {
            return Err(BatchChannelError::Protocol);
        }
        self.mutate(ACCEPT, params).await
    }

    async fn report(&self, params: OfferReportParams) -> Result<(), BatchChannelError> {
        if params.capability.is_some() {
            return Err(BatchChannelError::Protocol);
        }
        self.mutate(REPORT, params).await
    }
}
