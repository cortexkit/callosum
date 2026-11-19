//! Ordinary sessions on transports already authenticated by the caller.

use std::{fmt, sync::Arc};

use fed_core::{
    frame::FedHeader,
    profile::{DEFAULT_KEEPALIVE_MS, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT},
    session::{
        catalog_header, exchange_leaf_hello, send_hello_refusal_bye, HelloError, HelloParams,
        NegotiatedSession, OutboundFrame, SessionDriver, SessionEvent, SessionHandle,
        FEATURE_EFFECTS_V1, FEATURE_FRAMED_CALLS_V1, FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1,
    },
    share::SessionKind,
    transport::NoiseSession,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};

use crate::{
    coordinator::QUEUE_TIMEOUT, pending_status_queries, route_status_reply, ClientCoordinator,
    ClientStore, CoordinatorError, OriginCallError, OriginSession, PendingStatusQueries,
};

/// Failure to establish an ordinary leaf session on an authenticated transport.
#[derive(Debug)]
pub enum LeafSessionError {
    /// The authenticated hello was refused or could not be exchanged.
    Hello(HelloError),
    /// Store, driver, or recovery work could not complete.
    Coordinator(CoordinatorError),
    /// The peer's catalog could not be applied.
    Catalog(OriginCallError),
    /// A reply or peer session kind was incompatible with this session.
    Protocol,
    /// The transport closed or retired before installation completed.
    SessionClosed,
}

impl fmt::Display for LeafSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello(error) => write!(f, "leaf hello failed: {error}"),
            Self::Coordinator(error) => write!(f, "leaf session setup failed: {error}"),
            Self::Catalog(error) => write!(f, "leaf catalog rejected: {error}"),
            Self::Protocol => f.write_str("unexpected frame or session kind on leaf transport"),
            Self::SessionClosed => f.write_str("leaf session closed"),
        }
    }
}

impl std::error::Error for LeafSessionError {}

impl From<CoordinatorError> for LeafSessionError {
    fn from(error: CoordinatorError) -> Self {
        Self::Coordinator(error)
    }
}

impl<S: ClientStore> ClientCoordinator<S> {
    /// Open an ordinary origin-only session over an authenticated Noise transport.
    /// The caller must apply peer admission before handing over the transport.
    /// The returned session has passed recovery, but calls still require an
    /// applied peer catalog. On loss or rotation, open a new transport; watches
    /// end rather than moving to the replacement.
    pub async fn open_leaf_session<T>(
        &self,
        stream: T,
        noise: NoiseSession,
        device_name: String,
    ) -> Result<OriginSession, LeafSessionError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.work
            .run_ordered(async {
                tokio::select! {
                    biased;
                    () = self.work.stopping() => Err(CoordinatorError::Stopped.into()),
                    session = self.open_leaf(stream, noise, device_name) => session,
                }
            })
            .await?
    }

    async fn open_leaf<T>(
        &self,
        mut stream: T,
        mut noise: NoiseSession,
        device_name: String,
    ) -> Result<OriginSession, LeafSessionError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let peer = noise.peer_static().fingerprint();
        let identity = self.store_call(ClientStore::local_identity).await?;
        let ours = HelloParams {
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_subscriptions: 0,
            keepalive_interval_ms: DEFAULT_KEEPALIVE_MS,
            incarnation: identity.incarnation,
            ledger_epoch: identity.ledger_epoch,
            device_name,
            features: [
                FEATURE_MGMT_V1,
                FEATURE_EFFECTS_V1,
                FEATURE_SUBSCRIBE_V1,
                FEATURE_FRAMED_CALLS_V1,
            ]
            .map(str::to_owned)
            .to_vec(),
            connection_attempt_id: None,
        };
        let negotiated = match exchange_leaf_hello(&mut stream, &mut noise, &ours).await {
            Ok(negotiated) => negotiated,
            Err(error) => {
                let _ = send_hello_refusal_bye(&mut stream, &mut noise, &error).await;
                return Err(LeafSessionError::Hello(error));
            }
        };
        if negotiated.peer_session_kind != SessionKind::Ordinary {
            return Err(LeafSessionError::Protocol);
        }

        let generation = self
            .store_call(ClientStore::next_catalog_generation)
            .await?;
        let (driver, handle, mut events) =
            SessionDriver::new(stream, noise, negotiated.clone(), ours);
        let mut router = LeafRouter {
            handle: handle.clone(),
            negotiated: negotiated.clone(),
            pending: pending_status_queries(),
            early_catalog: None,
            installed: None,
        };
        self.start_driver(driver)?;
        timeout(
            QUEUE_TIMEOUT,
            handle.send(OutboundFrame {
                header_json: catalog_header(generation),
                body: br#"{"modules":[]}"#.to_vec(),
            }),
        )
        .await
        .map_err(|_| CoordinatorError::WriteTimedOut)?
        .map_err(CoordinatorError::Send)?;

        let install = self.install_session(peer, &negotiated, handle, router.pending.clone());
        tokio::pin!(install);
        let result = loop {
            tokio::select! {
                biased;
                result = &mut install => break result,
                event = events.recv() => router.route(event).await?,
            }
        };
        if matches!(result, Err(CoordinatorError::FeatureDowngrade)) {
            // Installation queued a farewell. Fencing immediately could stop
            // the driver before it writes the refusal.
            let _ = timeout(QUEUE_TIMEOUT, async {
                while let Some(event) = events.recv().await {
                    if matches!(event, SessionEvent::Closed(_)) {
                        break;
                    }
                }
            })
            .await;
        }
        let session = result?;
        router.installed = Some(session.clone());
        if let Some((generation, body)) = router.early_catalog.take() {
            session
                .apply_catalog(generation, &body)
                .map_err(LeafSessionError::Catalog)?;
        }

        let work = Arc::clone(&self.work);
        self.work.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = work.stopping() => break,
                    event = events.recv() => {
                        if let Err(error) = router.route(event).await {
                            tracing::debug!(target: "fed_client", "leaf session retired: {error}");
                            break;
                        }
                    }
                }
            }
        })?;
        Ok(session)
    }
}

struct LeafRouter {
    handle: SessionHandle,
    negotiated: NegotiatedSession,
    pending: PendingStatusQueries,
    early_catalog: Option<(u64, Vec<u8>)>,
    installed: Option<OriginSession>,
}

impl LeafRouter {
    async fn route(&mut self, event: Option<SessionEvent>) -> Result<(), LeafSessionError> {
        let frame = match event {
            Some(SessionEvent::Frame(frame) | SessionEvent::CatalogFrame { frame, .. }) => frame,
            Some(SessionEvent::Closed(_) | SessionEvent::RekeyDue { .. }) | None => {
                return Err(LeafSessionError::SessionClosed);
            }
            Some(SessionEvent::ShareFrame { .. }) => return Err(LeafSessionError::Protocol),
            Some(SessionEvent::Keepalive { .. } | SessionEvent::SessionAssertion { .. }) => {
                return Ok(())
            }
        };
        let Some(frame) = route_status_reply(frame, &self.negotiated, &self.pending)
            .await
            .map_err(|_| LeafSessionError::Protocol)?
        else {
            return Ok(());
        };
        match frame.header {
            FedHeader::Catalog { generation } => {
                if let Some(session) = &self.installed {
                    session
                        .apply_catalog(generation, &frame.body)
                        .map_err(LeafSessionError::Catalog)?;
                } else if self
                    .early_catalog
                    .as_ref()
                    .is_none_or(|(last, _)| generation > *last)
                {
                    // Snapshots replace one another; retain only the newest while
                    // reconciliation reads replies on this same transport.
                    self.early_catalog = Some((generation, frame.body));
                }
            }
            FedHeader::CallFrame { .. } => {
                if let Some(session) = &self.installed {
                    session.route_call_reply(frame);
                }
            }
            FedHeader::Open { .. }
            | FedHeader::SubscriptionRefused { .. }
            | FedHeader::Notice { .. }
            | FedHeader::End { .. } => {
                return self
                    .installed
                    .as_ref()
                    .is_some_and(|session| session.route_watch_reply(frame))
                    .then_some(())
                    .ok_or(LeafSessionError::Protocol);
            }
            // This device advertises no exported operations and dispatches nothing.
            _ => {}
        }
        Ok(())
    }
}

impl Drop for LeafRouter {
    fn drop(&mut self) {
        if let Some(session) = &self.installed {
            session.close();
        } else {
            self.handle.fence();
        }
    }
}
