//! The peer runtime: composes fed-core's layers with the subc side.
//!
//! Per profile peer, one [`PeerRuntime`] owns the connection lifecycle:
//! dial-with-backoff or accept (per §2.1 role rules), Noise handshake, hello
//! negotiation, then one composition loop per established session that:
//! - sends exposed-catalog snapshots (initial + on local catalog change),
//! - translates inbound snapshots and reconciles re-export providers
//!   (`fed:<fp>:<module>`, one loopback connection each, §7.3),
//! - routes inbound `call`/`call_cancel` to the per-peer [`Forwarder`],
//! - forwards local consumers' calls (arriving via re-export providers) as
//!   outbound `call` frames and settles them on `call_frame`s,
//! - tears everything down deterministically on session loss (§9).
//!
//! The listener (one per process, when `listen_addr` is set) lives here too:
//! it accepts, handshakes against ALL pinned peer keys, and hands the
//! session to the owning peer's runtime.

use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};

use fed_core::{
    catalog::{build_snapshot, translate_snapshot, RemoteModule},
    frame::{CallFrameKind, EffectRef, FedFrame, FedHeader},
    identity::{DeviceKeypair, PublicKey},
    profile::{Peer, Profile},
    session::{
        call_cancel_header, call_frame_header, call_header, catalog_header, exchange_hello,
        HelloParams, NegotiatedSession, OutboundFrame, SessionDriver, SessionEvent, SessionHandle,
        SUPPORTED_FEATURES,
    },
    transport::{initiate, respond, NoiseSession, HANDSHAKE_TIMEOUT},
};
use subc_client_rs::{serve_with_handle, ModuleHandle};
use subc_protocol::manifest::{
    Bindings, IdentityBinding, ModuleManifest, ProviderRole, StorageBinding, StorageKind,
    StorageScope, Tool, TrustTier,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, Mutex},
    time::sleep,
};
use tokio_util::sync::CancellationToken;

use crate::{
    forwarder::{Forwarder, InboundCall, OutboundCallFrame},
    store::FedStore,
    subc::{
        to_subc_concurrency, to_subc_execution_mode, CatalogClient, ConsumerDispatchShared,
        PeerDispatch,
    },
};

/// Dial backoff (fed-wire §2.1): 1 s initial, 60 s cap, ±20 % jitter.
const DIAL_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const DIAL_BACKOFF_CAP: Duration = Duration::from_secs(60);

/// Catalog poll cadence rides the keepalive interval (broker guidance: no
/// separate knob; catalog lag is bounded by a constant that already exists).
fn catalog_poll_interval(peer: &Peer) -> Duration {
    Duration::from_millis(peer.keepalive_interval_ms)
}

/// Everything shared by all peers of one fed-module process.
pub struct Shared {
    pub keypair: Arc<DeviceKeypair>,
    pub profile: Profile,
    pub store: Arc<FedStore>,
    pub catalog: CatalogClient,
    pub dispatch: Arc<ConsumerDispatchShared>,
    pub connection_file: PathBuf,
    /// The fed-module's own module id + launch nonce (consumer identity for
    /// re-export provider connections' HELLOs under the P2 reservation).
    pub own_module_id: String,
    pub health: Arc<HealthState>,
    pub shutdown: CancellationToken,
}

/// Per-peer tunnel state for the health.check domain report (charter:
/// health from day one — per-peer tunnel state, keepalive freshness proxy).
#[derive(Default)]
pub struct HealthState {
    peers: std::sync::Mutex<HashMap<String, PeerHealthEntry>>,
}

#[derive(Clone, serde::Serialize)]
pub struct PeerHealthEntry {
    /// `dialing` | `awaiting_dial` | `established` | `closed:<reason>`
    pub tunnel: String,
    /// Unix ms of the last state transition.
    pub since_unix_ms: u64,
}

impl HealthState {
    pub fn set(&self, peer_name: &str, tunnel: impl Into<String>) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        peers.insert(
            peer_name.to_string(),
            PeerHealthEntry {
                tunnel: tunnel.into(),
                since_unix_ms: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0),
            },
        );
    }

    /// Snapshot for the health.check metrics payload.
    pub fn snapshot(&self) -> serde_json::Value {
        let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        serde_json::json!({ "peers": peers.clone() })
    }

    /// Overall status: failing when every configured peer tunnel is down,
    /// degraded when some are, ok when all are up (or none configured).
    pub fn status(&self) -> (bool, bool) {
        let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let total = peers.len();
        let up = peers.values().filter(|p| p.tunnel == "established").count();
        (total > 0 && up == 0, up < total)
    }
}

/// Per-peer state machine handle.
pub struct PeerRuntime {
    shared: Arc<Shared>,
    peer_index: usize,
    /// Sessions hand inbound accepted streams to the owning peer runtime.
    accepted_rx: Mutex<mpsc::Receiver<(TcpStream, NoiseSession)>>,
}

/// Route an accepted connection to its peer runtime by authenticated key.
pub struct AcceptRouter {
    senders: HashMap<PublicKey, mpsc::Sender<(TcpStream, NoiseSession)>>,
}

impl AcceptRouter {
    pub fn route(&self, stream: TcpStream, session: NoiseSession) {
        if let Some(tx) = self.senders.get(&session.peer_static()) {
            // try_send: a peer runtime mid-session refuses extra accepts by
            // dropping them (bounded at 2 queued, §3.5 tolerance).
            let _ = tx.try_send((stream, session));
        }
    }
}

/// Build one runtime per profile peer plus the accept router.
pub fn build_runtimes(shared: Arc<Shared>) -> (Vec<PeerRuntime>, AcceptRouter) {
    let mut runtimes = Vec::new();
    let mut senders = HashMap::new();
    for (i, peer) in shared.profile.peers.iter().enumerate() {
        let (tx, rx) = mpsc::channel(2);
        senders.insert(peer.public_key, tx);
        runtimes.push(PeerRuntime {
            shared: Arc::clone(&shared),
            peer_index: i,
            accepted_rx: Mutex::new(rx),
        });
    }
    (runtimes, AcceptRouter { senders })
}

/// The WAN listener: accept → handshake (pinned keys) → route to peer.
///
/// Handshake failures close silently (I2). Each accept handshakes in its own
/// task so a slow-loris handshake cannot block the accept loop; the global
/// half-open cap bounds concurrent tasks.
pub async fn run_listener(
    listener: TcpListener,
    keypair: Arc<DeviceKeypair>,
    pinned: Vec<PublicKey>,
    router: Arc<AcceptRouter>,
    shutdown: CancellationToken,
) {
    let half_open = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            () = shutdown.cancelled() => return,
        };
        let Ok((stream, _addr)) = accepted else {
            continue;
        };
        // Interactive data plane: never trade latency for coalescing.
        let _ = stream.set_nodelay(true);
        let Ok(permit) = Arc::clone(&half_open).try_acquire_owned() else {
            // Over the half-open cap: close immediately (§3.4).
            continue;
        };
        let keypair = Arc::clone(&keypair);
        let pinned = pinned.clone();
        let router = Arc::clone(&router);
        tokio::spawn(async move {
            let _permit = permit;
            let mut stream = stream;
            let result =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, respond(&mut stream, &keypair, &pinned))
                    .await;
            // Timeout or refusal: the connection drops silently (I2).
            if let Ok(Ok(session)) = result {
                router.route(stream, session);
            }
        });
    }
}

impl PeerRuntime {
    /// Run this peer's connection lifecycle until shutdown.
    pub async fn run(self) {
        let peer = &self.shared.profile.peers[self.peer_index];
        let dialer = self.is_dialer(peer);
        let mut backoff = DIAL_BACKOFF_INITIAL;

        loop {
            if self.shared.shutdown.is_cancelled() {
                return;
            }

            let established = if dialer {
                self.shared.health.set(&peer.name, "dialing");
                match self.dial(peer).await {
                    Some(pair) => {
                        backoff = DIAL_BACKOFF_INITIAL;
                        Some(pair)
                    }
                    None => {
                        let jitter = 1.0 + (rand_f64() - 0.5) * 0.4;
                        let wait = backoff.mul_f64(jitter);
                        backoff = (backoff * 2).min(DIAL_BACKOFF_CAP);
                        tokio::select! {
                            () = sleep(wait) => {}
                            () = self.shared.shutdown.cancelled() => return,
                        }
                        None
                    }
                }
            } else {
                self.shared.health.set(&peer.name, "awaiting_dial");
                let mut rx = self.accepted_rx.lock().await;
                tokio::select! {
                    accepted = rx.recv() => accepted,
                    () = self.shared.shutdown.cancelled() => return,
                }
            };

            let Some((stream, noise)) = established else {
                continue;
            };

            // Session established: run the composition loop until it ends,
            // then loop back to redial/re-accept.
            self.run_session(peer, stream, noise).await;
        }
    }

    /// §2.1: a peer entry with an address is dialed; one without is awaited.
    /// (When both sides configure each other's address, both dial and the
    /// simultaneous-dial convergence rule collapses the duplicate — phase 1
    /// keeps dialing decisions purely local.)
    fn is_dialer(&self, peer: &Peer) -> bool {
        peer.address.is_some()
    }

    async fn dial(&self, peer: &Peer) -> Option<(TcpStream, NoiseSession)> {
        let address = peer.address.as_deref()?;
        let mut stream = TcpStream::connect(address).await.ok()?;
        // Interactive data plane: never trade latency for coalescing.
        let _ = stream.set_nodelay(true);
        let result = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            initiate(&mut stream, &self.shared.keypair, peer.public_key),
        )
        .await;
        match result {
            Ok(Ok(session)) => Some((stream, session)),
            _ => None,
        }
    }

    async fn run_session(&self, peer: &Peer, mut stream: TcpStream, mut noise: NoiseSession) {
        let ours = HelloParams {
            max_body_bytes: peer.max_body_bytes,
            max_in_flight: peer.max_in_flight,
            keepalive_interval_ms: peer.keepalive_interval_ms,
            incarnation: self.shared.store.incarnation().to_string(),
            device_name: hostname(),
            features: SUPPORTED_FEATURES
                .iter()
                .map(|feature| (*feature).to_string())
                .collect(),
        };

        let negotiated = match exchange_hello(&mut stream, &mut noise, &ours).await {
            Ok(n) => n,
            Err(e) => {
                log::warn!("hello with {} failed: {e}", peer.name);
                return;
            }
        };

        self.shared.health.set(&peer.name, "established");
        let (driver, handle, events) = SessionDriver::new(stream, noise, negotiated.clone(), ours);
        let driver_task = tokio::spawn(driver.run());

        let session = PeerSession {
            shared: Arc::clone(&self.shared),
            peer_index: self.peer_index,
            negotiated,
            handle: handle.clone(),
        };
        session.run(events).await;

        driver_task.abort();
    }
}

/// One established, negotiated session's composition state.
struct PeerSession {
    shared: Arc<Shared>,
    peer_index: usize,
    negotiated: NegotiatedSession,
    handle: SessionHandle,
}

/// State for one in-flight OUTBOUND effect (a local consumer's call we
/// forwarded to the peer).
struct OutboundEffect {
    reply: oneshot::Sender<Result<Vec<u8>, subc_protocol::ErrorBody>>,
}

impl PeerSession {
    fn peer(&self) -> &Peer {
        &self.shared.profile.peers[self.peer_index]
    }

    async fn run(&self, mut events: mpsc::Receiver<SessionEvent>) {
        let peer = self.peer();
        let fingerprint = peer.public_key.fingerprint();

        // Serving side: the forwarder for this peer's inbound calls.
        let (fwd_out_tx, mut fwd_out_rx) = mpsc::channel::<OutboundCallFrame>(64);
        let dispatch = Arc::new(PeerDispatch::new(
            Arc::clone(&self.shared.dispatch),
            subc_protocol::BindIdentity {
                project_root: peer.bind_identity.project_root.clone(),
                harness: peer.bind_identity.harness.clone(),
                session: peer.bind_identity.session.clone(),
            },
        ));
        let forwarder = Arc::new(Forwarder::new(
            dispatch,
            Arc::clone(&self.shared.store),
            fingerprint.clone(),
            peer.max_in_flight as usize,
            fwd_out_tx,
        ));

        // Origin side: in-flight outbound effects + the re-export provider set.
        let outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut providers = ProviderSet::new(
            Arc::clone(&self.shared),
            fingerprint.clone(),
            self.handle.clone(),
            Arc::clone(&outbound),
            self.negotiated.peer_max_body_bytes,
            peer.default_deadline_ms,
        );

        // Initial exposed-catalog snapshot (§7.1).
        let mut last_sent_generation: Option<u64> = None;
        self.send_snapshot(&mut last_sent_generation).await;

        let mut catalog_tick = tokio::time::interval(catalog_poll_interval(peer));
        catalog_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                event = events.recv() => {
                    match event {
                        Some(SessionEvent::Frame(frame)) => {
                            self.on_frame(frame, &forwarder, &outbound, &mut providers).await;
                        }
                        Some(SessionEvent::Closed(reason)) => {
                            log::info!("session with {} closed: {reason:?}", self.peer().name);
                            self.shared
                                .health
                                .set(&self.peer().name, format!("closed:{reason:?}"));
                            break;
                        }
                        None => break,
                    }
                }
                // Serving side → wire: forwarder terminals.
                Some(out) = fwd_out_rx.recv() => {
                    let header = call_frame_header(
                        &out.effect.incarnation,
                        out.effect.seq,
                        out.kind,
                        false,
                        true,
                    );
                    let _ = self.handle.send(OutboundFrame { header_json: header, body: out.body }).await;
                }
                // Catalog change detection (generation-compare poll).
                _ = catalog_tick.tick() => {
                    self.send_snapshot(&mut last_sent_generation).await;
                }
                () = self.shared.shutdown.cancelled() => {
                    let _ = self.handle.bye("fed_shutdown").await;
                    break;
                }
            }
        }

        // §9 teardown: serving duties (cancel in-flight inbound), origin
        // duties (fail in-flight outbound as outcome-unknown, close provider
        // connections → consumers get GOODBYE).
        forwarder.shutdown();
        let mut pending = outbound.lock().await;
        for (_, effect) in pending.drain() {
            let _ = effect.reply.send(Err(subc_protocol::ErrorBody {
                code: "fed_partition".to_string(),
                message: "session to origin peer lost before terminal".to_string(),
            }));
        }
        drop(pending);
        providers.teardown_all().await;
    }

    /// Build + send the exposed snapshot if the local catalog moved (or
    /// `force` via `last_sent == None`). The daemon generation gates the
    /// EXPENSIVE part (diffing our filtered subset); the wire generation is
    /// our OWN persisted counter (§7.1), independent of the daemon's.
    async fn send_snapshot(&self, last_sent_generation: &mut Option<u64>) {
        let local = match self.shared.catalog.list().await {
            Ok(l) => l,
            Err(e) => {
                log::warn!("catalog.list failed: {e}");
                return;
            }
        };
        if *last_sent_generation == Some(local.generation) {
            return; // nothing changed daemon-side
        }

        let body_value = build_snapshot(
            &local.modules,
            self.peer(),
            self.negotiated.peer_supports_mgmt(),
        );
        let body = serde_json::to_vec(&body_value).expect("snapshot serialization cannot fail");
        let generation = match self.shared.store.next_catalog_generation() {
            Ok(g) => g,
            Err(e) => {
                log::error!("catalog generation mint failed: {e}");
                return;
            }
        };
        if body.len() as u64 > self.negotiated.peer_max_body_bytes {
            log::error!(
                "exposed snapshot ({} bytes) exceeds peer cap; not sending",
                body.len()
            );
            return;
        }
        if self
            .handle
            .send(OutboundFrame {
                header_json: catalog_header(generation),
                body,
            })
            .await
            .is_ok()
        {
            *last_sent_generation = Some(local.generation);
        }
    }

    async fn on_frame(
        &self,
        frame: FedFrame,
        forwarder: &Arc<Forwarder<PeerDispatch>>,
        outbound: &Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
        providers: &mut ProviderSet,
    ) {
        match frame.header {
            FedHeader::Call {
                effect,
                module,
                deadline_ms,
                ..
            } => {
                forwarder
                    .on_call(
                        self.peer(),
                        InboundCall {
                            effect,
                            module,
                            deadline_ms,
                            body: frame.body,
                        },
                    )
                    .await;
            }
            FedHeader::CallCancel { effect } => {
                forwarder.on_cancel(&effect).await;
            }
            FedHeader::CallFrame { effect, kind, .. } => {
                // Phase 1: unary only — push/stream frames before the
                // terminal are relayed as-is? No consumer path exists for
                // them (the local unary caller sees only the terminal), so
                // non-terminal frames are dropped here; §8.5 keeps them
                // legal on the wire for phase-2 streaming.
                if !kind.is_terminal() {
                    return;
                }
                let mut pending = outbound.lock().await;
                let Some(entry) = pending.remove(&effect) else {
                    return; // late frame after settle: dropped (§8.4/§8.5)
                };
                drop(pending);
                let result = match kind {
                    CallFrameKind::Response => Ok(frame.body),
                    CallFrameKind::Error => Err(
                        serde_json::from_slice::<subc_protocol::ErrorBody>(&frame.body)
                            .unwrap_or_else(|_| subc_protocol::ErrorBody {
                                code: "fed_internal".to_string(),
                                message: "peer sent an undecodable error body".to_string(),
                            }),
                    ),
                    _ => unreachable!("is_terminal() checked"),
                };
                let _ = entry.reply.send(result);
            }
            FedHeader::Catalog { generation } => match translate_snapshot(&frame.body) {
                Ok(modules) => {
                    providers.reconcile(generation, modules).await;
                }
                Err(e) => {
                    log::warn!("peer snapshot rejected: {e}");
                    let _ = self.handle.bye("fed_protocol_violation").await;
                }
            },
            FedHeader::Hello(_) | FedHeader::Keepalive { .. } | FedHeader::Bye { .. } => {
                unreachable!("session driver consumes control frames")
            }
            FedHeader::EffectStatus { .. } | FedHeader::EffectStatusResult { .. } => {}
            FedHeader::Unknown { .. } => {}
        }
    }
}

/// The re-export provider set: one loopback provider connection per
/// (peer, remote module), reconciled against catalog snapshots (§7.3).
struct ProviderSet {
    shared: Arc<Shared>,
    fingerprint: String,
    session: SessionHandle,
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
    peer_max_body: u64,
    default_deadline_ms: u64,
    last_applied_generation: Option<u64>,
    providers: HashMap<String, ProviderEntry>,
}

struct ProviderEntry {
    modules_hash: u64,
    handle: ModuleHandle,
    task: tokio::task::JoinHandle<()>,
    concurrency: fed_core::catalog::WireConcurrency,
}

impl ProviderSet {
    fn new(
        shared: Arc<Shared>,
        fingerprint: String,
        session: SessionHandle,
        outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
        peer_max_body: u64,
        default_deadline_ms: u64,
    ) -> Self {
        Self {
            shared,
            fingerprint,
            session,
            outbound,
            peer_max_body,
            default_deadline_ms,
            last_applied_generation: None,
            providers: HashMap::new(),
        }
    }

    /// Apply one translated snapshot (§7.1 generation rule + §7.3 diff).
    async fn reconcile(&mut self, generation: u64, modules: Vec<RemoteModule>) {
        if let Some(last) = self.last_applied_generation {
            if generation <= last {
                return; // stale snapshot: ignored silently (§7.1)
            }
        }
        self.last_applied_generation = Some(generation);

        let incoming: HashMap<String, &RemoteModule> = modules
            .iter()
            .filter(|module| !module.tools.is_empty())
            .map(|module| (module.module_id.clone(), module))
            .collect();

        // Removed modules → GOODBYE (drop the provider connection).
        let removed: Vec<String> = self
            .providers
            .keys()
            .filter(|id| !incoming.contains_key(*id))
            .cloned()
            .collect();
        for id in removed {
            if let Some(entry) = self.providers.remove(&id) {
                entry.task.abort();
                log::info!(
                    "re-export fed:{}:{id} withdrawn (module gone)",
                    self.fingerprint
                );
            }
        }

        for (id, module) in incoming {
            let hash = module_hash(module);
            match self.providers.get(&id) {
                Some(entry) if entry.modules_hash == hash => continue, // unchanged
                Some(entry) if module.concurrency == Some(entry.concurrency) => {
                    // provides changed, concurrency same → P1 catalog.update
                    let provides = vec![reexport_role(module)];
                    match entry.handle.catalog_update(provides).await {
                        Ok(()) => {
                            self.providers.get_mut(&id).unwrap().modules_hash = hash;
                            continue;
                        }
                        Err(e) => {
                            log::warn!(
                                "catalog.update for fed:{}:{id} failed ({e}); re-HELLO",
                                self.fingerprint
                            );
                            // fall through to drain + re-HELLO
                        }
                    }
                }
                _ => {}
            }
            // New module, frozen-field change, or update failure: (re)connect.
            if let Some(old) = self.providers.remove(&id) {
                old.task.abort();
            }
            match self.spawn_provider(&id, module).await {
                Ok(entry) => {
                    self.providers.insert(id, entry);
                }
                Err(e) => {
                    log::error!(
                        "re-export provider fed:{}:{id} failed to register: {e}",
                        self.fingerprint
                    );
                }
            }
        }
    }

    /// Register one `fed:<fp>:<module>` provider connection.
    async fn spawn_provider(
        &self,
        remote_id: &str,
        module: &RemoteModule,
    ) -> Result<ProviderEntry, subc_client_rs::SubcModuleError> {
        let module_id = format!("fed:{}:{remote_id}", self.fingerprint);
        let manifest = ModuleManifest {
            module_id: module_id.clone(),
            module_version: module.module_version.clone(),
            protocol_ver: 1,
            // The remote's trust claims are never copied: v0 stamps untrusted.
            trust_tier: TrustTier::Untrusted,
            provides: vec![reexport_role(module)],
            consumes: vec![],
            scheduled_tasks: vec![],
            bindings: Bindings {
                storage: StorageBinding {
                    kind: StorageKind::Sqlite,
                    scope: StorageScope::Project,
                    owns_schema: false,
                },
                vault_grants: vec![],
                identity: IdentityBinding {
                    requires: vec![],
                    optional: vec![],
                },
            },
        };

        let handler = ReexportHandler {
            session: self.session.clone(),
            outbound: Arc::clone(&self.outbound),
            store: Arc::clone(&self.shared.store),
            remote_module: remote_id.to_string(),
            deadline_ms: self.default_deadline_ms,
            peer_max_body: self.peer_max_body,
        };

        let (handle, serve_future) =
            serve_with_handle(&self.shared.connection_file, manifest, handler).await?;
        let task = tokio::spawn(async move {
            if let Err(e) = serve_future.await {
                log::warn!("re-export provider serve loop ended: {e}");
            }
        });
        log::info!("re-export fed:{}:{remote_id} registered", self.fingerprint);
        Ok(ProviderEntry {
            modules_hash: module_hash(module),
            handle,
            task,
            concurrency: module
                .concurrency
                .expect("tool re-export requires remote concurrency"),
        })
    }

    async fn teardown_all(&mut self) {
        for (id, entry) in self.providers.drain() {
            entry.task.abort();
            log::info!(
                "re-export fed:{}:{id} torn down (session loss)",
                self.fingerprint
            );
        }
    }
}

/// Build the ToolProvider role for a re-exported remote module.
fn reexport_role(module: &RemoteModule) -> ProviderRole {
    ProviderRole::ToolProvider {
        tools: module
            .tools
            .iter()
            .map(|t| Tool {
                name: t.name.clone(),
                description: t.description.clone(),
                execution_mode: to_subc_execution_mode(t.execution_mode),
                schema: t.schema.clone(),
            })
            .collect(),
        identity_scope: vec![],
        concurrency: to_subc_concurrency(
            module
                .concurrency
                .expect("tool re-export requires remote concurrency"),
        ),
        emits_push: false,
        sub_supervises: false,
    }
}

fn module_hash(module: &RemoteModule) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    module.module_id.hash(&mut hasher);
    module.module_version.hash(&mut hasher);
    format!("{:?}", module.concurrency).hash(&mut hasher);
    for tool in &module.tools {
        tool.name.hash(&mut hasher);
        tool.description.hash(&mut hasher);
        format!("{:?}", tool.execution_mode).hash(&mut hasher);
        tool.schema.to_string().hash(&mut hasher);
    }
    hasher.finish()
}

/// The ModuleHandler for one re-export provider: a local consumer's request
/// on `fed:<fp>:<module>` becomes an outbound `call` (§8.1).
struct ReexportHandler {
    session: SessionHandle,
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
    store: Arc<FedStore>,
    remote_module: String,
    deadline_ms: u64,
    peer_max_body: u64,
}

#[async_trait::async_trait]
impl subc_client_rs::ModuleHandler for ReexportHandler {
    async fn handle(
        &self,
        ctx: subc_client_rs::RequestCtx,
        body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        // §6 sender-side cap: never transmit over the peer's advertised cap.
        if body.len() as u64 > self.peer_max_body {
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_body_too_large".to_string(),
                message: format!(
                    "call body ({} bytes) exceeds the peer's advertised cap ({})",
                    body.len(),
                    self.peer_max_body
                ),
            };
        }

        // Mint the effect id (§8.2).
        let seq = match self.store.next_seq() {
            Ok(s) => s,
            Err(e) => {
                log::error!("seq mint failed: {e}");
                return subc_client_rs::HandlerOutcome::Error {
                    code: "fed_internal".to_string(),
                    message: "effect id mint failed".to_string(),
                };
            }
        };
        let effect = EffectRef {
            incarnation: self.store.incarnation().to_string(),
            seq,
        };

        // Register the reply slot BEFORE sending (no answer-before-register race).
        let (reply_tx, reply_rx) = oneshot::channel();
        self.outbound
            .lock()
            .await
            .insert(effect.clone(), OutboundEffect { reply: reply_tx });

        let header = call_header(
            &effect.incarnation,
            effect.seq,
            &self.remote_module,
            None,
            None,
            None,
            self.deadline_ms,
        );
        if self
            .session
            .send(OutboundFrame {
                header_json: header,
                body,
            })
            .await
            .is_err()
        {
            self.outbound.lock().await.remove(&effect);
            return subc_client_rs::HandlerOutcome::Error {
                code: "fed_partition".to_string(),
                message: "session to peer is down".to_string(),
            };
        }

        // Await the terminal call_frame, the local consumer's cancel, or the
        // origin-side deadline backstop (serving side enforces the real one;
        // +5s grace covers the wire).
        let backstop = Duration::from_millis(self.deadline_ms) + Duration::from_secs(5);
        tokio::select! {
            result = reply_rx => match result {
                Ok(Ok(bytes)) => subc_client_rs::HandlerOutcome::Response(bytes),
                Ok(Err(error_body)) => subc_client_rs::HandlerOutcome::Error {
                    code: error_body.code,
                    message: error_body.message,
                },
                Err(_) => subc_client_rs::HandlerOutcome::Error {
                    code: "fed_partition".to_string(),
                    message: "session lost before terminal".to_string(),
                },
            },
            () = ctx.cancelled() => {
                // Local consumer cancelled: best-effort call_cancel (§8.6).
                self.outbound.lock().await.remove(&effect);
                let _ = self
                    .session
                    .send(OutboundFrame {
                        header_json: call_cancel_header(&effect.incarnation, effect.seq),
                        body: Vec::new(),
                    })
                    .await;
                subc_client_rs::HandlerOutcome::Error {
                    code: "fed_cancelled".to_string(),
                    message: "cancelled by local consumer".to_string(),
                }
            }
            () = sleep(backstop) => {
                self.outbound.lock().await.remove(&effect);
                subc_client_rs::HandlerOutcome::Error {
                    code: "fed_deadline".to_string(),
                    message: "no terminal from serving peer within deadline".to_string(),
                }
            }
        }
    }
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown-device".to_string())
}

fn rand_f64() -> f64 {
    use rand::Rng;
    rand::rng().random()
}
