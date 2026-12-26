//! Tracks UPnP-IGD mappings, verifies them from an external vantage, and
//! combines verified assigned ports with interface-bound public-address echoes.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use fed_core::rdv::{is_global_unicast, PublicCandidate};
use fed_core::time::now_ms as system_unix_ms;
use http_body_util::{BodyExt, Full};
use hyper::{header, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rand::Rng;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::time::{timeout, Instant};
use tokio_rustls::TlsConnector;

use crate::{
    reachability::{OutsideSessions, ProbeWatch, PROBE_NONCE_BYTES},
    store::{FedStore, WanReachabilityVerdict, WanReachabilityVerdictRow},
};

pub(crate) const MAPPING_LEASE: Duration = Duration::from_secs(60 * 60);
pub(crate) const MAPPING_RENEW_AFTER: Duration = Duration::from_secs(30 * 60);
/// The lease for a router that refuses to renew a mapping in place. There each
/// renewal deletes the mapping and adds it again, which can cut every
/// connection through it, so renewals are kept rare.
const LONG_MAPPING_LEASE: Duration = Duration::from_secs(24 * 60 * 60);
const LONG_MAPPING_RENEW_AFTER: Duration = Duration::from_secs(12 * 60 * 60);
/// A renewal that waits for a connected device goes ahead this long before the
/// lease ends, because an expired mapping cuts the device off as well. Until
/// then a failed renewal keeps the mapping and is tried again.
const MAPPING_RENEW_MARGIN: Duration = Duration::from_secs(10 * 60);
const LONG_MAPPING_RENEW_MARGIN: Duration = Duration::from_secs(30 * 60);
const MAPPING_CHECK_AFTER: Duration = Duration::from_secs(5 * 60);
pub(crate) const MAPPING_RETRY_AFTER: Duration = Duration::from_secs(30 * 60);
const LOST_RETRY_INITIAL: Duration = Duration::from_secs(30);
const SEND_REFUSED_RETRY_INITIAL: Duration = Duration::from_secs(30);
const ECHO_MIN_INTERVAL: Duration = Duration::from_secs(60);
const NETWORK_VERDICT_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const NETWORK_NEGATIVE_INITIAL_TTL: Duration = Duration::from_secs(10 * 60);
const NETWORK_NEGATIVE_SECOND_TTL: Duration = Duration::from_secs(60 * 60);
const PROBE_WINDOW: Duration = Duration::from_secs(5);
const ECHO_TIMEOUT: Duration = Duration::from_secs(5);
const MAPPING_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PENDING_MAPPING_DELETES: usize = 4;
/// How long the controller keeps trying to delete an entry that has no end of
/// its own. The router that holds it may never be seen again.
const PERMANENT_DELETE_KEPT: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const SOAP_TIMEOUT: Duration = Duration::from_secs(3);
const MAPPING_REFRESH_TIMEOUT: Duration = Duration::from_secs(30);
const IGD_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(3);
/// SSDP runs over UDP, so a single search can go unanswered even when a router
/// is present. Discovery is only reported as failed after this many searches.
const IGD_DISCOVERY_ATTEMPTS: u32 = 3;
const IGD_DISCOVERY_RETRY_DELAY: Duration = Duration::from_secs(1);
const IGD_MAPPING_DESCRIPTION: &str = "cortexkit-callosum";
const GENERIC_MAPPING_SCAN_LIMIT: u32 = 128;
/// Budget for reading the whole generic port-mapping list. Each row is its own
/// SOAP request with its own [`SOAP_TIMEOUT`], so the list as a whole needs a
/// larger budget than one request; with only one request's budget a router
/// that answers each row promptly but holds a few dozen rows could never be
/// listed. It stays capped so a slow router cannot use up the whole refresh.
const GENERIC_MAPPING_LIST_TIMEOUT: Duration = Duration::from_secs(8);
/// Budget for deleting old entries during a refresh: one reading of the list
/// and one delete. A router with a short list gets several done in it.
const PENDING_DELETES_TIMEOUT: Duration = GENERIC_MAPPING_LIST_TIMEOUT.saturating_add(SOAP_TIMEOUT);
/// How far the wall clock may run ahead of the monotonic clock between two
/// refreshes before the controller concludes the machine was asleep. The
/// monotonic clock stops during sleep on macOS and Linux, so after a long
/// sleep a lease deadline measured on it has not yet passed although the
/// router has already dropped the mapping.
const SUSPEND_DETECTION_THRESHOLD: Duration = Duration::from_secs(60);

async fn soap_deadline<T>(
    operation: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    timeout(SOAP_TIMEOUT, operation)
        .await
        .map_err(|_| "IGD SOAP operation timed out".to_string())?
}

/// The mapping portion of the daemon health snapshot.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingState {
    Unsupported,
    Mapped { external_port: u16 },
    Lost { reason: String, degraded: bool },
    Gated { reason: String },
    UnreachableFromProbeVantage { cached_until: u64 },
}

/// The reachability portion of the daemon health snapshot: the last verdict
/// the mapping controller reached in this process. `expires_unix_ms` is present
/// only when that verdict was read from the per-network cache rather than
/// freshly probed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct WanReachabilityReport {
    pub verdict: WanReachabilityVerdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_unix_ms: Option<u64>,
}

/// An operating-system interface and subnet that reach the discovered gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundInterface {
    pub(crate) name: String,
    pub(crate) index: u32,
    pub(crate) gateway_ip: Ipv4Addr,
    pub(crate) subnet: Ipv4Addr,
    pub(crate) prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HeldMapping {
    internal_ip: IpAddr,
    external_port: u16,
    renew_at: Instant,
    /// When a renewal that waits for a connected device goes ahead anyway, and
    /// a failed one gives the mapping up.
    renew_by: Instant,
    /// How long the next failed renewal waits before it is tried again.
    renew_retry_delay: Duration,
    /// When the router drops the mapping by itself; `None` for a permanent one.
    lease_ends: Option<Instant>,
    /// The router refused to renew this mapping in place, and the renewal now
    /// waits for the connected devices to leave.
    waiting: bool,
    check_at: Instant,
    /// When the public address and the outside probe are checked again. A
    /// renewal does that too, but one can be hours away.
    verify_at: Instant,
    gateway_wan_ip: Option<IpAddr>,
}

impl HeldMapping {
    fn new(internal_ip: IpAddr, external_port: u16, lease: GrantedLease, now: Instant) -> Self {
        let (renew_after, renew_by) = match lease {
            GrantedLease::Day => (
                LONG_MAPPING_RENEW_AFTER,
                LONG_MAPPING_LEASE - LONG_MAPPING_RENEW_MARGIN,
            ),
            GrantedLease::Hour | GrantedLease::Permanent => {
                (MAPPING_RENEW_AFTER, MAPPING_LEASE - MAPPING_RENEW_MARGIN)
            }
        };
        let lease_ends = match lease {
            GrantedLease::Hour => Some(now + MAPPING_LEASE),
            GrantedLease::Day => Some(now + LONG_MAPPING_LEASE),
            GrantedLease::Permanent => None,
        };
        Self {
            internal_ip,
            external_port,
            renew_at: now + renew_after,
            renew_by: now + renew_by,
            renew_retry_delay: LOST_RETRY_INITIAL,
            lease_ends,
            waiting: false,
            check_at: now + MAPPING_CHECK_AFTER,
            verify_at: now + MAPPING_RENEW_AFTER,
            gateway_wan_ip: None,
        }
    }
}

/// A router that refused to renew our mapping in place, and the network it was
/// seen on. Many home routers share one default address and subnet, so the
/// router's own WAN address is compared too.
struct RefusingRouter<G> {
    gateway: G,
    interface: BoundInterface,
    wan_ip: Option<IpAddr>,
    announced: bool,
}

/// How a mapping request treats a router that refuses to renew our mapping in
/// place.
#[derive(Clone, Default)]
pub(crate) struct RenewalPolicy {
    /// The router is known to refuse, so ask for the long lease right away.
    long_lease: bool,
    /// When set, our entry is deleted only while none of these sessions is live.
    wait_for: Option<OutsideSessions>,
}

impl RenewalPolicy {
    fn must_wait(&self) -> bool {
        self.wait_for.as_ref().is_some_and(OutsideSessions::any)
    }
}

/// How long the router keeps a mapping it accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantedLease {
    Hour,
    Day,
    /// The router accepts only mappings without an end.
    Permanent,
}

impl GrantedLease {
    /// The lease granted for a request that asked for `requested`, where zero
    /// asks for no end.
    fn of(requested: Duration) -> Self {
        if requested.is_zero() {
            Self::Permanent
        } else if requested == LONG_MAPPING_LEASE {
            Self::Day
        } else {
            Self::Hour
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MapOutcome {
    Mapped {
        external_port: u16,
        lease: GrantedLease,
        /// The router refused to renew our own entry, so it was deleted and
        /// added again with a lease.
        replaced: bool,
    },
    /// The router refused to renew our entry, and a connected device uses it.
    /// Nothing was changed.
    Waiting,
}

impl MapOutcome {
    /// A one-hour mapping the router accepted without deleting anything first.
    #[cfg(test)]
    pub(crate) fn mapped(external_port: u16) -> Self {
        Self::kept(external_port, GrantedLease::Hour)
    }

    fn kept(external_port: u16, lease: GrantedLease) -> Self {
        Self::Mapped {
            external_port,
            lease,
            replaced: false,
        }
    }
}

/// Why a mapping request failed, and whether an entry in use can have survived it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MapError {
    reason: String,
    /// The router was asked to delete our entry at the requested port, and nothing
    /// took its place. A mapping that was in use there is closed, whatever was
    /// left of its lease.
    own_entry_deleted: bool,
}

impl MapError {
    fn after_delete(reason: String) -> Self {
        Self {
            reason,
            own_entry_deleted: true,
        }
    }
}

impl From<String> for MapError {
    fn from(reason: String) -> Self {
        Self {
            reason,
            own_entry_deleted: false,
        }
    }
}

impl std::fmt::Display for MapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// An entry of ours on a router that still has to be deleted there.
struct MappingDelete<G> {
    gateway: G,
    external_port: u16,
    internal_addr: SocketAddr,
    /// When the record goes although nothing was deleted: the lease has ended,
    /// so the router has dropped the entry by itself.
    drop_at: Instant,
}

impl<G: PartialEq> MappingDelete<G> {
    fn is_for(&self, gateway: &G, external_port: u16, internal_addr: SocketAddr) -> bool {
        self.gateway == *gateway
            && self.external_port == external_port
            && self.internal_addr == internal_addr
    }
}

/// Between two renewals, old entries that a router didn't let go are asked for
/// again after a pause that grows. Reading the list costs a weak router one
/// request for each row, and such a record can live for a day.
struct DeletesPause<G> {
    /// The router it was that kept an entry; another one has no pause yet.
    router: G,
    until: Instant,
    /// The pause after the next pass that deletes nothing.
    next: Duration,
}

/// What a release does when the router's list can't be read, so nobody knows
/// whose entry is at the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnreadEntry {
    /// Leave it: it may belong to another computer by now.
    Keep,
    /// Delete it, when the list wasn't read within `look`. This is only for the
    /// mapping that is in use on the connected router while Callosum stops
    /// using it: there may be no later try, and without an end to the lease the
    /// port would stay open for good.
    Delete { look: Duration },
}

/// Result of one mapping lifecycle step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MappingUpdate {
    pub(crate) candidate_changed: bool,
    pub(crate) withdraw_immediately: bool,
}

impl MappingUpdate {
    const UNCHANGED: Self = Self {
        candidate_changed: false,
        withdraw_immediately: false,
    };
}

#[async_trait]
pub(crate) trait ObservedAddressEcho: Send {
    async fn observe(&self, bind: &BoundInterface) -> Result<IpAddr, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProbeDiagnostic {
    connected: bool,
    preface_written: Option<bool>,
    reason: Option<String>,
}

impl ProbeDiagnostic {
    /// Whether something at the mapped port accepted the rendezvous worker's
    /// TCP connection. The worker connects, writes the probe preface and never
    /// reads, so `connected` and `preface_written` both mean only that the port
    /// accepted a connection. Neither says that this listener read the preface.
    fn port_accepted(&self) -> bool {
        self.connected || self.preface_written == Some(true)
    }
}

#[async_trait]
pub(crate) trait ReachabilityProbe: Send {
    async fn probe(
        &self,
        bind: &BoundInterface,
        port: u16,
        nonce: [u8; PROBE_NONCE_BYTES],
    ) -> Result<ProbeDiagnostic, String>;
}

pub(crate) trait SocketDeviceBinder: Send + Sync {
    fn bind(&self, socket: &Socket, interface: &BoundInterface) -> Result<(), String>;
}

#[derive(Default)]
pub(crate) struct NativeSocketDeviceBinder;

impl SocketDeviceBinder for NativeSocketDeviceBinder {
    fn bind(&self, socket: &Socket, interface: &BoundInterface) -> Result<(), String> {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            // Imported here rather than at the top: this is the only use, and
            // it is platform-gated, so a module-level import is unused on
            // Linux and fails clippy there (it was, for two days, while
            // macOS builds passed).
            use std::num::NonZeroU32;
            let index = NonZeroU32::new(interface.index)
                .ok_or_else(|| format!("interface '{}' has index zero", interface.name))?;
            socket
                .bind_device_by_index_v4(Some(index))
                .map_err(|error| format!("could not bind socket to {}: {error}", interface.name))
        }
        #[cfg(target_os = "linux")]
        {
            socket
                .bind_device(Some(interface.name.as_bytes()))
                .map_err(|error| format!("could not bind socket to {}: {error}", interface.name))
        }
        #[cfg(windows)]
        {
            winnet::bind_ipv4_unicast(socket, interface.index)
                .map_err(|error| format!("could not bind socket to {}: {error}", interface.name))
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux", windows)))]
        {
            let _ = (socket, interface);
            Err(
                "interface-bound rendezvous requests are unsupported on this operating system"
                    .to_string(),
            )
        }
    }
}

#[cfg(test)]
type ParkedHook = Option<Box<dyn FnOnce() + Send>>;

/// A test-only callback that blocking work runs before touching the disk or the
/// store. Tests park it until an unrelated async task makes progress, which
/// proves the work runs on the blocking pool and not on an async worker.
#[cfg(test)]
#[derive(Clone, Default)]
struct BlockingHook(Arc<std::sync::Mutex<ParkedHook>>);

#[cfg(test)]
impl BlockingHook {
    fn set(&self, hook: impl FnOnce() + Send + 'static) {
        *self.0.lock().unwrap() = Some(Box::new(hook));
    }

    fn run(&self) {
        let hook = self.0.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Uses a fresh interface-bound HTTPS connection for both address echo and
/// reachability-probe requests, keeping Cloudflare's observed caller address on
/// the same path as the mapping under test. An Internet proxy would report its
/// own address instead of this computer's, so the connection must be direct.
pub(crate) struct RendezvousAddressEcho<B = NativeSocketDeviceBinder> {
    url: reqwest::Url,
    secrets: Arc<crate::secret_source::SecretSource>,
    binder: B,
    tls_config: Arc<ClientConfig>,
    #[cfg(test)]
    blocking_hook: BlockingHook,
}

impl RendezvousAddressEcho {
    pub(crate) fn from_control_url(
        control_url: &str,
        secrets: Arc<crate::secret_source::SecretSource>,
    ) -> Result<Self, String> {
        Self::with_binder(control_url, secrets, NativeSocketDeviceBinder)
    }
}

impl<B> RendezvousAddressEcho<B>
where
    B: SocketDeviceBinder,
{
    fn with_binder(
        control_url: &str,
        secrets: Arc<crate::secret_source::SecretSource>,
        binder: B,
    ) -> Result<Self, String> {
        let mut url = reqwest::Url::parse(control_url)
            .map_err(|error| format!("invalid rendezvous URL: {error}"))?;
        match url.scheme() {
            "wss" | "https" => url
                .set_scheme("https")
                .map_err(|_| "could not convert rendezvous URL to HTTPS".to_string())?,
            scheme => return Err(format!("rendezvous request requires HTTPS, not '{scheme}'")),
        }
        url.set_query(None);
        url.set_fragment(None);
        Ok(Self {
            url,
            secrets,
            binder,
            tls_config: cortexkit_fed_client::internet::client_config(),
            #[cfg(test)]
            blocking_hook: BlockingHook::default(),
        })
    }

    async fn request_inner(
        &self,
        bind: &BoundInterface,
        method: Method,
        path: &str,
        body: Bytes,
    ) -> Result<Bytes, String> {
        let secrets = self.secrets.clone();
        #[cfg(test)]
        let blocking_hook = self.blocking_hook.clone();
        let credential = crate::blocking::run_blocking("WAN credential read", move || {
            #[cfg(test)]
            blocking_hook.run();
            secrets.token()
        })
        .await
        .map_err(|error| format!("rendezvous credential read failed: {error}"))??;
        let host = self
            .url
            .host_str()
            .ok_or_else(|| "rendezvous URL has no host".to_string())?;
        let port = self.url.port_or_known_default().unwrap_or(443);
        let addresses = tokio::net::lookup_host((host, port))
            .await
            .map_err(|error| format!("rendezvous DNS lookup failed: {error}"))?;
        let address = addresses
            .into_iter()
            .find(SocketAddr::is_ipv4)
            .ok_or_else(|| "rendezvous host has no IPv4 address".to_string())?;

        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .map_err(|error| format!("could not create rendezvous socket: {error}"))?;
        socket
            .set_nonblocking(true)
            .map_err(|error| format!("could not configure rendezvous socket: {error}"))?;
        self.binder.bind(&socket, bind)?;
        let std_stream: std::net::TcpStream = socket.into();
        let tcp_socket = tokio::net::TcpSocket::from_std_stream(std_stream);
        let stream = tcp_socket
            .connect(address)
            .await
            .map_err(|error| format!("rendezvous connect failed: {error}"))?;

        let server_name = host
            .to_string()
            .try_into()
            .map_err(|error| format!("invalid rendezvous TLS server name: {error}"))?;
        let tls = TlsConnector::from(Arc::clone(&self.tls_config))
            .connect(server_name, stream)
            .await
            .map_err(|error| format!("rendezvous TLS handshake failed: {error}"))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|error| format!("rendezvous HTTP handshake failed: {error}"))?;
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(target: "wan-mapping", %error,
                    "the HTTP connection to the rendezvous ended with an error");
            }
        });

        let authority = self.url.authority();
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, authority)
            .header(header::AUTHORIZATION, format!("Bearer {}", credential))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(body))
            .map_err(|error| format!("could not build rendezvous request: {error}"))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| format!("rendezvous request failed: {error}"))?;
        if response.status() != StatusCode::OK {
            return Err(format!(
                "rendezvous request returned HTTP {}",
                response.status().as_u16()
            ));
        }
        response
            .into_body()
            .collect()
            .await
            .map(|body| body.to_bytes())
            .map_err(|error| format!("could not read rendezvous response: {error}"))
    }
}

#[derive(Deserialize)]
struct EchoReply {
    ip: String,
    family: String,
}

#[derive(Serialize)]
struct ProbeRequest {
    port: String,
    nonce_hex: String,
}

#[derive(Deserialize)]
struct ProbeReply {
    connected: bool,
    #[serde(default)]
    preface_written: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

#[async_trait]
impl<B> ObservedAddressEcho for RendezvousAddressEcho<B>
where
    B: SocketDeviceBinder,
{
    async fn observe(&self, bind: &BoundInterface) -> Result<IpAddr, String> {
        let body = timeout(
            ECHO_TIMEOUT,
            self.request_inner(bind, Method::GET, "/v1/net/observed-address", Bytes::new()),
        )
        .await
        .map_err(|_| "address echo timed out after 5 seconds".to_string())??;
        let reply: EchoReply = serde_json::from_slice(&body)
            .map_err(|error| format!("invalid address echo response: {error}"))?;
        if reply.family != "v4" {
            return Err(format!("address echo returned family '{}'", reply.family));
        }
        let address: Ipv4Addr = reply
            .ip
            .parse()
            .map_err(|_| "address echo did not return an IPv4 literal".to_string())?;
        Ok(IpAddr::V4(address))
    }
}

#[async_trait]
impl<B> ReachabilityProbe for RendezvousAddressEcho<B>
where
    B: SocketDeviceBinder,
{
    async fn probe(
        &self,
        bind: &BoundInterface,
        port: u16,
        nonce: [u8; PROBE_NONCE_BYTES],
    ) -> Result<ProbeDiagnostic, String> {
        let body = serde_json::to_vec(&ProbeRequest {
            port: port.to_string(),
            nonce_hex: hex::encode(nonce),
        })
        .map_err(|error| format!("could not encode reachability probe request: {error}"))?;
        let body = timeout(
            PROBE_WINDOW,
            self.request_inner(
                bind,
                Method::POST,
                "/v1/net/reachability-probe",
                Bytes::from(body),
            ),
        )
        .await
        .map_err(|_| "reachability probe request timed out after 5 seconds".to_string())??;
        let reply: ProbeReply = serde_json::from_slice(&body)
            .map_err(|error| format!("invalid reachability probe response: {error}"))?;
        Ok(ProbeDiagnostic {
            connected: reply.connected,
            preface_written: reply.preface_written,
            reason: reply.reason,
        })
    }
}

/// Domain tag for the network fingerprint. Version 1 also hashed the gateway's
/// MAC address; version 2 drops it. Rows written under version 1 can never
/// match a version 2 key, so they are never read again; once expired they are
/// deleted with the other stale rows when a later verdict is stored (see
/// `FedStore::wan_upsert_reachability_verdict`). No migration is needed.
const NETWORK_FINGERPRINT_DOMAIN: &[u8] = b"cortexkit-wan-reachability-v2\0";

/// Key under which a network's reachability verdict is cached: the bound
/// interface name, its subnet and prefix length, and the public IPv4 address
/// the rendezvous echo observed.
///
/// The gateway's MAC address is deliberately not part of the key. On macOS 27
/// an ordinary process cannot read it (`arp` reports no entry and
/// `ipconfig getsummary` redacts the router), so a key that needed it could
/// never be formed and no verdict was ever cached. Using the MAC only when a
/// lookup happens to work would give one network two different keys.
///
/// The trade: networks that share an interface, a subnet and a public address
/// share a verdict. Behind carrier NAT that is correct, since all of them are
/// unreachable on that address. Two Wi-Fi networks on one router with the same
/// subnet, only one of them with UPnP, can wrongly share an "unreachable"
/// verdict for up to 24 hours. That costs a relayed path instead of a direct
/// one, never a dead published address, because only "unreachable" verdicts
/// are read back from the cache; a reachable network is probed every time.
fn network_fingerprint(interface: &BoundInterface, echoed_ip: Ipv4Addr) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(NETWORK_FINGERPRINT_DOMAIN);
    hasher.update(&(interface.name.len() as u64).to_be_bytes());
    hasher.update(interface.name.as_bytes());
    hasher.update(&interface.subnet.octets());
    hasher.update(&[interface.prefix_len]);
    hasher.update(&echoed_ip.octets());
    *hasher.finalize().as_bytes()
}

/// Per-network verdict cache. Both operations may touch SQLite, so they are
/// async: the production store runs them on the blocking pool.
#[async_trait]
pub(crate) trait ReachabilityMemory: Send + Sync {
    async fn verdict(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<WanReachabilityVerdictRow>, String>;
    async fn record(&self, row: &WanReachabilityVerdictRow) -> Result<(), String>;
}

pub(crate) struct StoredReachabilityMemory {
    store: Arc<FedStore>,
    #[cfg(test)]
    blocking_hook: BlockingHook,
}

impl StoredReachabilityMemory {
    pub(crate) fn new(store: Arc<FedStore>) -> Self {
        Self {
            store,
            #[cfg(test)]
            blocking_hook: BlockingHook::default(),
        }
    }

    /// Runs one store operation on the blocking pool. A store call waits on
    /// the store's connection lock and on SQLite's own locks, and the mapping
    /// refresh runs on the same async workers as the listener and the control
    /// socket.
    async fn off_async_worker<T, E, F>(&self, operation: F) -> Result<T, String>
    where
        T: Send + 'static,
        E: std::fmt::Display + Send + 'static,
        F: FnOnce(&FedStore) -> Result<T, E> + Send + 'static,
    {
        let store = Arc::clone(&self.store);
        #[cfg(test)]
        let blocking_hook = self.blocking_hook.clone();
        crate::blocking::run_blocking("WAN reachability store", move || {
            #[cfg(test)]
            blocking_hook.run();
            operation(&store)
        })
        .await
        .map_err(|error| format!("WAN reachability store task failed: {error}"))?
        .map_err(|error| error.to_string())
    }
}

#[async_trait]
impl ReachabilityMemory for StoredReachabilityMemory {
    async fn verdict(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<WanReachabilityVerdictRow>, String> {
        let fingerprint = *fingerprint;
        self.off_async_worker(move |store| store.wan_reachability_verdict(&fingerprint))
            .await
    }

    async fn record(&self, row: &WanReachabilityVerdictRow) -> Result<(), String> {
        let row = row.clone();
        self.off_async_worker(move |store| store.wan_upsert_reachability_verdict(&row))
            .await
    }
}

/// The small boundary around IGD operations lets the lifecycle be tested without a router.
#[async_trait]
pub(crate) trait IgdPortMapper: Send {
    type Gateway: Clone + Eq + Send + Sync;

    /// Take the interfaces that the caller just read, to find the one that
    /// reaches the router without reading them again.
    fn set_interface_snapshot(&mut self, _interfaces: crate::rdv_control::InterfaceTable) {}

    async fn discover(&mut self) -> Result<(), DiscoveryError>;
    fn current_gateway(&self) -> Option<&Self::Gateway>;
    async fn map_tcp(
        &mut self,
        requested_external_port: u16,
        internal_addr: SocketAddr,
        policy: RenewalPolicy,
    ) -> Result<MapOutcome, MapError>;
    /// Delete the entry at `external_port` only if the router lists it as
    /// ours for `internal_addr`. Used whenever the gateway may no longer be the
    /// one that holds our mapping: after a renewal moved ports, and after the
    /// local address or network changed. Returns whether the router confirmed
    /// that our entry was removed, is absent, or no longer belongs to us.
    /// `unread` says what to do when the router's list can't be read.
    async fn release_own_tcp(
        &mut self,
        gateway: &Self::Gateway,
        external_port: u16,
        internal_addr: SocketAddr,
        unread: UnreadEntry,
    ) -> bool;
    /// Delete our other entries for `internal_addr`, keeping only
    /// `kept_external_port`. Best effort: never fails.
    async fn remove_stale_tcp(&mut self, kept_external_port: u16, internal_addr: SocketAddr);
    async fn external_ip(&mut self) -> Result<IpAddr, String>;
    async fn owns_tcp(
        &mut self,
        external_port: u16,
        internal_addr: SocketAddr,
    ) -> Result<bool, String>;
    async fn bound_interface(&mut self) -> Result<BoundInterface, String>;
}

/// How a router refused a request for one specific external port.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PreferredPortRefusal {
    /// The router already holds a mapping at that external port (UPnP error 718,
    /// `ConflictInMappingEntry`). Some routers return this even when the existing
    /// mapping is our own and we are only renewing its lease.
    Conflict(String),
    /// The router accepts only permanent mappings (UPnP error 725,
    /// `OnlyPermanentLeasesSupported`); the same request with lease 0 can work.
    PermanentLeaseOnly(String),
    /// Any other refusal; reclaiming the port would not help.
    Other(String),
}

impl std::fmt::Display for PreferredPortRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(message) => write!(f, "ConflictInMappingEntry: {message}"),
            Self::PermanentLeaseOnly(message) => {
                write!(f, "OnlyPermanentLeasesSupported: {message}")
            }
            Self::Other(message) => f.write_str(message),
        }
    }
}

/// The owner fields of a TCP mapping the router already holds at an external port.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExistingTcpEntry {
    internal_client: String,
    description: String,
}

/// One TCP row of the router's generic port-mapping list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ListedTcpEntry {
    external_port: u16,
    internal_client: String,
    internal_port: u16,
    description: String,
}

/// The raw router requests that [`map_tcp_keeping_port`] is built from, so the
/// same-port renewal recovery can run against a scripted router in tests.
#[async_trait]
trait IgdRouterOps: Send + Sync {
    async fn add_port(
        &self,
        external_port: u16,
        internal_addr: SocketAddr,
        lease_seconds: u32,
    ) -> Result<(), PreferredPortRefusal>;
    async fn add_any_port(
        &self,
        internal_addr: SocketAddr,
        lease_seconds: u32,
    ) -> Result<u16, String>;
    /// The TCP mapping the router lists at `external_port`, if any.
    async fn tcp_entry_at(&self, external_port: u16) -> Result<Option<ExistingTcpEntry>, String>;
    async fn remove_port(&self, external_port: u16) -> Result<(), String>;
    /// The TCP rows of the generic port-mapping list, in router order, reading
    /// at most [`GENERIC_MAPPING_SCAN_LIMIT`] rows.
    async fn list_tcp_entries(&self) -> Result<Vec<ListedTcpEntry>, String>;
}

#[async_trait]
impl IgdRouterOps for igd_next::aio::Gateway<igd_next::aio::tokio::Tokio> {
    async fn add_port(
        &self,
        external_port: u16,
        internal_addr: SocketAddr,
        lease_seconds: u32,
    ) -> Result<(), PreferredPortRefusal> {
        timeout(
            SOAP_TIMEOUT,
            igd_next::aio::Gateway::add_port(
                self,
                igd_next::PortMappingProtocol::TCP,
                external_port,
                internal_addr,
                lease_seconds,
                IGD_MAPPING_DESCRIPTION,
            ),
        )
        .await
        .map_err(|_| PreferredPortRefusal::Other("IGD SOAP add timed out".into()))?
        .map_err(|error| match error {
            // igd-next maps SOAP error 718 (ConflictInMappingEntry) to `PortInUse`
            // in `common::parsing::convert_add_port_error`.
            igd_next::AddPortError::PortInUse => PreferredPortRefusal::Conflict(error.to_string()),
            // And SOAP error 725 to `OnlyPermanentLeasesSupported`.
            igd_next::AddPortError::OnlyPermanentLeasesSupported => {
                PreferredPortRefusal::PermanentLeaseOnly(error.to_string())
            }
            other => PreferredPortRefusal::Other(other.to_string()),
        })
    }

    async fn add_any_port(
        &self,
        internal_addr: SocketAddr,
        lease_seconds: u32,
    ) -> Result<u16, String> {
        soap_deadline(async {
            igd_next::aio::Gateway::add_any_port(
                self,
                igd_next::PortMappingProtocol::TCP,
                internal_addr,
                lease_seconds,
                IGD_MAPPING_DESCRIPTION,
            )
            .await
            .map_err(|error| error.to_string())
        })
        .await
    }

    async fn tcp_entry_at(&self, external_port: u16) -> Result<Option<ExistingTcpEntry>, String> {
        // igd-next has no GetSpecificPortMappingEntry, so walk the generic list.
        // That is also the lookup to trust here: at least one MiniUPnPd build
        // reports a wrong internal port from the specific-entry action.
        let entries = self.list_tcp_entries().await?;
        Ok(entries
            .into_iter()
            .find(|entry| entry.external_port == external_port)
            .map(|entry| ExistingTcpEntry {
                internal_client: entry.internal_client,
                description: entry.description,
            }))
    }

    async fn remove_port(&self, external_port: u16) -> Result<(), String> {
        soap_deadline(async {
            igd_next::aio::Gateway::remove_port(
                self,
                igd_next::PortMappingProtocol::TCP,
                external_port,
            )
            .await
            .map_err(|error| error.to_string())
        })
        .await
    }

    async fn list_tcp_entries(&self) -> Result<Vec<ListedTcpEntry>, String> {
        let listing = async {
            let mut entries = Vec::new();
            for index in 0..GENERIC_MAPPING_SCAN_LIMIT {
                let entry =
                    match timeout(SOAP_TIMEOUT, self.get_generic_port_mapping_entry(index)).await {
                        Ok(Ok(entry)) => entry,
                        Ok(Err(
                            igd_next::GetGenericPortMappingEntryError::SpecifiedArrayIndexInvalid,
                        )) => return Ok(entries),
                        Ok(Err(error)) => return Err(error.to_string()),
                        Err(_) => return Err("IGD SOAP listing timed out".into()),
                    };
                if entry.protocol == igd_next::PortMappingProtocol::TCP {
                    entries.push(ListedTcpEntry {
                        external_port: entry.external_port,
                        internal_client: entry.internal_client,
                        internal_port: entry.internal_port,
                        description: entry.port_mapping_description,
                    });
                }
            }
            // Without the end-of-list reply, a missing port could be beyond
            // our bounded scan. It has not been confirmed absent.
            Err("IGD SOAP listing exceeded its entry limit".to_string())
        };
        timeout(GENERIC_MAPPING_LIST_TIMEOUT, listing)
            .await
            .map_err(|_| "IGD SOAP listing exceeded its total budget".to_string())?
    }
}

/// Whether a listed mapping belongs to this host (same internal client) and to
/// callosum (same description). The internal port is deliberately not part of
/// this rule: routers report it inconsistently, and an entry with our client
/// and description is ours.
fn is_own_entry(internal_client: &str, description: &str, internal_addr: SocketAddr) -> bool {
    internal_client == internal_addr.ip().to_string() && description == IGD_MAPPING_DESCRIPTION
}

/// Whether a generic-list row maps an external port to exactly `internal_addr`
/// for callosum.
fn maps_to_us(entry: &ListedTcpEntry, internal_addr: SocketAddr) -> bool {
    entry.internal_port == internal_addr.port()
        && is_own_entry(&entry.internal_client, &entry.description, internal_addr)
}

/// Choose the external port the router assigned to our mapping of
/// `internal_addr` after it accepted a request for `requested_external_port`.
///
/// The list can still hold our entries from earlier processes or earlier
/// renewals, at other external ports, until their leases expire. Those are not
/// the lease we just set, so the row at the requested port wins. That row only
/// has to be ours by [`is_own_entry`]: some routers misreport its internal
/// port, and the router has just confirmed this exact port to us. Only when no
/// such row is listed (a router that silently remapped the request) does the
/// first row mapping exactly to us count.
fn pick_assigned_port(
    entries: &[ListedTcpEntry],
    internal_addr: SocketAddr,
    requested_external_port: u16,
) -> Option<u16> {
    let at_requested = entries.iter().any(|entry| {
        entry.external_port == requested_external_port
            && is_own_entry(&entry.internal_client, &entry.description, internal_addr)
    });
    if at_requested {
        return Some(requested_external_port);
    }
    entries
        .iter()
        .find(|entry| maps_to_us(entry, internal_addr))
        .map(|entry| entry.external_port)
}

/// The external port the router actually assigned to our mapping of
/// `internal_addr` after accepting `requested_external_port`.
///
/// When the list itself cannot be read (a transport error or a slow router),
/// the router has still accepted the add, so the requested port is kept rather
/// than deleted: on a renewal it is the live mapping. The reachability probe
/// then checks it end to end. Only a list that was read and does not show our
/// row counts as a failed verification, and that releases the requested port.
async fn assigned_port<R: IgdRouterOps + ?Sized>(
    router: &R,
    internal_addr: SocketAddr,
    requested_external_port: u16,
    observed_entries: &mut Option<Vec<ListedTcpEntry>>,
) -> Result<u16, String> {
    let entries = match router.list_tcp_entries().await {
        Ok(entries) => entries,
        Err(error) => {
            tracing::debug!(target: "wan-mapping", address = requested_external_port, %error,
                "could not list the router's mappings to confirm a port; keeping it");
            return Ok(requested_external_port);
        }
    };
    let result =
        pick_assigned_port(&entries, internal_addr, requested_external_port).ok_or_else(|| {
            "IGD did not expose the assigned port for the requested mapping".to_string()
        });
    if result.is_err() {
        let _ = router.remove_port(requested_external_port).await;
    } else {
        *observed_entries = Some(entries);
    }
    result
}

/// What happened when we tried to reclaim a conflicting entry at our own port.
enum ReclaimOutcome {
    /// Our entry was deleted and the same port re-added.
    ReAdded {
        /// The port that the router's list shows for it.
        assigned: Result<u16, String>,
        long_lease: bool,
    },
    /// The entry is ours, but a connected device uses it; nothing was deleted.
    Waiting,
    /// The entry is ours and never expires, so it was left as it is.
    Kept,
    /// Nothing usable was re-added; the error explains why, and says whether our
    /// entry is gone.
    NotReclaimed(MapError),
}

fn lease_seconds(lease: Duration) -> u32 {
    lease.as_secs().try_into().unwrap_or(u32::MAX)
}

/// Whether the router lists our own entry at `external_port`.
async fn holds_own_entry<R: IgdRouterOps + ?Sized>(
    router: &R,
    external_port: u16,
    internal_addr: SocketAddr,
) -> bool {
    matches!(
        router.tcp_entry_at(external_port).await,
        Ok(Some(entry)) if is_own_entry(&entry.internal_client, &entry.description, internal_addr)
    )
}

/// Whether the router's list shows our own entry at `external_port`, or why the
/// list couldn't be read. This has to use the rule by which the mapping was
/// accepted: with the internal port compared as well, a router that reports it
/// wrongly would seem to have lost the mapping at every check. Whether the port
/// really leads to this computer is for the probe from outside to find out.
async fn lists_own_entry<R: IgdRouterOps + ?Sized>(
    router: &R,
    external_port: u16,
    internal_addr: SocketAddr,
) -> Result<bool, String> {
    let entries = router.list_tcp_entries().await?;
    Ok(entries.iter().any(|entry| {
        entry.external_port == external_port
            && is_own_entry(&entry.internal_client, &entry.description, internal_addr)
    }))
}

/// When a router refuses to re-add the port we already hold, the conflicting
/// entry is often our own. Delete it and add it again, but only after checking
/// that it is ours by [`is_own_entry`]. The new entry gets the long lease, so
/// this is rarely needed, unless the router refuses that one. On a router that
/// takes only permanent entries (`lease` is zero) there is nothing to renew.
async fn reclaim_own_entry<R: IgdRouterOps + ?Sized>(
    router: &R,
    external_port: u16,
    internal_addr: SocketAddr,
    lease: Duration,
    policy: &RenewalPolicy,
    observed_entries: &mut Option<Vec<ListedTcpEntry>>,
) -> ReclaimOutcome {
    let entry = match router.tcp_entry_at(external_port).await {
        Ok(Some(entry)) => entry,
        Ok(None) => {
            let reason = format!("the router lists no TCP entry at port {external_port}");
            return ReclaimOutcome::NotReclaimed(reason.into());
        }
        Err(error) => {
            let reason = format!("could not read the entry at port {external_port}: {error}");
            return ReclaimOutcome::NotReclaimed(reason.into());
        }
    };
    if !is_own_entry(&entry.internal_client, &entry.description, internal_addr) {
        let reason = format!(
            "the entry at port {external_port} belongs to {} ({:?}), not to us",
            entry.internal_client, entry.description
        );
        return ReclaimOutcome::NotReclaimed(reason.into());
    }
    if lease.is_zero() {
        return ReclaimOutcome::Kept;
    }
    // Reading the entry can take seconds, so a device may have connected
    // since. From here on nothing but the add follows the delete.
    if policy.must_wait() {
        return ReclaimOutcome::Waiting;
    }
    if let Err(error) = router.remove_port(external_port).await {
        let reason = format!("deleting our entry at port {external_port} failed: {error}");
        return ReclaimOutcome::NotReclaimed(reason.into());
    }
    let mut long_lease = true;
    let mut added = router
        .add_port(
            external_port,
            internal_addr,
            lease_seconds(LONG_MAPPING_LEASE),
        )
        .await;
    if let Err(error) = &added {
        tracing::info!(target: "wan-mapping", address = external_port, %error,
            "the router refused a 24-hour lease for a port; asking for one hour");
        added = router
            .add_port(external_port, internal_addr, lease_seconds(lease))
            .await;
        // A router can apply the 24-hour request although its answer got lost.
        // The second request then collides with the entry the first one made.
        long_lease = matches!(added, Err(PreferredPortRefusal::Conflict(_)))
            && holds_own_entry(router, external_port, internal_addr).await;
        if long_lease {
            added = Ok(());
        }
    }
    match added {
        Ok(()) => ReclaimOutcome::ReAdded {
            assigned: assigned_port(router, internal_addr, external_port, observed_entries).await,
            long_lease,
        },
        Err(error) => ReclaimOutcome::NotReclaimed(MapError::after_delete(format!(
            "re-adding port {external_port} after deleting our entry failed: {error}"
        ))),
    }
}

/// Map `internal_addr`, preferring `requested_external_port`. A conflict on our
/// own entry is resolved by deleting and re-adding it, once `policy` allows it,
/// so the published port stays stable across renewals; any other refusal falls
/// back to a router-chosen port.
async fn map_tcp_keeping_port<R: IgdRouterOps + ?Sized>(
    router: &R,
    requested_external_port: u16,
    internal_addr: SocketAddr,
    policy: &RenewalPolicy,
    observed_entries: &mut Option<Vec<ListedTcpEntry>>,
) -> Result<MapOutcome, MapError> {
    // Only a list from this successful mapping may be reused for its cleanup.
    *observed_entries = None;
    let mut lease = if policy.long_lease {
        LONG_MAPPING_LEASE
    } else {
        MAPPING_LEASE
    };
    let mut added = router
        .add_port(requested_external_port, internal_addr, lease_seconds(lease))
        .await;
    if policy.long_lease && matches!(added, Err(PreferredPortRefusal::Other(_))) {
        lease = MAPPING_LEASE;
        added = router
            .add_port(requested_external_port, internal_addr, lease_seconds(lease))
            .await;
    }
    if matches!(added, Err(PreferredPortRefusal::PermanentLeaseOnly(_))) {
        // Some routers accept only lease 0, a mapping that never expires on
        // its own. That is still safe: this controller deletes the mapping on
        // shutdown, on a network change and on an unreachable verdict, and the
        // next process removes our leftovers after a crash. Every later request
        // in this attempt uses lease 0 as well.
        lease = Duration::ZERO;
        added = router
            .add_port(requested_external_port, internal_addr, lease_seconds(lease))
            .await;
        if added.is_ok() {
            tracing::info!(target: "wan-mapping", address = requested_external_port,
                "the router accepts only permanent mappings; mapped a port without a lease");
        }
    }
    let refusal = match added {
        Ok(()) => {
            let external_port = assigned_port(
                router,
                internal_addr,
                requested_external_port,
                observed_entries,
            )
            .await
            .map_err(MapError::after_delete)?;
            return Ok(MapOutcome::kept(external_port, GrantedLease::of(lease)));
        }
        Err(refusal) => refusal,
    };
    let lease = lease.min(MAPPING_LEASE);
    let reclaim_failure = match &refusal {
        PreferredPortRefusal::Conflict(_) => {
            // A device that is connected through the mapping shows that it is
            // still ours and works; leave it alone without asking the router
            // for more. A permanent entry isn't deleted, so nothing waits.
            if !lease.is_zero() && policy.must_wait() {
                return Ok(MapOutcome::Waiting);
            }
            match reclaim_own_entry(
                router,
                requested_external_port,
                internal_addr,
                lease,
                policy,
                observed_entries,
            )
            .await
            {
                ReclaimOutcome::ReAdded {
                    assigned,
                    long_lease,
                } => {
                    tracing::info!(target: "wan-mapping", address = requested_external_port,
                        error = %refusal,
                        "kept the port after the router refused to map the same port again; deleted and re-added our own entry");
                    return Ok(MapOutcome::Mapped {
                        external_port: assigned.map_err(MapError::after_delete)?,
                        lease: if long_lease {
                            GrantedLease::Day
                        } else {
                            GrantedLease::Hour
                        },
                        replaced: true,
                    });
                }
                ReclaimOutcome::Kept => {
                    return Ok(MapOutcome::kept(
                        requested_external_port,
                        GrantedLease::Permanent,
                    ))
                }
                ReclaimOutcome::Waiting => return Ok(MapOutcome::Waiting),
                ReclaimOutcome::NotReclaimed(error) => Some(error),
            }
        }
        PreferredPortRefusal::PermanentLeaseOnly(_) | PreferredPortRefusal::Other(_) => None,
    };
    let not_kept = match &reclaim_failure {
        Some(error) => {
            format!("preferred port {requested_external_port} refused ({refusal}); {error}")
        }
        None => format!("preferred port {requested_external_port} refused ({refusal})"),
    };
    // Nothing below touches the requested port again.
    let failed = |reason: String| MapError {
        reason,
        own_entry_deleted: reclaim_failure
            .as_ref()
            .is_some_and(|error| error.own_entry_deleted),
    };
    // A move to another port releases this one, which cuts the device that is
    // connected through it. One failed answer isn't worth that while the lease
    // still runs: the caller keeps the mapping and asks again.
    if policy.must_wait() {
        return Err(failed(not_kept));
    }
    match router
        .add_any_port(internal_addr, lease_seconds(lease))
        .await
    {
        // Port 0 is not a mapping; a router that answers it has mapped nothing
        // usable, and publishing it would only fail the probe.
        Ok(0) => {
            tracing::info!(target: "wan-mapping", error = %not_kept,
                "the router refused the port; asked for any port, and it answered port 0");
            Err(failed(format!(
                "{not_kept}; router-assigned fallback returned port 0"
            )))
        }
        Ok(assigned) => {
            // Confirm the router's answer against its own list, as for the
            // requested port, so a misreported port is never published.
            let verified = assigned_port(router, internal_addr, assigned, observed_entries)
                .await
                .map_err(failed)?;
            tracing::info!(target: "wan-mapping", address = verified, error = %not_kept,
                "moved the router mapping to another port");
            Ok(MapOutcome::kept(verified, GrantedLease::of(lease)))
        }
        Err(assigned_error) => {
            tracing::info!(target: "wan-mapping", error = %not_kept, detail = %assigned_error,
                "the router refused the port and also refused to assign any other");
            Err(failed(format!(
                "{not_kept}; router-assigned fallback failed: {assigned_error}"
            )))
        }
    }
}

/// Delete the entry at `old_external_port` when it is ours by
/// [`is_own_entry`], and leave anything else at that port alone. Used after a
/// renewal moved our mapping to another port, so the router does not keep
/// forwarding a port we no longer publish, and after a local address or
/// network change, when the remembered gateway address may now belong to a
/// different router whose entry at that port is someone else's. A failed
/// lookup leaves the cleanup pending unless `unread` says otherwise, and so
/// does a failed delete; not every router supports an expiring lease.
async fn release_own_entry<R: IgdRouterOps + ?Sized>(
    router: &R,
    old_external_port: u16,
    internal_addr: SocketAddr,
    unread: UnreadEntry,
) -> bool {
    let lookup = router.tcp_entry_at(old_external_port);
    let entry = match unread {
        UnreadEntry::Keep => lookup.await,
        UnreadEntry::Delete { look } => timeout(look, lookup)
            .await
            .unwrap_or_else(|_| Err("no time left to read the list".into())),
    };
    match entry {
        Ok(Some(entry))
            if is_own_entry(&entry.internal_client, &entry.description, internal_addr) => {}
        Ok(_) => return true,
        Err(error) => {
            tracing::debug!(target: "wan-mapping", address = old_external_port, %error,
                "could not read the router's entry at the old port");
            if unread == UnreadEntry::Keep {
                return false;
            }
        }
    }
    if let Err(error) = router.remove_port(old_external_port).await {
        tracing::debug!(target: "wan-mapping", address = old_external_port, %error,
            "could not delete our router entry at the old port");
        return false;
    }
    true
}

/// Delete our entries for `internal_addr` at any external port other than
/// `kept_external_port`. They are left behind by earlier processes on this
/// host (a restart does not delete them) and would otherwise keep forwarding
/// until their leases expire. Only rows that map to exactly `internal_addr`
/// with our description are touched. Failures are logged and otherwise ignored.
async fn remove_stale_own_entries<R: IgdRouterOps + ?Sized>(
    router: &R,
    kept_external_port: u16,
    internal_addr: SocketAddr,
    observed_entries: Option<Vec<ListedTcpEntry>>,
) {
    let entries = match observed_entries {
        Some(entries) => entries,
        None => match router.list_tcp_entries().await {
            Ok(entries) => entries,
            Err(error) => {
                tracing::debug!(target: "wan-mapping", %error,
                    "could not list the router's mappings for the cleanup");
                return;
            }
        },
    };
    for entry in entries {
        if entry.external_port == kept_external_port || !maps_to_us(&entry, internal_addr) {
            continue;
        }
        match router.remove_port(entry.external_port).await {
            Ok(()) => tracing::debug!(target: "wan-mapping", address = entry.external_port,
                "deleted our stale router mapping"),
            Err(error) => {
                tracing::debug!(target: "wan-mapping", address = entry.external_port, %error,
                "could not delete our stale router mapping")
            }
        }
    }
}

/// Discovery distinguishes errors indicating the OS refused a socket send
/// from other search failures, including routers that never answer.
#[derive(Debug, Clone)]
pub(crate) enum DiscoveryError {
    SendRefused(String),
    Other(String),
}

impl From<igd_next::SearchError> for DiscoveryError {
    fn from(error: igd_next::SearchError) -> Self {
        // Rust maps EHOSTUNREACH to HostUnreachable and both EPERM and EACCES
        // to PermissionDenied, without platform-specific errno numbers.
        if matches!(&error, igd_next::SearchError::IoError(io)
            if matches!(io.kind(), std::io::ErrorKind::HostUnreachable | std::io::ErrorKind::PermissionDenied))
        {
            Self::SendRefused(error.to_string())
        } else {
            Self::Other(error.to_string())
        }
    }
}

impl From<&str> for DiscoveryError {
    fn from(message: &str) -> Self {
        Self::Other(message.to_string())
    }
}

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SendRefused(message) | Self::Other(message) => f.write_str(message),
        }
    }
}

type NativeGateway = igd_next::aio::Gateway<igd_next::aio::tokio::Tokio>;

pub(crate) struct NativeIgdPortMapper {
    gateway: Option<Arc<NativeGateway>>,
    mapping_entries: Option<Vec<ListedTcpEntry>>,
    interfaces: Option<crate::rdv_control::InterfaceTable>,
}

impl NativeIgdPortMapper {
    pub(crate) fn new() -> Self {
        Self {
            gateway: None,
            mapping_entries: None,
            interfaces: None,
        }
    }

    fn gateway(&self) -> Result<&NativeGateway, String> {
        self.gateway
            .as_deref()
            .ok_or_else(|| "no discovered IGD gateway".to_string())
    }
}

#[async_trait]
impl IgdPortMapper for NativeIgdPortMapper {
    type Gateway = Arc<NativeGateway>;

    fn set_interface_snapshot(&mut self, interfaces: crate::rdv_control::InterfaceTable) {
        self.interfaces = Some(interfaces);
    }

    async fn discover(&mut self) -> Result<(), DiscoveryError> {
        let options = igd_next::SearchOptions {
            timeout: Some(IGD_DISCOVERY_TIMEOUT),
            single_search_timeout: Some(IGD_DISCOVERY_TIMEOUT),
            ..Default::default()
        };
        self.gateway = Some(Arc::new(
            igd_next::aio::tokio::search_gateway(options)
                .await
                .map_err(DiscoveryError::from)?,
        ));
        Ok(())
    }

    fn current_gateway(&self) -> Option<&Self::Gateway> {
        self.gateway.as_ref()
    }

    async fn map_tcp(
        &mut self,
        requested_external_port: u16,
        internal_addr: SocketAddr,
        policy: RenewalPolicy,
    ) -> Result<MapOutcome, MapError> {
        map_tcp_keeping_port(
            self.gateway
                .as_deref()
                .ok_or_else(|| "no discovered IGD gateway".to_string())?,
            requested_external_port,
            internal_addr,
            &policy,
            &mut self.mapping_entries,
        )
        .await
    }

    async fn release_own_tcp(
        &mut self,
        gateway: &Self::Gateway,
        old_external_port: u16,
        internal_addr: SocketAddr,
        unread: UnreadEntry,
    ) -> bool {
        // The lookup and the delete each have their own deadline.
        release_own_entry(gateway.as_ref(), old_external_port, internal_addr, unread).await
    }

    async fn remove_stale_tcp(&mut self, kept_external_port: u16, internal_addr: SocketAddr) {
        let observed_entries = self.mapping_entries.take();
        if let Ok(gateway) = self.gateway() {
            let _ = timeout(
                SOAP_TIMEOUT,
                remove_stale_own_entries(
                    gateway,
                    kept_external_port,
                    internal_addr,
                    observed_entries,
                ),
            )
            .await;
        }
    }

    async fn external_ip(&mut self) -> Result<IpAddr, String> {
        soap_deadline(async {
            self.gateway()?
                .get_external_ip()
                .await
                .map_err(|error| error.to_string())
        })
        .await
    }

    async fn owns_tcp(
        &mut self,
        external_port: u16,
        internal_addr: SocketAddr,
    ) -> Result<bool, String> {
        lists_own_entry(self.gateway()?, external_port, internal_addr).await
    }

    async fn bound_interface(&mut self) -> Result<BoundInterface, String> {
        let gateway_ip = self.gateway()?.addr.ip();
        let IpAddr::V4(gateway_ip) = gateway_ip else {
            return Err(format!("IGD gateway {gateway_ip} is not IPv4"));
        };
        let interfaces = self
            .interfaces
            .as_ref()
            .ok_or_else(|| "no observed interface snapshot".to_string())?;
        crate::rdv_control::bound_interface_for_gateway(interfaces, gateway_ip)
    }
}

pub(crate) struct PortMappingController<C: IgdPortMapper, E, M> {
    client: C,
    echo: E,
    memory: M,
    probe_watch: ProbeWatch,
    listen_port: u16,
    held: Option<HeldMapping>,
    echoed_ip: Option<IpAddr>,
    state: MappingState,
    retry_at: Instant,
    echo_retry_at: Instant,
    last_echo_at: Option<Instant>,
    confirmed_mapping: Option<(IpAddr, IpAddr, u16)>,
    echo_missed_once: bool,
    lost_retry_delay: Duration,
    send_refused_retry_delay: Duration,
    discovery_send_refused: bool,
    ever_held: bool,
    /// Whether the most recent discovery (all of its searches) failed. A
    /// failure while this is already set is a continuing one and logs at debug;
    /// only the failure that sets it logs at info, so a network without UPnP
    /// does not log at every retry.
    discovery_failing: bool,
    /// Canonical LAN IP set on which discovery last failed. A changed set
    /// invalidates that network's failure verdict without shortening backoff.
    failed_discovery_lan_ips: Option<Vec<IpAddr>>,
    last_verdict: Option<WanReachabilityReport>,
    /// Miss streaks are per network, not per router port; zero records a hit.
    consecutive_probe_misses: HashMap<[u8; 32], u8>,
    monotonic_origin: Instant,
    unix_origin_ms: u64,
    last_network_ips: Vec<IpAddr>,
    gateway_route_failing: bool,
    /// A first mapping request in flight: the external port asked for and
    /// the internal address it targets. The router may hold that mapping
    /// before the request returns, so if the refresh budget cancels the
    /// request, [`Self::shutdown`] deletes the requested port when the router
    /// lists it as ours. A router-chosen fallback port is not known until the
    /// request returns, so only the requested port can be recorded up front.
    pending_mapping: Option<MappingDelete<C::Gateway>>,
    pending_deletes: Vec<MappingDelete<C::Gateway>>,
    /// `None` when the old entries can be tried again at once.
    deletes_pause: Option<DeletesPause<C::Gateway>>,
    /// Kept in memory only: a wrong guess after a restart costs one renewal.
    refusing_router: Option<RefusingRouter<C::Gateway>>,
    /// Reads the wall clock in Unix milliseconds. Compared with the monotonic
    /// clock to notice that the machine slept; replaceable in tests.
    wall_clock: WallClock,
    wall_origin_ms: u64,
    /// Total time the machine was found to have slept since construction. The
    /// monotonic clock does not count it, so it is added back to Unix times.
    slept: Duration,
}

type WallClock = Arc<dyn Fn() -> u64 + Send + Sync>;

impl<C, E, M> PortMappingController<C, E, M>
where
    C: IgdPortMapper,
    E: ObservedAddressEcho + ReachabilityProbe + Sync,
    M: ReachabilityMemory,
{
    pub(crate) fn new(
        client: C,
        echo: E,
        memory: M,
        probe_watch: ProbeWatch,
        listen_port: u16,
        now: Instant,
    ) -> Self {
        Self::new_with_unix_ms(
            client,
            echo,
            memory,
            probe_watch,
            listen_port,
            now,
            system_unix_ms(),
        )
    }

    fn new_with_unix_ms(
        client: C,
        echo: E,
        memory: M,
        probe_watch: ProbeWatch,
        listen_port: u16,
        now: Instant,
        unix_origin_ms: u64,
    ) -> Self {
        let wall_clock: WallClock = Arc::new(system_unix_ms);
        let wall_origin_ms = wall_clock();
        Self {
            client,
            echo,
            memory,
            probe_watch,
            listen_port,
            held: None,
            echoed_ip: None,
            state: MappingState::Unsupported,
            retry_at: now,
            echo_retry_at: now,
            last_echo_at: None,
            confirmed_mapping: None,
            echo_missed_once: false,
            lost_retry_delay: LOST_RETRY_INITIAL,
            send_refused_retry_delay: SEND_REFUSED_RETRY_INITIAL,
            discovery_send_refused: false,
            ever_held: false,
            discovery_failing: false,
            failed_discovery_lan_ips: None,
            last_verdict: None,
            consecutive_probe_misses: HashMap::new(),
            monotonic_origin: now,
            unix_origin_ms,
            last_network_ips: Vec::new(),
            gateway_route_failing: false,
            pending_mapping: None,
            pending_deletes: Vec::new(),
            deletes_pause: None,
            refusing_router: None,
            wall_clock,
            wall_origin_ms,
            slept: Duration::ZERO,
        }
    }

    fn unix_ms(&self, now: Instant) -> u64 {
        let awake = now.saturating_duration_since(self.monotonic_origin);
        self.unix_origin_ms.saturating_add(
            (awake + self.slept)
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
        )
    }

    /// Notices that the machine slept since the last refresh: the wall clock
    /// moved further than the monotonic clock plus the sleep already counted.
    /// A lease deadline kept on the monotonic clock has then not passed yet,
    /// although the router dropped the mapping while the machine slept, so a
    /// held mapping is renewed and its address and reachability checked again
    /// at once. A wall clock that jumps forward for another reason costs the
    /// same single early renewal.
    fn account_for_sleep(&mut self, now: Instant) {
        let wall_elapsed =
            Duration::from_millis((self.wall_clock)().saturating_sub(self.wall_origin_ms));
        let counted = now.saturating_duration_since(self.monotonic_origin) + self.slept;
        let gap = wall_elapsed.saturating_sub(counted);
        if gap <= SUSPEND_DETECTION_THRESHOLD {
            return;
        }
        self.slept += gap;
        // The echo throttle is measured on the monotonic clock too; the real
        // time since the last echo is at least the sleep.
        self.last_echo_at = None;
        self.deletes_pause = None;
        if let Some(held) = self.held.as_mut() {
            tracing::info!(target: "wan-mapping", slept_ms = gap.as_millis(),
                address = held.external_port,
                "this computer slept; renewing the router mapping now");
            held.renew_at = now;
            held.verify_at = now;
            held.renew_by = held.renew_by.checked_sub(gap).unwrap_or(now);
            held.lease_ends = held
                .lease_ends
                .map(|ends| ends.checked_sub(gap).unwrap_or(now));
        }
        for record in &mut self.pending_deletes {
            record.drop_at = record.drop_at.checked_sub(gap).unwrap_or(now);
        }
    }

    pub(crate) fn set_interface_snapshot(
        &mut self,
        interfaces: crate::rdv_control::InterfaceTable,
    ) {
        self.client.set_interface_snapshot(interfaces);
    }

    pub(crate) fn state(&self) -> &MappingState {
        &self.state
    }

    pub(crate) fn reachability(&self) -> Option<WanReachabilityReport> {
        self.last_verdict
    }

    pub(crate) fn candidate(&self) -> Option<PublicCandidate> {
        if !matches!(
            self.state,
            MappingState::Mapped { .. } | MappingState::Gated { .. }
        ) {
            return None;
        }
        let held = self.held.as_ref()?;
        let echoed_ip = self.echoed_ip?;
        if !echoed_ip.is_ipv4() || !is_global_unicast(echoed_ip) {
            return None;
        }
        Some(PublicCandidate {
            addr: SocketAddr::new(echoed_ip, held.external_port).to_string(),
        })
    }

    pub(crate) async fn refresh(&mut self, now: Instant, lan_ips: &[IpAddr]) -> MappingUpdate {
        match timeout(MAPPING_REFRESH_TIMEOUT, self.refresh_inner(now, lan_ips)).await {
            Ok(update) => update,
            Err(_) => {
                self.shutdown().await;
                self.withdraw(now, "mapping refresh timed out".into())
            }
        }
    }

    async fn refresh_inner(&mut self, now: Instant, lan_ips: &[IpAddr]) -> MappingUpdate {
        self.account_for_sleep(now);
        self.pending_deletes.retain(|record| now < record.drop_at);
        // Only the presence of an IPv4 address is checked here; the address
        // to map is the one on the gateway's subnet, found by `gateway_lan_ip`.
        if !lan_ips.iter().any(IpAddr::is_ipv4) {
            return self
                .drop_stale_mapping(now, "no usable local LAN address")
                .await;
        }
        let mut network_ips = lan_ips.to_vec();
        network_ips.sort_unstable();
        network_ips.dedup();

        if let Some(held) = self.held.clone() {
            let internal_ip = match self.gateway_lan_ip(lan_ips).await {
                Ok(ip) => ip,
                Err(error) => return self.drop_stale_mapping(now, &error).await,
            };
            let internal_addr = SocketAddr::new(internal_ip, self.listen_port);
            if held.internal_ip != internal_ip {
                // The old mapping targets an address this host no longer
                // uses on the gateway's subnet; delete it only if the router
                // still lists it as ours.
                self.retire_held(now);
                self.echoed_ip = None;
                return self.acquire(now, true, network_ips).await;
            }
            if now >= held.renew_at {
                if let Some(update) = self.renew(now, &held, internal_addr).await {
                    return update;
                }
            }
            if now >= held.check_at {
                let update = self.check_held_gateway(now, &held, network_ips).await;
                if update != MappingUpdate::UNCHANGED {
                    return update;
                }
            }
            if matches!(self.state, MappingState::Gated { .. }) {
                if now >= self.echo_retry_at {
                    return self.refresh_echo(now).await;
                }
            } else if now >= held.verify_at && !self.echo_throttled(now) {
                if let Some(held) = self.held.as_mut() {
                    held.verify_at = now + MAPPING_RENEW_AFTER;
                }
                return self.refresh_echo(now).await;
            }
            // Old entries can wait, so they get a pass in which the mapping in
            // use needs no renewal and no new probe. Reading a long list takes
            // seconds, and a refresh that runs out of time gives up the mapping.
            let pausing = self
                .deletes_pause
                .as_ref()
                .is_some_and(|pause| now < pause.until);
            if !pausing {
                self.retry_deletes(now).await;
            }
            return MappingUpdate::UNCHANGED;
        }

        let network_changed = self
            .failed_discovery_lan_ips
            .as_ref()
            .is_some_and(|failed_ips| *failed_ips != network_ips)
            || (matches!(self.state, MappingState::UnreachableFromProbeVantage { .. })
                && self.last_network_ips != network_ips);
        if now < self.retry_at && !network_changed {
            return MappingUpdate::UNCHANGED;
        }
        self.acquire(now, false, network_ips).await
    }

    /// Renew the held mapping. `None` means the renewal waits for a connected
    /// device and the mapping stays as it is. It also stays, with its address,
    /// when the router doesn't renew it before `renew_by`: the lease still runs,
    /// and dropping it would cut every device connected through it. Only if the
    /// try deleted our entry, there is nothing left to keep.
    async fn renew(
        &mut self,
        now: Instant,
        held: &HeldMapping,
        internal_addr: SocketAddr,
    ) -> Option<MappingUpdate> {
        let long_lease = self.router_refuses_renewal().await;
        let policy = RenewalPolicy {
            long_lease,
            wait_for: (now < held.renew_by).then(|| self.probe_watch.outside_sessions().clone()),
        };
        // Once the router is known to refuse, asking it again changes nothing.
        if (long_lease || held.waiting) && policy.must_wait() {
            self.note_waiting();
            return None;
        }
        let was_mapped = matches!(self.state, MappingState::Mapped { .. });
        let requested_port = held.external_port;
        let outcome = self
            .client
            .map_tcp(requested_port, internal_addr, policy)
            .await;
        let (external_port, lease, replaced) = match outcome {
            Ok(MapOutcome::Mapped {
                external_port,
                lease,
                replaced,
            }) => (external_port, lease, replaced),
            Ok(MapOutcome::Waiting) => {
                self.note_waiting();
                return None;
            }
            Err(error) if now < held.renew_by && !error.own_entry_deleted => {
                self.retry_renewal_later(now, &error);
                return Some(MappingUpdate::UNCHANGED);
            }
            Err(error) => {
                if error.own_entry_deleted {
                    tracing::info!(target: "wan-mapping", address = requested_port, %error,
                        "renewing the router mapping failed after our entry was deleted; the port is closed, so its address isn't used any more; will map a port again");
                }
                return Some(self.withdraw(now, format!("renewal failed: {error}")));
            }
        };
        let port_changed = external_port != requested_port;
        if port_changed {
            self.retire_held(now);
        }
        self.hold_mapping(HeldMapping {
            gateway_wan_ip: held.gateway_wan_ip,
            ..HeldMapping::new(internal_addr.ip(), external_port, lease, now)
        });
        self.ever_held = true;
        if replaced {
            self.learn_refused_renewal(lease).await;
        }
        if held.renew_retry_delay != LOST_RETRY_INITIAL {
            // A try before this one failed. The router may have opened a port for
            // it and answered too late, so nobody knows that port to close it.
            self.client
                .remove_stale_tcp(external_port, internal_addr)
                .await;
        }
        if port_changed {
            self.retry_deletes(now).await;
        }
        self.remember_gateway_wan_ip().await;
        self.note_refusing_router_wan_ip();
        if !port_changed
            && was_mapped
            && self.echo_throttled(now)
            && (self.confirmed_mapping.is_none() || self.same_confirmed_mapping())
        {
            // The same port was renewed and its address and
            // reachability were verified less than a minute ago
            // (a gated echo retry just before the renewal). Keep
            // publishing it rather than withdrawing a verified
            // candidate only because the echo is rate limited.
            return Some(MappingUpdate::UNCHANGED);
        }
        let echo_update = self.refresh_echo(now).await;
        Some(MappingUpdate {
            candidate_changed: port_changed || echo_update.candidate_changed,
            withdraw_immediately: port_changed || echo_update.withdraw_immediately,
        })
    }

    /// Plans the next try after a failed renewal, at the latest when the renewal
    /// can't wait any longer. Only the first failure in a row logs at info.
    fn retry_renewal_later(&mut self, now: Instant, error: &MapError) {
        let Some(held) = self.held.as_mut() else {
            return;
        };
        let delay = held.renew_retry_delay;
        if delay == LOST_RETRY_INITIAL {
            tracing::info!(target: "wan-mapping", address = held.external_port, %error,
                retry_ms = delay.as_millis(),
                "renewing the router mapping failed; its lease still runs, so it stays in use; will retry");
        } else {
            tracing::debug!(target: "wan-mapping", address = held.external_port, %error,
                retry_ms = delay.as_millis(),
                "renewing the router mapping failed again; will retry");
        }
        held.renew_at = (now + delay).min(held.renew_by);
        held.renew_retry_delay = (delay * 2).min(MAPPING_RETRY_AFTER);
    }

    /// Records that the held mapping's renewal waits, and logs it once per wait.
    fn note_waiting(&mut self) {
        let Some(held) = self.held.as_mut().filter(|held| !held.waiting) else {
            return;
        };
        held.waiting = true;
        tracing::info!(target: "wan-mapping", address = held.external_port,
            "renewing the router mapping would cut a device connected from outside; waiting until it disconnects, or until shortly before the lease ends");
    }

    /// Whether the current gateway, on this interface and subnet, is the router
    /// known to refuse renewals.
    async fn router_refuses_renewal(&mut self) -> bool {
        let Some(known) = &self.refusing_router else {
            return false;
        };
        self.client.current_gateway() == Some(&known.gateway)
            && self.client.bound_interface().await.as_ref() == Ok(&known.interface)
    }

    async fn learn_refused_renewal(&mut self, lease: GrantedLease) {
        if !self.router_refuses_renewal().await {
            let Ok(interface) = self.client.bound_interface().await else {
                return;
            };
            self.refusing_router =
                self.client
                    .current_gateway()
                    .cloned()
                    .map(|gateway| RefusingRouter {
                        gateway,
                        interface,
                        wan_ip: None,
                        announced: false,
                    });
        }
        if let Some(known) = self
            .refusing_router
            .as_mut()
            .filter(|known| lease == GrantedLease::Day && !known.announced)
        {
            known.announced = true;
            tracing::info!(target: "wan-mapping",
                "this router doesn't renew a mapping in place; using a 24-hour lease"
            );
        }
    }

    /// Forget the refusing router when a newly discovered gateway isn't it, or
    /// can't be told to be it.
    async fn forget_other_refusing_router(&mut self) {
        if self.refusing_router.is_none() {
            return;
        }
        let same = self.router_refuses_renewal().await && {
            let wan_ip = self.gateway_wan_ip().await;
            self.refusing_router
                .as_ref()
                .is_some_and(|known| known.wan_ip == wan_ip)
        };
        if !same {
            self.refusing_router = None;
        }
    }

    /// Keep the refusing router's WAN address current while it is known to be
    /// the one that holds our mapping: a provider can change that address
    /// without a change of router.
    fn note_refusing_router_wan_ip(&mut self) {
        let wan_ip = self.held.as_ref().and_then(|held| held.gateway_wan_ip);
        if let (Some(known), Some(_)) = (self.refusing_router.as_mut(), wan_ip) {
            known.wan_ip = wan_ip;
        }
    }

    async fn gateway_lan_ip(&mut self, lan_ips: &[IpAddr]) -> Result<IpAddr, String> {
        let interface = self.client.bound_interface().await?;
        let mask = u32::MAX
            .checked_shl(32 - u32::from(interface.prefix_len.min(32)))
            .unwrap_or(0);
        lan_ips.iter().copied().find(|ip| matches!(ip, IpAddr::V4(ip) if u32::from(*ip) & mask == u32::from(interface.subnet) & mask))
            .ok_or_else(|| format!("no local IPv4 address on IGD gateway {} subnet", interface.gateway_ip))
    }

    async fn gateway_wan_ip(&mut self) -> Option<IpAddr> {
        match self.client.external_ip().await {
            Ok(ip) => Some(ip),
            Err(error) => {
                tracing::debug!(target: "wan-mapping", %error,
                    "could not read the router's public address");
                None
            }
        }
    }

    async fn remember_gateway_wan_ip(&mut self) {
        let ip = self.gateway_wan_ip().await;
        if let (Some(ip), Some(held)) = (ip, self.held.as_mut()) {
            held.gateway_wan_ip = Some(ip);
        }
    }

    async fn check_held_gateway(
        &mut self,
        now: Instant,
        held: &HeldMapping,
        network_ips: Vec<IpAddr>,
    ) -> MappingUpdate {
        if let Some(current) = self.held.as_mut() {
            current.check_at = now + MAPPING_CHECK_AFTER;
        }
        let owns = self
            .client
            .owns_tcp(
                held.external_port,
                SocketAddr::new(held.internal_ip, self.listen_port),
            )
            .await;
        if matches!(owns, Ok(false)) {
            // The gateway itself confirmed the rule was lost or reassigned.
            // Rediscover and verify a new mapping rather than waiting for its lease clock.
            self.held = None;
            self.echoed_ip = None;
            self.last_echo_at = None;
            return self.acquire(now, true, network_ips).await;
        }
        self.remember_gateway_wan_ip().await;
        match owns {
            Ok(_) => self.note_refusing_router_wan_ip(),
            Err(error) => {
                tracing::debug!(target: "wan-mapping", %error,
                    "could not check the router mapping")
            }
        }
        if held.gateway_wan_ip.is_some()
            && self
                .held
                .as_ref()
                .and_then(|current| current.gateway_wan_ip)
                != held.gateway_wan_ip
        {
            // The gateway's WAN address is a change signal, not the public dial
            // address. Reverify with the interface-bound echo and outside probe.
            self.last_echo_at = None;
            return self.refresh_echo(now).await;
        }
        MappingUpdate::UNCHANGED
    }

    async fn acquire(
        &mut self,
        now: Instant,
        replaced_mapping: bool,
        network_ips: Vec<IpAddr>,
    ) -> MappingUpdate {
        if let Err(error) = self.discover_with_retries().await {
            let delay = if matches!(error, DiscoveryError::SendRefused(_)) {
                let delay = self.send_refused_retry_delay;
                self.send_refused_retry_delay = (delay * 2).min(MAPPING_RETRY_AFTER);
                if self.discovery_send_refused {
                    tracing::debug!(target: "wan-mapping", %error, retry_ms = delay.as_millis(),
                        "the system still refused to send the search for a router; will retry");
                } else {
                    tracing::info!(target: "wan-mapping", %error, retry_ms = delay.as_millis(),
                        "the system refused to send the search for a router; will retry. On macOS, allow Local Network for ck-callosum in System Settings → Privacy & Security → Local Network");
                }
                self.discovery_send_refused = true;
                delay
            } else {
                self.send_refused_retry_delay = SEND_REFUSED_RETRY_INITIAL;
                self.discovery_send_refused = false;
                MAPPING_RETRY_AFTER
            };
            // Networks without UPnP only log their first unanswered discovery.
            if matches!(error, DiscoveryError::Other(_)) {
                if self.discovery_failing {
                    tracing::debug!(target: "wan-mapping", %error,
                        "the search for a router that can map ports still fails; retrying no sooner than 30 minutes");
                } else {
                    tracing::info!(target: "wan-mapping", attempt_count = IGD_DISCOVERY_ATTEMPTS,
                        %error,
                        "the search for a router that can map ports failed; retrying no sooner than 30 minutes");
                }
            }
            self.discovery_failing = true;
            self.failed_discovery_lan_ips = Some(network_ips);
            self.retry_at = now + delay;
            if self.ever_held || replaced_mapping {
                let update = self.withdraw(now, format!("IGD discovery failed: {error}"));
                // Withdrawing a mapping we held starts the lost-mapping backoff
                // (30 s, doubling), which must survive an unanswered search: a
                // router that is rebooting is expected back within minutes, not
                // half an hour. A refused send may retry sooner still.
                self.retry_at = self.retry_at.min(now + delay);
                return update;
            }
            self.state = MappingState::Unsupported;
            return MappingUpdate::UNCHANGED;
        }
        if self.discovery_send_refused {
            tracing::info!(target: "wan-mapping", "UPnP-IGD discovery succeeded after the OS refused multicast sends");
        }
        self.discovery_send_refused = false;
        self.send_refused_retry_delay = SEND_REFUSED_RETRY_INITIAL;
        self.discovery_failing = false;
        self.failed_discovery_lan_ips = None;
        self.retry_deletes(now).await;
        let internal_addr = match self.gateway_lan_ip(&network_ips).await {
            Ok(ip) => SocketAddr::new(ip, self.listen_port),
            Err(reason) => {
                if self.gateway_route_failing {
                    tracing::debug!(target: "wan-mapping", error = %reason,
                        "refusing to map a port on the router");
                } else {
                    tracing::info!(target: "wan-mapping", error = %reason,
                        "refusing to map a port on the router");
                }
                self.gateway_route_failing = true;
                self.retry_at = now + ECHO_MIN_INTERVAL;
                return self.gate_echo(now, self.echoed_ip, reason);
            }
        };
        self.gateway_route_failing = false;
        self.last_network_ips = network_ips;
        self.forget_other_refusing_router().await;
        // While the last verdict says this network is unreachable, look at the
        // public address before touching the router. If the cached negative
        // verdict for that address is still live, a new mapping would only be
        // deleted again without probing, so none is requested.
        let pre_observed = if self.last_verdict.is_some_and(|report| {
            report.verdict == WanReachabilityVerdict::UnreachableFromProbeVantage
        }) {
            if let Some(last) = self
                .last_echo_at
                .filter(|last| now.saturating_duration_since(*last) < ECHO_MIN_INTERVAL)
            {
                self.retry_at = last + ECHO_MIN_INTERVAL;
                return MappingUpdate::UNCHANGED;
            }
            let previous = self.echoed_ip;
            match self.observe_public_ip(now).await {
                Ok((interface, observed_ip)) => {
                    let fingerprint = network_fingerprint(&interface, observed_ip);
                    let stored = self.lookup_verdict(&fingerprint).await;
                    if let Some(cached_until) =
                        self.live_negative_until(&fingerprint, stored.as_ref(), self.unix_ms(now))
                    {
                        return self
                            .mark_unreachable(now, previous, cached_until, false)
                            .await;
                    }
                    Some((interface, observed_ip))
                }
                Err((reason, _)) => {
                    let update = self.gate_echo(now, previous, reason);
                    self.retry_at = self.echo_retry_at;
                    return update;
                }
            }
        } else {
            None
        };
        // Only the renewal of a held mapping waits for connected devices. Here
        // there is none, because of a start, a loss or a changed network, so
        // our own leftover at the port is replaced at once.
        let policy = RenewalPolicy {
            long_lease: self.refusing_router.is_some(),
            wait_for: None,
        };
        // An unanswered request can still have got any of the leases.
        self.pending_mapping =
            self.delete_record(self.listen_port, internal_addr, now + LONG_MAPPING_LEASE);
        let mapped = self
            .client
            .map_tcp(self.listen_port, internal_addr, policy)
            .await
            .and_then(|outcome| match outcome {
                MapOutcome::Mapped {
                    external_port,
                    lease,
                    replaced,
                } => Ok((external_port, lease, replaced)),
                MapOutcome::Waiting => Err(MapError::from(
                    "the router still holds our previous entry".to_string(),
                )),
            });
        self.pending_mapping = None;
        match mapped {
            Ok((external_port, lease, replaced)) => {
                self.hold_mapping(HeldMapping::new(
                    internal_addr.ip(),
                    external_port,
                    lease,
                    now,
                ));
                if replaced {
                    self.learn_refused_renewal(lease).await;
                }
                self.echoed_ip = None;
                self.state = MappingState::Gated {
                    reason: "awaiting mapping verification".into(),
                };
                self.client
                    .remove_stale_tcp(external_port, internal_addr)
                    .await;
                self.remember_gateway_wan_ip().await;
                self.note_refusing_router_wan_ip();
                self.retry_at = now;
                self.ever_held = true;
                // An address observed just before mapping is reused rather
                // than echoed again within the echo rate limit.
                let update = match pre_observed {
                    Some((interface, observed_ip)) => {
                        self.verify_reachability(now, None, interface, observed_ip)
                            .await
                    }
                    None => self.refresh_echo(now).await,
                };
                MappingUpdate {
                    candidate_changed: update.candidate_changed || replaced_mapping,
                    withdraw_immediately: update.withdraw_immediately
                        || (replaced_mapping && self.candidate().is_none()),
                }
            }
            Err(error) => {
                if self.ever_held || replaced_mapping {
                    // `withdraw` starts the lost-mapping backoff.
                    self.withdraw(now, format!("mapping request failed: {error}"))
                } else {
                    self.retry_at = now + MAPPING_RETRY_AFTER;
                    self.state = MappingState::Unsupported;
                    MappingUpdate::UNCHANGED
                }
            }
        }
    }

    /// Search for the IGD up to [`IGD_DISCOVERY_ATTEMPTS`] times, about
    /// [`IGD_DISCOVERY_RETRY_DELAY`] apart, and return the last error if every
    /// search went unanswered. A refused send returns immediately because
    /// repeating the search cannot bypass the OS permission decision.
    async fn discover_with_retries(&mut self) -> Result<(), DiscoveryError> {
        let mut attempt = 1;
        loop {
            match self.client.discover().await {
                Ok(()) => return Ok(()),
                Err(error @ DiscoveryError::SendRefused(_)) => return Err(error),
                Err(error) if attempt < IGD_DISCOVERY_ATTEMPTS => {
                    self.send_refused_retry_delay = SEND_REFUSED_RETRY_INITIAL;
                    self.discovery_send_refused = false;
                    tracing::debug!(target: "wan-mapping", attempt,
                        attempt_count = IGD_DISCOVERY_ATTEMPTS, %error,
                        "one attempt to find a router that can map ports failed");
                    attempt += 1;
                    tokio::time::sleep(IGD_DISCOVERY_RETRY_DELAY).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn echo_throttled(&self, now: Instant) -> bool {
        self.last_echo_at
            .is_some_and(|last| now.saturating_duration_since(last) < ECHO_MIN_INTERVAL)
    }

    /// One address echo over the gateway's interface. Counts against the echo
    /// rate limit whether or not it succeeds.
    async fn observe_public_ip(
        &mut self,
        now: Instant,
    ) -> Result<(BoundInterface, Ipv4Addr), (String, bool)> {
        self.last_echo_at = Some(now);
        let interface: BoundInterface = self
            .client
            .bound_interface()
            .await
            .map_err(|reason| (reason, false))?;
        let observed = self
            .echo
            .observe(&interface)
            .await
            .map_err(|error| (format!("echo unavailable: {error}"), true))?;
        match observed {
            IpAddr::V4(ip) if is_global_unicast(IpAddr::V4(ip)) => Ok((interface, ip)),
            ip => Err((format!("echo returned unusable address {ip}"), false)),
        }
    }

    async fn lookup_verdict(&self, fingerprint: &[u8; 32]) -> Option<WanReachabilityVerdictRow> {
        match self.memory.verdict(fingerprint).await {
            Ok(row) => row,
            Err(error) => {
                tracing::debug!(target: "wan-mapping", %error,
                    "could not look up the stored reachability from outside; probing instead");
                None
            }
        }
    }

    /// The Unix time until which a stored negative verdict for `fingerprint`
    /// is still trusted, if it is trusted at all at `unix_ms`.
    fn live_negative_until(
        &self,
        fingerprint: &[u8; 32],
        stored: Option<&WanReachabilityVerdictRow>,
        unix_ms: u64,
    ) -> Option<u64> {
        let row = stored?;
        if row.verdict != WanReachabilityVerdict::UnreachableFromProbeVantage {
            return None;
        }
        // A persisted miss is not yet confirmed in this process. Bound
        // its trust from startup, so old long-lived rows recover promptly.
        let cached_until = if self.consecutive_probe_misses.contains_key(fingerprint) {
            row.expires_unix_ms
        } else {
            row.expires_unix_ms.min(
                self.unix_origin_ms
                    .saturating_add(NETWORK_NEGATIVE_INITIAL_TTL.as_millis() as u64),
            )
        };
        (cached_until > unix_ms).then_some(cached_until)
    }

    async fn refresh_echo(&mut self, now: Instant) -> MappingUpdate {
        if self.echo_throttled(now) {
            if self.echoed_ip.is_some() && self.same_confirmed_mapping() {
                self.echo_retry_at = self
                    .last_echo_at
                    .expect("throttled echo has a prior attempt")
                    + ECHO_MIN_INTERVAL;
                self.state = MappingState::Gated {
                    reason: "awaiting echo throttle deadline".into(),
                };
                return MappingUpdate::UNCHANGED;
            }
            let withdrew = self.echoed_ip.is_some();
            self.echo_retry_at = self
                .last_echo_at
                .expect("throttled echo has a prior attempt")
                + ECHO_MIN_INTERVAL;
            self.echoed_ip = None;
            self.state = MappingState::Gated {
                reason: "awaiting echo throttle deadline".into(),
            };
            return MappingUpdate {
                candidate_changed: withdrew,
                withdraw_immediately: withdrew,
            };
        }
        let previous = self.echoed_ip;
        match self.observe_public_ip(now).await {
            Ok((interface, observed_ip)) => {
                self.verify_reachability(now, previous, interface, observed_ip)
                    .await
            }
            Err((reason, true))
                if previous.is_some()
                    && self.same_confirmed_mapping()
                    && !self.echo_missed_once =>
            {
                // One missing reply says nothing about a still matching public route.
                self.echo_missed_once = true;
                let retry_delay = self.lost_retry_delay.max(ECHO_MIN_INTERVAL);
                self.echo_retry_at = now + retry_delay;
                self.lost_retry_delay = (self.lost_retry_delay * 2).min(MAPPING_RETRY_AFTER);
                self.state = MappingState::Gated { reason };
                MappingUpdate::UNCHANGED
            }
            Err((reason, _)) => self.gate_echo(now, previous, reason),
        }
    }

    fn same_confirmed_mapping(&self) -> bool {
        self.confirmed_mapping.is_some() && self.held_address() == self.confirmed_mapping
    }

    fn held_address(&self) -> Option<(IpAddr, IpAddr, u16)> {
        let held = self.held.as_ref()?;
        Some((held.gateway_wan_ip?, held.internal_ip, held.external_port))
    }

    async fn verify_reachability(
        &mut self,
        now: Instant,
        previous: Option<IpAddr>,
        interface: BoundInterface,
        observed_ip: Ipv4Addr,
    ) -> MappingUpdate {
        let unix_ms = self.unix_ms(now);
        let fingerprint = network_fingerprint(&interface, observed_ip);
        let stored_verdict = self.lookup_verdict(&fingerprint).await;
        if let Some(cached_until) =
            self.live_negative_until(&fingerprint, stored_verdict.as_ref(), unix_ms)
        {
            return self
                .mark_unreachable(now, previous, cached_until, false)
                .await;
        }

        let mut nonce = [0u8; PROBE_NONCE_BYTES];
        rand::rng().fill(&mut nonce);
        // Dropping the arm ends the attribution window, so the listener's slot
        // is freed even when the refresh budget cancels this future mid-probe.
        let mut armed = match self.probe_watch.arm(nonce, now) {
            Ok(armed) => armed,
            Err(reason) => return self.gate_echo(now, previous, reason),
        };
        let external_port = self.held.as_ref().expect("mapping is held").external_port;
        let (diagnostic, knock) = tokio::join!(
            self.echo.probe(&interface, external_port, nonce),
            timeout(PROBE_WINDOW, &mut armed),
        );
        drop(armed);
        let probe_failed = diagnostic.is_err();
        let port_accepted = diagnostic
            .as_ref()
            .is_ok_and(ProbeDiagnostic::port_accepted);
        match diagnostic {
            Ok(diagnostic) => {
                tracing::debug!(target: "wan-mapping", is_connected = diagnostic.connected,
                is_preface_written = diagnostic.preface_written,
                detail = diagnostic.reason.as_deref(),
                "the rendezvous reported how its reachability probe went")
            }
            Err(error) => {
                tracing::debug!(target: "wan-mapping", %error,
                    "could not request a reachability probe from outside")
            }
        }
        let knocked = matches!(knock, Ok(Ok(())));
        if !knocked && probe_failed {
            self.last_verdict = None;
            return self.gate_echo(
                now,
                previous,
                "reachability probe request unavailable".into(),
            );
        }
        if !knocked && port_accepted {
            // The worker's connection reached something at the mapped port,
            // but this listener did not attribute the preface: it was busy
            // (its half-open slots full) or dropped the connection unread.
            // That says nothing about whether the network is reachable, so
            // no negative verdict is stored and the mapping is kept; the
            // probe is retried on the gated-echo backoff.
            self.last_verdict = None;
            return self.gate_echo(
                now,
                previous,
                "reachability probe reached the port but was not attributed".into(),
            );
        }
        let prior_misses = self.consecutive_probe_misses.get(&fingerprint).copied();
        let previous_verdict = prior_misses
            .map(|misses| {
                if misses == 0 {
                    WanReachabilityVerdict::Reachable
                } else {
                    WanReachabilityVerdict::UnreachableFromProbeVantage
                }
            })
            .or_else(|| stored_verdict.as_ref().map(|row| row.verdict));
        let misses = if knocked {
            0
        } else {
            let prior_misses = prior_misses.unwrap_or_else(|| {
                // After a restart the miss count is gone, but a stored negative
                // row still says how long it was cached for (expires minus
                // verified). A 1 h or longer lifetime means at least two earlier
                // misses. Resuming from that count means a network that can
                // never accept inbound connections (carrier-grade NAT, say)
                // costs one extra probe per restart, not the whole 10 min, 1 h,
                // 24 h sequence again.
                stored_verdict.as_ref().map_or(0, |row| {
                    if row.verdict != WanReachabilityVerdict::UnreachableFromProbeVantage {
                        return 0;
                    }
                    let WanReachabilityVerdictRow {
                        verified_unix_ms,
                        expires_unix_ms,
                        ..
                    } = row;
                    let lifetime =
                        Duration::from_millis(expires_unix_ms.saturating_sub(*verified_unix_ms));
                    if lifetime >= NETWORK_NEGATIVE_SECOND_TTL {
                        2
                    } else {
                        1
                    }
                })
            });
            prior_misses.saturating_add(1).min(3)
        };
        self.consecutive_probe_misses.insert(fingerprint, misses);
        // A slow router can miss the first knock while installing a new port.
        // Only repeated misses justify suppressing probes for a full day.
        let ttl = match misses {
            0 => NETWORK_VERDICT_TTL,
            1 => NETWORK_NEGATIVE_INITIAL_TTL,
            2 => NETWORK_NEGATIVE_SECOND_TTL,
            _ => NETWORK_VERDICT_TTL,
        }
        .min(NETWORK_VERDICT_TTL);
        let expires_unix_ms = unix_ms.saturating_add(ttl.as_millis() as u64);
        let verdict = if knocked {
            WanReachabilityVerdict::Reachable
        } else {
            WanReachabilityVerdict::UnreachableFromProbeVantage
        };
        let reachability = if knocked {
            "reachable"
        } else {
            "unreachable_from_probe_vantage"
        };
        let next_reprobe_unix_ms = if knocked {
            unix_ms.saturating_add(MAPPING_RENEW_AFTER.as_millis() as u64)
        } else {
            expires_unix_ms
        };
        if previous_verdict != Some(verdict) {
            tracing::info!(target: "wan-mapping", state = reachability, address = external_port,
                next_probe_at_ms = next_reprobe_unix_ms,
                "the reachability of this computer from outside changed");
        } else {
            tracing::debug!(target: "wan-mapping", state = reachability, address = external_port,
                next_probe_at_ms = next_reprobe_unix_ms,
                "the reachability of this computer from outside is unchanged");
        }
        self.last_verdict = Some(WanReachabilityReport {
            verdict,
            expires_unix_ms: None,
        });
        let row = WanReachabilityVerdictRow {
            fingerprint,
            verdict,
            observed_ip: observed_ip.to_string(),
            port: external_port,
            verified_unix_ms: unix_ms,
            expires_unix_ms,
        };
        if let Err(error) = self.memory.record(&row).await {
            tracing::debug!(target: "wan-mapping", %error,
                "could not store the reachability from outside");
        }

        if knocked {
            self.echoed_ip = Some(IpAddr::V4(observed_ip));
            self.confirmed_mapping = self.held_address();
            self.echo_missed_once = false;
            self.lost_retry_delay = LOST_RETRY_INITIAL;
            self.state = MappingState::Mapped { external_port };
            MappingUpdate {
                candidate_changed: previous != self.echoed_ip,
                withdraw_immediately: false,
            }
        } else {
            self.mark_unreachable(now, previous, expires_unix_ms, true)
                .await
        }
    }

    async fn mark_unreachable(
        &mut self,
        now: Instant,
        previous: Option<IpAddr>,
        cached_until: u64,
        freshly_probed: bool,
    ) -> MappingUpdate {
        if self.retire_held(now) {
            self.retry_deletes(now).await;
        }
        self.echoed_ip = None;
        self.last_verdict = Some(WanReachabilityReport {
            verdict: WanReachabilityVerdict::UnreachableFromProbeVantage,
            expires_unix_ms: (!freshly_probed).then_some(cached_until),
        });
        let remaining_ms = cached_until.saturating_sub(self.unix_ms(now));
        self.retry_at = now + Duration::from_millis(remaining_ms).min(MAPPING_RETRY_AFTER);
        self.state = MappingState::UnreachableFromProbeVantage { cached_until };
        MappingUpdate {
            candidate_changed: previous.is_some(),
            withdraw_immediately: previous.is_some() || freshly_probed,
        }
    }

    fn gate_echo(
        &mut self,
        now: Instant,
        previous: Option<IpAddr>,
        reason: String,
    ) -> MappingUpdate {
        self.echoed_ip = None;
        let retry_delay = self.lost_retry_delay.max(ECHO_MIN_INTERVAL);
        self.echo_retry_at = now + retry_delay;
        self.lost_retry_delay = (self.lost_retry_delay * 2).min(MAPPING_RETRY_AFTER);
        self.state = MappingState::Gated { reason };
        MappingUpdate {
            candidate_changed: previous.is_some(),
            withdraw_immediately: previous.is_some(),
        }
    }

    async fn drop_stale_mapping(&mut self, now: Instant, reason: &str) -> MappingUpdate {
        if !self.retire_held(now) {
            return MappingUpdate::UNCHANGED;
        }
        self.retry_deletes(now).await;
        self.withdraw(now, reason.to_string())
    }

    fn withdraw(&mut self, now: Instant, reason: String) -> MappingUpdate {
        self.retire_held(now);
        self.echoed_ip = None;
        let retry_delay = self.lost_retry_delay;
        self.retry_at = now + retry_delay;
        self.lost_retry_delay = (retry_delay * 2).min(MAPPING_RETRY_AFTER);
        self.state = MappingState::Lost {
            reason,
            degraded: self
                .last_verdict
                .is_some_and(|report| report.verdict == WanReachabilityVerdict::Reachable),
        };
        MappingUpdate {
            candidate_changed: true,
            withdraw_immediately: true,
        }
    }

    fn delete_record(
        &self,
        external_port: u16,
        internal_addr: SocketAddr,
        drop_at: Instant,
    ) -> Option<MappingDelete<C::Gateway>> {
        Some(MappingDelete {
            gateway: self.client.current_gateway()?.clone(),
            external_port,
            internal_addr,
            drop_at,
        })
    }

    /// Notes an entry that is still to be deleted. Without room, the oldest
    /// record gives way, one of another router first: that router may never be
    /// seen again. What is lost then is one cleanup, and most entries end by
    /// themselves, so it's never a reason to give up the mapping in use.
    fn remember_delete(&mut self, record: MappingDelete<C::Gateway>) {
        let known = self.pending_deletes.iter_mut().find(|known| {
            known.is_for(&record.gateway, record.external_port, record.internal_addr)
        });
        if let Some(known) = known {
            known.drop_at = known.drop_at.max(record.drop_at);
            return;
        }
        if self.pending_deletes.len() >= MAX_PENDING_MAPPING_DELETES {
            let current = self.client.current_gateway();
            let oldest = self
                .pending_deletes
                .iter()
                .position(|known| Some(&known.gateway) != current)
                .unwrap_or(0);
            let given_up = self.pending_deletes.remove(oldest);
            tracing::info!(target: "wan-mapping", address = given_up.external_port,
                "too many old router mappings couldn't be deleted; leaving the oldest to the router");
        }
        if self.client.current_gateway() == Some(&record.gateway) {
            self.deletes_pause = None;
        }
        self.pending_deletes.push(record);
    }

    fn retire_held(&mut self, now: Instant) -> bool {
        let Some(held) = self.held.take() else {
            return false;
        };
        if let Some(record) = self.delete_record(
            held.external_port,
            SocketAddr::new(held.internal_ip, self.listen_port),
            held.lease_ends.unwrap_or(now + PERMANENT_DELETE_KEPT),
        ) {
            self.remember_delete(record);
        }
        true
    }

    fn hold_mapping(&mut self, held: HeldMapping) {
        // A successful acquisition can reuse a port whose old delete failed.
        // Its cleanup is owned by the live lease again; do not delete it from
        // the retry queue while it is being advertised.
        let internal_addr = SocketAddr::new(held.internal_ip, self.listen_port);
        if let Some(gateway) = self.client.current_gateway() {
            self.pending_deletes
                .retain(|record| !record.is_for(gateway, held.external_port, internal_addr));
        }
        self.held = Some(held);
    }

    /// Tries to delete the old entries on the current router. Records survive
    /// the timeout. What is left there sets the pause until the next try
    /// between two renewals.
    async fn retry_deletes(&mut self, now: Instant) {
        let Some(current) = self.client.current_gateway().cloned() else {
            return;
        };
        let before = self.pending_deletes.len();
        let _ = timeout(PENDING_DELETES_TIMEOUT, async {
            let mut index = 0;
            while let Some(record) = self.pending_deletes.get(index) {
                if record.gateway == current
                    && self
                        .client
                        .release_own_tcp(
                            &record.gateway,
                            record.external_port,
                            record.internal_addr,
                            UnreadEntry::Keep,
                        )
                        .await
                {
                    self.pending_deletes.remove(index);
                } else {
                    index += 1;
                }
            }
        })
        .await;
        let deleted_any = self.pending_deletes.len() < before;
        let left_any = self
            .pending_deletes
            .iter()
            .any(|record| record.gateway == current);
        let delay = match &self.deletes_pause {
            Some(pause) if !deleted_any && pause.router == current => pause.next,
            _ => LOST_RETRY_INITIAL,
        };
        self.deletes_pause = left_any.then(|| DeletesPause {
            router: current,
            until: now + delay,
            next: (delay * 2).min(MAPPING_RETRY_AFTER),
        });
    }

    pub(crate) fn resume(&mut self, now: Instant) {
        self.retry_at = now;
        self.last_echo_at = None;
    }

    /// Deletes the mapping in use and every old entry, on whichever router it
    /// is. What fails stays recorded, in case the mapping is turned on again.
    pub(crate) async fn shutdown(&mut self) {
        let in_use = self.held.as_ref().map(|held| {
            let internal_addr = SocketAddr::new(held.internal_ip, self.listen_port);
            (held.external_port, internal_addr)
        });
        self.retire_held(Instant::now());
        if let Some(pending) = self.pending_mapping.take() {
            self.remember_delete(pending);
        }
        if self.pending_deletes.is_empty() {
            return;
        }
        // A silent router must not take the entire budget before the entries on
        // the other routers have had their try.
        let budget = MAPPING_SHUTDOWN_TIMEOUT / self.pending_deletes.len() as u32;
        let current = self.client.current_gateway().cloned();
        let mut index = 0;
        while let Some(record) = self.pending_deletes.get(index) {
            // Any other record may be from a network this computer has left. A
            // router with the same address elsewhere isn't ours, so nothing is
            // deleted there without having seen our entry.
            let is_in_use = in_use == Some((record.external_port, record.internal_addr))
                && current.as_ref() == Some(&record.gateway);
            let unread = if is_in_use {
                UnreadEntry::Delete { look: budget / 2 }
            } else {
                UnreadEntry::Keep
            };
            let release = self.client.release_own_tcp(
                &record.gateway,
                record.external_port,
                record.internal_addr,
                unread,
            );
            if timeout(budget, release).await.unwrap_or(false) {
                self.pending_deletes.remove(index);
            } else {
                index += 1;
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};
    use std::{
        collections::{HashMap, VecDeque},
        sync::Mutex,
    };
    use tracing::instrument::WithSubscriber;

    use super::*;
    use crate::reachability::{PROBE_MAGIC, PROBE_PREFACE_BYTES};

    /// How long after a one-hour lease began a failed renewal gives it up.
    const LAST_RENEWAL_AFTER: Duration = Duration::from_secs(50 * 60);

    fn interface() -> BoundInterface {
        BoundInterface {
            name: "en0".to_string(),
            index: 7,
            gateway_ip: Ipv4Addr::new(192, 168, 3, 1),
            subnet: Ipv4Addr::new(192, 168, 3, 0),
            prefix_len: 24,
        }
    }

    struct FakeIgd {
        gateway: u8,
        discoveries: VecDeque<Result<(), DiscoveryError>>,
        mappings: VecDeque<Result<u16, String>>,
        external_ips: VecDeque<Result<IpAddr, String>>,
        bound_interface: Result<BoundInterface, String>,
        requested: Vec<(u16, SocketAddr)>,
        /// Ownership-checked releases: the port and the internal address it
        /// must belong to.
        released: Vec<(u16, SocketAddr)>,
        discover_calls: u32,
        external_ip_calls: u32,
        mapping_entries: Option<Vec<ListedTcpEntry>>,
        /// When set, `map_tcp` runs the production port-keeping logic against this
        /// scripted router instead of answering from `mappings`.
        router: Option<FakeRouter>,
        mute_external_ip: bool,
        /// Never answer a mapping request, like a router that parks the reply.
        mute_map: bool,
    }

    /// A scripted router for `map_tcp_keeping_port`. Unscripted adds succeed.
    /// `listed` is the generic port-mapping list: a successful add replaces the
    /// row at its port with ours and appends it, so rows scripted up front are
    /// listed before it. `entry_at` answers `tcp_entry_at` separately, so a test
    /// can script who holds a port the router refuses. A successful remove
    /// drops the port from both.
    struct FakeRouter {
        add_results: Mutex<VecDeque<Result<(), PreferredPortRefusal>>>,
        entry_at: Mutex<HashMap<u16, ExistingTcpEntry>>,
        remove_result: Result<(), String>,
        any_port_result: Result<u16, String>,
        added: Mutex<Vec<u16>>,
        removed: Mutex<Vec<u16>>,
        any_port_calls: Mutex<u32>,
        listed: Mutex<Vec<ListedTcpEntry>>,
        list_error: Option<String>,
        list_calls: Mutex<u32>,
        /// Every add request: the external port and the lease in seconds.
        add_leases: Mutex<Vec<(u16, u32)>>,
        /// Answer 718 to an add for a port that is already listed, whoever
        /// holds it, like a router that doesn't renew in place.
        refuses_renewal: bool,
        /// Leases in seconds that the router refuses.
        refused_leases: Vec<u32>,
        /// Apply a 24-hour add, but fail to answer it.
        loses_long_answer: bool,
        /// Runs once while the entry at a port is looked up.
        during_lookup: Mutex<ParkedHook>,
        /// Accept adds without listing them, like a router whose list does not
        /// show the mapping it just created.
        unlisted_adds: bool,
        /// The internal port the list shows for every entry of ours, like a
        /// router that reports it wrongly.
        reported_internal_port: Option<u16>,
    }

    impl FakeRouter {
        /// A router that accepts every add and lists `listed` before anything
        /// the test adds.
        fn listing(listed: impl IntoIterator<Item = ListedTcpEntry>) -> Self {
            Self {
                add_results: Mutex::new(VecDeque::new()),
                entry_at: Mutex::new(HashMap::new()),
                remove_result: Ok(()),
                any_port_result: Ok(61214),
                added: Mutex::new(Vec::new()),
                removed: Mutex::new(Vec::new()),
                any_port_calls: Mutex::new(0),
                listed: Mutex::new(listed.into_iter().collect()),
                list_error: None,
                list_calls: Mutex::new(0),
                add_leases: Mutex::new(Vec::new()),
                refuses_renewal: false,
                refused_leases: Vec::new(),
                loses_long_answer: false,
                during_lookup: Mutex::new(None),
                unlisted_adds: false,
                reported_internal_port: None,
            }
        }

        /// A router that refuses every add for a port it already lists.
        fn never_renewing(listed: impl IntoIterator<Item = ListedTcpEntry>) -> Self {
            Self {
                refuses_renewal: true,
                ..Self::listing(listed)
            }
        }

        /// A router that accepts the first mapping, then refuses the same-port
        /// renewal with `refusal` and holds `entry` at that port.
        fn refusing_renewal_with(refusal: PreferredPortRefusal, entry: ExistingTcpEntry) -> Self {
            let router = Self::listing([]);
            *router.add_results.lock().unwrap() = VecDeque::from([Ok(()), Err(refusal)]);
            router.entry_at.lock().unwrap().insert(7841, entry);
            router
        }

        /// A router that accepts the first mapping, then refuses the same-port
        /// renewal with 718 and holds `entry` at that port.
        fn refusing_same_port_renewal(entry: ExistingTcpEntry) -> Self {
            Self::refusing_renewal_with(
                PreferredPortRefusal::Conflict("718 ConflictInMappingEntry".into()),
                entry,
            )
        }

        fn list_ours(&self, external_port: u16, internal_addr: SocketAddr) {
            if self.unlisted_adds {
                return;
            }
            let mut listed = self.listed.lock().unwrap();
            listed.retain(|entry| entry.external_port != external_port);
            listed.push(ListedTcpEntry {
                external_port,
                internal_client: internal_addr.ip().to_string(),
                internal_port: self.reported_internal_port.unwrap_or(internal_addr.port()),
                description: IGD_MAPPING_DESCRIPTION.to_string(),
            });
        }
    }

    #[async_trait]
    impl IgdRouterOps for FakeRouter {
        async fn add_port(
            &self,
            external_port: u16,
            internal_addr: SocketAddr,
            lease_seconds: u32,
        ) -> Result<(), PreferredPortRefusal> {
            self.added.lock().unwrap().push(external_port);
            self.add_leases
                .lock()
                .unwrap()
                .push((external_port, lease_seconds));
            let taken = |entry: &ListedTcpEntry| entry.external_port == external_port;
            if self.refuses_renewal && self.listed.lock().unwrap().iter().any(taken) {
                return Err(PreferredPortRefusal::Conflict("718".into()));
            }
            if self.refused_leases.contains(&lease_seconds) {
                return Err(PreferredPortRefusal::Other("402 Invalid Args".into()));
            }
            if self.loses_long_answer && lease_seconds == 86_400 {
                self.list_ours(external_port, internal_addr);
                return Err(PreferredPortRefusal::Other("timed out".into()));
            }
            let result = self
                .add_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(()));
            if result.is_ok() {
                self.list_ours(external_port, internal_addr);
            }
            result
        }

        async fn add_any_port(
            &self,
            internal_addr: SocketAddr,
            _lease_seconds: u32,
        ) -> Result<u16, String> {
            *self.any_port_calls.lock().unwrap() += 1;
            if let Ok(port) = self.any_port_result {
                self.list_ours(port, internal_addr);
            }
            self.any_port_result.clone()
        }

        async fn tcp_entry_at(
            &self,
            external_port: u16,
        ) -> Result<Option<ExistingTcpEntry>, String> {
            if let Some(hook) = self.during_lookup.lock().unwrap().take() {
                hook();
            }
            if self.refuses_renewal {
                let listed = self.listed.lock().unwrap();
                let entry = listed.iter().find(|row| row.external_port == external_port);
                return Ok(entry.map(|row| ExistingTcpEntry {
                    internal_client: row.internal_client.clone(),
                    description: row.description.clone(),
                }));
            }
            Ok(self.entry_at.lock().unwrap().get(&external_port).cloned())
        }

        async fn remove_port(&self, external_port: u16) -> Result<(), String> {
            self.removed.lock().unwrap().push(external_port);
            if self.remove_result.is_ok() {
                self.entry_at.lock().unwrap().remove(&external_port);
                self.listed
                    .lock()
                    .unwrap()
                    .retain(|entry| entry.external_port != external_port);
            }
            self.remove_result.clone()
        }

        async fn list_tcp_entries(&self) -> Result<Vec<ListedTcpEntry>, String> {
            *self.list_calls.lock().unwrap() += 1;
            if let Some(error) = &self.list_error {
                return Err(error.clone());
            }
            Ok(self.listed.lock().unwrap().clone())
        }
    }

    impl FakeIgd {
        /// The external ports of every ownership-checked release, in order.
        fn released_ports(&self) -> Vec<u16> {
            self.released.iter().map(|(port, _)| *port).collect()
        }
    }

    impl Default for FakeIgd {
        fn default() -> Self {
            Self {
                gateway: 1,
                discoveries: VecDeque::new(),
                mappings: VecDeque::new(),
                external_ips: VecDeque::new(),
                bound_interface: Ok(interface()),
                requested: Vec::new(),
                released: Vec::new(),
                discover_calls: 0,
                external_ip_calls: 0,
                mapping_entries: None,
                router: None,
                mute_external_ip: false,
                mute_map: false,
            }
        }
    }

    #[async_trait]
    impl IgdPortMapper for FakeIgd {
        type Gateway = u8;

        async fn discover(&mut self) -> Result<(), DiscoveryError> {
            self.discover_calls += 1;
            self.discoveries.pop_front().unwrap_or(Ok(()))
        }

        fn current_gateway(&self) -> Option<&Self::Gateway> {
            Some(&self.gateway)
        }

        async fn map_tcp(
            &mut self,
            requested_external_port: u16,
            internal_addr: SocketAddr,
            policy: RenewalPolicy,
        ) -> Result<MapOutcome, MapError> {
            self.requested
                .push((requested_external_port, internal_addr));
            if self.mute_map {
                std::future::pending::<()>().await;
            }
            if let Some(router) = self.router.as_ref() {
                return map_tcp_keeping_port(
                    router,
                    requested_external_port,
                    internal_addr,
                    &policy,
                    &mut self.mapping_entries,
                )
                .await;
            }
            self.mappings
                .pop_front()
                .unwrap_or(Ok(requested_external_port))
                .map(MapOutcome::mapped)
                .map_err(MapError::from)
        }

        async fn release_own_tcp(
            &mut self,
            _gateway: &u8,
            old_external_port: u16,
            internal_addr: SocketAddr,
            unread: UnreadEntry,
        ) -> bool {
            self.released.push((old_external_port, internal_addr));
            if let Some(router) = self.router.as_ref() {
                release_own_entry(router, old_external_port, internal_addr, unread).await
            } else {
                true
            }
        }

        async fn remove_stale_tcp(&mut self, kept_external_port: u16, internal_addr: SocketAddr) {
            if let Some(router) = self.router.as_ref() {
                remove_stale_own_entries(
                    router,
                    kept_external_port,
                    internal_addr,
                    self.mapping_entries.take(),
                )
                .await;
            }
        }

        async fn external_ip(&mut self) -> Result<IpAddr, String> {
            self.external_ip_calls += 1;
            if self.mute_external_ip {
                std::future::pending::<()>().await;
            }
            self.external_ips
                .pop_front()
                .unwrap_or(Ok(ip([192, 168, 1, 1])))
        }

        async fn owns_tcp(
            &mut self,
            external_port: u16,
            internal_addr: SocketAddr,
        ) -> Result<bool, String> {
            let Some(router) = self.router.as_ref() else {
                return Ok(true);
            };
            lists_own_entry(router, external_port, internal_addr).await
        }

        async fn bound_interface(&mut self) -> Result<BoundInterface, String> {
            self.bound_interface.clone()
        }
    }

    struct FakeEcho {
        replies: Mutex<VecDeque<Result<IpAddr, String>>>,
        binds: Mutex<Vec<BoundInterface>>,
        knocks: Mutex<VecDeque<bool>>,
        probes: Mutex<Vec<(BoundInterface, u16, [u8; PROBE_NONCE_BYTES])>>,
        watch: ProbeWatch,
        probe_errors: Mutex<VecDeque<String>>,
        /// Per probe: whether the worker reports that the port accepted its
        /// connection although no knock reached the listener.
        accepted_without_knock: Mutex<VecDeque<bool>>,
        /// Per probe: how long the worker takes to answer.
        probe_delays: Mutex<VecDeque<Duration>>,
    }

    impl FakeEcho {
        fn new(
            replies: impl IntoIterator<Item = Result<IpAddr, String>>,
            watch: ProbeWatch,
        ) -> Self {
            Self {
                replies: Mutex::new(replies.into_iter().collect()),
                binds: Mutex::new(Vec::new()),
                knocks: Mutex::new(VecDeque::new()),
                probes: Mutex::new(Vec::new()),
                watch,
                probe_errors: Mutex::new(VecDeque::new()),
                accepted_without_knock: Mutex::new(VecDeque::new()),
                probe_delays: Mutex::new(VecDeque::new()),
            }
        }

        fn set_knocks(&self, knocks: impl IntoIterator<Item = bool>) {
            *self.knocks.lock().unwrap() = knocks.into_iter().collect();
        }
    }

    #[async_trait]
    impl ObservedAddressEcho for FakeEcho {
        async fn observe(&self, bind: &BoundInterface) -> Result<IpAddr, String> {
            self.binds.lock().unwrap().push(bind.clone());
            self.replies
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(ip([8, 8, 8, 8])))
        }
    }

    #[async_trait]
    impl ReachabilityProbe for FakeEcho {
        async fn probe(
            &self,
            bind: &BoundInterface,
            port: u16,
            nonce: [u8; PROBE_NONCE_BYTES],
        ) -> Result<ProbeDiagnostic, String> {
            self.probes
                .lock()
                .unwrap()
                .push((bind.clone(), port, nonce));
            let request = serde_json::to_value(ProbeRequest {
                port: port.to_string(),
                nonce_hex: hex::encode(nonce),
            })
            .unwrap();
            assert_eq!(request["port"], port.to_string());
            assert_eq!(request["nonce_hex"], hex::encode(nonce));
            assert_eq!(request["nonce_hex"].as_str().unwrap().len(), 48);
            let knock = self.knocks.lock().unwrap().pop_front().unwrap_or(true);
            if knock {
                let mut preface = [0; PROBE_PREFACE_BYTES];
                preface[..PROBE_MAGIC.len()].copy_from_slice(PROBE_MAGIC);
                preface[PROBE_MAGIC.len()..].copy_from_slice(&nonce);
                assert!(
                    self.watch.match_preface(&preface),
                    "probe POST ran before its nonce was armed"
                );
            }
            if let Some(error) = self.probe_errors.lock().unwrap().pop_front() {
                return Err(error);
            }
            let delay = self.probe_delays.lock().unwrap().pop_front();
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            // The worker only reports a connection when something at the port
            // accepted it; a plain miss is a refused or unanswered connect.
            let accepted = knock
                || self
                    .accepted_without_knock
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(false);
            Ok(ProbeDiagnostic {
                connected: accepted,
                preface_written: Some(accepted),
                reason: None,
            })
        }
    }

    #[derive(Default)]
    struct FakeMemory {
        rows: Mutex<HashMap<[u8; 32], WanReachabilityVerdictRow>>,
        lookups: Mutex<Vec<[u8; 32]>>,
    }

    #[tokio::test(start_paused = true)]
    async fn probe_request_error_without_knock_is_not_negative_cached() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), [], now);
        mapping.echo.set_knocks([false, true]);
        mapping
            .echo
            .probe_errors
            .lock()
            .unwrap()
            .push_back("HTTP 503".into());
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert!(
            mapping.memory.rows.lock().unwrap().is_empty(),
            "failed probe request must not persist a negative verdict"
        );
        assert!(mapping.held.is_some());
        assert!(mapping.client.released.is_empty());
        assert!(mapping.candidate().is_none());
        mapping
            .refresh(now + Duration::from_secs(60), &[ip([192, 168, 3, 4])])
            .await;
        assert!(
            mapping.candidate().is_some(),
            "transient probe failure must retry within sixty seconds"
        );
        assert_eq!(mapping.echo.probes.lock().unwrap().len(), 2);
        let mut knocked = controller(FakeIgd::default(), [], now);
        knocked
            .echo
            .probe_errors
            .lock()
            .unwrap()
            .push_back("timeout after knock".into());
        knocked.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert!(
            knocked.candidate().is_some(),
            "matching knock remains authoritative despite request error"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn mapping_uses_gateway_lan_ip_not_first_vpn_candidate() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), [], now);
        mapping
            .refresh(now, &[ip([100, 64, 3, 4]), ip([192, 168, 3, 4])])
            .await;
        assert_eq!(
            mapping.client.requested[0].1.ip(),
            ip([192, 168, 3, 4]),
            "mapping must use the gateway subnet, not candidate ranking"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn network_change_bypasses_previous_network_negative_retry() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), [], now);
        mapping.echo.set_knocks([false, true]);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        mapping.client.bound_interface = Ok(BoundInterface {
            subnet: Ipv4Addr::new(192, 168, 4, 0),
            gateway_ip: Ipv4Addr::new(192, 168, 4, 1),
            ..interface()
        });
        mapping
            .refresh(now + Duration::from_secs(61), &[ip([192, 168, 4, 4])])
            .await;
        assert_eq!(
            mapping.client.discover_calls, 2,
            "changed network must bypass previous negative retry"
        );
        assert_eq!(mapping.echo.probes.lock().unwrap().len(), 2);
        assert!(mapping.candidate().is_some());
        let mut stable = controller(
            FakeIgd::default(),
            [
                Ok(ip([8, 8, 8, 8])),
                Ok(ip([8, 8, 8, 8])),
                Ok(ip([8, 8, 8, 8])),
                Ok(ip([8, 8, 8, 8])),
                Ok(ip([9, 9, 9, 9])),
            ],
            now,
        );
        // Three misses first, so the negative verdict is cached for the full
        // 24 h. The test then checks that, even so, a change of public address
        // is still noticed at the regular 30-minute check while the LAN
        // addresses stay the same.
        stable.echo.set_knocks([false, false, false, true]);
        stable.refresh(now, &[ip([192, 168, 3, 4])]).await;
        stable
            .refresh(now + Duration::from_secs(600), &[ip([192, 168, 3, 4])])
            .await;
        let confirmed_at = now + Duration::from_secs(4200);
        stable.refresh(confirmed_at, &[ip([192, 168, 3, 4])]).await;
        stable
            .refresh(confirmed_at + MAPPING_RETRY_AFTER, &[ip([192, 168, 3, 4])])
            .await;
        assert_eq!(
            stable.echo.probes.lock().unwrap().len(),
            3,
            "same-network negative cache must remain effective"
        );
        stable
            .refresh(
                confirmed_at + MAPPING_RETRY_AFTER * 2,
                &[ip([192, 168, 3, 4])],
            )
            .await;
        assert!(
            stable.candidate().is_some(),
            "public address change must be reobserved before negative TTL"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn throttled_reacquire_retries_echo_after_sixty_seconds() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), [], now);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        let update = mapping
            .refresh(now + Duration::from_secs(1), &[ip([192, 168, 3, 9])])
            .await;
        assert!(
            update.withdraw_immediately,
            "unverified new mapping must withdraw the prior candidate immediately"
        );
        assert!(mapping.candidate().is_none());
        mapping
            .refresh(now + Duration::from_secs(60), &[ip([192, 168, 3, 9])])
            .await;
        assert_eq!(
            mapping.echo.probes.lock().unwrap().len(),
            2,
            "unverified reacquisition must retry echo at throttle deadline"
        );
        assert!(matches!(mapping.state(), MappingState::Mapped { .. }));
        assert!(mapping.candidate().is_some());
    }

    /// One mapping request for the default port, without anything to wait for.
    async fn map_default_port(router: &FakeRouter) -> Result<u16, String> {
        let internal_addr = "192.168.3.4:7841".parse().unwrap();
        let policy = RenewalPolicy::default();
        let mut observed_entries = None;
        let outcome =
            map_tcp_keeping_port(router, 7841, internal_addr, &policy, &mut observed_entries).await;
        match outcome.map_err(|error| error.to_string())? {
            MapOutcome::Mapped { external_port, .. } => Ok(external_port),
            MapOutcome::Waiting => panic!("nothing to wait for"),
        }
    }

    // A router that accepted the add but whose list, read successfully, does
    // not show the mapping: the add is undone. (A list that cannot be read at
    // all keeps the port instead; see the hardening tests.)
    #[tokio::test]
    async fn failed_assigned_port_verification_cleans_new_mapping() {
        let mut router = FakeRouter::listing([]);
        router.unlisted_adds = true;
        let result = map_default_port(&router).await;
        assert!(result.is_err());
        assert_eq!(
            *router.removed.lock().unwrap(),
            vec![7841],
            "failed verification must release the just-added known mapping"
        );
        assert!(router.listed.lock().unwrap().is_empty());
    }

    fn loopback_gateway(addr: SocketAddr) -> igd_next::aio::Gateway<igd_next::aio::tokio::Tokio> {
        igd_next::aio::Gateway {
            addr,
            root_url: "/root.xml".into(),
            control_url: "/control".into(),
            control_schema_url: "/schema.xml".into(),
            control_schema: [
                "AddPortMapping",
                "DeletePortMapping",
                "GetGenericPortMappingEntry",
            ]
            .into_iter()
            .map(|name| (name.to_string(), Vec::new()))
            .collect(),
            provider: igd_next::aio::tokio::Tokio,
        }
    }

    #[tokio::test]
    async fn native_list_transport_error_is_not_end_of_list() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = loopback_gateway(listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0; 4096];
                use tokio::io::AsyncReadExt;
                assert!(socket.read(&mut buf).await.unwrap() > 0);
            }
        });
        assert!(
            gateway.list_tcp_entries().await.is_err(),
            "native list transport failure must be surfaced"
        );
        assert!(
            gateway.tcp_entry_at(7841).await.is_err(),
            "native lookup transport failure must be surfaced"
        );
        server.await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = loopback_gateway(listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0; 4096];
                assert!(socket.read(&mut buf).await.unwrap() > 0);
                let body = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>713</errorCode><errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;
                socket.write_all(format!("HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).as_bytes()).await.unwrap();
            }
        });
        assert!(
            gateway.list_tcp_entries().await.unwrap().is_empty(),
            "defined end-of-list response must terminate successfully"
        );
        assert!(gateway.tcp_entry_at(7841).await.unwrap().is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn mute_router_does_not_block_refresh_or_shutdown() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut native = NativeIgdPortMapper {
            gateway: Some(Arc::new(loopback_gateway(listener.local_addr().unwrap()))),
            mapping_entries: None,
            interfaces: None,
        };
        let (seen, received) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            use tokio::io::AsyncReadExt;
            assert!(socket.read(&mut buf).await.unwrap() > 0);
            let _ = seen.send(());
            std::future::pending::<()>().await;
        });
        let result = timeout(
            Duration::from_secs(8),
            native.map_tcp(
                7841,
                "192.168.3.4:7841".parse().unwrap(),
                RenewalPolicy::default(),
            ),
        )
        .await;
        received.await.unwrap();
        server.abort();
        let _ = server.await;
        assert!(
            result.is_ok(),
            "mute SOAP router must hit the application deadline"
        );
        assert!(result.unwrap().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn whole_mapping_refresh_is_bounded_and_releases_known_lease() {
        let now = Instant::now();
        let mut mapping = controller(
            FakeIgd {
                mute_external_ip: true,
                ..Default::default()
            },
            [],
            now,
        );
        let result = timeout(
            Duration::from_secs(35),
            mapping
                .refresh(now, &[ip([192, 168, 3, 4])])
                .with_subscriber(tracing_subscriber::registry()),
        )
        .await;
        assert!(
            result.is_ok(),
            "whole mapping refresh must have an application budget"
        );
        assert_eq!(mapping.client.released_ports(), [7841]);
        assert!(mapping.candidate().is_none());
        assert!(matches!(mapping.state(), MappingState::Lost { .. }));
    }

    #[async_trait]
    impl ReachabilityMemory for FakeMemory {
        async fn verdict(
            &self,
            fingerprint: &[u8; 32],
        ) -> Result<Option<WanReachabilityVerdictRow>, String> {
            self.lookups.lock().unwrap().push(*fingerprint);
            Ok(self.rows.lock().unwrap().get(fingerprint).cloned())
        }

        async fn record(&self, row: &WanReachabilityVerdictRow) -> Result<(), String> {
            self.rows
                .lock()
                .unwrap()
                .insert(row.fingerprint, row.clone());
            Ok(())
        }
    }

    fn ip(value: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(value))
    }

    fn controller(
        fake: FakeIgd,
        replies: impl IntoIterator<Item = Result<IpAddr, String>>,
        now: Instant,
    ) -> PortMappingController<FakeIgd, FakeEcho, FakeMemory> {
        let watch = ProbeWatch::default();
        PortMappingController::new_with_unix_ms(
            fake,
            FakeEcho::new(replies, watch.clone()),
            FakeMemory::default(),
            watch,
            7841,
            now,
            1_789_000_000_000,
        )
    }

    #[tokio::test]
    async fn requested_port_granted_composes_echoed_candidate() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), [Ok(ip([8, 8, 8, 8]))], now);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
        assert_eq!(
            mapping.state(),
            &MappingState::Mapped {
                external_port: 7841
            }
        );
    }

    #[tokio::test]
    async fn router_external_ip_is_not_used_for_candidate_composition() {
        let now = Instant::now();
        let fake = FakeIgd {
            external_ips: VecDeque::from([Ok(ip([1, 1, 1, 1]))]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([9, 9, 9, 9]))], now);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert_eq!(mapping.candidate().unwrap().addr, "9.9.9.9:7841");
    }

    #[tokio::test(start_paused = true)]
    async fn missing_gateway_interface_refuses_mapping_and_recovers_without_restart() {
        let now = Instant::now();
        let fake = FakeIgd {
            bound_interface: Err("no interface contains IGD gateway 192.168.1.1".into()),
            ..Default::default()
        };
        let mut mapping = controller(fake, [], now);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert!(mapping.held.is_none());
        assert!(mapping.client.requested.is_empty());
        assert_eq!(mapping.candidate(), None);
        assert!(matches!(mapping.state(), MappingState::Gated { .. }));
        mapping.client.bound_interface = Ok(interface());
        mapping
            .refresh(now + ECHO_MIN_INTERVAL, &[ip([192, 168, 3, 4])])
            .await;
        assert!(mapping.held.is_some());
        assert!(mapping.candidate().is_some());
    }

    #[tokio::test]
    async fn renewal_changed_port_republishes_and_failure_withdraws_candidate() {
        let now = Instant::now();
        let fake = FakeIgd {
            mappings: VecDeque::from([Ok(7841), Ok(25845), Err("lease rejected".into())]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8])), Ok(ip([8, 8, 8, 8]))], now);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        let changed = mapping
            .refresh(now + MAPPING_RENEW_AFTER, &[ip([192, 168, 3, 4])])
            .await;
        assert!(changed.candidate_changed);
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:25845");
        let withdrawn = mapping
            .refresh(
                now + MAPPING_RENEW_AFTER + LAST_RENEWAL_AFTER,
                &[ip([192, 168, 3, 4])],
            )
            .await;
        assert!(withdrawn.withdraw_immediately);
        assert_eq!(mapping.candidate(), None);
        assert!(matches!(mapping.state(), MappingState::Lost { .. }));
    }

    #[tokio::test]
    async fn shutdown_deletes_permanent_entry_after_failed_renewal() {
        let now = Instant::now();
        let mut router = FakeRouter::listing([]);
        *router.add_results.lock().unwrap() = VecDeque::from([
            Err(PreferredPortRefusal::PermanentLeaseOnly(
                "lease required".into(),
            )),
            Ok(()),
            Err(PreferredPortRefusal::Other(
                "renewal did not complete".into(),
            )),
        ]);
        router.any_port_result = Err("router could not renew the mapping".into());
        router.remove_result = Err("router did not acknowledge the delete".into());
        router.entry_at.lock().unwrap().insert(7841, own_entry());
        let fake = FakeIgd {
            router: Some(router),
            ..FakeIgd::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8]))], now);
        let lan = [ip([192, 168, 3, 4])];
        mapping.refresh(now, &lan).await;
        assert!(mapping.candidate().is_some());
        let update = mapping.refresh(now + LAST_RENEWAL_AFTER, &lan).await;
        assert!(update.withdraw_immediately);
        assert!(mapping.candidate().is_none());

        mapping.shutdown().await;
        assert!(scripted_router(&mapping)
            .entry_at
            .lock()
            .unwrap()
            .contains_key(&7841));
        mapping.client.router.as_mut().unwrap().remove_result = Ok(());
        mapping.shutdown().await;
        let router = scripted_router(&mapping);
        assert!(
            !router.entry_at.lock().unwrap().contains_key(&7841),
            "withdrawal lost the ownership-checked cleanup for a permanent mapping"
        );
    }

    #[tokio::test]
    async fn local_address_change_deletes_old_mapping_and_requests_new_internal_address() {
        let now = Instant::now();
        let mut mapping = controller(
            FakeIgd::default(),
            [Ok(ip([8, 8, 8, 8])), Ok(ip([8, 8, 8, 8]))],
            now,
        );
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        mapping
            .refresh(now + Duration::from_secs(60), &[ip([192, 168, 3, 9])])
            .await;
        // The old mapping is deleted only after the router confirms it is ours
        // for the old address.
        assert_eq!(
            mapping.client.released,
            vec![(7841, "192.168.3.4:7841".parse().unwrap())]
        );
        assert_eq!(
            mapping.client.requested[1].1,
            "192.168.3.9:7841".parse().unwrap()
        );
    }

    fn own_entry() -> ExistingTcpEntry {
        ExistingTcpEntry {
            internal_client: "192.168.3.4".to_string(),
            description: IGD_MAPPING_DESCRIPTION.to_string(),
        }
    }

    /// Maps once, then renews against `router`; returns the controller and whether
    /// the renewal reported a changed candidate.
    async fn renew_against(
        router: FakeRouter,
    ) -> (PortMappingController<FakeIgd, FakeEcho, FakeMemory>, bool) {
        let now = Instant::now();
        let fake = FakeIgd {
            router: Some(router),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8])), Ok(ip([8, 8, 8, 8]))], now);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
        let renewed = mapping
            .refresh(now + MAPPING_RENEW_AFTER, &[ip([192, 168, 3, 4])])
            .await;
        (mapping, renewed.candidate_changed)
    }

    #[tokio::test]
    async fn acquisition_and_renewal_record_gateway_wan_ip_without_repeating_the_mapping_list() {
        let (mapping, _) = renew_against(FakeRouter::listing([]))
            .with_subscriber(tracing::subscriber::NoSubscriber::default())
            .await;
        assert_eq!(
            mapping.client.external_ip_calls, 2,
            "both acquisition and renewal establish a baseline for WAN address change detection"
        );
        assert_eq!(
            *scripted_router(&mapping).list_calls.lock().unwrap(),
            2,
            "acquisition and renewal must each list mappings only once"
        );
    }

    fn scripted_router(
        mapping: &PortMappingController<FakeIgd, FakeEcho, FakeMemory>,
    ) -> &FakeRouter {
        mapping.client.router.as_ref().unwrap()
    }

    /// A held mapping is released by asking the router whose entry now sits at
    /// its port: the router may have lost and reassigned the mapping (after a
    /// reboot), or the computer may have moved to another network, and a delete
    /// by port alone would remove the new owner's mapping. Our own entry is
    /// still released, on shutdown and after a negative reachability probe.
    #[tokio::test(start_paused = true)]
    async fn held_mapping_release_leaves_an_entry_that_is_no_longer_ours() {
        let foreign = ExistingTcpEntry {
            internal_client: "192.168.3.77".to_string(),
            description: IGD_MAPPING_DESCRIPTION.to_string(),
        };
        for (entry, expected) in [(foreign, Vec::<u16>::new()), (own_entry(), vec![7841])] {
            let now = Instant::now();
            let fake = FakeIgd {
                router: Some(FakeRouter::listing([])),
                ..Default::default()
            };
            let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8]))], now);
            mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
            assert!(mapping.held.is_some());
            scripted_router(&mapping)
                .entry_at
                .lock()
                .unwrap()
                .insert(7841, entry.clone());
            mapping.shutdown().await;
            assert_eq!(
                *scripted_router(&mapping).removed.lock().unwrap(),
                expected,
                "shutdown with {entry:?} at the held port"
            );

            let fake = FakeIgd {
                router: Some(FakeRouter::listing([])),
                ..Default::default()
            };
            let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8]))], now);
            scripted_router(&mapping)
                .entry_at
                .lock()
                .unwrap()
                .insert(7841, entry.clone());
            mapping.echo.set_knocks([false]);
            mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
            assert!(matches!(
                mapping.state(),
                MappingState::UnreachableFromProbeVantage { .. }
            ));
            assert_eq!(
                *scripted_router(&mapping).removed.lock().unwrap(),
                expected,
                "negative probe with {entry:?} at the held port"
            );
        }
    }

    #[tokio::test]
    async fn renewal_refused_with_conflict_on_our_own_entry_keeps_the_port() {
        let (mapping, candidate_changed) =
            renew_against(FakeRouter::refusing_same_port_renewal(own_entry())).await;
        assert_eq!(
            mapping.state(),
            &MappingState::Mapped {
                external_port: 7841
            }
        );
        assert!(!candidate_changed);
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
        let router = scripted_router(&mapping);
        assert_eq!(*router.removed.lock().unwrap(), vec![7841]);
        // Initial mapping, refused renewal, then the re-add after the delete.
        assert_eq!(*router.added.lock().unwrap(), vec![7841, 7841, 7841]);
        assert_eq!(*router.any_port_calls.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn conflicting_entry_of_another_client_or_description_is_never_deleted() {
        let foreign_entries = [
            ExistingTcpEntry {
                internal_client: "192.168.3.77".to_string(),
                description: IGD_MAPPING_DESCRIPTION.to_string(),
            },
            ExistingTcpEntry {
                internal_client: "192.168.3.4".to_string(),
                description: "some-other-app".to_string(),
            },
        ];
        for entry in foreign_entries {
            let (mapping, candidate_changed) =
                renew_against(FakeRouter::refusing_same_port_renewal(entry.clone())).await;
            let router = scripted_router(&mapping);
            assert!(
                router.removed.lock().unwrap().is_empty(),
                "deleted a mapping we do not own: {entry:?}"
            );
            assert_eq!(*router.any_port_calls.lock().unwrap(), 1, "{entry:?}");
            assert!(candidate_changed, "{entry:?}");
            assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:61214");
        }
    }

    #[tokio::test]
    async fn failed_delete_and_re_add_still_falls_back_to_any_port() {
        let router = FakeRouter::refusing_same_port_renewal(own_entry());
        // Both re-adds are refused: with the 24-hour lease and with one hour.
        for _ in 0..2 {
            router
                .add_results
                .lock()
                .unwrap()
                .push_back(Err(PreferredPortRefusal::Conflict(
                    "718 ConflictInMappingEntry".into(),
                )));
        }
        let (mapping, candidate_changed) = renew_against(router).await;
        let router = scripted_router(&mapping);
        assert_eq!(*router.removed.lock().unwrap(), vec![7841]);
        assert_eq!(*router.any_port_calls.lock().unwrap(), 1);
        assert!(candidate_changed);
        assert_eq!(
            mapping.state(),
            &MappingState::Mapped {
                external_port: 61214
            }
        );
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:61214");
    }
    #[test]
    fn discovery_classifies_local_socket_refusal() {
        // Use native raw errors: WSAEHOSTUNREACH, WSAEACCES and
        // ERROR_ACCESS_DENIED on Windows; EHOSTUNREACH, EPERM and EACCES on Unix.
        #[cfg(windows)]
        let refused_errors = [10065, 10013, 5];
        #[cfg(not(windows))]
        let refused_errors = [if cfg!(target_os = "macos") { 65 } else { 113 }, 1, 13];
        for errno in refused_errors {
            let error = std::io::Error::from_raw_os_error(errno);
            assert!(matches!(
                DiscoveryError::from(igd_next::SearchError::IoError(error)),
                DiscoveryError::SendRefused(_)
            ));
        }
        for error in [
            igd_next::SearchError::NoResponseWithinTimeout,
            igd_next::SearchError::InvalidResponse,
            igd_next::SearchError::IoError(std::io::Error::other("generic")),
            igd_next::SearchError::IoError(std::io::ErrorKind::TimedOut.into()),
        ] {
            assert!(matches!(
                DiscoveryError::from(error),
                DiscoveryError::Other(_)
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn refused_discovery_retries_at_thirty_then_sixty_seconds_and_caps() {
        let now = Instant::now();
        let fake = FakeIgd {
            discoveries: std::iter::repeat_n(Err(DiscoveryError::SendRefused("denied".into())), 10)
                .collect(),
            ..Default::default()
        };
        let mut mapping = controller(fake, [], now);
        let lan = [ip([192, 168, 3, 4])];
        let mut attempt_at = now;
        for seconds in [30, 60, 120, 240, 480, 960, 1800, 1800, 1800, 1800] {
            mapping.refresh(attempt_at, &lan).await;
            assert_eq!(mapping.retry_at, attempt_at + Duration::from_secs(seconds));
            let calls = mapping.client.discover_calls;
            mapping
                .refresh(mapping.retry_at - Duration::from_secs(1), &lan)
                .await;
            assert_eq!(mapping.client.discover_calls, calls);
            attempt_at = mapping.retry_at;
        }
        assert_eq!(mapping.client.discover_calls, 10);
    }

    #[tokio::test(start_paused = true)]
    async fn refused_discovery_backoff_resets_after_success_and_after_an_unanswered_search() {
        let now = Instant::now();
        let fake = FakeIgd {
            discoveries: VecDeque::from([
                Err(DiscoveryError::SendRefused("denied".into())),
                Ok(()),
                Err(DiscoveryError::SendRefused("denied again".into())),
                Err("no IGD".into()),
                Err("no IGD".into()),
                Err("no IGD".into()),
                Err(DiscoveryError::SendRefused("denied again".into())),
            ]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8]))], now);
        let lan = [ip([192, 168, 3, 4])];
        mapping.refresh(now, &lan).await;
        mapping.refresh(now + Duration::from_secs(29), &lan).await;
        assert!(mapping.client.requested.is_empty());
        mapping.refresh(now + Duration::from_secs(30), &lan).await;
        assert_eq!(mapping.client.requested.len(), 1);
        assert!(mapping.held.is_some());
        // Force reacquisition after the successful discovery without changing networks.
        mapping.held = None;
        let retry = now + Duration::from_secs(31);
        mapping.refresh(retry, &lan).await;
        assert_eq!(mapping.retry_at, retry + Duration::from_secs(30));
        // An unanswered search after a mapping was held: the lost-mapping
        // backoff applies (60 s, its second step), not the 30 minutes a
        // network that never had a router gets.
        let retry = mapping.retry_at;
        mapping.refresh(retry, &lan).await;
        assert_eq!(mapping.retry_at, retry + Duration::from_secs(60));
        // The refused-send backoff was reset by that outcome, so it is 30 s
        // again rather than the 60 s it would have doubled to.
        let retry = mapping.retry_at;
        mapping.refresh(retry, &lan).await;
        assert_eq!(mapping.retry_at, retry + Duration::from_secs(30));
    }

    /// Losing a held mapping because the router stopped answering keeps the
    /// lost-mapping backoff, not the 30 minutes a network with no router gets.
    ///
    /// MUTATION: set `retry_at = now + delay` after withdrawing on a discovery
    /// failure; the retry moves to 30 minutes and this fails.
    #[tokio::test(start_paused = true)]
    async fn unanswered_discovery_after_a_held_mapping_keeps_the_lost_backoff() {
        let now = Instant::now();
        let fake = FakeIgd {
            discoveries: VecDeque::from([
                Ok(()),
                Err("no IGD".into()),
                Err("no IGD".into()),
                Err("no IGD".into()),
            ]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8]))], now);
        let lan = [ip([192, 168, 3, 4])];
        mapping.refresh(now, &lan).await;
        assert!(mapping.held.is_some());
        // The router goes away: force the next refresh to reacquire.
        mapping.held = None;
        let lost_at = now + Duration::from_secs(1);
        mapping.refresh(lost_at, &lan).await;
        assert!(matches!(mapping.state(), MappingState::Lost { .. }));
        assert_eq!(mapping.retry_at, lost_at + LOST_RETRY_INITIAL);
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_failure_is_unsupported_and_retries_only_after_thirty_minutes() {
        let now = Instant::now();
        // Every search of the first refresh goes unanswered; the next one succeeds.
        let fake = FakeIgd {
            discoveries: VecDeque::from([
                Err("no IGD".into()),
                Err("no IGD".into()),
                Err("no IGD".into()),
                Ok(()),
            ]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8]))], now);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert_eq!(mapping.state(), &MappingState::Unsupported);
        assert_eq!(mapping.client.discover_calls, IGD_DISCOVERY_ATTEMPTS);
        assert_eq!(mapping.retry_at, now + MAPPING_RETRY_AFTER);
        mapping
            .refresh(
                now + MAPPING_RETRY_AFTER - Duration::from_secs(1),
                &[ip([192, 168, 3, 4])],
            )
            .await;
        assert_eq!(mapping.client.requested.len(), 0);
        assert_eq!(mapping.client.discover_calls, IGD_DISCOVERY_ATTEMPTS);
        mapping
            .refresh(now + MAPPING_RETRY_AFTER, &[ip([192, 168, 3, 4])])
            .await;
        assert_eq!(mapping.client.requested.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_retries_immediately_when_lan_set_changes() {
        let now = Instant::now();
        let fake = FakeIgd {
            discoveries: VecDeque::from([
                Err("no IGD".into()),
                Err("no IGD".into()),
                Err("no IGD".into()),
                Ok(()),
            ]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8]))], now);
        let stable_ip = ip([100, 64, 3, 4]);
        mapping.refresh(now, &[stable_ip]).await;
        assert_eq!(mapping.client.discover_calls, IGD_DISCOVERY_ATTEMPTS);
        // Wi-Fi appears while the first IPv4 stays unchanged.
        mapping
            .refresh(Instant::now(), &[stable_ip, ip([192, 168, 3, 4])])
            .await;
        assert_eq!(mapping.client.discover_calls, IGD_DISCOVERY_ATTEMPTS + 1);
        assert_eq!(mapping.client.requested.len(), 1);
        assert!(matches!(mapping.state(), MappingState::Mapped { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_failure_on_changed_lan_set_restarts_backoff() {
        let now = Instant::now();
        let fake = FakeIgd {
            discoveries: std::iter::repeat_n(
                Err("no IGD".into()),
                (IGD_DISCOVERY_ATTEMPTS * 3) as usize,
            )
            .chain([Ok(())])
            .collect(),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8]))], now);
        let stable_ip = ip([100, 64, 3, 4]);
        let wifi_ip = ip([192, 168, 3, 4]);
        mapping.refresh(now, &[stable_ip]).await;
        mapping.refresh(Instant::now(), &[stable_ip, wifi_ip]).await;
        assert_eq!(mapping.client.discover_calls, IGD_DISCOVERY_ATTEMPTS * 2);
        let retry_at = mapping.retry_at;
        // Reordering and duplicates do not constitute a new network.
        mapping
            .refresh(Instant::now(), &[wifi_ip, stable_ip, wifi_ip])
            .await;
        mapping
            .refresh(retry_at - Duration::from_secs(1), &[stable_ip, wifi_ip])
            .await;
        assert_eq!(mapping.client.discover_calls, IGD_DISCOVERY_ATTEMPTS * 2);
        mapping.refresh(retry_at, &[stable_ip, wifi_ip]).await;
        assert_eq!(mapping.client.discover_calls, IGD_DISCOVERY_ATTEMPTS * 3);
        mapping.client.bound_interface = Ok(BoundInterface {
            subnet: Ipv4Addr::new(192, 168, 4, 0),
            gateway_ip: Ipv4Addr::new(192, 168, 4, 1),
            ..interface()
        });
        mapping
            .refresh(Instant::now(), &[stable_ip, ip([192, 168, 4, 4])])
            .await;
        assert_eq!(
            mapping.client.discover_calls,
            IGD_DISCOVERY_ATTEMPTS * 3 + 1
        );
        assert!(matches!(mapping.state(), MappingState::Mapped { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_answered_on_the_third_search_maps_instead_of_backing_off() {
        let now = Instant::now();
        let fake = FakeIgd {
            discoveries: VecDeque::from([
                Err("No response within timeout".into()),
                Err("No response within timeout".into()),
                Ok(()),
            ]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8]))], now);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert_eq!(
            mapping.state(),
            &MappingState::Mapped {
                external_port: 7841
            }
        );
        assert_eq!(mapping.client.discover_calls, 3);
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
    }

    fn listed(external_port: u16, internal: &str, description: &str) -> ListedTcpEntry {
        let internal: SocketAddr = internal.parse().unwrap();
        ListedTcpEntry {
            external_port,
            internal_client: internal.ip().to_string(),
            internal_port: internal.port(),
            description: description.to_string(),
        }
    }

    #[tokio::test]
    async fn assigned_port_prefers_the_requested_port_over_stale_entries_listed_first() {
        let ours = "192.168.3.4:7841";
        let router = FakeRouter::listing([
            listed(36198, ours, IGD_MAPPING_DESCRIPTION),
            listed(38004, ours, IGD_MAPPING_DESCRIPTION),
            listed(43288, ours, IGD_MAPPING_DESCRIPTION),
        ]);
        assert_eq!(map_default_port(&router).await, Ok(7841));
    }

    #[test]
    fn assigned_port_falls_back_to_our_first_entry_when_the_router_remapped() {
        let internal_addr: SocketAddr = "192.168.3.4:7841".parse().unwrap();
        let entries = [
            listed(30000, "192.168.3.77:7841", IGD_MAPPING_DESCRIPTION),
            listed(30001, "192.168.3.4:7841", "some-other-app"),
            listed(30002, "192.168.3.4:7999", IGD_MAPPING_DESCRIPTION),
            listed(25845, "192.168.3.4:7841", IGD_MAPPING_DESCRIPTION),
            listed(25846, "192.168.3.4:7841", IGD_MAPPING_DESCRIPTION),
        ];
        assert_eq!(
            pick_assigned_port(&entries, internal_addr, 7841),
            Some(25845)
        );
        assert_eq!(pick_assigned_port(&entries[..3], internal_addr, 7841), None);
    }

    #[tokio::test]
    async fn renewal_that_moves_ports_deletes_only_our_entry_at_the_old_port() {
        let cases = [
            (own_entry(), vec![7841]),
            (
                ExistingTcpEntry {
                    internal_client: "192.168.3.77".to_string(),
                    description: IGD_MAPPING_DESCRIPTION.to_string(),
                },
                vec![],
            ),
            (
                ExistingTcpEntry {
                    internal_client: "192.168.3.4".to_string(),
                    description: "some-other-app".to_string(),
                },
                vec![],
            ),
        ];
        for (entry, expected_removed) in cases {
            // A refusal other than 718 skips the same-port reclaim, so the old
            // entry is still listed when the renewal lands on another port.
            let router = FakeRouter::refusing_renewal_with(
                PreferredPortRefusal::Other("725 OnlyPermanentLeasesSupported".into()),
                entry.clone(),
            );
            let (mapping, candidate_changed) = renew_against(router).await;
            assert!(candidate_changed, "{entry:?}");
            assert_eq!(
                mapping.state(),
                &MappingState::Mapped {
                    external_port: 61214
                },
                "{entry:?}"
            );
            let router = scripted_router(&mapping);
            assert_eq!(
                *router.removed.lock().unwrap(),
                expected_removed,
                "{entry:?}"
            );
        }
    }

    #[tokio::test]
    async fn fresh_acquire_removes_our_stale_entries_and_leaves_foreign_ones() {
        let now = Instant::now();
        let ours = "192.168.3.4:7841";
        let foreign = [
            listed(40000, "192.168.3.77:7841", IGD_MAPPING_DESCRIPTION),
            listed(40001, ours, "some-other-app"),
            listed(40002, "192.168.3.4:7999", IGD_MAPPING_DESCRIPTION),
        ];
        let mut table = vec![
            listed(36198, ours, IGD_MAPPING_DESCRIPTION),
            listed(38004, ours, IGD_MAPPING_DESCRIPTION),
        ];
        table.extend(foreign.iter().cloned());
        let fake = FakeIgd {
            router: Some(FakeRouter::listing(table)),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8]))], now);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert_eq!(
            mapping.state(),
            &MappingState::Mapped {
                external_port: 7841
            }
        );
        let router = scripted_router(&mapping);
        assert_eq!(*router.removed.lock().unwrap(), vec![36198, 38004]);
        let mut remaining = foreign.to_vec();
        remaining.push(listed(7841, ours, IGD_MAPPING_DESCRIPTION));
        assert_eq!(*router.listed.lock().unwrap(), remaining);
    }

    #[tokio::test]
    async fn echoed_ipv6_is_gated_without_composition() {
        let now = Instant::now();
        let mut mapping = controller(
            FakeIgd::default(),
            [Ok("2001:4860:4860::8888".parse().unwrap())],
            now,
        );
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert_eq!(mapping.candidate(), None);
        assert!(matches!(mapping.state(), MappingState::Gated { .. }));
    }

    #[tokio::test]
    async fn carrier_grade_nat_echo_is_gated_without_composition() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), [Ok(ip([100, 64, 0, 1]))], now);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert_eq!(mapping.candidate(), None);
        assert!(matches!(mapping.state(), MappingState::Gated { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn two_echo_errors_withdraw_an_unchanged_routers_candidate_and_retry() {
        let now = Instant::now();
        let mut mapping = controller(
            FakeIgd::default(),
            [
                Ok(ip([8, 8, 8, 8])),
                Err("offline".into()),
                Err("still offline".into()),
                Ok(ip([9, 9, 9, 9])),
            ],
            now,
        );
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        let gated = mapping
            .refresh(now + MAPPING_RENEW_AFTER, &[ip([192, 168, 3, 4])])
            .await;
        assert_eq!(gated, MappingUpdate::UNCHANGED);
        assert!(mapping.held.is_some());
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
        assert!(
            matches!(mapping.state(), MappingState::Gated { reason } if reason == "echo unavailable: offline")
        );
        mapping
            .refresh(
                now + MAPPING_RENEW_AFTER + Duration::from_secs(59),
                &[ip([192, 168, 3, 4])],
            )
            .await;
        assert_eq!(mapping.echo.binds.lock().unwrap().len(), 2);
        let withdrew = mapping
            .refresh(
                now + MAPPING_RENEW_AFTER + Duration::from_secs(60),
                &[ip([192, 168, 3, 4])],
            )
            .await;
        assert_eq!(mapping.echo.binds.lock().unwrap().len(), 3);
        assert!(withdrew.withdraw_immediately);
        assert!(mapping.held.is_some());
        assert_eq!(mapping.candidate(), None);
        mapping
            .refresh(
                now + MAPPING_RENEW_AFTER + Duration::from_secs(180),
                &[ip([192, 168, 3, 4])],
            )
            .await;
        assert_eq!(mapping.candidate().unwrap().addr, "9.9.9.9:7841");
    }

    #[tokio::test]
    async fn the_first_failed_echo_withdraws_without_a_matching_router_address() {
        for answers in [
            [Err("no address".into()), Err("no address".into())],
            [Ok(ip([192, 168, 1, 1])), Ok(ip([192, 168, 1, 2]))],
        ] {
            let now = Instant::now();
            let router = FakeIgd {
                external_ips: answers.into(),
                ..FakeIgd::default()
            };
            let mut mapping =
                controller(router, [Ok(ip([8, 8, 8, 8])), Err("offline".into())], now);
            let lan = [ip([192, 168, 3, 4])];
            mapping.refresh(now, &lan).await;
            assert!(mapping.candidate().is_some());
            let update = mapping.refresh(now + MAPPING_RENEW_AFTER, &lan).await;
            assert!(update.withdraw_immediately);
            assert_eq!(mapping.candidate(), None);
        }
    }

    #[tokio::test]
    async fn echoed_ip_change_between_renewals_republishes_with_same_port() {
        let now = Instant::now();
        let mut mapping = controller(
            FakeIgd::default(),
            [Ok(ip([8, 8, 8, 8])), Ok(ip([9, 9, 9, 9]))],
            now,
        );
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        let changed = mapping
            .refresh(now + MAPPING_RENEW_AFTER, &[ip([192, 168, 3, 4])])
            .await;
        assert!(changed.candidate_changed);
        assert_eq!(mapping.candidate().unwrap().addr, "9.9.9.9:7841");
    }

    fn verdict_row(
        fingerprint: [u8; 32],
        verdict: WanReachabilityVerdict,
        expires_unix_ms: u64,
    ) -> WanReachabilityVerdictRow {
        WanReachabilityVerdictRow {
            fingerprint,
            verdict,
            observed_ip: "8.8.8.8".to_string(),
            port: 7841,
            verified_unix_ms: 1_789_000_000_000,
            expires_unix_ms,
        }
    }

    fn default_fingerprint() -> [u8; 32] {
        network_fingerprint(&interface(), Ipv4Addr::new(8, 8, 8, 8))
    }

    async fn refresh_at<M: ReachabilityMemory>(
        mapping: &mut PortMappingController<FakeIgd, FakeEcho, M>,
        at: Instant,
    ) -> MappingUpdate {
        tokio::time::advance(at.saturating_duration_since(Instant::now())).await;
        mapping
            .refresh(Instant::now(), &[ip([192, 168, 3, 4])])
            .await
    }

    fn negative_row(
        mapping: &PortMappingController<FakeIgd, FakeEcho, FakeMemory>,
    ) -> WanReachabilityVerdictRow {
        let row = mapping
            .memory
            .rows
            .lock()
            .unwrap()
            .get(&default_fingerprint())
            .cloned()
            .unwrap();
        assert_eq!(
            row.verdict,
            WanReachabilityVerdict::UnreachableFromProbeVantage
        );
        assert_eq!(mapping.candidate(), None);
        assert!(mapping.held.is_none());
        row
    }

    fn verdict_lifetime_ms(row: WanReachabilityVerdictRow) -> u64 {
        let WanReachabilityVerdictRow {
            verified_unix_ms,
            expires_unix_ms,
            ..
        } = row;
        expires_unix_ms - verified_unix_ms
    }

    #[tokio::test(start_paused = true)]
    async fn first_probe_miss_retries_after_ten_minutes_and_publishes_on_hit() {
        let now = Instant::now();
        let fake = FakeIgd {
            mappings: VecDeque::from([Ok(53331), Ok(7841)]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [], now);
        mapping.echo.set_knocks([false, true]);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;

        refresh_at(&mut mapping, now + Duration::from_millis(599_999)).await;
        assert_eq!(mapping.echo.probes.lock().unwrap().len(), 1);
        let update = refresh_at(&mut mapping, now + Duration::from_secs(600)).await;
        assert_eq!(
            mapping.echo.probes.lock().unwrap().len(),
            2,
            "first miss must re-probe after ten minutes, not a day"
        );
        assert!(update.candidate_changed);
        assert_eq!(
            mapping.state(),
            &MappingState::Mapped {
                external_port: 7841
            }
        );
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
        assert_eq!(mapping.client.released_ports(), vec![53331]);
    }

    #[tokio::test(start_paused = true)]
    async fn consecutive_probe_misses_escalate_per_network_not_per_port() {
        let now = Instant::now();
        let fake = FakeIgd {
            mappings: VecDeque::from([Ok(53331), Ok(62471), Ok(7841), Ok(7842)]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [], now);
        mapping.echo.set_knocks([false; 4]);
        let mut probe_at = now;
        for (index, ttl_ms) in [600_000, 3_600_000, 86_400_000, 86_400_000]
            .into_iter()
            .enumerate()
        {
            let deleted_before = mapping.client.released_ports().len();
            let update = refresh_at(&mut mapping, probe_at).await;
            assert!(update.withdraw_immediately);
            assert_eq!(mapping.echo.probes.lock().unwrap().len(), index + 1);
            let row = negative_row(&mapping);
            assert_eq!(verdict_lifetime_ms(row), ttl_ms);
            assert_eq!(mapping.client.released_ports().len(), deleted_before + 1);
            probe_at += Duration::from_millis(ttl_ms);
            // Check the cache one minute before the verdict expires. The public
            // address lookup runs at most once a minute, so checking any
            // closer to expiry would push back the next real probe.
            refresh_at(&mut mapping, probe_at - Duration::from_secs(60)).await;
            assert_eq!(mapping.echo.probes.lock().unwrap().len(), index + 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reachable_probe_resets_negative_escalation() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), [], now);
        mapping.echo.set_knocks([false, false, true, false]);
        refresh_at(&mut mapping, now).await;
        refresh_at(&mut mapping, now + Duration::from_secs(600)).await;
        assert_eq!(verdict_lifetime_ms(negative_row(&mapping)), 3_600_000);
        let hit_at = now + Duration::from_secs(4200);
        refresh_at(&mut mapping, hit_at).await;
        assert!(matches!(mapping.state(), MappingState::Mapped { .. }));
        assert!(mapping.candidate().is_some());
        refresh_at(&mut mapping, hit_at + Duration::from_secs(1800)).await;
        let row = negative_row(&mapping);
        assert_eq!(verdict_lifetime_ms(row), 600_000);
        assert_eq!(mapping.echo.probes.lock().unwrap().len(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn restart_caps_stored_day_negative_at_ten_minutes_and_recovers_on_hit() {
        let (dir, store) = temp_store("restart-day-hit");
        let now = Instant::now();
        let unix_ms = 1_789_000_000_000;
        let original = verdict_row(
            default_fingerprint(),
            WanReachabilityVerdict::UnreachableFromProbeVantage,
            unix_ms + 86_400_000,
        );
        store.wan_upsert_reachability_verdict(&original).unwrap();
        let mut mapping = stored_controller(&store, [true], now, unix_ms);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert!(mapping.echo.probes.lock().unwrap().is_empty());
        assert_eq!(
            mapping.state(),
            &MappingState::UnreachableFromProbeVantage {
                cached_until: unix_ms + 600_000,
            },
            "restart must re-probe a stored day-long negative within ten minutes"
        );
        // The 10-minute limit on trusting a stored negative after a restart
        // is applied in memory only. The stored row keeps its original 24 h
        // lifetime, so a failed re-probe can resume from three misses.
        assert_eq!(
            store
                .wan_reachability_verdict(&default_fingerprint())
                .unwrap(),
            Some(original)
        );
        refresh_at(&mut mapping, now + Duration::from_millis(599_999)).await;
        assert!(mapping.echo.probes.lock().unwrap().is_empty());
        refresh_at(&mut mapping, now + Duration::from_secs(600)).await;
        assert_eq!(
            mapping.echo.probes.lock().unwrap().len(),
            1,
            "restart must re-probe a stored day-long negative within ten minutes"
        );
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
        assert!(matches!(mapping.state(), MappingState::Mapped { .. }));
        mapping.echo.set_knocks([false]);
        refresh_at(&mut mapping, now + Duration::from_secs(2400)).await;
        let row = store
            .wan_reachability_verdict(&default_fingerprint())
            .unwrap()
            .unwrap();
        assert_eq!(
            verdict_lifetime_ms(row),
            600_000,
            "the hit must reset even an inherited day-long negative"
        );
        drop((mapping, store));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn restart_confirmation_continues_stored_negative_tier() {
        for (stored_ms, expected_ms) in [(86_400_000, 86_400_000), (600_000, 3_600_000)] {
            let now = Instant::now();
            let unix_ms = 1_789_000_000_000;
            let mut mapping = controller(FakeIgd::default(), [], now);
            mapping.memory.rows.lock().unwrap().insert(
                default_fingerprint(),
                verdict_row(
                    default_fingerprint(),
                    WanReachabilityVerdict::UnreachableFromProbeVantage,
                    unix_ms + stored_ms,
                ),
            );
            mapping.echo.set_knocks([false]);
            refresh_at(&mut mapping, now).await;
            assert!(mapping.echo.probes.lock().unwrap().is_empty());
            refresh_at(&mut mapping, now + Duration::from_secs(600)).await;
            assert_eq!(mapping.echo.probes.lock().unwrap().len(), 1);
            let row = negative_row(&mapping);
            assert_eq!(verdict_lifetime_ms(row), expected_ms);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn restart_respects_sooner_row_expiry_and_caps_from_start_not_first_lookup() {
        let now = Instant::now();
        let unix_ms = 1_789_000_000_000;
        let mut mapping = controller(FakeIgd::default(), [], now);
        mapping.memory.rows.lock().unwrap().insert(
            default_fingerprint(),
            verdict_row(
                default_fingerprint(),
                WanReachabilityVerdict::UnreachableFromProbeVantage,
                unix_ms + 120_000,
            ),
        );
        refresh_at(&mut mapping, now).await;
        assert_eq!(
            mapping.state(),
            &MappingState::UnreachableFromProbeVantage {
                cached_until: unix_ms + 120_000
            }
        );
        refresh_at(&mut mapping, now + Duration::from_secs(120)).await;
        assert!(mapping.candidate().is_some());

        let mut delayed = controller(FakeIgd::default(), [], now);
        delayed.memory.rows.lock().unwrap().insert(
            default_fingerprint(),
            verdict_row(
                default_fingerprint(),
                WanReachabilityVerdict::UnreachableFromProbeVantage,
                unix_ms + 86_400_000,
            ),
        );
        refresh_at(&mut delayed, now + Duration::from_secs(600)).await;
        assert_eq!(delayed.echo.probes.lock().unwrap().len(), 1);
        assert!(delayed.candidate().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn reachability_logs_info_once_per_transition_with_port_and_reprobe_time() {
        use crate::rdv_control::{install_test_logger, test_records_since};
        let mark = install_test_logger();
        let now = Instant::now();
        // This port distinguishes this test's records in the shared logger
        // from events emitted by concurrently running WAN tests.
        let fake = FakeIgd {
            mappings: VecDeque::from(vec![Ok(49173); 6]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [], now);
        mapping
            .echo
            .set_knocks([true, true, false, false, true, true]);
        for seconds in [0, 1800, 3600, 4200, 7800, 9600] {
            refresh_at(&mut mapping, now + Duration::from_secs(seconds)).await;
        }
        let messages = || {
            test_records_since(mark)
                .into_iter()
                // INFO only: the shared sink also records our DEBUG lines, and
                // the unchanged-verdict lines this test excludes are DEBUG.
                .filter(|record| {
                    record.level == tracing::Level::INFO
                        && record.target == "wan-mapping"
                        && record.message.contains("address=49173 ")
                })
                .map(|record| record.message)
                .collect::<Vec<_>>()
        };
        let lines = messages();
        assert_eq!(lines, vec![
            "the reachability of this computer from outside changed state=reachable address=49173 next_probe_at_ms=1789001800000",
            "the reachability of this computer from outside changed state=unreachable_from_probe_vantage address=49173 next_probe_at_ms=1789004200000",
            "the reachability of this computer from outside changed state=reachable address=49173 next_probe_at_ms=1789009600000",
        ]);
        assert_eq!(
            messages(),
            lines,
            "shared log reads must not consume other tests' records"
        );
        assert_eq!(mapping.echo.probes.lock().unwrap().len(), 6);
    }

    #[tokio::test]
    async fn probe_watch_is_armed_before_post_dispatch() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), [Ok(ip([8, 8, 8, 8]))], now);

        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;

        assert_eq!(mapping.echo.probes.lock().unwrap().len(), 1);
        assert!(matches!(mapping.state(), MappingState::Mapped { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn probe_verdict_controls_publication_deletion_and_negative_ttl() {
        let now = Instant::now();
        let mut reachable = controller(FakeIgd::default(), [Ok(ip([8, 8, 8, 8]))], now);
        reachable.echo.set_knocks([true]);
        reachable.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert_eq!(reachable.candidate().unwrap().addr, "8.8.8.8:7841");
        assert_eq!(
            reachable
                .memory
                .rows
                .lock()
                .unwrap()
                .get(&default_fingerprint())
                .unwrap()
                .verdict,
            WanReachabilityVerdict::Reachable
        );

        let mut unreachable = controller(FakeIgd::default(), [Ok(ip([8, 8, 8, 8]))], now);
        unreachable.echo.set_knocks([false]);
        let update = unreachable.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert!(update.withdraw_immediately);
        assert_eq!(unreachable.candidate(), None);
        assert_eq!(unreachable.client.released_ports(), vec![7841]);
        let row = unreachable
            .memory
            .rows
            .lock()
            .unwrap()
            .get(&default_fingerprint())
            .cloned()
            .unwrap();
        assert_eq!(
            row.verdict,
            WanReachabilityVerdict::UnreachableFromProbeVantage
        );
        assert_eq!(row.expires_unix_ms, 1_789_000_000_000 + 600_000);
        assert_eq!(
            unreachable.state(),
            &MappingState::UnreachableFromProbeVantage {
                cached_until: row.expires_unix_ms
            }
        );
    }

    #[tokio::test]
    async fn cached_unreachable_skips_probe_while_expired_and_each_fingerprint_change_reprobes() {
        let now = Instant::now();
        let current_unix_ms = 1_789_000_000_000;

        let mut cached = controller(FakeIgd::default(), [Ok(ip([8, 8, 8, 8]))], now);
        cached.memory.rows.lock().unwrap().insert(
            default_fingerprint(),
            verdict_row(
                default_fingerprint(),
                WanReachabilityVerdict::UnreachableFromProbeVantage,
                current_unix_ms + 60_000,
            ),
        );
        cached.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert!(cached.echo.probes.lock().unwrap().is_empty());
        assert_eq!(cached.client.released_ports(), vec![7841]);

        let mut expired = controller(FakeIgd::default(), [Ok(ip([8, 8, 8, 8]))], now);
        expired.memory.rows.lock().unwrap().insert(
            default_fingerprint(),
            verdict_row(
                default_fingerprint(),
                WanReachabilityVerdict::UnreachableFromProbeVantage,
                current_unix_ms,
            ),
        );
        expired.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert_eq!(expired.echo.probes.lock().unwrap().len(), 1);

        for component in ["iface", "subnet", "prefix", "echoed_ip"] {
            let reply = if component == "echoed_ip" {
                ip([9, 9, 9, 9])
            } else {
                ip([8, 8, 8, 8])
            };
            let mut mapping = controller(FakeIgd::default(), [Ok(reply)], now);
            mapping.memory.rows.lock().unwrap().insert(
                default_fingerprint(),
                verdict_row(
                    default_fingerprint(),
                    WanReachabilityVerdict::UnreachableFromProbeVantage,
                    current_unix_ms + 60_000,
                ),
            );
            match component {
                "iface" => {
                    mapping.client.bound_interface.as_mut().unwrap().name = "en7".to_string();
                }
                "subnet" => {
                    mapping.client.bound_interface.as_mut().unwrap().subnet =
                        Ipv4Addr::new(192, 168, 4, 0);
                }
                "prefix" => {
                    mapping.client.bound_interface.as_mut().unwrap().prefix_len = 23;
                }
                "echoed_ip" => {}
                _ => unreachable!(),
            }

            let lan = if component == "subnet" {
                ip([192, 168, 4, 4])
            } else {
                ip([192, 168, 3, 4])
            };
            mapping.refresh(now, &[lan]).await;
            assert_eq!(
                mapping.echo.probes.lock().unwrap().len(),
                1,
                "changing {component} must invalidate the cached fingerprint"
            );
        }
    }

    fn temp_store(tag: &str) -> (std::path::PathBuf, Arc<FedStore>) {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "fed-wan-mapping-{tag}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = FedStore::open(&cortexkit_store::StorageDescriptor {
            module_id: "fed-wan-mapping-test".to_string(),
            storage_namespace: tag.to_string(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        (dir, Arc::new(store))
    }

    fn stored_controller(
        store: &Arc<FedStore>,
        knocks: impl IntoIterator<Item = bool>,
        now: Instant,
        unix_ms: u64,
    ) -> PortMappingController<FakeIgd, FakeEcho, StoredReachabilityMemory> {
        let watch = ProbeWatch::default();
        let echo = FakeEcho::new([Ok(ip([8, 8, 8, 8]))], watch.clone());
        echo.set_knocks(knocks);
        PortMappingController::new_with_unix_ms(
            FakeIgd::default(),
            echo,
            StoredReachabilityMemory::new(Arc::clone(store)),
            watch,
            7841,
            now,
            unix_ms,
        )
    }

    /// The production memory, backed by a real store, caches an unreachable
    /// verdict with nothing but the interface, subnet and echoed address to go
    /// on: no gateway MAC is looked up anywhere. The next echo cycle on the same
    /// network (here a fresh controller, as after a daemon restart) reads that
    /// row and does not probe again.
    #[tokio::test(start_paused = true)]
    async fn unreachable_verdict_is_cached_without_a_gateway_mac_and_skips_the_next_probe() {
        let (dir, store) = temp_store("no-mac-cache");
        let now = Instant::now();
        let unix_ms = 1_789_000_000_000;

        let mut first = stored_controller(&store, [false], now, unix_ms);
        first.refresh(now, &[ip([192, 168, 3, 4])]).await;
        assert_eq!(first.echo.probes.lock().unwrap().len(), 1);
        let row = store
            .wan_reachability_verdict(&default_fingerprint())
            .unwrap()
            .expect("an unreachable probe must store a verdict row");
        assert_eq!(
            row.verdict,
            WanReachabilityVerdict::UnreachableFromProbeVantage
        );

        let later = now + Duration::from_secs(60);
        let mut second = stored_controller(&store, [], later, unix_ms + 60 * 1000);
        second.refresh(later, &[ip([192, 168, 3, 4])]).await;
        let probes =
            first.echo.probes.lock().unwrap().len() + second.echo.probes.lock().unwrap().len();
        assert_eq!(
            probes, 1,
            "the cached verdict must replace the second probe"
        );
        assert_eq!(
            second.state(),
            &MappingState::UnreachableFromProbeVantage {
                cached_until: row.expires_unix_ms
            }
        );
        assert_eq!(second.client.released_ports(), vec![7841]);

        drop((first, second, store));
        std::fs::remove_dir_all(dir).ok();
    }

    /// Only "unreachable" is ever trusted from the cache. An unexpired
    /// "reachable" row must not stand in for a probe, or a network that stopped
    /// forwarding would keep publishing a dead address.
    #[tokio::test(start_paused = true)]
    async fn cached_reachable_verdict_is_never_trusted_and_the_probe_still_runs() {
        let now = Instant::now();
        let current_unix_ms = 1_789_000_000_000;
        let mut mapping = controller(FakeIgd::default(), [Ok(ip([8, 8, 8, 8]))], now);
        mapping.memory.rows.lock().unwrap().insert(
            default_fingerprint(),
            verdict_row(
                default_fingerprint(),
                WanReachabilityVerdict::Reachable,
                current_unix_ms + 60_000,
            ),
        );
        mapping.echo.set_knocks([false]);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;

        assert_eq!(mapping.echo.probes.lock().unwrap().len(), 1);
        assert_eq!(mapping.candidate(), None);
        assert!(matches!(
            mapping.state(),
            MappingState::UnreachableFromProbeVantage { .. }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn health_snapshot_reports_the_last_reachability_verdict() {
        let health = crate::runtime::HealthState::default();
        assert_eq!(
            health.snapshot().get("wan_reachability"),
            Some(&serde_json::Value::Null),
            "before any probe the verdict is reported as null"
        );
        let now = Instant::now();
        let current_unix_ms = 1_789_000_000_000;

        let mut reachable = controller(FakeIgd::default(), [Ok(ip([8, 8, 8, 8]))], now);
        reachable.echo.set_knocks([true]);
        reachable.refresh(now, &[ip([192, 168, 3, 4])]).await;
        health.set_wan_port_mapping(reachable.state().clone(), reachable.reachability());
        assert_eq!(
            health.snapshot()["wan_reachability"],
            serde_json::json!({ "verdict": "reachable" })
        );

        let mut fresh = controller(FakeIgd::default(), [Ok(ip([8, 8, 8, 8]))], now);
        fresh.echo.set_knocks([false]);
        fresh.refresh(now, &[ip([192, 168, 3, 4])]).await;
        health.set_wan_port_mapping(fresh.state().clone(), fresh.reachability());
        assert_eq!(
            health.snapshot()["wan_reachability"],
            serde_json::json!({ "verdict": "unreachable_from_probe_vantage" }),
            "a freshly probed verdict did not come from the cache"
        );

        let mut cached = controller(FakeIgd::default(), [Ok(ip([8, 8, 8, 8]))], now);
        cached.memory.rows.lock().unwrap().insert(
            default_fingerprint(),
            verdict_row(
                default_fingerprint(),
                WanReachabilityVerdict::UnreachableFromProbeVantage,
                current_unix_ms + 60_000,
            ),
        );
        cached.refresh(now, &[ip([192, 168, 3, 4])]).await;
        health.set_wan_port_mapping(cached.state().clone(), cached.reachability());
        assert_eq!(
            health.snapshot()["wan_reachability"],
            serde_json::json!({
                "verdict": "unreachable_from_probe_vantage",
                "expires_unix_ms": current_unix_ms + 60_000,
            })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reachable_mapping_is_reverified_at_renewal_and_can_flip_unreachable() {
        let now = Instant::now();
        let fake = FakeIgd {
            mappings: VecDeque::from([Ok(7841), Ok(7841)]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8])), Ok(ip([8, 8, 8, 8]))], now);
        mapping.echo.set_knocks([true, false]);
        mapping.refresh(now, &[ip([192, 168, 3, 4])]).await;
        mapping
            .refresh(now + MAPPING_RENEW_AFTER, &[ip([192, 168, 3, 4])])
            .await;

        assert_eq!(mapping.echo.probes.lock().unwrap().len(), 2);
        assert_eq!(mapping.client.released_ports(), vec![7841]);
        assert!(matches!(
            mapping.state(),
            MappingState::UnreachableFromProbeVantage { .. }
        ));
        assert_eq!(
            mapping
                .memory
                .rows
                .lock()
                .unwrap()
                .get(&default_fingerprint())
                .unwrap()
                .verdict,
            WanReachabilityVerdict::UnreachableFromProbeVantage
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lost_degradation_tracks_the_last_verdict_on_the_fingerprint() {
        let now = Instant::now();
        let reachable_fake = FakeIgd {
            mappings: VecDeque::from([Ok(7841), Err("renewal failed".to_string())]),
            ..Default::default()
        };
        let mut reachable = controller(reachable_fake, [Ok(ip([8, 8, 8, 8]))], now);
        reachable.refresh(now, &[ip([192, 168, 3, 4])]).await;
        reachable
            .refresh(now + LAST_RENEWAL_AFTER, &[ip([192, 168, 3, 4])])
            .await;
        assert!(matches!(
            reachable.state(),
            MappingState::Lost { degraded: true, .. }
        ));

        let unreachable_fake = FakeIgd {
            mappings: VecDeque::from([Ok(7841), Err("still unavailable".to_string())]),
            ..Default::default()
        };
        let mut unreachable = controller(unreachable_fake, [Ok(ip([8, 8, 8, 8]))], now);
        unreachable.echo.set_knocks([false]);
        unreachable.refresh(now, &[ip([192, 168, 3, 4])]).await;
        unreachable
            .refresh(now + NETWORK_VERDICT_TTL, &[ip([192, 168, 3, 4])])
            .await;
        assert!(matches!(
            unreachable.state(),
            MappingState::Lost {
                degraded: false,
                ..
            }
        ));
    }

    #[test]
    fn fingerprint_is_stable_and_every_component_changes_the_key() {
        let base_interface = interface();
        let echoed = Ipv4Addr::new(8, 8, 8, 8);
        let base = network_fingerprint(&base_interface, echoed);
        assert_eq!(network_fingerprint(&interface(), echoed), base);

        let mut changed_interface = base_interface.clone();
        changed_interface.name = "en7".to_string();
        let mut changed_subnet = base_interface.clone();
        changed_subnet.subnet = Ipv4Addr::new(192, 168, 4, 0);
        let mut changed_prefix = base_interface.clone();
        changed_prefix.prefix_len = 23;
        for (component, changed) in [
            ("interface", network_fingerprint(&changed_interface, echoed)),
            ("subnet", network_fingerprint(&changed_subnet, echoed)),
            ("prefix", network_fingerprint(&changed_prefix, echoed)),
            (
                "echoed ip",
                network_fingerprint(&base_interface, Ipv4Addr::new(9, 9, 9, 9)),
            ),
        ] {
            assert_ne!(
                changed, base,
                "changing the {component} must change the key"
            );
        }
    }

    /// Pins the domain tag and the hashed byte layout: a key computed under any
    /// other tag (including the version 1 tag that also hashed the gateway MAC)
    /// cannot equal this digest.
    #[test]
    fn fingerprint_digest_is_pinned_to_the_v2_domain_tag() {
        let key = network_fingerprint(&interface(), Ipv4Addr::new(203, 0, 113, 47));
        // The hashed bytes written out by hand: the tag
        // "cortexkit-wan-reachability-v2\0", the interface name length as a
        // big-endian u64 and the name "en0", subnet 192.168.3.0, prefix 24,
        // and the echoed address 203.0.113.47.
        let layout = hex::decode(concat!(
            "636f727465786b69742d77616e2d72656163686162696c6974792d763200",
            "0000000000000003",
            "656e30",
            "c0a80300",
            "18",
            "cb00712f",
        ))
        .unwrap();
        assert_eq!(key, *blake3::hash(&layout).as_bytes());
        assert_eq!(
            hex::encode(key),
            "d37bb070d30cbef0a6391d24badd625695b900526d7c343b3c5e38a04af8c1cc"
        );
    }

    #[derive(Default)]
    struct RecordingBinder {
        interfaces: Mutex<Vec<BoundInterface>>,
    }

    impl SocketDeviceBinder for Arc<RecordingBinder> {
        fn bind(&self, _socket: &Socket, interface: &BoundInterface) -> Result<(), String> {
            self.interfaces.lock().unwrap().push(interface.clone());
            Err("structural pin".to_string())
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_mapping_refuses_an_unbound_fallback_for_an_invalid_index() {
        let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        let mut bind = interface();
        bind.index = 0;
        NativeSocketDeviceBinder
            .bind(&socket, &bind)
            .expect_err("the zero index must not clear binding and allow an unbound request");
    }

    #[cfg(windows)]
    #[test]
    fn windows_mapping_binds_an_ipv4_socket_to_the_loopback_interface() {
        let loopback = if_addrs::get_if_addrs()
            .unwrap()
            .into_iter()
            .find(|entry| entry.ip() == Ipv4Addr::LOCALHOST)
            .expect("Windows loopback interface is required for the native bind test");
        let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        let mut bind = interface();
        bind.name = loopback.adapter_name;
        bind.index = loopback.index.expect("loopback has an IPv4 index");
        NativeSocketDeviceBinder.bind(&socket, &bind).unwrap();
    }

    #[tokio::test]
    async fn production_echo_builder_invokes_bind_device_with_interface_index() {
        let root = std::env::temp_dir().join(format!("fed-echo-bind-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let credential_path = root.join("credential.json");
        std::fs::write(
            &credential_path,
            r#"{"device_token":"token","account_signing_key":{"key_id":"test","ed25519_pubkey_hex":"0000000000000000000000000000000000000000000000000000000000000000"}}"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&credential_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let binder = Arc::new(RecordingBinder::default());
        let echo = RendezvousAddressEcho::with_binder(
            "wss://127.0.0.1/v1/ws",
            crate::secret_source::SecretSource::for_test(
                &credential_path,
                Arc::new(fed_core::identity::DeviceKeypair::generate().unwrap()),
            )
            .unwrap(),
            Arc::clone(&binder),
        )
        .unwrap();
        let interface = BoundInterface {
            name: "en0".into(),
            index: 17,
            gateway_ip: Ipv4Addr::new(192, 168, 1, 1),
            subnet: Ipv4Addr::new(192, 168, 1, 0),
            prefix_len: 24,
        };
        let error = echo.observe(&interface).await.unwrap_err();
        assert!(error.contains("structural pin"), "{error}");
        let error = echo
            .probe(&interface, 7841, [7; PROBE_NONCE_BYTES])
            .await
            .unwrap_err();
        assert!(error.contains("structural pin"), "{error}");
        assert_eq!(
            binder.interfaces.lock().unwrap().as_slice(),
            &[interface.clone(), interface]
        );
        std::fs::remove_dir_all(root).ok();
    }

    // Regression tests for the mapping lifecycle's failure and cost edges.
    mod hardening;
    mod renewal;
}
