//! Tracks UPnP-IGD mappings and combines each assigned port with the public
//! address observed through that mapping's network interface.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use fed_core::rdv::{is_global_unicast, PublicCandidate};
use http_body_util::{BodyExt, Empty};
use hyper::{header, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::time::{timeout, Instant};
use tokio_rustls::TlsConnector;

use crate::rdv_control::load_credential;

pub(crate) const MAPPING_LEASE: Duration = Duration::from_secs(60 * 60);
pub(crate) const MAPPING_RENEW_AFTER: Duration = Duration::from_secs(30 * 60);
pub(crate) const MAPPING_RETRY_AFTER: Duration = Duration::from_secs(30 * 60);
const LOST_RETRY_INITIAL: Duration = Duration::from_secs(30);
const ECHO_MIN_INTERVAL: Duration = Duration::from_secs(60);
const ECHO_TIMEOUT: Duration = Duration::from_secs(5);
const MAPPING_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const IGD_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(3);
const IGD_MAPPING_DESCRIPTION: &str = "cortexkit-callosum";
const GENERIC_MAPPING_SCAN_LIMIT: u32 = 128;

/// The mapping portion of the daemon health snapshot.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingState {
    Unsupported,
    Mapped { external_port: u16 },
    Renewing,
    Lost { reason: String },
    Gated { reason: String },
}

/// An operating-system interface that owns the subnet containing the IGD gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundInterface {
    pub(crate) name: String,
    pub(crate) index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HeldMapping {
    internal_ip: IpAddr,
    external_port: u16,
    renew_at: Instant,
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

pub(crate) trait SocketDeviceBinder: Send + Sync {
    fn bind(&self, socket: &Socket, interface: &BoundInterface) -> Result<(), String>;
}

#[derive(Default)]
pub(crate) struct NativeSocketDeviceBinder;

impl SocketDeviceBinder for NativeSocketDeviceBinder {
    fn bind(&self, socket: &Socket, interface: &BoundInterface) -> Result<(), String> {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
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
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux")))]
        {
            let _ = (socket, interface);
            Err("interface-bound echo is unsupported on this operating system".to_string())
        }
    }
}

/// Obtains the public address reported by rendezvous over a socket bound to the
/// network interface that reaches the mapped gateway.
pub(crate) struct RendezvousAddressEcho<B = NativeSocketDeviceBinder> {
    url: reqwest::Url,
    credential_path: PathBuf,
    binder: B,
    tls_config: Arc<ClientConfig>,
}

impl RendezvousAddressEcho {
    pub(crate) fn from_control_url(
        control_url: &str,
        credential_path: &Path,
    ) -> Result<Self, String> {
        Self::with_binder(control_url, credential_path, NativeSocketDeviceBinder)
    }
}

impl<B> RendezvousAddressEcho<B>
where
    B: SocketDeviceBinder,
{
    fn with_binder(control_url: &str, credential_path: &Path, binder: B) -> Result<Self, String> {
        let mut url = reqwest::Url::parse(control_url)
            .map_err(|error| format!("invalid rendezvous URL: {error}"))?;
        match url.scheme() {
            "wss" | "https" => url
                .set_scheme("https")
                .map_err(|_| "could not convert rendezvous URL to HTTPS".to_string())?,
            scheme => return Err(format!("address echo requires HTTPS, not '{scheme}'")),
        }
        url.set_path("/v1/net/observed-address");
        url.set_query(None);
        url.set_fragment(None);
        let _ = rustls::crypto::ring::default_provider().install_default();
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            url,
            credential_path: credential_path.to_path_buf(),
            binder,
            tls_config: Arc::new(tls_config),
        })
    }

    async fn observe_inner(&self, bind: &BoundInterface) -> Result<IpAddr, String> {
        let credential = load_credential(&self.credential_path)?;
        let host = self
            .url
            .host_str()
            .ok_or_else(|| "address echo URL has no host".to_string())?;
        let port = self.url.port_or_known_default().unwrap_or(443);
        let addresses = tokio::net::lookup_host((host, port))
            .await
            .map_err(|error| format!("address echo DNS lookup failed: {error}"))?;
        let address = addresses
            .into_iter()
            .find(SocketAddr::is_ipv4)
            .ok_or_else(|| "address echo host has no IPv4 address".to_string())?;

        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .map_err(|error| format!("could not create address echo socket: {error}"))?;
        socket
            .set_nonblocking(true)
            .map_err(|error| format!("could not configure address echo socket: {error}"))?;
        self.binder.bind(&socket, bind)?;
        let std_stream: std::net::TcpStream = socket.into();
        let tcp_socket = tokio::net::TcpSocket::from_std_stream(std_stream);
        let stream = tcp_socket
            .connect(address)
            .await
            .map_err(|error| format!("address echo connect failed: {error}"))?;

        let server_name = host
            .to_string()
            .try_into()
            .map_err(|error| format!("invalid address echo TLS server name: {error}"))?;
        let tls = TlsConnector::from(Arc::clone(&self.tls_config))
            .connect(server_name, stream)
            .await
            .map_err(|error| format!("address echo TLS handshake failed: {error}"))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|error| format!("address echo HTTP handshake failed: {error}"))?;
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                log::debug!("address echo HTTP connection ended: {error}");
            }
        });

        let authority = self.url.authority();
        let mut path = self.url.path().to_string();
        if let Some(query) = self.url.query() {
            path.push('?');
            path.push_str(query);
        }
        let request = Request::builder()
            .method("GET")
            .uri(&path)
            .header(header::HOST, authority)
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", credential.device_token),
            )
            .body(Empty::<Bytes>::new())
            .map_err(|error| format!("could not build address echo request: {error}"))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| format!("address echo request failed: {error}"))?;
        if response.status() != StatusCode::OK {
            return Err(format!(
                "address echo returned HTTP {}",
                response.status().as_u16()
            ));
        }
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|error| format!("could not read address echo response: {error}"))?
            .to_bytes();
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

#[derive(Deserialize)]
struct EchoReply {
    ip: String,
    family: String,
}

#[async_trait]
impl<B> ObservedAddressEcho for RendezvousAddressEcho<B>
where
    B: SocketDeviceBinder,
{
    async fn observe(&self, bind: &BoundInterface) -> Result<IpAddr, String> {
        timeout(ECHO_TIMEOUT, self.observe_inner(bind))
            .await
            .map_err(|_| "address echo timed out after 5 seconds".to_string())?
    }
}

/// The small boundary around IGD operations lets the lifecycle be tested without a router.
#[async_trait]
pub(crate) trait IgdPortMapper: Send {
    async fn discover(&mut self) -> Result<(), String>;
    async fn map_tcp(
        &mut self,
        requested_external_port: u16,
        internal_addr: SocketAddr,
        lease: Duration,
    ) -> Result<u16, String>;
    async fn delete_tcp(&mut self, external_port: u16) -> Result<(), String>;
    async fn external_ip(&mut self) -> Result<IpAddr, String>;
    fn bound_interface(&self) -> Result<BoundInterface, String>;
}

pub(crate) struct NativeIgdPortMapper {
    gateway: Option<igd_next::aio::Gateway<igd_next::aio::tokio::Tokio>>,
}

impl NativeIgdPortMapper {
    pub(crate) fn new() -> Self {
        Self { gateway: None }
    }

    fn gateway(&self) -> Result<&igd_next::aio::Gateway<igd_next::aio::tokio::Tokio>, String> {
        self.gateway
            .as_ref()
            .ok_or_else(|| "no discovered IGD gateway".to_string())
    }

    async fn assigned_port_after_preferred_mapping(
        &self,
        internal_addr: SocketAddr,
    ) -> Result<u16, String> {
        let gateway = self.gateway()?;
        for index in 0..GENERIC_MAPPING_SCAN_LIMIT {
            let Ok(entry) = gateway.get_generic_port_mapping_entry(index).await else {
                break;
            };
            if entry.protocol == igd_next::PortMappingProtocol::TCP
                && entry.internal_port == internal_addr.port()
                && entry.internal_client == internal_addr.ip().to_string()
                && entry.port_mapping_description == IGD_MAPPING_DESCRIPTION
            {
                return Ok(entry.external_port);
            }
        }
        Err("IGD did not expose the assigned port for the requested mapping".to_string())
    }
}

#[async_trait]
impl IgdPortMapper for NativeIgdPortMapper {
    async fn discover(&mut self) -> Result<(), String> {
        let options = igd_next::SearchOptions {
            timeout: Some(IGD_DISCOVERY_TIMEOUT),
            single_search_timeout: Some(IGD_DISCOVERY_TIMEOUT),
            ..Default::default()
        };
        self.gateway = Some(
            igd_next::aio::tokio::search_gateway(options)
                .await
                .map_err(|error| error.to_string())?,
        );
        Ok(())
    }

    async fn map_tcp(
        &mut self,
        requested_external_port: u16,
        internal_addr: SocketAddr,
        lease: Duration,
    ) -> Result<u16, String> {
        let lease_seconds = lease.as_secs().try_into().unwrap_or(u32::MAX);
        let gateway = self.gateway()?;
        match gateway
            .add_port(
                igd_next::PortMappingProtocol::TCP,
                requested_external_port,
                internal_addr,
                lease_seconds,
                IGD_MAPPING_DESCRIPTION,
            )
            .await
        {
            Ok(()) => self.assigned_port_after_preferred_mapping(internal_addr).await,
            Err(preferred_error) => gateway
                .add_any_port(
                    igd_next::PortMappingProtocol::TCP,
                    internal_addr,
                    lease_seconds,
                    IGD_MAPPING_DESCRIPTION,
                )
                .await
                .map_err(|assigned_error| {
                    format!(
                        "preferred port {requested_external_port} refused ({preferred_error}); router-assigned fallback failed: {assigned_error}"
                    )
                }),
        }
    }

    async fn delete_tcp(&mut self, external_port: u16) -> Result<(), String> {
        self.gateway()?
            .remove_port(igd_next::PortMappingProtocol::TCP, external_port)
            .await
            .map_err(|error| error.to_string())
    }

    async fn external_ip(&mut self) -> Result<IpAddr, String> {
        self.gateway()?
            .get_external_ip()
            .await
            .map_err(|error| error.to_string())
    }

    fn bound_interface(&self) -> Result<BoundInterface, String> {
        let gateway_ip = self.gateway()?.addr.ip();
        let IpAddr::V4(gateway_ip) = gateway_ip else {
            return Err(format!("IGD gateway {gateway_ip} is not IPv4"));
        };
        crate::rdv_control::bound_interface_for_gateway(gateway_ip)
    }
}

pub(crate) struct PortMappingController<C, E> {
    client: C,
    echo: E,
    listen_port: u16,
    held: Option<HeldMapping>,
    echoed_ip: Option<IpAddr>,
    state: MappingState,
    retry_at: Instant,
    echo_retry_at: Instant,
    last_echo_at: Option<Instant>,
    lost_retry_delay: Duration,
    ever_held: bool,
}

impl<C, E> PortMappingController<C, E>
where
    C: IgdPortMapper,
    E: ObservedAddressEcho + Sync,
{
    pub(crate) fn new(client: C, echo: E, listen_port: u16, now: Instant) -> Self {
        Self {
            client,
            echo,
            listen_port,
            held: None,
            echoed_ip: None,
            state: MappingState::Unsupported,
            retry_at: now,
            echo_retry_at: now,
            last_echo_at: None,
            lost_retry_delay: LOST_RETRY_INITIAL,
            ever_held: false,
        }
    }

    pub(crate) fn state(&self) -> &MappingState {
        &self.state
    }

    pub(crate) fn candidate(&self) -> Option<PublicCandidate> {
        let held = self.held.as_ref()?;
        let echoed_ip = self.echoed_ip?;
        if !echoed_ip.is_ipv4() || !is_global_unicast(echoed_ip) {
            return None;
        }
        Some(PublicCandidate {
            addr: SocketAddr::new(echoed_ip, held.external_port).to_string(),
        })
    }

    pub(crate) async fn refresh(
        &mut self,
        now: Instant,
        internal_ip: Option<IpAddr>,
    ) -> MappingUpdate {
        let Some(internal_ip) = internal_ip else {
            return self
                .drop_stale_mapping(now, "no usable local LAN address")
                .await;
        };
        let internal_addr = SocketAddr::new(internal_ip, self.listen_port);

        if let Some(held) = self.held.as_ref() {
            if held.internal_ip != internal_ip {
                let old_port = held.external_port;
                let _ = self.client.delete_tcp(old_port).await;
                self.held = None;
                self.echoed_ip = None;
                return self.acquire(now, internal_addr, true).await;
            }
            if now < held.renew_at {
                if matches!(self.state, MappingState::Gated { .. }) && now >= self.echo_retry_at {
                    return self.refresh_echo(now).await;
                }
                return MappingUpdate::UNCHANGED;
            }
            self.state = MappingState::Renewing;
            let requested_port = held.external_port;
            return match self
                .client
                .map_tcp(requested_port, internal_addr, MAPPING_LEASE)
                .await
            {
                Ok(external_port) => {
                    let port_changed = external_port != requested_port;
                    self.held = Some(HeldMapping {
                        internal_ip,
                        external_port,
                        renew_at: now + MAPPING_RENEW_AFTER,
                    });
                    self.ever_held = true;
                    let echo_update = self.refresh_echo(now).await;
                    MappingUpdate {
                        candidate_changed: port_changed || echo_update.candidate_changed,
                        withdraw_immediately: echo_update.withdraw_immediately,
                    }
                }
                Err(error) => self.withdraw(now, format!("renewal failed: {error}")),
            };
        }

        if now < self.retry_at {
            return MappingUpdate::UNCHANGED;
        }
        self.acquire(now, internal_addr, false).await
    }

    async fn acquire(
        &mut self,
        now: Instant,
        internal_addr: SocketAddr,
        replaced_mapping: bool,
    ) -> MappingUpdate {
        if let Err(error) = self.client.discover().await {
            log::debug!(
                "UPnP-IGD discovery unavailable: {error}; retrying no sooner than 30 minutes"
            );
            self.retry_at = now + MAPPING_RETRY_AFTER;
            if self.ever_held || replaced_mapping {
                return self.withdraw(now, format!("IGD discovery failed: {error}"));
            }
            self.state = MappingState::Unsupported;
            return MappingUpdate::UNCHANGED;
        }
        match self
            .client
            .map_tcp(self.listen_port, internal_addr, MAPPING_LEASE)
            .await
        {
            Ok(external_port) => {
                if let Ok(router_external_ip) = self.client.external_ip().await {
                    log::debug!(
                        "UPnP-IGD reports external address {router_external_ip}; using interface-bound echo for candidate composition"
                    );
                }
                self.held = Some(HeldMapping {
                    internal_ip: internal_addr.ip(),
                    external_port,
                    renew_at: now + MAPPING_RENEW_AFTER,
                });
                self.retry_at = now;
                self.ever_held = true;
                self.refresh_echo(now).await
            }
            Err(error) => {
                self.retry_at = now + MAPPING_RETRY_AFTER;
                if self.ever_held || replaced_mapping {
                    self.withdraw(now, format!("mapping request failed: {error}"))
                } else {
                    self.state = MappingState::Unsupported;
                    MappingUpdate::UNCHANGED
                }
            }
        }
    }

    async fn refresh_echo(&mut self, now: Instant) -> MappingUpdate {
        if self
            .last_echo_at
            .is_some_and(|last| now.saturating_duration_since(last) < ECHO_MIN_INTERVAL)
        {
            return MappingUpdate::UNCHANGED;
        }
        self.last_echo_at = Some(now);
        let previous = self.echoed_ip;
        let observed = match self.client.bound_interface() {
            Ok(interface) => self
                .echo
                .observe(&interface)
                .await
                .map_err(|error| format!("echo unavailable: {error}")),
            Err(error) => Err(error),
        };
        match observed {
            Ok(ip) if ip.is_ipv4() && is_global_unicast(ip) => {
                self.echoed_ip = Some(ip);
                self.lost_retry_delay = LOST_RETRY_INITIAL;
                self.state = MappingState::Mapped {
                    external_port: self.held.as_ref().expect("mapping is held").external_port,
                };
                MappingUpdate {
                    candidate_changed: previous != Some(ip),
                    withdraw_immediately: false,
                }
            }
            Ok(ip) => self.gate_echo(
                now,
                previous,
                format!("echo returned unusable address {ip}"),
            ),
            Err(reason) => self.gate_echo(now, previous, reason),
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
        let Some(held) = self.held.take() else {
            return MappingUpdate::UNCHANGED;
        };
        let _ = self.client.delete_tcp(held.external_port).await;
        self.withdraw(now, reason.to_string())
    }

    fn withdraw(&mut self, now: Instant, reason: String) -> MappingUpdate {
        self.held = None;
        self.echoed_ip = None;
        let retry_delay = self.lost_retry_delay;
        self.retry_at = now + retry_delay;
        self.lost_retry_delay = (retry_delay * 2).min(MAPPING_RETRY_AFTER);
        self.state = MappingState::Lost { reason };
        MappingUpdate {
            candidate_changed: true,
            withdraw_immediately: true,
        }
    }

    pub(crate) async fn shutdown(&mut self) {
        let Some(held) = self.held.take() else {
            return;
        };
        let _ = timeout(
            MAPPING_SHUTDOWN_TIMEOUT,
            self.client.delete_tcp(held.external_port),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::Mutex};

    use super::*;

    struct FakeIgd {
        discoveries: VecDeque<Result<(), String>>,
        mappings: VecDeque<Result<u16, String>>,
        external_ips: VecDeque<Result<IpAddr, String>>,
        bound_interface: Result<BoundInterface, String>,
        requested: Vec<(u16, SocketAddr)>,
        deleted: Vec<u16>,
    }

    impl Default for FakeIgd {
        fn default() -> Self {
            Self {
                discoveries: VecDeque::new(),
                mappings: VecDeque::new(),
                external_ips: VecDeque::new(),
                bound_interface: Ok(BoundInterface {
                    name: "en0".to_string(),
                    index: 7,
                }),
                requested: Vec::new(),
                deleted: Vec::new(),
            }
        }
    }

    #[async_trait]
    impl IgdPortMapper for FakeIgd {
        async fn discover(&mut self) -> Result<(), String> {
            self.discoveries.pop_front().unwrap_or(Ok(()))
        }

        async fn map_tcp(
            &mut self,
            requested_external_port: u16,
            internal_addr: SocketAddr,
            _lease: Duration,
        ) -> Result<u16, String> {
            self.requested
                .push((requested_external_port, internal_addr));
            self.mappings
                .pop_front()
                .unwrap_or(Ok(requested_external_port))
        }

        async fn delete_tcp(&mut self, external_port: u16) -> Result<(), String> {
            self.deleted.push(external_port);
            Ok(())
        }

        async fn external_ip(&mut self) -> Result<IpAddr, String> {
            self.external_ips
                .pop_front()
                .unwrap_or(Ok(ip([192, 168, 1, 1])))
        }

        fn bound_interface(&self) -> Result<BoundInterface, String> {
            self.bound_interface.clone()
        }
    }

    struct FakeEcho {
        replies: Mutex<VecDeque<Result<IpAddr, String>>>,
        binds: Mutex<Vec<BoundInterface>>,
    }

    impl FakeEcho {
        fn new(replies: impl IntoIterator<Item = Result<IpAddr, String>>) -> Self {
            Self {
                replies: Mutex::new(replies.into_iter().collect()),
                binds: Mutex::new(Vec::new()),
            }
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

    fn ip(value: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(value))
    }

    fn controller(
        fake: FakeIgd,
        replies: impl IntoIterator<Item = Result<IpAddr, String>>,
        now: Instant,
    ) -> PortMappingController<FakeIgd, FakeEcho> {
        PortMappingController::new(fake, FakeEcho::new(replies), 7841, now)
    }

    #[tokio::test]
    async fn requested_port_granted_composes_echoed_candidate() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), [Ok(ip([8, 8, 8, 8]))], now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:7841");
        assert_eq!(
            mapping.state(),
            &MappingState::Mapped {
                external_port: 7841
            }
        );
    }

    #[tokio::test]
    async fn router_remap_uses_assigned_external_port_not_requested_port() {
        let now = Instant::now();
        let fake = FakeIgd {
            mappings: VecDeque::from([Ok(25845)]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 4, 4]))], now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.4.4:25845");
    }

    #[tokio::test]
    async fn router_external_ip_is_not_used_for_candidate_composition() {
        let now = Instant::now();
        let fake = FakeIgd {
            external_ips: VecDeque::from([Ok(ip([1, 1, 1, 1]))]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([9, 9, 9, 9]))], now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        assert_eq!(mapping.candidate().unwrap().addr, "9.9.9.9:7841");
    }

    #[tokio::test]
    async fn missing_gateway_interface_holds_mapping_without_publication() {
        let now = Instant::now();
        let fake = FakeIgd {
            bound_interface: Err("no interface contains IGD gateway 192.168.1.1".into()),
            ..Default::default()
        };
        let mut mapping = controller(fake, [], now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        assert!(mapping.held.is_some());
        assert_eq!(mapping.candidate(), None);
        assert!(matches!(mapping.state(), MappingState::Gated { .. }));
    }

    #[tokio::test]
    async fn renewal_changed_port_republishes_and_failure_withdraws_candidate() {
        let now = Instant::now();
        let fake = FakeIgd {
            mappings: VecDeque::from([Ok(7841), Ok(25845), Err("lease rejected".into())]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8])), Ok(ip([8, 8, 8, 8]))], now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        let changed = mapping
            .refresh(now + MAPPING_RENEW_AFTER, Some(ip([192, 168, 3, 4])))
            .await;
        assert!(changed.candidate_changed);
        assert_eq!(mapping.candidate().unwrap().addr, "8.8.8.8:25845");
        let withdrawn = mapping
            .refresh(now + MAPPING_RENEW_AFTER * 2, Some(ip([192, 168, 3, 4])))
            .await;
        assert!(withdrawn.withdraw_immediately);
        assert_eq!(mapping.candidate(), None);
        assert!(matches!(mapping.state(), MappingState::Lost { .. }));
    }

    #[tokio::test]
    async fn local_address_change_deletes_old_mapping_and_requests_new_internal_address() {
        let now = Instant::now();
        let mut mapping = controller(
            FakeIgd::default(),
            [Ok(ip([8, 8, 8, 8])), Ok(ip([8, 8, 8, 8]))],
            now,
        );
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        mapping
            .refresh(now + Duration::from_secs(60), Some(ip([192, 168, 3, 9])))
            .await;
        assert_eq!(mapping.client.deleted, vec![7841]);
        assert_eq!(
            mapping.client.requested[1].1,
            "192.168.3.9:7841".parse().unwrap()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_failure_is_unsupported_and_retries_only_after_thirty_minutes() {
        let now = Instant::now();
        let fake = FakeIgd {
            discoveries: VecDeque::from([Err("no IGD".into()), Ok(())]),
            ..Default::default()
        };
        let mut mapping = controller(fake, [Ok(ip([8, 8, 8, 8]))], now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        assert_eq!(mapping.state(), &MappingState::Unsupported);
        mapping
            .refresh(
                now + MAPPING_RETRY_AFTER - Duration::from_secs(1),
                Some(ip([192, 168, 3, 4])),
            )
            .await;
        assert_eq!(mapping.client.requested.len(), 0);
        mapping
            .refresh(now + MAPPING_RETRY_AFTER, Some(ip([192, 168, 3, 4])))
            .await;
        assert_eq!(mapping.client.requested.len(), 1);
    }

    #[tokio::test]
    async fn echoed_ipv6_is_gated_without_composition() {
        let now = Instant::now();
        let mut mapping = controller(
            FakeIgd::default(),
            [Ok("2001:4860:4860::8888".parse().unwrap())],
            now,
        );
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        assert_eq!(mapping.candidate(), None);
        assert!(matches!(mapping.state(), MappingState::Gated { .. }));
    }

    #[tokio::test]
    async fn carrier_grade_nat_echo_is_gated_without_composition() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), [Ok(ip([100, 64, 0, 1]))], now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        assert_eq!(mapping.candidate(), None);
        assert!(matches!(mapping.state(), MappingState::Gated { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn echo_error_withdraws_candidate_holds_mapping_and_retries_on_backoff() {
        let now = Instant::now();
        let mut mapping = controller(
            FakeIgd::default(),
            [
                Ok(ip([8, 8, 8, 8])),
                Err("offline".into()),
                Ok(ip([9, 9, 9, 9])),
            ],
            now,
        );
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        let gated = mapping
            .refresh(now + MAPPING_RENEW_AFTER, Some(ip([192, 168, 3, 4])))
            .await;
        assert!(gated.withdraw_immediately);
        assert!(mapping.held.is_some());
        assert_eq!(mapping.candidate(), None);
        assert!(
            matches!(mapping.state(), MappingState::Gated { reason } if reason == "echo unavailable: offline")
        );
        mapping
            .refresh(
                now + MAPPING_RENEW_AFTER + Duration::from_secs(59),
                Some(ip([192, 168, 3, 4])),
            )
            .await;
        assert_eq!(mapping.echo.binds.lock().unwrap().len(), 2);
        mapping
            .refresh(
                now + MAPPING_RENEW_AFTER + Duration::from_secs(60),
                Some(ip([192, 168, 3, 4])),
            )
            .await;
        assert_eq!(mapping.echo.binds.lock().unwrap().len(), 3);
        assert_eq!(mapping.candidate().unwrap().addr, "9.9.9.9:7841");
    }

    #[tokio::test]
    async fn echoed_ip_change_between_renewals_republishes_with_same_port() {
        let now = Instant::now();
        let mut mapping = controller(
            FakeIgd::default(),
            [Ok(ip([8, 8, 8, 8])), Ok(ip([9, 9, 9, 9]))],
            now,
        );
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        let changed = mapping
            .refresh(now + MAPPING_RENEW_AFTER, Some(ip([192, 168, 3, 4])))
            .await;
        assert!(changed.candidate_changed);
        assert_eq!(mapping.candidate().unwrap().addr, "9.9.9.9:7841");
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
            &credential_path,
            Arc::clone(&binder),
        )
        .unwrap();
        let interface = BoundInterface {
            name: "en0".into(),
            index: 17,
        };
        let error = echo.observe(&interface).await.unwrap_err();
        assert!(error.contains("structural pin"), "{error}");
        assert_eq!(binder.interfaces.lock().unwrap().as_slice(), &[interface]);
        std::fs::remove_dir_all(root).ok();
    }
}
