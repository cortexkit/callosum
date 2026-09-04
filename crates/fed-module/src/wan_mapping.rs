//! UPnP-IGD mapping state and public-candidate composition.
//!
//! A router can authoritatively assign an external port, but only rendezvous sees
//! the source address after every NAT hop. Keeping those authorities separate is
//! what makes a mapping usable behind double NAT.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use async_trait::async_trait;
use fed_core::rdv::{is_global_unicast, PublicCandidate};
use tokio::time::{timeout, Instant};

pub(crate) const MAPPING_LEASE: Duration = Duration::from_secs(60 * 60);
pub(crate) const MAPPING_RENEW_AFTER: Duration = Duration::from_secs(30 * 60);
pub(crate) const MAPPING_RETRY_AFTER: Duration = Duration::from_secs(30 * 60);
const LOST_RETRY_INITIAL: Duration = Duration::from_secs(30);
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct HeldMapping {
    internal_ip: IpAddr,
    external_port: u16,
    renew_at: Instant,
}

/// Result of one mapping lifecycle step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MappingUpdate {
    /// A held port was added, removed, or changed and candidate composition must
    /// be considered again.
    pub(crate) candidate_changed: bool,
    /// A lost mapping is a route-unavailable event, so its candidate withdrawal
    /// must not wait for an extra interface-settle poll.
    pub(crate) withdraw_immediately: bool,
}

impl MappingUpdate {
    const UNCHANGED: Self = Self {
        candidate_changed: false,
        withdraw_immediately: false,
    };
}

/// The small boundary around IGD operations lets the lifecycle be tested without
/// a router and keeps the vendor API out of candidate composition.
#[async_trait]
pub(crate) trait IgdPortMapper: Send {
    async fn discover(&mut self) -> Result<(), String>;

    /// Request a TCP mapping and return the router-authoritative external port.
    async fn map_tcp(
        &mut self,
        requested_external_port: u16,
        internal_addr: SocketAddr,
        lease: Duration,
    ) -> Result<u16, String>;

    async fn delete_tcp(&mut self, external_port: u16) -> Result<(), String>;

    /// Diagnostic only. Its result must never become a public candidate because
    /// an inner IGD reports a private WAN address under double NAT.
    async fn external_ip(&mut self) -> Result<IpAddr, String>;
}

/// Tokio implementation backed by the maintained `igd-next` async client.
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
}

/// Holds one leased mapping and enforces discovery/renewal cadence.
pub(crate) struct PortMappingController<C> {
    client: C,
    listen_port: u16,
    held: Option<HeldMapping>,
    state: MappingState,
    retry_at: Instant,
    lost_retry_delay: Duration,
    ever_held: bool,
}

impl<C> PortMappingController<C>
where
    C: IgdPortMapper,
{
    pub(crate) fn new(client: C, listen_port: u16, now: Instant) -> Self {
        Self {
            client,
            listen_port,
            held: None,
            state: MappingState::Unsupported,
            retry_at: now,
            lost_retry_delay: LOST_RETRY_INITIAL,
            ever_held: false,
        }
    }

    pub(crate) fn state(&self) -> &MappingState {
        &self.state
    }

    pub(crate) fn candidate(&self, observed_ip: Option<IpAddr>) -> Option<PublicCandidate> {
        let held = self.held.as_ref()?;
        let observed_ip = observed_ip?;
        // Keep the same public-address hygiene as every other candidate. A
        // successful private-router mapping cannot make a CGNAT source dialable.
        if !observed_ip.is_ipv4() || !is_global_unicast(observed_ip) {
            return None;
        }
        Some(PublicCandidate {
            addr: SocketAddr::new(observed_ip, held.external_port).to_string(),
        })
    }

    /// Advance mapping state for the current LAN address.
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
                return self.acquire(now, internal_addr, true).await;
            }
            if now < held.renew_at {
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
                    let changed = external_port != requested_port;
                    self.held = Some(HeldMapping {
                        internal_ip,
                        external_port,
                        renew_at: now + MAPPING_RENEW_AFTER,
                    });
                    self.ever_held = true;
                    self.state = MappingState::Mapped { external_port };
                    MappingUpdate {
                        candidate_changed: changed,
                        withdraw_immediately: false,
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
                        "UPnP-IGD reports external address {router_external_ip}; using rendezvous-observed IP for candidate composition"
                    );
                }
                self.held = Some(HeldMapping {
                    internal_ip: internal_addr.ip(),
                    external_port,
                    renew_at: now + MAPPING_RENEW_AFTER,
                });
                self.retry_at = now;
                self.lost_retry_delay = LOST_RETRY_INITIAL;
                self.ever_held = true;
                self.state = MappingState::Mapped { external_port };
                MappingUpdate {
                    candidate_changed: true,
                    withdraw_immediately: false,
                }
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

    async fn drop_stale_mapping(&mut self, now: Instant, reason: &str) -> MappingUpdate {
        let Some(held) = self.held.take() else {
            return MappingUpdate::UNCHANGED;
        };
        let _ = self.client.delete_tcp(held.external_port).await;
        self.withdraw(now, reason.to_string())
    }

    fn withdraw(&mut self, now: Instant, reason: String) -> MappingUpdate {
        self.held = None;
        let retry_delay = self.lost_retry_delay;
        self.retry_at = now + retry_delay;
        self.lost_retry_delay = (retry_delay * 2).min(MAPPING_RETRY_AFTER);
        self.state = MappingState::Lost { reason };
        MappingUpdate {
            candidate_changed: true,
            withdraw_immediately: true,
        }
    }

    /// Deletes a held mapping during clean shutdown without holding process exit
    /// open if the router has already disappeared.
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
    use std::{collections::VecDeque, net::Ipv4Addr};

    use super::*;

    #[derive(Default)]
    struct FakeIgd {
        discoveries: VecDeque<Result<(), String>>,
        mappings: VecDeque<Result<u16, String>>,
        external_ips: VecDeque<Result<IpAddr, String>>,
        requested: Vec<(u16, SocketAddr)>,
        deleted: Vec<u16>,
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
                .unwrap_or(Ok(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))))
        }
    }

    fn ip(value: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(value))
    }

    fn controller(fake: FakeIgd, now: Instant) -> PortMappingController<FakeIgd> {
        PortMappingController::new(fake, 7841, now)
    }

    #[tokio::test]
    async fn requested_port_granted_composes_observed_candidate() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;

        assert_eq!(
            mapping.candidate(Some(ip([203, 0, 113, 10]))),
            None,
            "documentation-range addresses must still be refused by candidate hygiene"
        );
        assert_eq!(
            mapping.candidate(Some(ip([8, 8, 8, 8]))).unwrap().addr,
            "8.8.8.8:7841"
        );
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
        let mut mapping = controller(fake, now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;

        assert_eq!(
            mapping.candidate(Some(ip([8, 8, 4, 4]))).unwrap().addr,
            "8.8.4.4:25845"
        );
    }

    #[tokio::test]
    async fn router_external_ip_is_not_used_for_candidate_composition() {
        let now = Instant::now();
        let fake = FakeIgd {
            external_ips: VecDeque::from([Ok(ip([192, 168, 1, 1]))]),
            ..Default::default()
        };
        let mut mapping = controller(fake, now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;

        assert_eq!(
            mapping.candidate(Some(ip([1, 1, 1, 1]))).unwrap().addr,
            "1.1.1.1:7841"
        );
    }

    #[tokio::test]
    async fn no_observed_candidate_holds_mapping_without_publication_until_it_arrives() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;

        assert_eq!(mapping.candidate(None), None);
        assert_eq!(
            mapping.candidate(Some(ip([9, 9, 9, 9]))).unwrap().addr,
            "9.9.9.9:7841"
        );
    }

    #[tokio::test]
    async fn renewal_changed_port_republishes_and_failure_withdraws_candidate() {
        let now = Instant::now();
        let fake = FakeIgd {
            mappings: VecDeque::from([Ok(7841), Ok(25845), Err("lease rejected".into())]),
            ..Default::default()
        };
        let mut mapping = controller(fake, now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        let changed = mapping
            .refresh(now + MAPPING_RENEW_AFTER, Some(ip([192, 168, 3, 4])))
            .await;
        assert!(changed.candidate_changed);
        assert_eq!(
            mapping.candidate(Some(ip([8, 8, 8, 8]))).unwrap().addr,
            "8.8.8.8:25845"
        );

        let withdrawn = mapping
            .refresh(now + MAPPING_RENEW_AFTER * 2, Some(ip([192, 168, 3, 4])))
            .await;
        assert!(withdrawn.withdraw_immediately);
        assert_eq!(mapping.candidate(Some(ip([8, 8, 8, 8]))), None);
        assert!(matches!(mapping.state(), MappingState::Lost { .. }));
    }

    #[tokio::test]
    async fn local_address_change_deletes_old_mapping_and_requests_new_internal_address() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        mapping
            .refresh(now + Duration::from_secs(30), Some(ip([192, 168, 3, 9])))
            .await;

        assert_eq!(mapping.client.deleted, vec![7841]);
        assert_eq!(mapping.client.requested.len(), 2);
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
        let mut mapping = controller(fake, now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;
        assert_eq!(mapping.state(), &MappingState::Unsupported);
        assert_eq!(mapping.client.requested.len(), 0);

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
    async fn observed_ipv6_is_not_composed_for_ipv4_igd_mapping() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;

        assert_eq!(
            mapping.candidate(Some("2001:4860:4860::8888".parse().unwrap())),
            None
        );
    }

    #[tokio::test]
    async fn carrier_grade_nat_observed_ip_is_not_composed() {
        let now = Instant::now();
        let mut mapping = controller(FakeIgd::default(), now);
        mapping.refresh(now, Some(ip([192, 168, 3, 4]))).await;

        assert_eq!(mapping.candidate(Some(ip([100, 64, 0, 1]))), None);
    }
}
