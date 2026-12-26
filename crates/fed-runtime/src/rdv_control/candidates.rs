use super::*;

const TAILNET_ULA_PREFIX: [u8; 6] = [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0];
/// Twelve 30-second refreshes give a network transition six minutes to recover,
/// well beyond the observed 90-second default-route outage.
pub(super) const CANDIDATE_ENUMERATION_FAILURE_BOUND: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CandidateEnumerationError {
    Other(String),
}

impl fmt::Display for CandidateEnumerationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Other(error) => f.write_str(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InterfaceTable {
    pub(super) default_interface: String,
    pub(super) interfaces: Vec<InterfaceRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InterfaceRecord {
    pub(super) name: String,
    pub(super) index: u32,
    pub(super) addresses: Vec<IpAddr>,
    pub(super) ipv4_subnets: Vec<Ipv4Subnet>,
    pub(super) ipv6_subnets: Vec<PrivateSubnet>,
    pub(super) deprecated_addresses: HashSet<IpAddr>,
    pub(super) temporary_addresses: HashSet<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Ipv4Subnet {
    pub(super) address: Ipv4Addr,
    pub(super) netmask: Ipv4Addr,
}

impl Ipv4Subnet {
    pub(super) fn contains(self, address: Ipv4Addr) -> bool {
        let mask = u32::from(self.netmask);
        u32::from(self.address) & mask == u32::from(address) & mask
    }

    pub(super) fn network(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.address) & u32::from(self.netmask))
    }

    pub(super) fn prefix_len(self) -> u8 {
        u32::from(self.netmask).count_ones() as u8
    }

    pub(super) fn is_network_or_broadcast(self) -> bool {
        if self.prefix_len() > 30 {
            return false;
        }
        let address = u32::from(self.address);
        let mask = u32::from(self.netmask);
        let network = address & mask;
        address == network || address == (network | !mask)
    }
}

/// An IPv6 address of an interface. `prefix_len` is `None` when the system
/// lists the address without the size of its subnet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Ipv6Network {
    pub(super) address: Ipv6Addr,
    pub(super) prefix_len: Option<u8>,
}

/// A network interface and its addresses, as the system lists them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NetworkInterface {
    /// The device name on macOS and Linux, the adapter GUID on Windows.
    pub(super) name: String,
    /// Zero when the system has no index for the interface.
    pub(super) index: u32,
    pub(super) ipv4: Vec<Ipv4Subnet>,
    pub(super) ipv6: Vec<Ipv6Network>,
}

/// One row of the system's address list, which repeats the interface for each
/// of its addresses.
pub(super) struct ListedAddress {
    pub(super) interface: String,
    pub(super) index: u32,
    pub(super) network: ListedNetwork,
}

pub(super) enum ListedNetwork {
    V4(Ipv4Subnet),
    V6(Ipv6Network),
}

/// Lists every interface that has an address, whatever its type and whether
/// it is up.
pub(super) fn network_interfaces() -> Result<Vec<NetworkInterface>, CandidateEnumerationError> {
    let listed = if_addrs::get_if_addrs().map_err(|error| {
        CandidateEnumerationError::Other(format!("list the network interfaces: {error}"))
    })?;
    let interfaces = group_by_interface(listed.into_iter().map(listed_address));
    #[cfg(windows)]
    let interfaces = with_deprecated_ipv6(interfaces);
    Ok(interfaces)
}

pub(super) fn listed_address(entry: if_addrs::Interface) -> ListedAddress {
    // The IPv6 flags and the default route name a Windows adapter by its GUID.
    // The other name is the one people see, and they can change it.
    #[cfg(windows)]
    let interface = entry.adapter_name;
    #[cfg(target_os = "linux")]
    let interface = without_alias_label(&entry.name).to_owned();
    #[cfg(not(any(windows, target_os = "linux")))]
    let interface = entry.name;
    let network = match entry.addr {
        if_addrs::IfAddr::V4(address) => ListedNetwork::V4(Ipv4Subnet {
            address: address.ip,
            // On Windows `if-addrs` takes the mask from the first entry of the
            // adapter's prefix list that contains the address. That list also
            // has host routes, so only the prefix length is reliable.
            netmask: if cfg!(windows) {
                ipv4_netmask(address.prefixlen)
            } else {
                address.netmask
            },
        }),
        if_addrs::IfAddr::V6(address) => ListedNetwork::V6(Ipv6Network {
            address: address.ip,
            prefix_len: Some(if cfg!(windows) {
                address.prefixlen
            } else {
                ipv6_prefix_len(address.netmask)
            }),
        }),
    };
    ListedAddress {
        interface,
        index: entry.index.unwrap_or(0),
        network,
    }
}

/// Linux lists an alias address under its label, for example `eth0:1`. The
/// device is `eth0`: IPv6 flags, routes and socket binding know only that name.
/// A device name can't contain a colon.
#[cfg(any(target_os = "linux", test))]
pub(super) fn without_alias_label(name: &str) -> &str {
    name.split_once(':').map_or(name, |(device, _)| device)
}

/// Zero for a length that no IPv4 address can have; Windows uses 255 for an
/// unknown one.
pub(super) fn ipv4_netmask(prefix_len: u8) -> Ipv4Addr {
    32_u32
        .checked_sub(prefix_len.into())
        .and_then(|host_bits| u32::MAX.checked_shl(host_bits))
        .unwrap_or(0)
        .into()
}

/// Zero for a mask with gaps, which describes no subnet.
pub(super) fn ipv6_prefix_len(netmask: Ipv6Addr) -> u8 {
    let mask = u128::from(netmask);
    if mask.count_ones() == mask.leading_ones() {
        mask.leading_ones() as u8
    } else {
        0
    }
}

/// Collects the rows of each interface, in the order the system listed them.
pub(super) fn group_by_interface(
    rows: impl IntoIterator<Item = ListedAddress>,
) -> Vec<NetworkInterface> {
    let mut interfaces: Vec<NetworkInterface> = Vec::new();
    for row in rows {
        let position = interfaces
            .iter()
            .position(|interface| interface.name == row.interface)
            .unwrap_or_else(|| {
                interfaces.push(NetworkInterface {
                    name: row.interface,
                    index: 0,
                    ipv4: Vec::new(),
                    ipv6: Vec::new(),
                });
                interfaces.len() - 1
            });
        let interface = &mut interfaces[position];
        // Windows can give an adapter a different index for each family. The
        // IPv4 one wins, because it is what an IPv4 socket is bound to.
        if row.index != 0
            && (interface.index == 0
                || (interface.ipv4.is_empty() && matches!(row.network, ListedNetwork::V4(_))))
        {
            interface.index = row.index;
        }
        match row.network {
            ListedNetwork::V4(network) => interface.ipv4.push(network),
            ListedNetwork::V6(network) => interface.ipv6.push(network),
        }
    }
    interfaces
}

/// On Windows `if-addrs` leaves out deprecated addresses. They still accept
/// connections, so they are published after the others, as on macOS and Linux.
#[cfg(windows)]
pub(super) fn with_deprecated_ipv6(mut interfaces: Vec<NetworkInterface>) -> Vec<NetworkInterface> {
    // Reading the IPv6 flags uses the same table, and reports a failure.
    if let Ok(snapshot) = winnet::ipv6_snapshot(interfaces.iter().map(|i| i.index)) {
        add_deprecated_ipv6(&mut interfaces, &snapshot);
    }
    interfaces
}

#[cfg(windows)]
pub(super) fn add_deprecated_ipv6(
    interfaces: &mut [NetworkInterface],
    snapshot: &winnet::Ipv6Snapshot,
) {
    for interface in interfaces {
        let Some(luid) = snapshot.interface_luids.get(&interface.index) else {
            continue;
        };
        for row in &snapshot.addresses {
            if row.interface_luid == *luid
                && row.dad_state == winnet::DadState::Deprecated
                && !interface.ipv6.iter().any(|n| n.address == row.address)
            {
                interface.ipv6.push(Ipv6Network {
                    address: row.address,
                    prefix_len: None,
                });
            }
        }
    }
}

/// The local address the system would use towards the internet, or `None`
/// without a route there. Connecting a UDP socket picks the address and sends
/// nothing.
pub(super) fn internet_source_address() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(1, 1, 1, 1), 80)).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// The table's default interface is the one that holds `internet_source`. It is
/// only a hint for the order of the candidates, so it may be missing.
pub(super) fn interface_table(
    interfaces: Vec<InterfaceRecord>,
    internet_source: Option<IpAddr>,
) -> InterfaceTable {
    let default_interface = internet_source
        .and_then(|source| {
            interfaces
                .iter()
                .find(|interface| interface.addresses.contains(&source))
        })
        .map(|interface| interface.name.clone())
        .unwrap_or_default();
    InterfaceTable {
        default_interface,
        interfaces,
    }
}

/// Candidate vectors include the full local inventory, but equality is the
/// ordered, capped advertisement the rendezvous service will receive.
#[derive(Debug, Clone)]
pub struct CandidateSet {
    pub(super) listen_port: u16,
    pub(super) lan_candidates: Vec<LanCandidate>,
    pub(super) public_candidates: Vec<PublicCandidate>,
    pub(super) inventory_lan_addrs: Vec<String>,
}

impl CandidateSet {
    /// Current advertised LAN socket addresses, without enumerating interfaces again.
    pub fn lan_addrs(&self) -> Vec<String> {
        sorted_candidate_addrs(&self.lan_candidates)
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// LAN addresses for the local inventory, preferring the OS default-route interface.
    pub fn devices_read_lan_addrs(&self) -> Vec<String> {
        self.inventory_lan_addrs.clone()
    }

    pub(super) fn empty() -> Self {
        Self {
            listen_port: 0,
            lan_candidates: Vec::new(),
            public_candidates: Vec::new(),
            inventory_lan_addrs: Vec::new(),
        }
    }
}

impl PartialEq for CandidateSet {
    fn eq(&self, other: &Self) -> bool {
        use fed_core::rdv::message::{MAX_LAN_CANDIDATES, MAX_PUBLIC_CANDIDATES};

        self.listen_port == other.listen_port
            && self
                .lan_candidates
                .iter()
                .take(MAX_LAN_CANDIDATES)
                .eq(other.lan_candidates.iter().take(MAX_LAN_CANDIDATES))
            && self
                .public_candidates
                .iter()
                .take(MAX_PUBLIC_CANDIDATES)
                .eq(other.public_candidates.iter().take(MAX_PUBLIC_CANDIDATES))
    }
}

impl Eq for CandidateSet {}

/// Tracks the last cloud and mDNS advertisement plus a candidate set awaiting
/// confirmation by the next interface poll.
#[derive(Default)]
pub(super) struct CandidatePublicationState {
    pub(super) enumeration_failures: fed_core::time::FailureLogThrottle,
    pub(super) last_published: Option<CandidateSet>,
    pub(super) pending: Option<CandidateSet>,
    pub(super) mdns_installed: Option<Option<MdnsAdvertisement>>,
    /// The addresses are being read because this computer woke up. A new address
    /// is then published at once, and one that is only missing isn't withdrawn
    /// (see [`only_lacks_addresses`]).
    pub(super) after_wake: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CandidatePublicationMode {
    /// Interface polls wait one interval to absorb a one-poll address flap,
    /// except after a wake.
    Settle,
    /// A sustained route-enumeration failure withdraws candidates for safety.
    Immediate,
}

const MDNS_SERVICE_TYPE: &str = "_cortexkit._tcp.local.";
const MDNS_TXT_FINGERPRINT: &str = "fingerprint";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MdnsAdvertisement {
    pub(super) port: u16,
    pub(super) addresses: Vec<IpAddr>,
    pub(super) txt_fingerprint: String,
}

impl MdnsAdvertisement {
    pub(super) fn from_candidates(
        candidates: &CandidateSet,
        transport_pubkey: PublicKey,
    ) -> Option<Self> {
        if candidates.listen_port == 0 {
            return None;
        }
        // mDNS is link-scoped by definition: only addresses a same-segment
        // peer can reach belong in the record. A public candidate resolves to
        // the WAN side and would send a LAN resolver out through the edge
        // router and back, or into a void where hairpin NAT is unsupported.
        let mut addresses = Vec::new();
        for candidate in candidates
            .lan_candidates
            .iter()
            .map(|candidate| candidate.addr.as_str())
        {
            let Ok(address) = candidate.parse::<SocketAddr>() else {
                continue;
            };
            if !addresses.contains(&address.ip()) {
                addresses.push(address.ip());
            }
        }
        if addresses.is_empty() {
            return None;
        }
        addresses.sort_unstable();

        // Use the same transport-key fingerprint derivation everywhere so one
        // identity cannot silently acquire incompatible truncation schemes.
        Some(Self {
            port: candidates.listen_port,
            addresses,
            txt_fingerprint: transport_pubkey.fingerprint(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MdnsPublicationOutcome {
    Registered,
    Withdrawn,
    Disabled,
    Failed,
}

pub(super) trait MdnsPublisher {
    fn set_advertisement(
        &mut self,
        advertisement: Option<MdnsAdvertisement>,
    ) -> MdnsPublicationOutcome;

    fn shutdown(&mut self) {}
}

pub(super) enum LocalMdnsPublisher {
    Disabled,
    Starting {
        retry_at: Instant,
        retry_delay: Duration,
    },
    Active(MdnsSdPublisher),
}

impl LocalMdnsPublisher {
    pub(super) fn new(enabled: bool) -> Self {
        if !enabled {
            return Self::Disabled;
        }
        Self::Starting {
            retry_at: Instant::now(),
            retry_delay: CANDIDATE_REFRESH_INTERVAL,
        }
    }

    pub(super) fn try_start(
        &mut self,
        now: Instant,
        start: impl FnOnce() -> Result<MdnsSdPublisher, mdns_sd::Error>,
    ) {
        let Self::Starting {
            retry_at,
            retry_delay,
        } = self
        else {
            return;
        };
        if now < *retry_at {
            return;
        }
        match start() {
            Ok(publisher) => *self = Self::Active(publisher),
            Err(error) => {
                tracing::warn!(target: "rdv-control", %error,
                    "could not start the local mDNS advertiser");
                *retry_at = now + *retry_delay;
                *retry_delay = (*retry_delay * 2).min(Duration::from_secs(5 * 60));
            }
        }
    }
}

impl MdnsPublisher for LocalMdnsPublisher {
    fn set_advertisement(
        &mut self,
        advertisement: Option<MdnsAdvertisement>,
    ) -> MdnsPublicationOutcome {
        self.try_start(Instant::now(), MdnsSdPublisher::new);
        match self {
            Self::Active(publisher) => publisher.set_advertisement(advertisement),
            Self::Disabled => MdnsPublicationOutcome::Disabled,
            Self::Starting { .. } => MdnsPublicationOutcome::Failed,
        }
    }

    fn shutdown(&mut self) {
        if let Self::Active(publisher) = self {
            publisher.shutdown();
        }
    }
}

pub(super) struct MdnsSdPublisher {
    daemon: ServiceDaemon,
    fullname: Option<String>,
}

impl MdnsSdPublisher {
    fn new() -> Result<Self, mdns_sd::Error> {
        let daemon = ServiceDaemon::new()?;
        if let Err(error) = daemon.set_ip_check_interval(30) {
            let _ = daemon.shutdown();
            return Err(error);
        }
        Ok(Self {
            daemon,
            fullname: None,
        })
    }

    fn set_advertisement(
        &mut self,
        advertisement: Option<MdnsAdvertisement>,
    ) -> MdnsPublicationOutcome {
        let Some(advertisement) = advertisement else {
            return self.withdraw();
        };
        let instance_name = format!("cortexkit-{}", advertisement.txt_fingerprint);
        let host_name = format!("{instance_name}.local.");
        let properties = [(MDNS_TXT_FINGERPRINT, advertisement.txt_fingerprint.as_str())];
        let service = match ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &host_name,
            advertisement.addresses.as_slice(),
            advertisement.port,
            properties.as_slice(),
        ) {
            Ok(service) => service,
            Err(error) => {
                tracing::warn!(target: "rdv-control", %error,
                    "could not construct the local mDNS advertisement");
                return MdnsPublicationOutcome::Failed;
            }
        };
        let fullname = service.get_fullname().to_string();
        if let Err(error) = self.daemon.register(service) {
            tracing::warn!(target: "rdv-control", %error,
                "could not publish the local mDNS advertisement");
            return MdnsPublicationOutcome::Failed;
        }
        self.fullname = Some(fullname);
        MdnsPublicationOutcome::Registered
    }

    fn withdraw(&mut self) -> MdnsPublicationOutcome {
        let Some(fullname) = self.fullname.as_deref() else {
            return MdnsPublicationOutcome::Withdrawn;
        };
        if let Err(error) = self.daemon.unregister(fullname) {
            tracing::warn!(target: "rdv-control", %error,
                "could not withdraw the local mDNS advertisement");
            return MdnsPublicationOutcome::Failed;
        }
        self.fullname = None;
        MdnsPublicationOutcome::Withdrawn
    }

    fn shutdown(&mut self) {
        let _ = self.withdraw();
        if let Err(error) = self.daemon.shutdown() {
            tracing::warn!(target: "rdv-control", %error,
                "could not stop the local mDNS advertiser");
        }
    }
}

/// Enumerates once and publishes the resulting set to both consumers. The first
/// successful enumeration publishes immediately; later enumerated changes must
/// remain unchanged for one full poll interval, unless this computer has just
/// woken up. mDNS is a hint, so failure to announce it cannot block cloud
/// candidate publication.
pub(super) fn publish_changed_local_candidates<M, F>(
    state: &mut CandidatePublicationState,
    mode: CandidatePublicationMode,
    mdns_advertise: bool,
    transport_pubkey: PublicKey,
    mdns: &mut M,
    enumerate: F,
) -> Result<Option<CandidateSet>, CandidateEnumerationError>
where
    M: MdnsPublisher,
    F: FnOnce() -> Result<CandidateSet, CandidateEnumerationError>,
{
    let current = match enumerate() {
        Ok(current) => current,
        Err(error) => {
            if let (true, Some(published)) = (mdns_advertise, &state.last_published) {
                reconcile_mdns_advertisement(
                    &mut state.mdns_installed,
                    mdns,
                    published,
                    transport_pubkey,
                    true,
                );
            }
            return Err(error);
        }
    };
    let had_previous_candidates = state.last_published.is_some();
    let same_local_publication = |previous: &CandidateSet| {
        previous == &current
            && sorted_candidate_addrs(&previous.lan_candidates)
                == sorted_candidate_addrs(&current.lan_candidates)
    };
    if state
        .last_published
        .as_ref()
        .is_some_and(same_local_publication)
    {
        if mdns_advertise {
            reconcile_mdns_advertisement(
                &mut state.mdns_installed,
                mdns,
                &current,
                transport_pubkey,
                true,
            );
        }
        // Route-only changes update the local inventory, not cloud or mDNS data.
        state.last_published = Some(current);
        state.pending = None;
        return Ok(None);
    }
    if had_previous_candidates
        && mode == CandidatePublicationMode::Settle
        && !state.after_wake
        && !state.pending.as_ref().is_some_and(same_local_publication)
    {
        if let (true, Some(published)) = (mdns_advertise, &state.last_published) {
            reconcile_mdns_advertisement(
                &mut state.mdns_installed,
                mdns,
                published,
                transport_pubkey,
                true,
            );
        }
        state.pending = Some(current);
        return Ok(None);
    }

    state.pending = None;
    if mdns_advertise {
        reconcile_mdns_advertisement(
            &mut state.mdns_installed,
            mdns,
            &current,
            transport_pubkey,
            had_previous_candidates,
        );
    }
    let wire_changed = state.last_published.as_ref() != Some(&current);
    state.last_published = Some(current.clone());
    Ok(wire_changed.then_some(current))
}

fn reconcile_mdns_advertisement(
    installed: &mut Option<Option<MdnsAdvertisement>>,
    mdns: &mut impl MdnsPublisher,
    current: &CandidateSet,
    transport_pubkey: PublicKey,
    had_previous_candidates: bool,
) {
    let advertisement = MdnsAdvertisement::from_candidates(current, transport_pubkey);
    if installed.as_ref() == Some(&advertisement) {
        return;
    }
    let registration = advertisement.as_ref().map(|advertisement| {
        (
            format!("cortexkit-{}", advertisement.txt_fingerprint),
            advertisement.port,
            advertisement.addresses.len(),
        )
    });
    let absence_reason = registration
        .is_none()
        .then_some(if current.listen_port == 0 {
            "no_listen_port"
        } else {
            "no_usable_address"
        });
    let outcome = mdns.set_advertisement(advertisement.clone());
    // Keep failed mDNS commands pending without changing the address list
    // published to rendezvous. The next poll retries only the local record.
    *installed = matches!(
        (outcome, advertisement.is_some()),
        (MdnsPublicationOutcome::Registered, true) | (MdnsPublicationOutcome::Withdrawn, false)
    )
    .then_some(advertisement);
    match (outcome, registration) {
        (MdnsPublicationOutcome::Registered, Some((service_name, port, address_count))) => {
            tracing::info!(target: "rdv-control", service_name = %service_name,
                service_type = MDNS_SERVICE_TYPE, address = port, address_count,
                "registered local mDNS advertisement");
        }
        (MdnsPublicationOutcome::Withdrawn, None) if had_previous_candidates => {
            tracing::info!(target: "rdv-control", reason = absence_reason,
                "withdrew local mDNS advertisement");
        }
        (MdnsPublicationOutcome::Withdrawn, None) => {
            tracing::info!(target: "rdv-control", reason = absence_reason,
                "did not register local mDNS advertisement");
        }
        (MdnsPublicationOutcome::Disabled, _) | (MdnsPublicationOutcome::Failed, _) => {}
        (outcome, registration) => {
            tracing::warn!(target: "rdv-control", detail = ?outcome,
                is_registered = registration.is_some(),
                "the local mDNS publisher gave an unexpected answer");
        }
    }
}

/// Starts the one local interface enumeration loop used by cloud candidate
/// publication and mDNS. It runs before control-WS connection attempts, so LAN
/// discovery remains available when the internet is not. Everything it
/// announces comes from the listener in `network`, the one startup actually
/// opened; mDNS and router port mapping run only while `network` says that a
/// paired device needs them. `wakes` is the signal of [`crate::wake`].
pub async fn spawn_local_candidate_advertiser(
    shared: Arc<Shared>,
    network: LocalNetwork,
    wakes: watch::Receiver<Duration>,
) -> (watch::Receiver<CandidateSet>, tokio::task::JoinHandle<()>) {
    let (updates, receiver) = watch::channel(CandidateSet::empty());
    let (ready, ready_receiver) = tokio::sync::oneshot::channel();
    let mapping_shared = Arc::clone(&shared);
    let task = tokio::spawn(run_local_candidate_advertiser(
        shared,
        network,
        wakes,
        updates,
        ready,
        LocalMdnsPublisher::new,
        move |port| mapping_controller(&mapping_shared, port),
        LocalSender::native(),
    ));
    let _ = ready_receiver.await;
    (receiver, task)
}

/// How long to wait between the looks that follow the one at the wake itself.
/// The network often comes up only some seconds after the computer, and a laptop
/// often wakes up in another one. Without these looks, its new addresses would
/// wait for the next poll and then for the one after it.
static LOOKS_AFTER_WAKE: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(10)];

/// The advertiser loop. `new_mdns` makes a publisher that is on or off, and
/// `new_mapping` a controller for a port; `local_sender` is how a refusal of the
/// local network is noticed. Tests pass recording ones.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_local_candidate_advertiser<M, C, E, R>(
    shared: Arc<Shared>,
    mut network: LocalNetwork,
    mut wakes: watch::Receiver<Duration>,
    updates: watch::Sender<CandidateSet>,
    ready: tokio::sync::oneshot::Sender<()>,
    new_mdns: impl Fn(bool) -> M,
    new_mapping: impl Fn(u16) -> Option<PortMappingController<C, E, R>>,
    local_sender: Option<LocalSender>,
) where
    M: MdnsPublisher,
    C: IgdPortMapper,
    E: ObservedAddressEcho + ReachabilityProbe + Sync,
    R: ReachabilityMemory,
{
    let transport_pubkey = shared.keypair.public();
    let port_to_map = |network: &LocalNetwork| network.port_to_map(wants_port_mapping(&shared));
    let mut mdns_advertise = network.announces(shared.profile.mdns_advertise);
    let mut mdns = new_mdns(mdns_advertise);
    let mut holds_address = network.listener().address().is_some();
    let mut candidate_publication = CandidatePublicationState::default();
    let interfaces = Arc::new(std::sync::Mutex::new(InterfaceCache::default()));
    let mut consecutive_failures = 0;
    let mut refusal = LocalNetworkRefusal::new(local_sender);
    let mut candidate_refresh = tokio::time::interval(CANDIDATE_REFRESH_INTERVAL);
    let mut settings = shared.settings.clone();
    let (mut mapped_port, mut mapping) =
        initial_mapping(|| port_to_map(&network), |port| port.and_then(&new_mapping));
    // The waits until the next looks that a wake asks for, and whether the next
    // tick is such a look.
    let mut looks_after_wake: std::slice::Iter<'_, Duration> = [].iter();
    let mut look_scheduled = false;
    candidate_refresh.tick().await;
    // The caller waits for `ready` before starting the control client, so it
    // fires after the first enumeration pass has been handed to
    // publication, without waiting for the WAN mapping refresh that
    // follows it.
    let _ = advertiser_refresh(
        &shared.shutdown,
        refresh_local_candidates_with_mapping(
            &shared,
            &interfaces,
            &mut candidate_publication,
            mdns_advertise,
            transport_pubkey,
            &mut mdns,
            &updates,
            &mut consecutive_failures,
            mapping.as_mut(),
            &network,
            Some(ready),
        ),
    )
    .await;
    loop {
        if shared.shutdown.is_cancelled() {
            break;
        }
        // After the pass, so that the announcement or the router search has
        // used the local network before this check does. A setting turned off
        // during the pass can have stopped the search before it began.
        let maps_port =
            mapping.is_some() && mapped_port.is_some() && mapped_port == port_to_map(&network);
        shared.health.set_local_network_refused(refusal.refresh(
            Instant::now(),
            &candidate_publication,
            maps_port,
            &crate::lock_poison::lock(&interfaces),
        ));
        let mut after_wake = false;
        let interval_passed = tokio::select! {
            biased;
            () = shared.shutdown.cancelled() => break,
            // Before the poll: where the clock goes on during sleep, all the
            // polls that were missed are due now.
            () = crate::wake::woke(&mut wakes) => {
                looks_after_wake = LOOKS_AFTER_WAKE.iter();
                after_wake = true;
                true
            }
            _ = candidate_refresh.tick() => {
                after_wake = look_scheduled;
                true
            }
            () = crate::settings::changed(&mut settings) => false,
            () = network.changed() => false,
        };
        candidate_publication.after_wake = after_wake;
        if after_wake {
            let wait = looks_after_wake.next();
            look_scheduled = wait.is_some();
            if let Some(wait) = wait {
                candidate_refresh.reset_after(*wait);
            }
        }
        let advertise = network.announces(shared.profile.mdns_advertise);
        let port = port_to_map(&network);
        let lost_address = holds_address && network.listener().address().is_none();
        if !interval_passed && advertise == mdns_advertise && port == mapped_port && !lost_address {
            continue;
        }
        if advertise != mdns_advertise {
            mdns_advertise = advertise;
            // Turning it off withdraws the record and ends its daemon.
            mdns.shutdown();
            mdns = new_mdns(advertise);
            // A new publisher has announced nothing yet.
            candidate_publication.mdns_installed = None;
        }
        if port != mapped_port {
            mapped_port = port;
            if let Some(port) = port {
                if let Some(controller) = mapping.as_mut() {
                    controller.resume(Instant::now());
                } else {
                    mapping = new_mapping(port);
                }
            } else if let Some(controller) = mapping.as_mut() {
                withdraw_disabled_mapping(
                    &shared,
                    &mut candidate_publication,
                    &updates,
                    [controller.candidate().as_ref(), None],
                );
                controller.shutdown().await;
            }
        }
        if lost_address {
            // Another program answers on the address now, so the published
            // candidates go at once instead of after a settle interval.
            holds_address = false;
            refresh_local_candidates_with(
                &shared,
                &mut candidate_publication,
                CandidatePublicationMode::Immediate,
                mdns_advertise,
                transport_pubkey,
                &mut mdns,
                &updates,
                &mut consecutive_failures,
                || Ok(CandidateSet::empty()),
            );
        }
        if !advertiser_refresh(
            &shared.shutdown,
            refresh_local_candidates_with_mapping(
                &shared,
                &interfaces,
                &mut candidate_publication,
                mdns_advertise,
                transport_pubkey,
                &mut mdns,
                &updates,
                &mut consecutive_failures,
                mapping.as_mut().filter(|_| mapped_port.is_some()),
                &network,
                None,
            ),
        )
        .await
        {
            break;
        }
    }
    if let Some(mapping) = mapping.as_mut() {
        mapping.shutdown().await;
    }
    mdns.shutdown();
}

/// How long teardown waits for the advertiser before aborting it. After the
/// advertiser leaves its loop it deletes any WAN mapping it holds, and that
/// delete may itself take a full `SOAP_TIMEOUT`. An equal outer budget could
/// abort the advertiser while a router is still answering the delete, leaving
/// the mapping active until its lease expires, so the outer budget adds a
/// margin.
pub const ADVERTISER_SHUTDOWN_TIMEOUT: Duration =
    crate::wan_mapping::SOAP_TIMEOUT.saturating_add(ADVERTISER_SHUTDOWN_MARGIN);

/// Time beyond the mapping delete for the advertiser to leave its loop and
/// stop mDNS.
const ADVERTISER_SHUTDOWN_MARGIN: Duration = Duration::from_secs(1);

pub(super) async fn advertiser_refresh(
    shutdown: &tokio_util::sync::CancellationToken,
    operation: impl std::future::Future<Output = ()>,
) -> bool {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => false,
        () = operation => true,
    }
}

fn initial_mapping<P: Copy, T>(
    wants_mapping: impl FnOnce() -> P,
    create_controller: impl FnOnce(P) -> Option<T>,
) -> (P, Option<T>) {
    let enabled = wants_mapping();
    (enabled, create_controller(enabled))
}

#[cfg(test)]
#[test]
fn initial_port_mapping_flag_and_controller_use_one_settings_snapshot() {
    for initial in [false, true] {
        let reads = std::cell::Cell::new(0);
        let (enabled, controller) = initial_mapping(
            || {
                if reads.replace(reads.get() + 1) == 0 {
                    initial
                } else {
                    !initial
                }
            },
            |enabled| enabled.then_some(()),
        );
        assert_eq!(controller.is_some(), enabled);
        assert_eq!(reads.get(), 1);
    }
}

fn mapping_controller(
    shared: &Shared,
    listen_port: u16,
) -> Option<
    PortMappingController<NativeIgdPortMapper, RendezvousAddressEcho, StoredReachabilityMemory>,
> {
    let rendezvous = shared.profile.rendezvous.as_ref()?;
    let echo =
        RendezvousAddressEcho::from_control_url(&rendezvous.control_url, shared.secrets().ok()?)
            .map_err(|error| {
                tracing::debug!(target: "rdv-control", %error,
            "could not learn the public address of the router mapping")
            })
            .ok()?;
    Some(PortMappingController::new(
        NativeIgdPortMapper::new(),
        echo,
        StoredReachabilityMemory::new(Arc::clone(&shared.store)),
        shared.probe_watch.clone(),
        listen_port,
        Instant::now(),
    ))
}

fn wants_port_mapping(shared: &Shared) -> bool {
    shared
        .live_settings()
        .map_or(shared.profile.wan_port_mapping, |settings| {
            settings.wan_port_mapping
        })
}

#[allow(clippy::too_many_arguments)]
async fn refresh_local_candidates_with_mapping<M, C, E, R>(
    shared: &Shared,
    interfaces: &Arc<std::sync::Mutex<InterfaceCache>>,
    candidate_publication: &mut CandidatePublicationState,
    mdns_advertise: bool,
    transport_pubkey: PublicKey,
    mdns: &mut M,
    updates: &watch::Sender<CandidateSet>,
    consecutive_failures: &mut usize,
    mut mapping: Option<&mut PortMappingController<C, E, R>>,
    network: &LocalNetwork,
    published: Option<tokio::sync::oneshot::Sender<()>>,
) where
    M: MdnsPublisher,
    C: IgdPortMapper,
    E: ObservedAddressEcho + ReachabilityProbe + Sync,
    R: ReachabilityMemory,
{
    let listener = network.listener();
    let listen_addr = listener.address;
    let listener_families = listener.families;
    let interfaces = Arc::clone(interfaces);
    let base = enumerate_local_candidates_with(move || {
        let mut cache = crate::lock_poison::lock(&interfaces);
        local_candidate_advertisement(
            listen_addr.as_deref(),
            listener_families,
            network_interfaces(),
            &mut cache,
        )
    })
    .await
    .map(|(candidates, interfaces)| {
        if let Some(mapping) = mapping.as_deref_mut() {
            mapping.set_interface_snapshot(interfaces);
        }
        candidates
    });
    publish_candidates_around_mapping_refresh(
        shared,
        candidate_publication,
        mdns_advertise,
        transport_pubkey,
        mdns,
        updates,
        consecutive_failures,
        mapping,
        || network.port_to_map(wants_port_mapping(shared)).is_some(),
        base,
        published,
    )
    .await;
}

/// Publishes one enumeration's candidates, then refreshes the WAN mapping and
/// publishes again only if the mapped public candidate changed.
///
/// A mapping refresh can take up to `MAPPING_REFRESH_TIMEOUT` (UPnP discovery
/// alone can take about eleven seconds on a network without a router that
/// answers), so publishing only after it would hold back a LAN address change,
/// and at startup the whole first advertisement, for that long. The first
/// publication therefore carries the mapped candidate as it stood before the
/// refresh, which is what was already published, so a stable mapping causes no
/// extra change and each enumeration still counts once towards the one-interval
/// settle rule. `published` fires right after that first publication. Right
/// after a wake, a set that only lacks known addresses changes nothing: it must
/// neither withdraw them nor give up the router mapping.
#[allow(clippy::too_many_arguments)]
pub(super) async fn publish_candidates_around_mapping_refresh<M, C, E, R>(
    shared: &Shared,
    candidate_publication: &mut CandidatePublicationState,
    mdns_advertise: bool,
    transport_pubkey: PublicKey,
    mdns: &mut M,
    updates: &watch::Sender<CandidateSet>,
    consecutive_failures: &mut usize,
    mapping: Option<&mut PortMappingController<C, E, R>>,
    mapping_wanted: impl Fn() -> bool,
    base: Result<CandidateSet, CandidateEnumerationError>,
    published: Option<tokio::sync::oneshot::Sender<()>>,
) where
    M: MdnsPublisher,
    C: IgdPortMapper,
    E: ObservedAddressEcho + ReachabilityProbe + Sync,
    R: ReachabilityMemory,
{
    if let (true, Ok(seen)) = (candidate_publication.after_wake, &base) {
        let mapped = mapping
            .as_deref()
            .and_then(PortMappingController::candidate);
        let only_lacks = |published| only_lacks_addresses(seen, published, mapped.as_ref());
        if configured_listener_has_no_candidates(seen)
            || candidate_publication
                .last_published
                .as_ref()
                .is_some_and(only_lacks)
        {
            return;
        }
    }
    let signal_published = |published: Option<tokio::sync::oneshot::Sender<()>>| {
        if let Some(published) = published {
            let _ = published.send(());
        }
    };
    let (base, mapping) = match (base, mapping) {
        (Ok(base), Some(mapping)) => (base, mapping),
        (base, _) => {
            refresh_local_candidates_with(
                shared,
                candidate_publication,
                CandidatePublicationMode::Settle,
                mdns_advertise,
                transport_pubkey,
                mdns,
                updates,
                consecutive_failures,
                || base,
            );
            signal_published(published);
            return;
        }
    };
    // Nothing has been published yet, so the first publication goes out
    // without settling. If the refresh that follows then finds a mapped
    // public candidate, publish it at once too rather than after another
    // settle interval, so startup advertises the mapping as soon as it exists.
    let first_publication = candidate_publication.last_published.is_none();
    let with_mapped = |candidate: Option<PublicCandidate>| {
        let mut candidates = base.clone();
        prioritize_mapped_public_candidate(&mut candidates, candidate);
        candidates
    };
    let mapped_before = mapping.candidate();
    let enabled = mapping_wanted();
    if !enabled {
        withdraw_disabled_mapping(
            shared,
            candidate_publication,
            updates,
            [mapped_before.as_ref(), None],
        );
    }
    let before_refresh = with_mapped(if enabled { mapped_before.clone() } else { None });
    refresh_local_candidates_with(
        shared,
        candidate_publication,
        CandidatePublicationMode::Settle,
        mdns_advertise,
        transport_pubkey,
        mdns,
        updates,
        consecutive_failures,
        || Ok(before_refresh),
    );
    signal_published(published);

    if !enabled {
        mapping.shutdown().await;
        return;
    }

    let update = mapping
        .refresh(Instant::now(), &mapping_lan_ips(&base))
        .await;
    let mapped_after = mapping.candidate();
    if !mapping_wanted() {
        // The setting can change while waiting for the router or the outside
        // probe. Publish neither port when mapping is now off.
        withdraw_disabled_mapping(
            shared,
            candidate_publication,
            updates,
            [mapped_before.as_ref(), mapped_after.as_ref()],
        );
        mapping.shutdown().await;
        return;
    }
    shared
        .health
        .set_wan_port_mapping(mapping.state().clone(), mapping.reachability());
    if mapped_after == mapped_before {
        return;
    }
    let immediate = update.withdraw_immediately || mapped_before.is_some() || first_publication;
    let mode = if immediate {
        CandidatePublicationMode::Immediate
    } else {
        CandidatePublicationMode::Settle
    };
    let mut pending = None;
    let after_refresh = if immediate && !first_publication {
        // A known dead WAN port cannot wait for the interface settle pass.
        // Change just that port in the settled set and keep any LAN change
        // pending for its next confirmation.
        pending = candidate_publication.pending.take();
        let swap_mapping = |candidates: &mut CandidateSet| {
            remove_mapped_candidates(candidates, [mapped_before.as_ref(), None]);
            prioritize_mapped_public_candidate(candidates, mapped_after.clone());
        };
        if let Some(candidate) = &mut pending {
            swap_mapping(candidate);
        }
        let mut settled = candidate_publication
            .last_published
            .clone()
            .unwrap_or_else(|| base.clone());
        swap_mapping(&mut settled);
        settled
    } else {
        with_mapped(mapped_after)
    };
    refresh_local_candidates_with(
        shared,
        candidate_publication,
        mode,
        mdns_advertise,
        transport_pubkey,
        mdns,
        updates,
        consecutive_failures,
        || Ok(after_refresh),
    );
    if pending.is_some() {
        candidate_publication.pending = pending;
    }
}

/// Whether the interfaces have nothing new, and some published address of
/// theirs is gone.
///
/// Right after a wake that mostly means that one network isn't up yet, while
/// another interface, such as a VPN's, kept its address. The ordinary polls
/// withdraw an address that stays away. `mapped` is the address at the router:
/// it was published too, but no interface ever has it.
pub(super) fn only_lacks_addresses(
    seen: &CandidateSet,
    published: &CandidateSet,
    mapped: Option<&PublicCandidate>,
) -> bool {
    let has = |set: &CandidateSet, address: &str| candidate_addrs(set).any(|a| a == address);
    seen.listen_port == published.listen_port
        && candidate_addrs(seen).all(|address| has(published, address))
        && candidate_addrs(published).any(|address| {
            !has(seen, address) && mapped.is_none_or(|mapped| mapped.addr != address)
        })
}

fn candidate_addrs(set: &CandidateSet) -> impl Iterator<Item = &str> {
    let lan = set.lan_candidates.iter().map(|entry| entry.addr.as_str());
    let public = set.public_candidates.iter();
    lan.chain(public.map(|entry| entry.addr.as_str()))
}

pub(super) fn prioritize_mapped_public_candidate(
    candidates: &mut CandidateSet,
    mapped: Option<PublicCandidate>,
) {
    if let Some(mapped) = mapped {
        // The probe established that this endpoint actually reaches our
        // listener. Keep it ahead of unverified native addresses at the cap.
        candidates
            .public_candidates
            .retain(|candidate| candidate.addr != mapped.addr);
        candidates.public_candidates.insert(0, mapped);
    }
}

fn remove_mapped_candidates(
    candidates: &mut CandidateSet,
    remove: [Option<&PublicCandidate>; 2],
) -> bool {
    let before = candidates.public_candidates.len();
    candidates.public_candidates.retain(|entry| {
        !remove
            .iter()
            .flatten()
            .any(|mapped| mapped.addr == entry.addr)
    });
    candidates.public_candidates.len() != before
}

fn withdraw_disabled_mapping(
    shared: &Shared,
    publication: &mut CandidatePublicationState,
    updates: &watch::Sender<CandidateSet>,
    remove: [Option<&PublicCandidate>; 2],
) {
    if let Some(published) = &mut publication.last_published {
        if remove_mapped_candidates(published, remove) {
            updates.send_replace(published.clone());
        }
    }
    if let Some(pending) = &mut publication.pending {
        remove_mapped_candidates(pending, remove);
    }
    shared
        .health
        .set_wan_port_mapping(crate::wan_mapping::MappingState::Unsupported, None);
}

fn mapping_lan_ips(candidates: &CandidateSet) -> Vec<IpAddr> {
    // A stable first IPv4 (for example, a tailnet address) can hide a newly
    // available Wi-Fi interface, so discovery backoff uses the entire LAN set.
    candidates
        .lan_candidates
        .iter()
        .filter_map(|candidate| candidate.addr.parse::<SocketAddr>().ok())
        .map(|address| address.ip())
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn refresh_local_candidates_with<M, F>(
    shared: &Shared,
    candidate_publication: &mut CandidatePublicationState,
    mode: CandidatePublicationMode,
    mdns_advertise: bool,
    transport_pubkey: PublicKey,
    mdns: &mut M,
    updates: &watch::Sender<CandidateSet>,
    consecutive_failures: &mut usize,
    enumerate: F,
) where
    M: MdnsPublisher,
    F: FnOnce() -> Result<CandidateSet, CandidateEnumerationError>,
{
    let previously_had_no_candidates = candidate_publication
        .pending
        .as_ref()
        .or(candidate_publication.last_published.as_ref())
        .is_some_and(configured_listener_has_no_candidates);
    match publish_changed_local_candidates(
        candidate_publication,
        mode,
        mdns_advertise,
        transport_pubkey,
        mdns,
        enumerate,
    ) {
        Ok(Some(candidates)) => {
            if let Some(unreported_failures) =
                candidate_publication.enumeration_failures.recovered()
            {
                tracing::info!(target: "rdv-control", unreported_failures, "local candidate enumeration recovered");
            }
            update_candidate_publication_health(shared, &candidates, previously_had_no_candidates);
            *consecutive_failures = 0;
            let _ = updates.send(candidates);
        }
        Ok(None) => {
            if let Some(unreported_failures) =
                candidate_publication.enumeration_failures.recovered()
            {
                tracing::info!(target: "rdv-control", unreported_failures, "local candidate enumeration recovered");
            }
            if let Some(published) = &candidate_publication.last_published {
                updates.send_if_modified(|snapshot| {
                    snapshot.inventory_lan_addrs = published.inventory_lan_addrs.clone();
                    // The advertised endpoints are unchanged; do not wake cloud publication.
                    false
                });
            }
            if let Some(candidates) = candidate_publication
                .pending
                .as_ref()
                .or(candidate_publication.last_published.as_ref())
            {
                update_candidate_publication_health(
                    shared,
                    candidates,
                    previously_had_no_candidates,
                );
            }
            *consecutive_failures = 0;
        }
        Err(error) => {
            *consecutive_failures = consecutive_failures.saturating_add(1);
            if let Some(repeated_failures) = candidate_publication
                .enumeration_failures
                .failed(Instant::now())
            {
                tracing::warn!(target: "rdv-control", repeated_failures, %error,
                    "could not enumerate the local interfaces for candidate publication");
            }
            if *consecutive_failures >= CANDIDATE_ENUMERATION_FAILURE_BOUND {
                shared
                    .health
                    .set_candidate_publication(CandidatePublicationHealth::CannotEnumerate);
                if *consecutive_failures == CANDIDATE_ENUMERATION_FAILURE_BOUND {
                    // This is a health transition, not another retry warning.
                    tracing::error!(target: "rdv-control",
                        failure_count = CANDIDATE_ENUMERATION_FAILURE_BOUND,
                        "the enumeration of local interfaces failed too often in a row; health now reports it");
                }
            }
        }
    }
}

fn configured_listener_has_no_candidates(candidates: &CandidateSet) -> bool {
    candidates.listen_port != 0
        && candidates.lan_candidates.is_empty()
        && candidates.public_candidates.is_empty()
}

fn candidate_publication_health(candidates: &CandidateSet) -> CandidatePublicationHealth {
    if configured_listener_has_no_candidates(candidates) {
        CandidatePublicationHealth::NoCandidates
    } else {
        CandidatePublicationHealth::Healthy
    }
}

fn update_candidate_publication_health(
    shared: &Shared,
    candidates: &CandidateSet,
    previously_had_no_candidates: bool,
) {
    if configured_listener_has_no_candidates(candidates) && !previously_had_no_candidates {
        tracing::warn!(target: "rdv-control", "configured listener has no usable candidates to advertise");
    }
    shared
        .health
        .set_candidate_publication(candidate_publication_health(candidates));
}

fn sorted_candidate_addrs(candidates: &[LanCandidate]) -> Vec<&str> {
    let mut addrs: Vec<&str> = candidates
        .iter()
        .map(|candidate| candidate.addr.as_str())
        .collect();
    addrs.sort_unstable();
    addrs
}

/// Enumerates this machine's interfaces once, publishes their private subnets to
/// the dialer, and builds the candidate set. Synchronous: callers run it on the
/// blocking pool through `enumerate_local_candidates_with`.
const INTERFACE_RESCUE_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(super) struct InterfaceCache {
    pub(super) last: Option<(
        Vec<InterfaceRecord>,
        InterfaceTable,
        Option<String>,
        Instant,
    )>,
}

impl InterfaceCache {
    fn refresh(
        &mut self,
        now: Instant,
        cheap: Vec<InterfaceRecord>,
        inspect: impl FnOnce() -> (InterfaceTable, Option<String>, bool),
    ) -> (InterfaceTable, Option<String>) {
        if let Some((previous, table, route, deadline)) = &self.last {
            if previous == &cheap && now < *deadline {
                return (table.clone(), route.clone());
            }
        }
        let (table, route, flags_readable) = inspect();
        // Retry unreadable address flags on the next sample; do not cache an
        // outage for ten minutes. Unclassified IPv6 is still withheld.
        let deadline = if flags_readable {
            now + INTERFACE_RESCUE_INTERVAL
        } else {
            now
        };
        self.last = Some((cheap, table.clone(), route.clone(), deadline));
        (table, route)
    }

    #[cfg(target_os = "linux")]
    fn refresh_with_live_inventory_route(
        &mut self,
        now: Instant,
        cheap: Vec<InterfaceRecord>,
        inspect: impl FnOnce() -> (InterfaceTable, Option<String>, bool),
        route_lookup: impl FnOnce(&[InterfaceRecord]) -> Option<String>,
    ) -> (InterfaceTable, Option<String>) {
        let (table, _) = self.refresh(now, cheap, inspect);
        // Policy rules and metrics can change while the interface records stay identical.
        let route = route_lookup(&table.interfaces);
        (table, route)
    }
}

#[test]
fn interface_cache_inspects_only_on_change_or_rescue_deadline() {
    let mut cache = InterfaceCache::default();
    let now = Instant::now();
    let build = |name: &str| {
        (
            InterfaceTable {
                default_interface: name.into(),
                interfaces: Vec::new(),
            },
            None,
            true,
        )
    };
    let (first, _) = cache.refresh(now, Vec::new(), || build("first"));
    let (unchanged, _) = cache.refresh(now + CANDIDATE_REFRESH_INTERVAL, Vec::new(), || {
        panic!("unchanged interfaces must not repeat the expensive inspection")
    });
    assert_eq!(first, unchanged);
    let (rescued, _) = cache.refresh(now + INTERFACE_RESCUE_INTERVAL, Vec::new(), || {
        build("rescued")
    });
    assert_eq!(rescued.default_interface, "rescued");
    let changed = vec![InterfaceRecord {
        name: "changed".into(),
        index: 42,
        addresses: Vec::new(),
        ipv4_subnets: Vec::new(),
        ipv6_subnets: Vec::new(),
        deprecated_addresses: HashSet::new(),
        temporary_addresses: HashSet::new(),
    }];
    let (updated, _) = cache.refresh(now + INTERFACE_RESCUE_INTERVAL, changed, || {
        build("changed")
    });
    assert_eq!(updated.default_interface, "changed");
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn linux_inventory_route_refreshes_with_unchanged_address_records() {
    let mut cache = InterfaceCache::default();
    let now = Instant::now();
    let records = [("first", 1), ("second", 2)]
        .map(|(name, index)| InterfaceRecord {
            name: name.into(),
            index,
            addresses: Vec::new(),
            ipv4_subnets: Vec::new(),
            ipv6_subnets: Vec::new(),
            deprecated_addresses: HashSet::new(),
            temporary_addresses: HashSet::new(),
        })
        .to_vec();
    let (first_table, first_route) = cache.refresh_with_live_inventory_route(
        now,
        records.clone(),
        || {
            (
                InterfaceTable {
                    default_interface: "advertisement".into(),
                    interfaces: records.clone(),
                },
                None,
                true,
            )
        },
        |interfaces| Some(interfaces[0].name.clone()),
    );
    let (second_table, second_route) = cache.refresh_with_live_inventory_route(
        now + CANDIDATE_REFRESH_INTERVAL,
        records,
        || panic!("a route-only change must reuse the address records"),
        |interfaces| Some(interfaces[1].name.clone()),
    );
    assert_eq!(first_table, second_table);
    assert_eq!(first_route.as_deref(), Some("first"));
    assert_eq!(second_route.as_deref(), Some("second"));
}

pub(super) fn local_candidate_advertisement(
    listen_addr: Option<&str>,
    listener_families: ListenerFamilies,
    interfaces: Result<Vec<NetworkInterface>, CandidateEnumerationError>,
    cache: &mut InterfaceCache,
) -> Result<(CandidateSet, InterfaceTable), CandidateEnumerationError> {
    // Outbound LAN policy needs every interface even when the listener is
    // concrete or disabled. Publishing prefixes never advertises extra endpoints.
    let interfaces = interfaces?;
    // macOS obtains per-address IPv6 flags from ifconfig. On the other
    // platforms the native read is cheap and keeps flag-only changes visible.
    #[cfg(target_os = "macos")]
    let cheap = interface_records(
        interfaces.clone(),
        Ok(Ipv6AddressFlagsByInterface::default()),
    );
    #[cfg(not(target_os = "macos"))]
    let (cheap, flags_readable) = {
        let flags = ipv6_address_flags_by_interface(&interfaces);
        let readable = flags.is_ok();
        (interface_records(interfaces.clone(), flags), readable)
    };
    let snapshot = cheap.clone();
    let inspect = || {
        #[cfg(target_os = "macos")]
        let (records, flags_readable) = {
            let flags = ipv6_address_flags_by_interface(&interfaces);
            let readable = flags.is_ok();
            (interface_records(interfaces, flags), readable)
        };
        #[cfg(not(target_os = "macos"))]
        let records = cheap;
        #[cfg(target_os = "linux")]
        let default_interface = None;
        #[cfg(not(target_os = "linux"))]
        let default_interface = default_route::interface_name(&records);
        let table = interface_table(records, internet_source_address());
        (table, default_interface, flags_readable)
    };
    #[cfg(target_os = "linux")]
    let (table, default_interface) = cache.refresh_with_live_inventory_route(
        Instant::now(),
        snapshot,
        inspect,
        default_route::interface_name,
    );
    #[cfg(not(target_os = "linux"))]
    let (table, default_interface) = cache.refresh(Instant::now(), snapshot, inspect);
    publish_private_subnets(own_private_subnets(), &table);
    // Keep the route-table preference separate from the existing advertisement
    // ranking hint so this display change cannot reorder cloud or mDNS data.
    let candidates = local_candidate_advertisement_from_table(
        listen_addr,
        listener_families,
        &table,
        default_interface.as_deref(),
    )?;
    Ok((candidates, table))
}

pub(super) fn local_candidate_advertisement_from_table(
    listen_addr: Option<&str>,
    listener_families: ListenerFamilies,
    table: &InterfaceTable,
    default_interface: Option<&str>,
) -> Result<CandidateSet, CandidateEnumerationError> {
    let mut candidates =
        candidate_advertisement_from_listen_addr(listen_addr, || Ok(table.clone()))?;
    retain_listener_families(&mut candidates, listener_families);
    cache_inventory_lan_addrs(&mut candidates, default_interface, &table.interfaces);
    Ok(candidates)
}

pub(super) fn cache_inventory_lan_addrs(
    candidates: &mut CandidateSet,
    default_interface: Option<&str>,
    interfaces: &[InterfaceRecord],
) {
    candidates.inventory_lan_addrs = prioritize_default_route_addresses(
        candidates.lan_addrs(),
        default_interface.unwrap_or_default(),
        interfaces,
    );
}

/// QR hints use the same interface and endpoint filters as rendezvous LAN
/// publication, but are transient IPv4 dial hints rather than saved addresses.
pub(crate) fn qr_lan_hints(
    listen_addr: Option<&str>,
) -> Result<Vec<std::net::SocketAddrV4>, String> {
    let candidates =
        candidate_advertisement_from_listen_addr(listen_addr, enumerate_interface_table)
            .map_err(|e| e.to_string())?;
    Ok(candidates
        .lan_candidates
        .iter()
        .filter_map(|candidate| candidate.addr.parse().ok())
        .take(4)
        .collect())
}

pub(super) fn publish_private_subnets(
    updates: &watch::Sender<Vec<PrivateSubnet>>,
    table: &InterfaceTable,
) {
    replace_private_subnets(updates, private_subnets_from_interface_table(table));
}

fn replace_private_subnets(
    updates: &watch::Sender<Vec<PrivateSubnet>>,
    subnets: Vec<PrivateSubnet>,
) {
    // Interface enumeration order is not a network change. Do not disturb
    // parked or in-flight dials every time an unchanged snapshot is polled.
    updates.send_if_modified(|previous| {
        if previous.len() == subnets.len() && previous.iter().all(|subnet| subnets.contains(subnet))
        {
            false
        } else {
            *previous = subnets;
            true
        }
    });
}

pub(super) fn private_subnets_from_interface_table(table: &InterfaceTable) -> Vec<PrivateSubnet> {
    let mut subnets = Vec::new();
    for interface in &table.interfaces {
        for subnet in &interface.ipv4_subnets {
            if subnet.address.is_private() {
                let prefix = subnet.prefix_len();
                // A non-contiguous mask cannot describe a CIDR subnet.
                if u32::from(subnet.netmask)
                    != u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0)
                {
                    continue;
                }
                if let Ok(subnet) = PrivateSubnet::new(IpAddr::V4(subnet.address), prefix) {
                    if !subnets.contains(&subnet) {
                        subnets.push(subnet);
                    }
                }
            }
        }
        for subnet in &interface.ipv6_subnets {
            if matches!(subnet.network(), IpAddr::V6(ip) if ip.segments()[0] & 0xfe00 == 0xfc00)
                && !subnets.contains(subnet)
            {
                subnets.push(subnet.clone());
            }
        }
    }
    subnets
}

pub(super) async fn enumerate_local_candidates_with<F, T>(
    enumerate: F,
) -> Result<T, CandidateEnumerationError>
where
    F: FnOnce() -> Result<T, CandidateEnumerationError> + Send + 'static,
    T: Send + 'static,
{
    blocking_control_unit(enumerate)
        .await
        .map_err(|error| CandidateEnumerationError::Other(error.to_string()))?
}

/// Families accepted by the bound socket, rather than inferred from OS defaults.
#[derive(Clone, Copy, Default)]
pub struct ListenerFamilies {
    pub(super) ipv4: bool,
    pub(super) ipv6: bool,
}

impl ListenerFamilies {
    pub(super) fn from_socket<'a>(
        socket: impl Into<socket2::SockRef<'a>>,
    ) -> std::io::Result<Self> {
        let socket = socket.into();
        let address = socket
            .local_addr()?
            .as_socket()
            .ok_or(std::io::ErrorKind::AddrNotAvailable)?;
        Ok(Self {
            ipv4: address.is_ipv4() || (address.ip().is_unspecified() && !socket.only_v6()?),
            ipv6: address.is_ipv6(),
        })
    }

    pub(super) fn accepts(self, address: &str) -> bool {
        address.parse::<SocketAddr>().is_ok_and(|address| {
            if address.is_ipv4() {
                self.ipv4
            } else {
                self.ipv6
            }
        })
    }
}

pub(super) fn retain_listener_families(candidates: &mut CandidateSet, families: ListenerFamilies) {
    candidates
        .lan_candidates
        .retain(|c| families.accepts(&c.addr));
    candidates
        .public_candidates
        .retain(|c| families.accepts(&c.addr));
}

/// The listen address this process holds. Candidate publication, the
/// local-network (mDNS) announcement and router port mapping take the listen
/// address from here, never from the `/network/listen_address` setting: when
/// the bind or the later listen failed, another program may hold that port,
/// and announcing it would send peers, and through a router port mapping the
/// internet, to that program. The default value means the address isn't ours,
/// and announces nothing.
#[derive(Clone, Default)]
pub struct BoundListener {
    pub(super) address: Option<String>,
    pub(super) families: ListenerFamilies,
    /// Whether connections are accepted yet. Candidate publication doesn't
    /// wait for this, so the addresses are known when a device is paired. Until
    /// then another computer that tries one of them to pair fails and uses the
    /// relay: Linux and Windows refuse it at once, on macOS it runs into its
    /// connect time limit.
    pub(super) listening: bool,
}

impl BoundListener {
    /// Keeps the configured address text rather than the socket's address:
    /// a configured port of zero has no stable endpoint to announce, and the
    /// candidate rules recognise it only in that form.
    pub(super) fn from_socket(address: &str, socket: &socket2::Socket) -> std::io::Result<Self> {
        Ok(Self {
            address: Some(address.to_owned()),
            families: ListenerFamilies::from_socket(socket)?,
            listening: false,
        })
    }

    /// The listen address to publish; `None` when this process doesn't hold it.
    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }

    /// Whether to announce this computer on the local network, given the
    /// `/network/announce_on_local_network` setting.
    pub fn announces_on_local_network(&self, setting: bool) -> bool {
        setting && self.listening
    }

    /// The port router mapping may forward: none until connections are
    /// accepted, or for an OS-chosen port that changes on every restart.
    pub fn port_to_map(&self) -> Option<u16> {
        self.address
            .as_deref()
            .filter(|_| self.listening)?
            .parse::<SocketAddr>()
            .ok()
            .map(|address| address.port())
            .filter(|port| *port != 0)
    }
}

pub(super) fn candidate_advertisement_from_listen_addr<F>(
    listen_addr: Option<&str>,
    enumerate: F,
) -> Result<CandidateSet, CandidateEnumerationError>
where
    F: FnOnce() -> Result<InterfaceTable, CandidateEnumerationError>,
{
    let Some(addr) = listen_addr else {
        return Ok(CandidateSet::empty());
    };
    let Ok(socket) = addr.parse::<SocketAddr>() else {
        return Ok(CandidateSet::empty());
    };
    if socket.port() == 0 {
        // An ephemeral port cannot be dialled across a restart, so it has no
        // stable endpoint to advertise.
        return Ok(CandidateSet::empty());
    }

    if !socket.ip().is_unspecified() && socket.is_ipv4() {
        let (lan, public) = candidates_for_ip(socket.ip(), socket.port(), false);
        return Ok(CandidateSet {
            listen_port: socket.port(),
            lan_candidates: lan,
            public_candidates: public,
            inventory_lan_addrs: Vec::new(),
        });
    }

    match enumerate() {
        Ok(table) => {
            let (port, lan, public) = candidates_from_interface_table(socket.port(), &table);
            let mut candidates = CandidateSet {
                listen_port: port,
                lan_candidates: lan,
                public_candidates: public,
                inventory_lan_addrs: Vec::new(),
            };
            // An IPv4 wildcard is never dual-stack. IPv6 wildcards request
            // dual-stack at bind time; the live option is checked separately.
            retain_listener_families(
                &mut candidates,
                ListenerFamilies {
                    ipv4: true,
                    ipv6: socket.is_ipv6(),
                },
            );
            if !socket.ip().is_unspecified() {
                // A configured IPv6 address still needs authoritative privacy
                // flags. Explicit configuration cannot make unknown status stable.
                let bound = socket.to_string();
                candidates.lan_candidates.retain(|c| c.addr == bound);
                candidates.public_candidates.retain(|c| c.addr == bound);
            }
            Ok(candidates)
        }
        Err(error) => Err(error),
    }
}

pub(super) fn enumerate_interface_table() -> Result<InterfaceTable, CandidateEnumerationError> {
    #[cfg(test)]
    assert!(
        !INTERFACE_ENUMERATION_FORBIDDEN.get(),
        "device inventory must not enumerate interfaces on the request thread"
    );
    let interfaces = network_interfaces()?;
    let flags = ipv6_address_flags_by_interface(&interfaces);
    Ok(interface_table(
        interface_records(interfaces, flags),
        internet_source_address(),
    ))
}

#[cfg(test)]
thread_local! {
    pub(super) static INTERFACE_ENUMERATION_FORBIDDEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn prioritize_default_route_addresses(
    addresses: Vec<String>,
    default_interface: &str,
    interfaces: &[InterfaceRecord],
) -> Vec<String> {
    if default_interface.is_empty() {
        return addresses;
    }
    let Some(default_addresses) = interfaces
        .iter()
        .find(|interface| interface.name == default_interface)
        .map(|interface| interface.addresses.iter().copied().collect::<HashSet<_>>())
    else {
        return addresses;
    };
    if default_addresses.is_empty() {
        return addresses;
    }

    let mut preferred = Vec::new();
    let mut remaining = Vec::new();
    for address in addresses {
        if address
            .parse::<SocketAddr>()
            .is_ok_and(|socket_addr| default_addresses.contains(&socket_addr.ip()))
        {
            preferred.push(address);
        } else {
            remaining.push(address);
        }
    }
    preferred.extend(remaining);
    preferred
}

/// Unknown per-address flags are not evidence of stability. Withhold IPv6
/// when the flag source is unavailable, leaving IPv4 and relay usable.
pub(super) fn interface_records(
    interfaces: Vec<NetworkInterface>,
    address_flags: Result<Ipv6AddressFlagsByInterface, String>,
) -> Vec<InterfaceRecord> {
    let (address_flags, flags_unreadable) = match address_flags {
        Ok(flags) => (flags, false),
        Err(error) => {
            warn_ipv6_flags_unavailable(&error);
            (Ipv6AddressFlagsByInterface::default(), true)
        }
    };
    interfaces
        .into_iter()
        .map(|interface| {
            let name = interface.name;
            let index = interface.index;
            let ipv6_addresses: Vec<IpAddr> = interface
                .ipv6
                .iter()
                .map(|network| IpAddr::V6(network.address))
                .collect();
            let ipv6_subnets = interface
                .ipv6
                .iter()
                .filter_map(|network| {
                    PrivateSubnet::new(IpAddr::V6(network.address), network.prefix_len?).ok()
                })
                .collect();
            let addresses = interface
                .ipv4
                .iter()
                .map(|network| IpAddr::V4(network.address))
                .chain(ipv6_addresses.iter().copied())
                .collect();
            let mut temporary_addresses = if flags_unreadable {
                ipv6_addresses.into_iter().collect()
            } else {
                address_flags
                    .temporary
                    .get(&name)
                    .cloned()
                    .unwrap_or_default()
            };
            if let Some(observed) = &address_flags.observed {
                // The interface and flag snapshots can race an address change.
                // An address missing from the flag snapshot has unknown status.
                temporary_addresses.extend(interface.ipv6.iter().filter_map(|network| {
                    let ip = IpAddr::V6(network.address);
                    (!observed
                        .get(&name)
                        .is_some_and(|addresses| addresses.contains(&ip)))
                    .then(|| {
                        warn_ipv6_flags_unavailable("address absent from the native flag snapshot");
                        ip
                    })
                }));
            }
            InterfaceRecord {
                deprecated_addresses: address_flags
                    .deprecated
                    .get(&name)
                    .cloned()
                    .unwrap_or_default(),
                temporary_addresses,
                name,
                index,
                addresses,
                ipv4_subnets: interface.ipv4,
                ipv6_subnets,
            }
        })
        .collect()
}

fn warn_ipv6_flags_unavailable(error: &str) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::warn!(target: "rdv-control", %error,
            "could not read IPv6 address flags; withholding unclassified IPv6 addresses from candidate publication until the read succeeds");
    }
}

/// Privacy and deprecation belong to individual IPv6 addresses, not the
/// interface flags returned by `getifaddrs`.
#[derive(Default)]
pub(super) struct Ipv6AddressFlagsByInterface {
    pub(super) deprecated: HashMap<String, HashSet<IpAddr>>,
    pub(super) temporary: HashMap<String, HashSet<IpAddr>>,
    pub(super) observed: Option<HashMap<String, HashSet<IpAddr>>>,
}

/// A command for a program by its absolute path, with the module's supervisor
/// launch nonce removed from its environment. Every program that callosum
/// starts goes through here. The nonce is a bearer credential: any process
/// holding it can open a daemon connection as `reserved:callosum`, so nothing
/// callosum spawns may inherit it, even a program that would never use it. The
/// descriptor variable goes too: once the nonce has been read the pipe it names
/// is closed, so a child would only inherit a dangling number.
pub fn child_command(absolute_path: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut command = std::process::Command::new(absolute_path);
    command.env_remove("SUBC_LAUNCH_NONCE");
    command.env_remove("SUBC_LAUNCH_NONCE_FD");
    command
}

#[cfg(target_os = "macos")]
pub(super) fn ipv6_address_flags_by_interface(
    _interfaces: &[NetworkInterface],
) -> Result<Ipv6AddressFlagsByInterface, String> {
    let output = child_command("/sbin/ifconfig")
        .arg("-a")
        .output()
        .map_err(|error| format!("run /sbin/ifconfig: {error}"))?;
    if !output.status.success() {
        return Err(format!("/sbin/ifconfig exited with {}", output.status));
    }
    let output = std::str::from_utf8(&output.stdout)
        .map_err(|error| format!("decode /sbin/ifconfig output: {error}"))?;
    Ok(parse_ipv6_address_flags_by_interface(output))
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn parse_ipv6_address_flags_by_interface(output: &str) -> Ipv6AddressFlagsByInterface {
    let mut address_flags = Ipv6AddressFlagsByInterface::default();
    let mut current_interface = None;
    for line in output.lines() {
        if !line.chars().next().is_some_and(char::is_whitespace) {
            current_interface = line
                .split_once(':')
                .map(|(interface, _)| interface.to_string());
            continue;
        }
        let mut fields = line.split_whitespace();
        if fields.next() != Some("inet6") {
            continue;
        }
        let Some(raw_address) = fields.next() else {
            continue;
        };
        let flags: HashSet<_> = fields.collect();
        if !flags.contains("deprecated") && !flags.contains("temporary") {
            continue;
        }
        let Some(interface) = current_interface.as_ref() else {
            continue;
        };
        let Ok(address) = raw_address.split('%').next().unwrap_or(raw_address).parse() else {
            continue;
        };
        let address = IpAddr::V6(address);
        if flags.contains("deprecated") {
            address_flags
                .deprecated
                .entry(interface.clone())
                .or_default()
                .insert(address);
        }
        if flags.contains("temporary") {
            address_flags
                .temporary
                .entry(interface.clone())
                .or_default()
                .insert(address);
        }
    }
    address_flags
}

#[cfg(windows)]
pub(super) fn ipv6_address_flags_by_interface(
    interfaces: &[NetworkInterface],
) -> Result<Ipv6AddressFlagsByInterface, String> {
    let snapshot = winnet::ipv6_snapshot(interfaces.iter().map(|interface| interface.index))
        .map_err(|error| format!("read Windows unicast address table: {error}"))?;
    let mut by_address: HashMap<_, Vec<_>> = HashMap::new();
    for row in &snapshot.addresses {
        by_address.entry(row.address).or_default().push(row);
    }
    let mut adapter_counts = HashMap::new();
    for network in interfaces.iter().flat_map(|interface| &interface.ipv6) {
        *adapter_counts.entry(network.address).or_insert(0_u32) += 1;
    }

    let mut observed = HashMap::<_, HashSet<_>>::new();
    let mut flags = Ipv6AddressFlagsByInterface::default();
    for interface in interfaces {
        // The index can be the adapter's IPv4 index, which need not equal its
        // IPv6 index. The LUID, a locally unique identifier that Windows gives
        // each adapter, is the same in both families.
        let luid = snapshot.interface_luids.get(&interface.index);
        for network in &interface.ipv6 {
            let Some(rows) = by_address.get(&network.address) else {
                continue;
            };
            let mut matching = rows.iter().filter(|row| match luid {
                Some(luid) => *luid == row.interface_luid,
                // Without an index there is no LUID. Only use an address match
                // if it identifies one adapter in both snapshots.
                None => adapter_counts[&network.address] == 1,
            });
            let Some(row) = matching.next().filter(|_| matching.next().is_none()) else {
                continue;
            };
            let Some((temporary, deprecated)) = classify_windows_ipv6_flags(row) else {
                continue;
            };
            let address = IpAddr::V6(network.address);
            observed
                .entry(interface.name.clone())
                .or_default()
                .insert(address);
            if temporary {
                flags
                    .temporary
                    .entry(interface.name.clone())
                    .or_default()
                    .insert(address);
            }
            if deprecated {
                flags
                    .deprecated
                    .entry(interface.name.clone())
                    .or_default()
                    .insert(address);
            }
        }
    }
    flags.observed = Some(observed);
    Ok(flags)
}

#[cfg(windows)]
pub(super) fn classify_windows_ipv6_flags(row: &winnet::Ipv6Address) -> Option<(bool, bool)> {
    use winnet::{DadState, SuffixOrigin};

    let deprecated = match row.dad_state {
        DadState::Preferred => row.preferred_lifetime == 0,
        DadState::Deprecated => true,
        _ => return None,
    };
    let temporary = match row.suffix_origin {
        SuffixOrigin::Random => true,
        SuffixOrigin::Manual
        | SuffixOrigin::WellKnown
        | SuffixOrigin::Dhcp
        | SuffixOrigin::LinkLayerAddress => false,
        SuffixOrigin::Unknown => return None,
    };
    Some((temporary, deprecated))
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn classify_linux_ipv6_flags(
    flags: u32,
    preferred_lifetime: Option<u32>,
) -> (bool, bool) {
    // Linux IFA_F_TEMPORARY aliases IFA_F_SECONDARY, but the reader calls
    // this classifier only for IPv6. A zero preferred lifetime is deprecated
    // even if the kernel has not yet updated IFA_F_DEPRECATED.
    const TEMPORARY: u32 = 0x01;
    const DEPRECATED: u32 = 0x20;
    (
        flags & TEMPORARY != 0,
        flags & DEPRECATED != 0 || preferred_lifetime == Some(0),
    )
}

#[cfg(target_os = "linux")]
pub(super) fn ipv6_address_flags_by_interface(
    interfaces: &[NetworkInterface],
) -> Result<Ipv6AddressFlagsByInterface, String> {
    read_linux_ipv6_flags(interfaces).map_err(|error| format!("read rtnetlink IPv6 flags: {error}"))
}

#[cfg(target_os = "linux")]
fn read_linux_ipv6_flags(
    interfaces: &[NetworkInterface],
) -> Result<Ipv6AddressFlagsByInterface, String> {
    use netlink_packet_core::{
        NetlinkMessage, NetlinkPayload, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST,
    };
    use netlink_packet_route::{AddressMessage, RtnlMessage, AF_INET6};
    use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr as NetlinkAddr};

    let mut socket = Socket::new(NETLINK_ROUTE).map_err(|e| e.to_string())?;
    socket.bind_auto().map_err(|e| e.to_string())?;
    socket
        .connect(&NetlinkAddr::new(0, 0))
        .map_err(|e| e.to_string())?;
    socket2::SockRef::from(&socket)
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let mut address = AddressMessage::default();
    address.header.family = AF_INET6 as u8;
    let mut request = NetlinkMessage::from(RtnlMessage::GetAddress(address));
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.sequence_number = 1;
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    if socket.send(&bytes, 0).map_err(|e| e.to_string())? != bytes.len() {
        return Err("short netlink request".into());
    }
    let names: HashMap<_, _> = interfaces
        .iter()
        .map(|i| (i.index, i.name.as_str()))
        .collect();
    let mut result = Ipv6AddressFlagsByInterface {
        observed: Some(HashMap::new()),
        ..Default::default()
    };
    // Bound both receive time and total work. A truncated, interrupted or
    // incomplete dump must not be mistaken for an authoritative empty set.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut buffer = vec![0; 64 * 1024];
    for _ in 0..1024 {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let (length, sender) = socket
            .recv_from(&mut &mut buffer[..], 0)
            .map_err(|e| e.to_string())?;
        if sender.port_number() != 0 || length == 0 || length >= buffer.len() {
            return Err("invalid or truncated netlink datagram".into());
        }
        let mut offset = 0;
        while offset < length {
            let message = NetlinkMessage::<RtnlMessage>::deserialize(&buffer[offset..length])
                .map_err(|e| e.to_string())?;
            let size = message.header.length as usize;
            if size < 16
                || size > length - offset
                || message.header.sequence_number != 1
                || message.header.flags & NLM_F_DUMP_INTR != 0
            {
                return Err("invalid or interrupted netlink dump".into());
            }
            offset += (size + 3) & !3;
            match message.payload {
                NetlinkPayload::Done(done) => {
                    if done.code != 0 {
                        return Err(format!("netlink dump error: {}", done.code));
                    }
                    return Ok(result);
                }
                NetlinkPayload::Error(error) => return Err(format!("netlink error: {error:?}")),
                NetlinkPayload::InnerMessage(RtnlMessage::NewAddress(address)) => {
                    if address.header.family != AF_INET6 as u8 {
                        continue;
                    }
                    let Some(name) = names.get(&address.header.index) else {
                        continue;
                    };
                    record_linux_ipv6_row(&mut result, name, address)?;
                }
                _ => return Err("unexpected netlink dump message".into()),
            }
        }
    }
    Err("incomplete netlink address dump".into())
}

#[cfg(target_os = "linux")]
pub(super) fn record_linux_ipv6_row(
    result: &mut Ipv6AddressFlagsByInterface,
    name: &str,
    address: netlink_packet_route::AddressMessage,
) -> Result<(), &'static str> {
    use netlink_packet_route::address::nlas::Nla;

    let mut flags = u32::from(address.header.flags);
    let mut preferred = None;
    let mut address_bytes = None;
    let mut local_bytes = None;
    for nla in address.nlas {
        match nla {
            Nla::Address(bytes) => address_bytes = Some(bytes),
            Nla::Local(bytes) => local_bytes = Some(bytes),
            Nla::Flags(value) => flags = value,
            Nla::CacheInfo(bytes) => {
                let bytes: [u8; 16] = bytes.try_into().map_err(|_| "invalid IPv6 cache info")?;
                preferred = Some(u32::from_ne_bytes(bytes[..4].try_into().unwrap()));
            }
            _ => {}
        }
    }
    // On a point-to-point link the kernel sends two address attributes:
    // `Local` (IFA_LOCAL) is this computer's address and `Address`
    // (IFA_ADDRESS) is the far end's. Prefer `Local` when it is present;
    // an ordinary interface sends only `Address`, which is then ours.
    let octets: [u8; 16] = local_bytes
        .or(address_bytes)
        .ok_or("missing IPv6 address")?
        .try_into()
        .map_err(|_| "invalid IPv6 address")?;
    let ip = IpAddr::V6(octets.into());
    // An address that has not passed duplicate address detection cannot
    // advertise a listener even when it is present in the interface list.
    const IFA_F_DADFAILED: u32 = 0x08;
    const IFA_F_TENTATIVE: u32 = 0x40;
    if flags & (IFA_F_DADFAILED | IFA_F_TENTATIVE) != 0 {
        return Ok(());
    }
    let (temporary, deprecated) = classify_linux_ipv6_flags(flags, preferred);
    result
        .observed
        .get_or_insert_with(HashMap::new)
        .entry(name.into())
        .or_default()
        .insert(ip);
    if temporary {
        result.temporary.entry(name.into()).or_default().insert(ip);
    }
    if deprecated {
        result.deprecated.entry(name.into()).or_default().insert(ip);
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn linux_ipv6_netlink_excludes_tentative_and_dad_failed_rows() {
    use netlink_packet_route::{address::nlas::Nla, AddressMessage};
    use std::net::Ipv6Addr;

    for (flags, eligible) in [(0x80, true), (0xc0, false), (0x88, false)] {
        let ip: Ipv6Addr = "fd12:3456:789a::19".parse().unwrap();
        let mut row = AddressMessage::default();
        row.nlas = vec![Nla::Address(ip.octets().to_vec()), Nla::Flags(flags)];
        let mut result = Ipv6AddressFlagsByInterface {
            observed: Some(HashMap::new()),
            ..Default::default()
        };
        record_linux_ipv6_row(&mut result, "test0", row).unwrap();
        let observed = result.observed.unwrap();
        assert_eq!(
            observed
                .get("test0")
                .is_some_and(|ips| ips.contains(&IpAddr::V6(ip))),
            eligible,
            "address flags {flags:#x}"
        );
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub(super) fn ipv6_address_flags_by_interface(
    _interfaces: &[NetworkInterface],
) -> Result<Ipv6AddressFlagsByInterface, String> {
    Err("IPv6 address flags are unsupported on this operating system".into())
}

pub(crate) fn bound_interface_for_gateway(
    table: &InterfaceTable,
    gateway: Ipv4Addr,
) -> Result<BoundInterface, String> {
    table
        .interfaces
        .iter()
        .find_map(|interface| {
            interface
                .ipv4_subnets
                .iter()
                .copied()
                .find(|subnet| subnet.contains(gateway))
                .map(|subnet| BoundInterface {
                    name: interface.name.clone(),
                    index: interface.index,
                    gateway_ip: gateway,
                    subnet: subnet.network(),
                    prefix_len: subnet.prefix_len(),
                })
        })
        .ok_or_else(|| format!("no interface contains IGD gateway {gateway}"))
}

pub(super) fn candidates_from_interface_table(
    port: u16,
    table: &InterfaceTable,
) -> (u16, Vec<LanCandidate>, Vec<PublicCandidate>) {
    let tailnet_interfaces: HashSet<&str> = table
        .interfaces
        .iter()
        .filter(|interface| interface.addresses.iter().copied().any(is_tailnet_address))
        .map(|interface| interface.name.as_str())
        .collect();
    let mut seen = HashSet::new();
    let mut lan = Vec::new();
    let mut public = Vec::new();

    // The control WebSocket's local address is not retained at this point, so
    // using it as a first-choice signal would require invasive connection-state
    // plumbing. Prefer the operating system's deprecation flag, then its known
    // default-route interface, before deterministic address order.
    //
    // Enumerate every interface. The default route ranks candidates but must not
    // admit them exclusively: a peer only dials LAN candidates on its own subnet,
    // and a non-default bridge can be that peer's only reachable link.
    for interface in &table.interfaces {
        let is_default_route = interface.name == table.default_interface;
        for &ip in &interface.addresses {
            // A bridge interface can hold its subnet's network address (all
            // host bits 0) or broadcast address (all host bits 1), and no peer
            // can dial either. Decide that from the interface's own netmask,
            // not from the address's last octet. /31 and /32 subnets have no
            // network or broadcast address (RFC 3021), so they are kept.
            if let IpAddr::V4(address) = ip {
                if interface
                    .ipv4_subnets
                    .iter()
                    .any(|subnet| subnet.address == address && subnet.is_network_or_broadcast())
                {
                    continue;
                }
            }
            // RFC 4941 privacy addresses rotate by design, so they cannot remain
            // dependable inbound dial candidates for either cloud discovery or mDNS.
            if interface.temporary_addresses.contains(&ip) || !seen.insert(ip) {
                continue;
            }
            let is_tailnet_interface = tailnet_interfaces.contains(interface.name.as_str());
            let (address_lan, address_public) = candidates_for_ip(ip, port, is_tailnet_interface);
            let is_deprecated = interface.deprecated_addresses.contains(&ip);
            lan.extend(
                address_lan
                    .into_iter()
                    .map(|candidate| (candidate, is_deprecated, is_default_route)),
            );
            public.extend(
                address_public
                    .into_iter()
                    .map(|candidate| (candidate, is_deprecated, is_default_route)),
            );
        }
    }

    lan.sort_by(|left, right| {
        (left.1, !left.2, left.0.addr.as_str()).cmp(&(right.1, !right.2, right.0.addr.as_str()))
    });
    public.sort_by(|left, right| {
        (left.1, !left.2, left.0.addr.as_str()).cmp(&(right.1, !right.2, right.0.addr.as_str()))
    });

    (
        port,
        lan.into_iter().map(|(candidate, _, _)| candidate).collect(),
        public
            .into_iter()
            .map(|(candidate, _, _)| candidate)
            .collect(),
    )
}

fn candidates_for_ip(
    ip: IpAddr,
    port: u16,
    is_tailnet_interface: bool,
) -> (Vec<LanCandidate>, Vec<PublicCandidate>) {
    let addr = SocketAddr::new(ip, port).to_string();
    // A tailnet CGNAT address goes out as `lan` (rdv-wire.md section 6.5.1):
    // the rendezvous accepts 100.64.0.0/10 there and refuses it as `public`.
    let lan = if (is_lan_advertisable(ip) || (is_tailnet_interface && is_carrier_grade_nat(ip)))
        && !is_link_local(ip)
    {
        vec![LanCandidate { addr: addr.clone() }]
    } else {
        Vec::new()
    };
    let public = if is_global_unicast(ip) {
        vec![PublicCandidate { addr }]
    } else {
        Vec::new()
    };
    (lan, public)
}

pub(super) fn is_carrier_grade_nat(ip: IpAddr) -> bool {
    const CGNAT_NETWORK: u32 = (100 << 24) | (64 << 16);
    const CGNAT_MASK: u32 = 0xffc0_0000;

    matches!(ip, IpAddr::V4(v4) if u32::from(v4) & CGNAT_MASK == CGNAT_NETWORK)
}

fn is_tailnet_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => v6.octets()[..TAILNET_ULA_PREFIX.len()] == TAILNET_ULA_PREFIX,
    }
}

// Link-local addresses of either family are never advertised. An IPv4
// 169.254/16 address is self-assigned when DHCP failed, so nothing else on the
// segment can be assumed to share it; a peer that also self-assigned would pass
// its own-subnet filter and dial a dead address. IPv6 fe80:: needs a scope id
// the wire cannot carry. `is_lan_advertisable` still classifies both as LAN so
// the exclusion stays explicit here rather than hidden in the predicate.
fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

pub(super) fn is_lan_advertisable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && (v4.is_private() || v4.is_link_local()),
        IpAddr::V6(v6) => {
            !v6.is_unspecified() && (v6.is_unicast_link_local() || v6.is_unique_local())
        }
    }
}

impl CandidateAdvertisement for CandidateSet {
    fn advertisement(&self) -> (u16, &[LanCandidate], &[PublicCandidate]) {
        (
            self.listen_port,
            &self.lan_candidates,
            &self.public_candidates,
        )
    }
}
