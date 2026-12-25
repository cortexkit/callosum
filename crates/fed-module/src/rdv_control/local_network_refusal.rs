//! Whether macOS refuses Callosum the local network, for the device list.
//!
//! The first time Callosum uses the local network, macOS asks the person
//! whether it may. After a "no", every send to the local network fails and
//! nothing tells anybody why. macOS has no call that reads the answer, so this
//! sends one tiny packet and looks at the error. Windows and Linux have no
//! comparable state that Callosum could read today, so nothing is sent there
//! and the device list never says anything about it.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use tokio::time::Instant;

use super::{CandidatePublicationState, CandidateSet, InterfaceCache, InterfaceTable};

/// How long sends must be refused without a break before it counts. They fail
/// in the same way while macOS's question is still on the screen, and a second
/// message beside the question would confuse.
const REFUSAL_COUNTS_AFTER: Duration = Duration::from_secs(60);

/// How long a send that worked stands before the next one. People rarely take
/// a permission back, so there is no need to look on every refresh.
const ALLOWED_STANDS_FOR: Duration = Duration::from_secs(10 * 60);

/// What one packet to the local network showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LocalSend {
    Worked,
    Refused,
    /// The send failed for another reason, or was never made.
    Unclear,
}

impl From<std::io::Result<()>> for LocalSend {
    /// macOS answers a send it doesn't allow with EHOSTUNREACH, "No route to
    /// host". The router search also counts a missing permission (EPERM,
    /// EACCES) as refused, because it only decides when to try again; the
    /// person is told about this one, so only the one certain error counts.
    fn from(sent: std::io::Result<()>) -> Self {
        match sent {
            Ok(()) => Self::Worked,
            Err(error) if error.kind() == std::io::ErrorKind::HostUnreachable => Self::Refused,
            Err(_) => Self::Unclear,
        }
    }
}

/// How the local network is tried; tests pass a recording one.
pub(super) struct LocalSender {
    pub(super) on_network_hardware: fn(&InterfaceTable, Ipv4Addr) -> bool,
    pub(super) send: Box<dyn FnMut(Ipv4Addr) -> LocalSend + Send>,
}

impl LocalSender {
    /// `None` on every system but macOS.
    pub(super) fn native() -> Option<Self> {
        cfg!(target_os = "macos").then(|| Self {
            on_network_hardware,
            send: Box::new(|address| send_empty_query(address).into()),
        })
    }
}

/// Whether `address` belongs to Wi-Fi or Ethernet, which macOS calls `en0`,
/// `en1` and so on. VPN tunnels and the bridges of virtual machines can hold
/// private addresses too, and a send there can fail with the same error for
/// reasons of their own.
fn on_network_hardware(interfaces: &InterfaceTable, address: Ipv4Addr) -> bool {
    interfaces.interfaces.iter().any(|interface| {
        interface.addresses.contains(&IpAddr::V4(address))
            && interface.name.strip_prefix("en").is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            })
    })
}

/// Sends a DNS query header with no questions to the mDNS group, on the
/// network that `address` belongs to. Every mDNS program on that network
/// ignores it.
#[cfg(target_os = "macos")]
fn send_empty_query(address: Ipv4Addr) -> std::io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};

    const EMPTY_QUERY: [u8; 12] = [0; 12];
    const MDNS_GROUP: (Ipv4Addr, u16) = (Ipv4Addr::new(224, 0, 0, 251), 5353);

    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    socket.set_multicast_if_v4(&address)?;
    // With its own source address the send needs no route lookup, and an
    // address that is gone by now fails here instead of looking like a refusal.
    socket.bind(&SocketAddr::from((address, 0)).into())?;
    socket.send_to(&EMPTY_QUERY, &SocketAddr::from(MDNS_GROUP).into())?;
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn send_empty_query(_address: Ipv4Addr) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Finding {
    Unknown,
    Allowed { at: Instant },
    Refused { since: Instant, counts: bool },
}

/// Follows whether the operating system refuses the local network. The
/// advertiser refreshes it after each of its own passes.
pub(super) struct LocalNetworkRefusal {
    sender: Option<LocalSender>,
    finding: Finding,
}

impl LocalNetworkRefusal {
    pub(super) fn new(sender: Option<LocalSender>) -> Self {
        Self {
            sender,
            finding: Finding::Unknown,
        }
    }

    /// Looks again if it is time to, and returns whether a refusal counts.
    ///
    /// `maps_port` says whether router port mapping is running. While neither
    /// it nor the mDNS announcement is, nothing is sent: that packet would be
    /// this computer's first use of the local network, and macOS would ask the
    /// person because of it.
    pub(super) fn refresh(
        &mut self,
        now: Instant,
        publication: &CandidatePublicationState,
        maps_port: bool,
        interfaces: &InterfaceCache,
    ) -> bool {
        let announced = matches!(publication.mdns_installed, Some(Some(_)));
        // A network change is confirmed before it is published, so the newest
        // addresses can still be waiting.
        let candidates = publication
            .pending
            .iter()
            .chain(&publication.last_published);
        let interfaces = interfaces.last.as_ref().map(|(_, table, ..)| table);
        self.refresh_with(now, announced || maps_port, candidates, interfaces)
    }

    fn refresh_with<'a>(
        &mut self,
        now: Instant,
        in_use: bool,
        candidates: impl Iterator<Item = &'a CandidateSet> + 'a,
        interfaces: Option<&InterfaceTable>,
    ) -> bool {
        let Some(sender) = &mut self.sender else {
            return false;
        };
        let address = interfaces.filter(|_| in_use).and_then(|interfaces| {
            private_lan_addresses(candidates)
                .find(|address| (sender.on_network_hardware)(interfaces, *address))
        });
        let (next, cleared_by) = match address {
            None => (Finding::Unknown, "the local network isn't in use"),
            Some(address) => {
                if matches!(self.finding, Finding::Allowed { at } if now < at + ALLOWED_STANDS_FOR)
                {
                    return false;
                }
                match (sender.send)(address) {
                    LocalSend::Worked => (Finding::Allowed { at: now }, "a send worked"),
                    LocalSend::Unclear => (Finding::Unknown, "a send failed in another way"),
                    LocalSend::Refused => {
                        let since = match self.finding {
                            Finding::Refused { since, .. } => since,
                            _ => now,
                        };
                        let counts = now >= since + REFUSAL_COUNTS_AFTER;
                        (Finding::Refused { since, counts }, "")
                    }
                }
            }
        };
        let counted = self.counts();
        self.finding = next;
        match (counted, self.counts()) {
            (false, true) => tracing::info!(target: "rdv-control",
                "macOS refuses Connected Devices the local network: this computer can't announce itself, use the router or connect directly to another computer. It can be allowed in System Settings, Privacy & Security, Local Network"),
            (true, false) => tracing::info!(target: "rdv-control", detail = cleared_by,
                "macOS's refusal of the local network no longer counts"),
            _ => {}
        }
        self.counts()
    }

    fn counts(&self) -> bool {
        matches!(self.finding, Finding::Refused { counts: true, .. })
    }
}

/// This computer's private IPv4 addresses among `candidates`, best first.
fn private_lan_addresses<'a>(
    candidates: impl Iterator<Item = &'a CandidateSet> + 'a,
) -> impl Iterator<Item = Ipv4Addr> + 'a {
    candidates
        .flat_map(|set| &set.lan_candidates)
        .filter_map(|candidate| match candidate.addr.parse::<SocketAddr>() {
            Ok(SocketAddr::V4(address)) => Some(*address.ip()),
            _ => None,
        })
        .filter(Ipv4Addr::is_private)
}

#[cfg(test)]
#[path = "local_network_refusal_tests.rs"]
mod tests;
