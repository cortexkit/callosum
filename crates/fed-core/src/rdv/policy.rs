//! rdv-wire dial policy, candidate hygiene, duplicate-session arbitration, and
//! local tombstone helpers.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};

use serde::{Deserialize, Serialize};

use crate::identity::PublicKey;

use super::message::{
    Candidate, CandidateKind, CandidateProvenance, DecimalString, RegistryRow, Tombstone,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateSubnet {
    network: IpAddr,
    prefix_len: u8,
}

impl PrivateSubnet {
    pub fn new(network: IpAddr, prefix_len: u8) -> Result<Self, PolicyError> {
        if !valid_prefix(network, prefix_len) {
            return Err(PolicyError::InvalidSubnet);
        }
        Ok(Self {
            network: normalize_network(network, prefix_len),
            prefix_len,
        })
    }

    pub fn network(&self) -> IpAddr {
        self.network
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        contains_ip(self.network, self.prefix_len, ip)
    }

    fn is_network_or_broadcast(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            // RFC 3021 point-to-point links and host routes have no broadcast.
            (IpAddr::V4(network), IpAddr::V4(ip)) if self.prefix_len <= 30 => {
                let host_mask = u32::MAX >> self.prefix_len;
                ip == network || u32::from(ip) == u32::from(network) | host_mask
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedCandidate {
    pub kind: CandidateKind,
    pub provenance: CandidateProvenance,
    pub addr: Option<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateRejectReason {
    MissingAddress,
    UnexpectedAddress,
    InvalidAddress,
    UnverifiedPeerLanBlocked,
    NotOwnPrivateSubnet,
    NetworkOrBroadcast,
    NotPrivateLan,
    NotGlobalUnicast,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateDisposition {
    Accepted(AcceptedCandidate),
    Rejected(CandidateRejectReason),
}

pub fn classify_candidate(
    candidate: &Candidate,
    peer_verified: bool,
    own_private_subnets: &[PrivateSubnet],
) -> CandidateDisposition {
    match classify_address(
        candidate.kind,
        candidate.addr.as_deref(),
        peer_verified,
        own_private_subnets,
    ) {
        Ok(addr) => CandidateDisposition::Accepted(AcceptedCandidate {
            kind: candidate.kind,
            provenance: candidate.provenance,
            addr,
        }),
        Err(reason) => CandidateDisposition::Rejected(reason),
    }
}

/// The address to dial, or `None` for a relay, which has none.
fn classify_address(
    kind: CandidateKind,
    addr: Option<&str>,
    peer_verified: bool,
    own_private_subnets: &[PrivateSubnet],
) -> Result<Option<SocketAddr>, CandidateRejectReason> {
    if kind == CandidateKind::Relay {
        return match addr {
            Some(_) => Err(CandidateRejectReason::UnexpectedAddress),
            None => Ok(None),
        };
    }
    if kind == CandidateKind::Lan && !peer_verified {
        return Err(CandidateRejectReason::UnverifiedPeerLanBlocked);
    }
    let addr = addr.ok_or(CandidateRejectReason::MissingAddress)?;
    let socket = SocketAddr::from_str(addr).map_err(|_| CandidateRejectReason::InvalidAddress)?;
    if socket.port() == 0 {
        return Err(CandidateRejectReason::InvalidAddress);
    }
    if kind == CandidateKind::Public {
        if !is_global_unicast(socket.ip()) {
            return Err(CandidateRejectReason::NotGlobalUnicast);
        }
        return Ok(Some(socket));
    }
    if !is_private_lan_ip(socket.ip()) {
        return Err(CandidateRejectReason::NotPrivateLan);
    }
    let mut matching = own_private_subnets
        .iter()
        .filter(|subnet| subnet.contains(socket.ip()))
        .peekable();
    if matching.peek().is_none() {
        return Err(CandidateRejectReason::NotOwnPrivateSubnet);
    }
    // Reject endpoints reserved by any matching interface, so a wider
    // overlapping prefix cannot make a network/broadcast address dialable.
    if matching.any(|subnet| subnet.is_network_or_broadcast(socket.ip())) {
        return Err(CandidateRejectReason::NetworkOrBroadcast);
    }
    Ok(Some(socket))
}

/// The addresses at which to try a computer, in order. Compare two values to
/// see if they differ.
///
/// [`direct_addresses`] makes this value. A plain list of addresses converts
/// into it, too: then every address counts as [near](Self::near).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectAddresses {
    near: Vec<String>,
    routed: Vec<String>,
    own_networks: Vec<PrivateSubnet>,
}

impl From<Vec<String>> for DirectAddresses {
    fn from(near: Vec<String>) -> Self {
        Self {
            near,
            ..Self::default()
        }
    }
}

impl DirectAddresses {
    /// Whether there is no address to try.
    pub fn is_empty(&self) -> bool {
        self.near.is_empty() && self.routed.is_empty()
    }

    /// All addresses, in the order in which to try them.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.near.iter().chain(&self.routed).map(String::as_str)
    }

    /// Public addresses, and private ones in a network that this device is in.
    pub fn near(&self) -> &[String] {
        &self.near
    }

    /// Private addresses that this device can reach only if a router leads
    /// there. In a foreign network, somebody else's device may have such an
    /// address, or the network may answer for one that nobody has. So they
    /// are tried last, and one that fails its handshake is left out for a
    /// while (rdv-wire §6.5.1, "Routed-private extension").
    pub fn routed(&self) -> &[String] {
        &self.routed
    }

    /// The networks that this device was in when the value was made, sorted.
    /// They are part of the comparison, because the same addresses can lead
    /// somewhere else from another network. Empty for a plain list.
    pub fn own_networks(&self) -> &[PrivateSubnet] {
        &self.own_networks
    }
}

/// The addresses at which a device may try a computer that it is paired with, in
/// the order in which to try them, each once. For a device that only dials, such
/// as a phone.
///
/// - `learned`: addresses that worked before, such as the one that answered when
///   the two were paired. They come first.
/// - `row`: the computer's row in the account's device list, if there is one yet.
/// - `own_networks`: address and prefix of every network interface that this
///   device has now, Tailscale included.
///
/// An address in one of this device's own networks comes before a public one. A
/// Tailscale address counts only if this device has one, too. Relay candidates
/// are left out, because a relay has no address.
///
/// Another private address may still be reachable, in an office with several
/// networks or through a VPN into the home. It comes last, and only if the
/// computer itself lists it in `row` and this device is in a private network or
/// a tailnet at all.
///
/// Neither the age of a candidate nor the row's `online` matters. `online` speaks
/// only of the computer's connection to the account service. And without internet
/// an old address at home may be the only one that works, while a wrong one costs
/// a moment, because the computer has to prove its key.
pub fn direct_addresses(
    learned: &[String],
    row: Option<&RegistryRow>,
    own_networks: &[PrivateSubnet],
) -> DirectAddresses {
    let learned = learned.iter().filter_map(|address| {
        let socket = SocketAddr::from_str(address).ok()?;
        let kind = if is_global_unicast(socket.ip()) {
            CandidateKind::Public
        } else {
            CandidateKind::Lan
        };
        dialable(kind, Some(address), own_networks)
    });
    let candidates = |kind| {
        row.into_iter()
            .flat_map(|row| &row.candidates)
            .filter(move |candidate| candidate.kind == kind)
    };
    let listed = |kind| {
        candidates(kind).filter_map(|candidate| {
            dialable(candidate.kind, candidate.addr.as_deref(), own_networks)
        })
    };
    let near = learned
        .chain(listed(CandidateKind::Lan))
        .chain(listed(CandidateKind::Public));
    let in_private_network = own_networks
        .iter()
        .any(|own| is_private_lan_ip(own.network()));
    let routed = candidates(CandidateKind::Lan)
        .filter(|candidate| {
            in_private_network && candidate.provenance == CandidateProvenance::SelfReported
        })
        .filter_map(|candidate| routed_address(candidate.addr.as_deref()?, own_networks));
    let mut own_networks = own_networks.to_vec();
    own_networks.sort_unstable_by_key(|own| (own.network, own.prefix_len));
    own_networks.dedup();
    DirectAddresses {
        near: each_once(near),
        routed: each_once(routed),
        own_networks,
    }
}

fn each_once(sockets: impl Iterator<Item = SocketAddr>) -> Vec<String> {
    let mut addresses = Vec::new();
    for socket in sockets {
        let address = socket.to_string();
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    addresses
}

/// A private address whose only fault is that this device isn't in its network.
fn routed_address(address: &str, own_networks: &[PrivateSubnet]) -> Option<SocketAddr> {
    let socket = SocketAddr::from_str(address).ok()?;
    // No router leads into a tailnet that this device isn't part of. If it is
    // part of it, the address is near.
    if is_tailnet_ip(socket.ip()) {
        return None;
    }
    let verdict = classify_address(CandidateKind::Lan, Some(address), true, own_networks);
    (verdict == Err(CandidateRejectReason::NotOwnPrivateSubnet)).then_some(socket)
}

fn dialable(
    kind: CandidateKind,
    address: Option<&str>,
    own_networks: &[PrivateSubnet],
) -> Option<SocketAddr> {
    if kind == CandidateKind::Lan {
        let socket = SocketAddr::from_str(address?).ok()?;
        // A Tailscale interface has an address of its own but no network around
        // it, so sharing a tailnet shows only in having such an address.
        if is_tailnet_ip(socket.ip()) {
            let in_tailnet = own_networks.iter().any(|own| is_tailnet_ula(own.network()));
            return (in_tailnet && socket.port() != 0).then_some(socket);
        }
    }
    classify_address(kind, address, true, own_networks).ok()?
}

/// An address that Tailscale gives to a device. Phone companies use the same
/// IPv4 range behind their NAT, so an IPv4 address alone proves no tailnet.
fn is_tailnet_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if ipv4_in(v4, Ipv4Addr::new(100, 64, 0, 0), 10))
        || is_tailnet_ula(ip)
}

fn is_tailnet_ula(ip: IpAddr) -> bool {
    const TAILNET: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0);
    matches!(ip, IpAddr::V6(v6) if ipv6_in(v6, TAILNET, 48))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialAttempt {
    pub kind: CandidateKind,
    pub provenance: CandidateProvenance,
    pub addr: Option<SocketAddr>,
    pub budget_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialPlan {
    attempts: Vec<DialAttempt>,
}

impl DialPlan {
    pub fn new(
        candidates: &[Candidate],
        peer_verified: bool,
        own_private_subnets: &[PrivateSubnet],
        per_candidate_budget_ms: u64,
    ) -> Self {
        let mut lan = Vec::new();
        let mut public = Vec::new();
        let mut relay = Vec::new();
        for candidate in candidates {
            if let CandidateDisposition::Accepted(accepted) =
                classify_candidate(candidate, peer_verified, own_private_subnets)
            {
                let attempt = DialAttempt {
                    kind: accepted.kind,
                    provenance: accepted.provenance,
                    addr: accepted.addr,
                    budget_ms: per_candidate_budget_ms,
                };
                match accepted.kind {
                    CandidateKind::Lan => lan.push(attempt),
                    CandidateKind::Public => public.push(attempt),
                    CandidateKind::Relay => relay.push(attempt),
                }
            }
        }
        public.sort_by_key(|attempt| match attempt.provenance {
            CandidateProvenance::Observed => 0,
            CandidateProvenance::SelfReported => 1,
        });
        let mut attempts = Vec::new();
        for attempt in [lan, public, relay].into_iter().flatten() {
            if !attempts
                .iter()
                .any(|prior: &DialAttempt| prior.kind == attempt.kind && prior.addr == attempt.addr)
            {
                attempts.push(attempt);
            }
        }
        Self { attempts }
    }

    pub fn attempts(&self) -> &[DialAttempt] {
        &self.attempts
    }
}

pub fn lower_pubkey_initiates(local: PublicKey, peer: PublicKey) -> bool {
    local < peer
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCandidate {
    pub connection_attempt_id_hex: Option<String>,
    pub initiator_pubkey: PublicKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionWinner {
    First,
    Second,
}

pub fn choose_session_winner(
    first: &SessionCandidate,
    second: &SessionCandidate,
) -> Result<SessionWinner, PolicyError> {
    if let (Some(first_id), Some(second_id)) = (
        first.connection_attempt_id_hex.as_deref(),
        second.connection_attempt_id_hex.as_deref(),
    ) {
        let first_bytes = decode_attempt_id(first_id)?;
        let second_bytes = decode_attempt_id(second_id)?;
        if first_bytes != second_bytes {
            return Ok(if first_bytes < second_bytes {
                SessionWinner::First
            } else {
                SessionWinner::Second
            });
        }
    }

    Ok(if first.initiator_pubkey <= second.initiator_pubkey {
        SessionWinner::First
    } else {
        SessionWinner::Second
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTombstoneRecord {
    pub x25519_pubkey_hex: String,
    pub enrollment_id: String,
    /// The revoke-only tombstone counter.  It is not the supersession order.
    pub generation: DecimalString,
    /// A missing supersession generation marks a legacy tombstone. Treat that
    /// tombstone as permanently enforced because it has no generation at which
    /// it can be cleared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersession_generation: Option<DecimalString>,
    pub issued_at_ms: DecimalString,
}

impl From<&Tombstone> for LocalTombstoneRecord {
    fn from(value: &Tombstone) -> Self {
        Self {
            x25519_pubkey_hex: value.x25519_pubkey_hex.clone(),
            enrollment_id: value.enrollment_id.clone(),
            generation: value.generation.clone(),
            supersession_generation: value.supersession_generation.clone(),
            issued_at_ms: value.issued_at_ms.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    InvalidSubnet,
    InvalidAttemptId,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSubnet => write!(f, "invalid private subnet"),
            Self::InvalidAttemptId => write!(
                f,
                "connection_attempt_id must be 16 raw bytes encoded as 32 lowercase hex chars"
            ),
        }
    }
}

impl std::error::Error for PolicyError {}

fn decode_attempt_id(raw: &str) -> Result<[u8; 16], PolicyError> {
    // The hello parser already refuses an uppercase id, so this only keeps the
    // two in agreement: `hex::decode` alone would accept either case.
    if raw.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(PolicyError::InvalidAttemptId);
    }
    let bytes = hex::decode(raw).map_err(|_| PolicyError::InvalidAttemptId)?;
    bytes.try_into().map_err(|_| PolicyError::InvalidAttemptId)
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ipv4_in(ip, Ipv4Addr::new(10, 0, 0, 0), 8)
                || ipv4_in(ip, Ipv4Addr::new(172, 16, 0, 0), 12)
                || ipv4_in(ip, Ipv4Addr::new(192, 168, 0, 0), 16)
        }
        IpAddr::V6(ip) => ipv6_in(ip, Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    }
}

// IANA IPv4/IPv6 Special-Purpose Address Registries. Public rendezvous
// candidates must stay outside every listed prefix.
const IANA_SPECIAL_USE_IPV4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 31, 196, 0), 24),
    (Ipv4Addr::new(192, 52, 193, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(192, 175, 48, 0), 24),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

const IANA_SPECIAL_USE_IPV6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::UNSPECIFIED, 128),
    (Ipv6Addr::LOCALHOST, 128),
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
    (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0x100, 0, 0, 1, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x2620, 0x004f, 0x8000, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
    (Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

pub fn is_global_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !IANA_SPECIAL_USE_IPV4
            .iter()
            .any(|(network, prefix)| ipv4_in(ip, *network, *prefix)),
        IpAddr::V6(ip) => {
            // IPv6 global unicast is allocated from 2000::/3. Being absent from
            // the special-use registry alone does not make an address public.
            ipv6_in(ip, Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3)
                && !IANA_SPECIAL_USE_IPV6
                    .iter()
                    .any(|(network, prefix)| ipv6_in(ip, *network, *prefix))
        }
    }
}

fn valid_prefix(ip: IpAddr, prefix_len: u8) -> bool {
    match ip {
        IpAddr::V4(_) => prefix_len <= 32,
        IpAddr::V6(_) => prefix_len <= 128,
    }
}

fn normalize_network(ip: IpAddr, prefix_len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from(mask_v4(u32::from(ip), prefix_len))),
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(mask_v6(u128::from(ip), prefix_len))),
    }
}

fn contains_ip(network: IpAddr, prefix_len: u8, ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(network), IpAddr::V4(ip)) => {
            mask_v4(u32::from(network), prefix_len) == mask_v4(u32::from(ip), prefix_len)
        }
        (IpAddr::V6(network), IpAddr::V6(ip)) => {
            mask_v6(u128::from(network), prefix_len) == mask_v6(u128::from(ip), prefix_len)
        }
        _ => false,
    }
}

fn mask_v4(value: u32, prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        let mask = u32::MAX << (32 - prefix_len);
        value & mask
    }
}

fn mask_v6(value: u128, prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        let mask = u128::MAX << (128 - prefix_len);
        value & mask
    }
}

fn ipv4_in(ip: Ipv4Addr, network: Ipv4Addr, prefix_len: u8) -> bool {
    mask_v4(u32::from(ip), prefix_len) == mask_v4(u32::from(network), prefix_len)
}

fn ipv6_in(ip: Ipv6Addr, network: Ipv6Addr, prefix_len: u8) -> bool {
    mask_v6(u128::from(ip), prefix_len) == mask_v6(u128::from(network), prefix_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDED_SPECIAL_USE_IPV4: &[(Ipv4Addr, u8)] = &[
        (Ipv4Addr::new(192, 31, 196, 0), 24),
        (Ipv4Addr::new(192, 52, 193, 0), 24),
        (Ipv4Addr::new(192, 175, 48, 0), 24),
    ];
    const ADDED_SPECIAL_USE_IPV6: &[(Ipv6Addr, u8)] = &[
        (Ipv6Addr::new(0x100, 0, 0, 1, 0, 0, 0, 0), 64),
        (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
        (Ipv6Addr::new(0x2620, 0x004f, 0x8000, 0, 0, 0, 0, 0), 48),
        (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
        (Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0), 16),
    ];

    fn public_candidate(addr: String) -> Candidate {
        Candidate {
            kind: CandidateKind::Public,
            provenance: CandidateProvenance::Observed,
            addr: Some(addr),
            generation: DecimalString::from(1),
            observed_at_ms: DecimalString::from(1),
            expires_at_ms: DecimalString::from(2),
        }
    }

    fn computer(candidates: &[(CandidateKind, &str)]) -> RegistryRow {
        RegistryRow {
            x25519_pubkey_hex: "aa".repeat(32),
            ed25519_pubkey_hex: "bb".repeat(32),
            name: "Computer".into(),
            platform: "linux".into(),
            capabilities: Vec::new(),
            candidates: candidates
                .iter()
                .map(|(kind, addr)| Candidate {
                    kind: *kind,
                    provenance: CandidateProvenance::SelfReported,
                    addr: (!addr.is_empty()).then(|| (*addr).to_owned()),
                    ..public_candidate(String::new())
                })
                .collect(),
            last_seen_ms: DecimalString::from(1),
            online: false,
            reenrolled_after_tombstone: false,
            enrollment_id: String::new(),
            supersession_generation: None,
        }
    }

    fn networks(own: &[(&str, u8)]) -> Vec<PrivateSubnet> {
        own.iter()
            .map(|(address, prefix)| PrivateSubnet::new(address.parse().unwrap(), *prefix).unwrap())
            .collect()
    }

    #[test]
    fn a_phone_tries_only_addresses_that_can_reach_the_computer_from_here() {
        use CandidateKind::{Lan, Public, Relay};
        let row = computer(&[
            (Public, "1.1.1.1:7841"),
            (Lan, "192.168.1.20:7841"),
            (Lan, "10.0.0.20:7841"),
            (Lan, "100.101.102.103:7841"),
            (Lan, "[fd7a:115c:a1e0::20]:7841"),
            (Lan, "169.254.1.20:7841"),
            (Relay, ""),
        ]);
        let learned = ["192.168.1.20:7841".to_owned(), "127.0.0.1:7841".into()];
        let near = |own: &[(&str, u8)]| {
            let addresses = direct_addresses(&learned, Some(&row), &networks(own));
            addresses.near().to_vec()
        };

        // At home: the learned address first, and only once.
        assert_eq!(
            near(&[("192.168.1.5", 24)]),
            ["192.168.1.20:7841", "1.1.1.1:7841"]
        );
        // On mobile data. The phone company's own 100.64.0.0/10 is no tailnet.
        assert_eq!(near(&[("100.70.1.2", 10)]), ["1.1.1.1:7841"]);
        assert_eq!(near(&[]), ["1.1.1.1:7841"]);
        // With Tailscale, which gives the interface single addresses.
        assert_eq!(
            near(&[("100.70.1.2", 32), ("fd7a:115c:a1e0::5", 128)]),
            [
                "100.101.102.103:7841",
                "[fd7a:115c:a1e0::20]:7841",
                "1.1.1.1:7841"
            ]
        );
    }

    #[test]
    fn learned_addresses_work_without_a_row_and_a_bad_one_is_left_out() {
        let learned = [
            "1.1.1.1:7841",
            "no address",
            "192.168.1.20:0",
            "100.64.0.9:0",
            "192.168.1.255:7841",
            "192.168.1.20:7841",
        ]
        .map(str::to_owned);
        let own = networks(&[("192.168.1.5", 24), ("fd7a:115c:a1e0::5", 128)]);
        assert_eq!(
            all(&direct_addresses(&learned, None, &own)),
            ["1.1.1.1:7841", "192.168.1.20:7841"]
        );
        assert!(direct_addresses(&[], None, &own).is_empty());
    }

    fn all(addresses: &DirectAddresses) -> Vec<&str> {
        addresses.iter().collect()
    }

    #[test]
    fn addresses_in_other_private_networks_come_last() {
        use CandidateKind::{Lan, Public};
        let row = computer(&[
            (Lan, "10.0.0.20:7841"),
            (Lan, "192.168.1.20:7841"),
            (Lan, "10.0.0.20:7841"),
            (Lan, "[fd12:3456:789a::20]:7841"),
            (Public, "1.1.1.1:7841"),
        ]);
        let addresses = direct_addresses(&[], Some(&row), &networks(&[("192.168.1.5", 24)]));
        let (near, routed) = (
            ["192.168.1.20:7841", "1.1.1.1:7841"],
            ["10.0.0.20:7841", "[fd12:3456:789a::20]:7841"],
        );
        assert_eq!(addresses.near(), near);
        assert_eq!(addresses.routed(), routed);
        assert_eq!(all(&addresses), [near, routed].concat());
        assert!(!addresses.is_empty());

        // A computer that has no other address is still worth a try.
        let row = computer(&[(Lan, "10.0.0.20:7841")]);
        let addresses = direct_addresses(&[], Some(&row), &networks(&[("192.168.1.5", 24)]));
        assert!(!addresses.is_empty());
        assert_eq!(all(&addresses), ["10.0.0.20:7841"]);
    }

    #[test]
    fn routed_addresses_need_a_private_network_or_a_tailnet_here() {
        let row = computer(&[(CandidateKind::Lan, "10.0.0.20:7841")]);
        let routed = |own: &[(&str, u8)]| {
            let addresses = direct_addresses(&[], Some(&row), &networks(own));
            addresses.routed().len()
        };
        let cases: [(&[(&str, u8)], usize); 6] = [
            // On mobile data, also behind the phone company's own NAT.
            (&[], 0),
            (&[("100.70.1.2", 10)], 0),
            (&[("1.1.1.5", 24), ("fe80::5", 64), ("127.0.0.1", 8)], 0),
            (&[("172.16.4.5", 24)], 1),
            (&[("fd12:3456:789a::5", 64)], 1),
            (&[("fd7a:115c:a1e0::5", 128)], 1),
        ];
        for (own, expected) in cases {
            assert_eq!(routed(own), expected, "{own:?}");
        }
    }

    #[test]
    fn only_the_computers_own_lan_rows_are_routed() {
        let own = networks(&[("192.168.1.5", 24)]);
        let learned = ["10.0.0.20:7841".to_owned()];
        assert!(direct_addresses(&learned, None, &own).is_empty());
        let mut row = computer(&[(CandidateKind::Public, "10.0.0.20:7841")]);
        assert!(direct_addresses(&learned, Some(&row), &own).is_empty());

        row = computer(&[(CandidateKind::Lan, "10.0.0.20:7841")]);
        let listed = direct_addresses(&learned, Some(&row), &own);
        assert_eq!(listed.routed(), learned);
        assert!(listed.near().is_empty());

        row.candidates[0].provenance = CandidateProvenance::Observed;
        assert!(direct_addresses(&learned, Some(&row), &own).is_empty());
    }

    #[test]
    fn what_cannot_be_a_computers_address_is_not_routed_either() {
        let own = networks(&[("192.168.1.5", 24), ("10.1.0.5", 16)]);
        for address in [
            // Tailscale, which this device doesn't have.
            "100.101.102.103:7841",
            "[fd7a:115c:a1e0::20]:7841",
            // The network and broadcast addresses of the own networks.
            "192.168.1.0:7841",
            "192.168.1.255:7841",
            "10.1.255.255:7841",
            // Loopback, link-local, multicast, unspecified, broadcast.
            "127.0.0.1:7841",
            "[::1]:7841",
            "169.254.1.1:7841",
            "[fe80::1]:7841",
            "224.0.0.1:7841",
            "[ff02::1]:7841",
            "0.0.0.0:7841",
            "255.255.255.255:7841",
            // Not a LAN address, or no address at all.
            "1.1.1.1:7841",
            "10.0.0.20:0",
            "10.0.0.20",
            "computer.example:7841",
        ] {
            let row = computer(&[(CandidateKind::Lan, address)]);
            let addresses = direct_addresses(&[], Some(&row), &own);
            assert!(addresses.is_empty(), "{address}: {addresses:?}");
        }
    }

    #[test]
    fn equal_addresses_from_another_network_differ() {
        let row = computer(&[(CandidateKind::Public, "1.1.1.1:7841")]);
        let from = |own: &[(&str, u8)]| direct_addresses(&[], Some(&row), &networks(own));
        let home = from(&[("192.168.1.5", 24), ("10.0.0.5", 8)]);
        // Neither the order of the interfaces nor the own address matters.
        assert_eq!(
            home,
            from(&[("10.0.0.6", 8), ("192.168.1.9", 24), ("192.168.1.5", 24)])
        );
        let elsewhere = from(&[("192.168.7.5", 24)]);
        assert_eq!(all(&home), all(&elsewhere));
        assert_ne!(home, elsewhere);

        let plain = DirectAddresses::from(vec!["1.1.1.1:7841".to_owned()]);
        assert_eq!(all(&plain), all(&home));
        assert!(plain.own_networks().is_empty() && plain.routed().is_empty());
    }

    fn assert_public_rejected(ip: IpAddr) {
        let addr = match ip {
            IpAddr::V4(ip) => format!("{ip}:7841"),
            IpAddr::V6(ip) => format!("[{ip}]:7841"),
        };
        assert_eq!(
            classify_candidate(&public_candidate(addr), true, &[]),
            CandidateDisposition::Rejected(CandidateRejectReason::NotGlobalUnicast),
            "special-use address {ip} was accepted as public"
        );
    }

    #[test]
    fn added_iana_special_use_prefix_boundaries_are_not_public() {
        for &(network, prefix_len) in ADDED_SPECIAL_USE_IPV4 {
            let first = u32::from(network);
            let host_mask = u32::MAX >> prefix_len;
            let last = first | host_mask;
            let interior = first + (host_mask / 2).max(1);
            for value in [first, interior, last] {
                assert_public_rejected(IpAddr::V4(Ipv4Addr::from(value)));
            }
        }

        for &(network, prefix_len) in ADDED_SPECIAL_USE_IPV6 {
            let first = u128::from(network);
            let host_mask = u128::MAX >> prefix_len;
            let last = first | host_mask;
            let interior = first + (host_mask / 2).max(1);
            for value in [first, interior, last] {
                assert_public_rejected(IpAddr::V6(Ipv6Addr::from(value)));
            }
        }
    }

    #[test]
    fn public_v6_candidate_requires_global_unicast_scope() {
        let global = public_candidate("[2606:4700::1]:7841".into());
        let site_local = public_candidate("[fec0::1]:7841".into());
        for peer_verified in [false, true] {
            assert!(matches!(
                classify_candidate(&global, peer_verified, &[]),
                CandidateDisposition::Accepted(_)
            ));
            assert_eq!(
                classify_candidate(&site_local, peer_verified, &[]),
                CandidateDisposition::Rejected(CandidateRejectReason::NotGlobalUnicast)
            );
        }
    }

    #[test]
    fn public_candidate_rejects_port_zero() {
        assert_eq!(
            classify_candidate(&public_candidate("203.1.1.1:0".to_string()), true, &[]),
            CandidateDisposition::Rejected(CandidateRejectReason::InvalidAddress)
        );
    }
}

#[cfg(test)]
mod multi_lan_tests {
    use super::*;

    fn lan_candidate(addr: &str) -> Candidate {
        Candidate {
            kind: CandidateKind::Lan,
            provenance: CandidateProvenance::SelfReported,
            addr: Some(addr.into()),
            generation: 1.into(),
            observed_at_ms: 1.into(),
            expires_at_ms: 1000.into(),
        }
    }

    #[test]
    fn lan_policy_accepts_any_observed_private_interface_and_refuses_unverified() {
        let subnets = [
            PrivateSubnet::new("192.168.1.0".parse().unwrap(), 24).unwrap(),
            PrivateSubnet::new("10.20.0.0".parse().unwrap(), 16).unwrap(),
            PrivateSubnet::new("fd12:3456:789a::".parse().unwrap(), 64).unwrap(),
        ];
        for addr in [
            "192.168.1.20:7841",
            "10.20.4.8:7841",
            "[fd12:3456:789a::20]:7841",
        ] {
            let candidate = lan_candidate(addr);
            assert_eq!(
                DialPlan::new(std::slice::from_ref(&candidate), true, &subnets, 500)
                    .attempts()
                    .len(),
                1,
                "verified candidate on an observed private interface must be dialable: {addr}"
            );
            assert!(
                DialPlan::new(&[candidate], false, &subnets, 500)
                    .attempts()
                    .is_empty(),
                "unverified LAN candidate must be refused"
            );
        }
        for addr in [
            "192.168.2.20:7841",
            "10.21.4.8:7841",
            "[fd12:3456:789b::20]:7841",
            "127.0.0.1:7841",
            "169.254.1.1:7841",
            "224.0.0.1:7841",
            "[fe80::1]:7841",
            "[ff02::1]:7841",
            "8.8.8.8:7841",
        ] {
            assert!(
                DialPlan::new(&[lan_candidate(addr)], true, &subnets, 500)
                    .attempts()
                    .is_empty(),
                "off-subnet or non-private LAN candidate must be refused: {addr}"
            );
        }
    }

    #[test]
    fn lan_policy_refuses_network_and_broadcast_but_keeps_point_to_point_hosts() {
        let subnet = PrivateSubnet::new("192.168.1.0".parse().unwrap(), 24).unwrap();
        for addr in ["192.168.1.0:7841", "192.168.1.255:7841"] {
            assert!(
                DialPlan::new(
                    &[lan_candidate(addr)],
                    true,
                    std::slice::from_ref(&subnet),
                    500
                )
                .attempts()
                .is_empty(),
                "network and broadcast addresses are not dialable: {addr}"
            );
        }
        for (network, prefix, addr) in [
            ("10.0.0.0", 31, "10.0.0.0:7841"),
            ("10.0.0.1", 31, "10.0.0.1:7841"),
            ("10.0.0.2", 32, "10.0.0.2:7841"),
        ] {
            let subnet = PrivateSubnet::new(network.parse().unwrap(), prefix).unwrap();
            assert_eq!(
                DialPlan::new(&[lan_candidate(addr)], true, &[subnet], 500)
                    .attempts()
                    .len(),
                1
            );
        }
    }

    #[test]
    fn dial_plan_deduplicates_equivalent_candidates() {
        let make = |provenance| Candidate {
            kind: CandidateKind::Public,
            provenance,
            addr: Some("8.8.8.8:7841".into()),
            generation: 1.into(),
            observed_at_ms: 1.into(),
            expires_at_ms: 1000.into(),
        };
        let plan = DialPlan::new(
            &[
                make(CandidateProvenance::SelfReported),
                make(CandidateProvenance::Observed),
                make(CandidateProvenance::Observed),
            ],
            true,
            &[],
            500,
        );
        assert_eq!(
            plan.attempts().len(),
            1,
            "equivalent addresses must not dial repeatedly"
        );
        assert_eq!(plan.attempts()[0].provenance, CandidateProvenance::Observed);
    }

    #[test]
    fn rendezvous_candidates_accept_verified_same_lan_and_reject_other_lans() {
        let subnets = [
            PrivateSubnet::new("10.0.0.0".parse().unwrap(), 24).unwrap(),
            PrivateSubnet::new("192.168.1.0".parse().unwrap(), 24).unwrap(),
        ];
        let candidates: Vec<_> = ["10.0.0.20:7841", "192.168.1.20:7841", "192.168.2.20:7841"]
            .into_iter()
            .map(|addr| Candidate {
                kind: CandidateKind::Lan,
                provenance: CandidateProvenance::SelfReported,
                addr: Some(addr.into()),
                generation: DecimalString::from(1),
                observed_at_ms: DecimalString::from(1),
                expires_at_ms: DecimalString::from(1000),
            })
            .collect();
        let plan = DialPlan::new(&candidates, true, &subnets, 500);
        assert_eq!(
            plan.attempts()
                .iter()
                .map(|a| a.addr.unwrap().to_string())
                .collect::<Vec<_>>(),
            ["10.0.0.20:7841", "192.168.1.20:7841"],
            "every matching local interface must be considered"
        );
        assert!(DialPlan::new(&candidates, false, &subnets, 500)
            .attempts()
            .is_empty());
        assert!(DialPlan::new(&candidates, true, &[], 500)
            .attempts()
            .is_empty());
    }
}

#[cfg(test)]
mod attempt_id_tests;
