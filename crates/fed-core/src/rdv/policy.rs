//! rdv-wire dial policy, candidate hygiene, duplicate-session arbitration, and
//! local tombstone helpers.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};

use serde::{Deserialize, Serialize};

use crate::identity::PublicKey;

use super::message::{Candidate, CandidateKind, CandidateProvenance, DecimalString, Tombstone};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateSubnet {
    pub network: IpAddr,
    pub prefix_len: u8,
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

    pub fn contains(&self, ip: IpAddr) -> bool {
        contains_ip(self.network, self.prefix_len, ip)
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
    own_private_subnet: Option<&PrivateSubnet>,
) -> CandidateDisposition {
    match candidate.kind {
        CandidateKind::Relay => {
            if candidate.addr.is_some() {
                CandidateDisposition::Rejected(CandidateRejectReason::UnexpectedAddress)
            } else {
                CandidateDisposition::Accepted(AcceptedCandidate {
                    kind: CandidateKind::Relay,
                    provenance: candidate.provenance,
                    addr: None,
                })
            }
        }
        CandidateKind::Lan => {
            if !peer_verified {
                return CandidateDisposition::Rejected(
                    CandidateRejectReason::UnverifiedPeerLanBlocked,
                );
            }
            let Some(addr) = candidate.addr.as_deref() else {
                return CandidateDisposition::Rejected(CandidateRejectReason::MissingAddress);
            };
            let Ok(socket) = SocketAddr::from_str(addr) else {
                return CandidateDisposition::Rejected(CandidateRejectReason::InvalidAddress);
            };
            if !is_private_lan_ip(socket.ip()) {
                return CandidateDisposition::Rejected(CandidateRejectReason::NotPrivateLan);
            }
            let Some(subnet) = own_private_subnet else {
                return CandidateDisposition::Rejected(CandidateRejectReason::NotOwnPrivateSubnet);
            };
            if !subnet.contains(socket.ip()) {
                return CandidateDisposition::Rejected(CandidateRejectReason::NotOwnPrivateSubnet);
            }
            CandidateDisposition::Accepted(AcceptedCandidate {
                kind: CandidateKind::Lan,
                provenance: candidate.provenance,
                addr: Some(socket),
            })
        }
        CandidateKind::Public => {
            let Some(addr) = candidate.addr.as_deref() else {
                return CandidateDisposition::Rejected(CandidateRejectReason::MissingAddress);
            };
            let Ok(socket) = SocketAddr::from_str(addr) else {
                return CandidateDisposition::Rejected(CandidateRejectReason::InvalidAddress);
            };
            if !is_global_unicast(socket.ip()) {
                return CandidateDisposition::Rejected(CandidateRejectReason::NotGlobalUnicast);
            }
            CandidateDisposition::Accepted(AcceptedCandidate {
                kind: CandidateKind::Public,
                provenance: candidate.provenance,
                addr: Some(socket),
            })
        }
    }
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
    index: usize,
}

impl DialPlan {
    pub fn new(
        candidates: &[Candidate],
        peer_verified: bool,
        own_private_subnet: Option<&PrivateSubnet>,
        per_candidate_budget_ms: u64,
    ) -> Self {
        let mut lan = Vec::new();
        let mut public = Vec::new();
        let mut relay = Vec::new();
        for candidate in candidates {
            if let CandidateDisposition::Accepted(accepted) =
                classify_candidate(candidate, peer_verified, own_private_subnet)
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
        let attempts = [lan, public, relay].concat();
        Self { attempts, index: 0 }
    }

    pub fn current(&self) -> Option<&DialAttempt> {
        self.attempts.get(self.index)
    }

    pub fn advance_after_failure(&mut self) -> Option<&DialAttempt> {
        if self.index < self.attempts.len() {
            self.index += 1;
        }
        self.current()
    }

    pub fn remaining_attempts(&self) -> usize {
        self.attempts.len().saturating_sub(self.index)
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
    pub is_rekey_replacement: bool,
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
    match (first.is_rekey_replacement, second.is_rekey_replacement) {
        (true, false) => return Ok(SessionWinner::First),
        (false, true) => return Ok(SessionWinner::Second),
        _ => {}
    }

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
    pub generation: DecimalString,
    pub issued_at_ms: DecimalString,
}

impl LocalTombstoneRecord {
    pub fn forbids_pubkey(&self, pubkey: PublicKey) -> bool {
        self.x25519_pubkey_hex == pubkey.to_hex()
    }
}

impl From<&Tombstone> for LocalTombstoneRecord {
    fn from(value: &Tombstone) -> Self {
        Self {
            x25519_pubkey_hex: value.x25519_pubkey_hex.clone(),
            enrollment_id: value.enrollment_id.clone(),
            generation: value.generation.clone(),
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
        IpAddr::V6(ip) => ipv6_in(ip, Ipv6Addr::from(0xfc00u128), 7),
    }
}

pub fn is_global_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ![
            (Ipv4Addr::new(0, 0, 0, 0), 8),
            (Ipv4Addr::new(10, 0, 0, 0), 8),
            (Ipv4Addr::new(100, 64, 0, 0), 10),
            (Ipv4Addr::new(127, 0, 0, 0), 8),
            (Ipv4Addr::new(169, 254, 0, 0), 16),
            (Ipv4Addr::new(172, 16, 0, 0), 12),
            (Ipv4Addr::new(192, 0, 0, 0), 24),
            (Ipv4Addr::new(192, 0, 2, 0), 24),
            (Ipv4Addr::new(192, 88, 99, 0), 24),
            (Ipv4Addr::new(192, 168, 0, 0), 16),
            (Ipv4Addr::new(198, 18, 0, 0), 15),
            (Ipv4Addr::new(198, 51, 100, 0), 24),
            (Ipv4Addr::new(203, 0, 113, 0), 24),
            (Ipv4Addr::new(224, 0, 0, 0), 4),
            (Ipv4Addr::new(240, 0, 0, 0), 4),
        ]
        .iter()
        .any(|(network, prefix)| ipv4_in(ip, *network, *prefix)),
        IpAddr::V6(ip) => ![
            (Ipv6Addr::UNSPECIFIED, 128),
            (Ipv6Addr::LOCALHOST, 128),
            (
                Ipv6Addr::from(0x0000_0000_0000_0000_0000_ffff_0000_0000u128),
                96,
            ),
            (
                Ipv6Addr::from(0x0064_ff9b_0000_0000_0000_0000_0000_0000u128),
                96,
            ),
            (
                Ipv6Addr::from(0x0064_ff9b_0001_0000_0000_0000_0000_0000u128),
                48,
            ),
            (
                Ipv6Addr::from(0x0100_0000_0000_0000_0000_0000_0000_0000u128),
                64,
            ),
            (
                Ipv6Addr::from(0x2001_0000_0000_0000_0000_0000_0000_0000u128),
                23,
            ),
            (
                Ipv6Addr::from(0x2001_0db8_0000_0000_0000_0000_0000_0000u128),
                32,
            ),
            (
                Ipv6Addr::from(0xfc00_0000_0000_0000_0000_0000_0000_0000u128),
                7,
            ),
            (
                Ipv6Addr::from(0xfe80_0000_0000_0000_0000_0000_0000_0000u128),
                10,
            ),
            (
                Ipv6Addr::from(0xff00_0000_0000_0000_0000_0000_0000_0000u128),
                8,
            ),
        ]
        .iter()
        .any(|(network, prefix)| ipv6_in(ip, *network, *prefix)),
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
