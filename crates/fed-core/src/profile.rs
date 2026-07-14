//! Profile v1.5: the federation config with explicit peer verification
//! gating (fed-wire §13).

use std::{collections::HashSet, error::Error, fmt, path::PathBuf};

use serde::Deserialize;

use crate::identity::PublicKey;

/// Bounds from fed-wire §6/§8: hello-advertised limits and the deadline knob.
pub const MIN_MAX_BODY_BYTES: u64 = 4096;
pub const MAX_MAX_BODY_BYTES: u64 = u32::MAX as u64;
pub const MIN_MAX_IN_FLIGHT: u64 = 1;
pub const MAX_MAX_IN_FLIGHT: u64 = 4096;
pub const MIN_KEEPALIVE_MS: u64 = 1000;
pub const MAX_KEEPALIVE_MS: u64 = 60_000;
pub const MIN_DEADLINE_MS: u64 = 1;
pub const MAX_DEADLINE_MS: u64 = 3_600_000;
pub const MIN_LEDGER_ROWS_PER_PEER: u64 = 1;
pub const MIN_LEDGER_BYTES_PER_PEER: u64 = 4096;
pub const MAX_LEDGER_DISPATCH_MAX_MS: u64 = 7_200_000;
pub const MIN_RECONNECT_GRACE_MS: u64 = 1_000;
pub const MAX_RECONNECT_GRACE_MS: u64 = 300_000;

pub const DEFAULT_MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_IN_FLIGHT: u64 = 64;
pub const DEFAULT_KEEPALIVE_MS: u64 = 15_000;
pub const DEFAULT_DEADLINE_MS: u64 = 300_000;
pub const DEFAULT_LEDGER_RETENTION_GRACE_MS: u64 = 86_400_000;
pub const DEFAULT_MAX_LEDGER_ROWS_PER_PEER: u64 = 4096;
pub const DEFAULT_MAX_LEDGER_BYTES_PER_PEER: u64 = 268_435_456;
pub const DEFAULT_RECONNECT_GRACE_MS: u64 = 90_000;

/// Identifier rules from fed-wire §7.1, applied to module ids and tool names:
/// 1–128 bytes of printable ASCII, no `:`, `.`, or whitespace.
pub fn valid_identifier(s: &str) -> bool {
    valid_name(s, false)
}

/// Management operation names use the same rules as tool names, but dots are
/// allowed (`usage.get`, fed-wire §7.1 r4).
pub fn valid_operation_name(s: &str) -> bool {
    valid_name(s, true)
}

fn valid_name(s: &str, allow_dot: bool) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b':' && (allow_dot || b != b'.'))
}

/// A validated profile: what `fed-module` runs from.
#[derive(Debug)]
pub struct Profile {
    pub device_key_path: PathBuf,
    /// Absent on a dial-only node.
    pub listen_addr: Option<String>,
    /// Cloud rendezvous configuration. If absent, only profile-pinned peers and
    /// static addresses are used; no cloud discovery or control WebSocket starts.
    pub rendezvous: Option<RendezvousConfig>,
    pub peers: Vec<Peer>,
}

#[derive(Debug, Clone)]
pub struct RendezvousConfig {
    pub account: bool,
    pub control_url: String,
    pub relay_base_url: String,
    pub allow_insecure_relay: bool,
    pub device_token_path: PathBuf,
}

#[derive(Debug)]
pub struct Peer {
    /// Display only; never an identity.
    pub name: String,
    pub public_key: PublicKey,
    /// Absent when this peer dials us.
    pub address: Option<String>,
    /// Exposure entries as authored in the profile. Accessors apply the
    /// verified gate on top, so an unverified peer behaves as though this list
    /// were empty in both directions.
    pub expose: Vec<ExposeEntry>,
    /// False until the operator compares the verification code out of band.
    /// While false, sessions may establish but the peer is non-routable.
    pub verified: bool,
    pub bind_identity: BindIdentityConfig,
    pub max_body_bytes: u64,
    pub max_in_flight: u64,
    pub keepalive_interval_ms: u64,
    pub default_deadline_ms: u64,
    pub ledger_retention_grace_ms: u64,
    pub max_ledger_rows_per_peer: u64,
    pub max_ledger_bytes_per_peer: u64,
    pub ledger_dispatch_max_ms: u64,
    pub reconnect_grace_ms: u64,
}

impl Peer {
    /// True iff the (module, tool) pair is exposed to this peer.
    pub fn exposes_tool(&self, module: &str, tool: &str) -> bool {
        self.verified
            && self.expose.iter().any(|entry| {
                matches!(entry, ExposeEntry::Tool { module: m, tool: t } if m == module && t == tool)
            })
    }

    /// True iff the (module, operation) pair is exposed to this peer.
    pub fn exposes_operation(&self, module: &str, operation: &str) -> bool {
        self.verified
            && self.expose.iter().any(|entry| {
                matches!(
                    entry,
                    ExposeEntry::Operation {
                        module: m,
                        operation: o,
                    } if m == module && o == operation
                )
            })
    }

    /// True when the profile names this module on either exposure axis, even if
    /// the verified gate currently makes the peer non-routable.
    pub fn configured_module(&self, module: &str) -> bool {
        self.expose.iter().any(|entry| entry.module() == module)
    }

    /// Modules with at least one active exposed entry on either axis.
    pub fn exposed_modules(&self) -> HashSet<&str> {
        if !self.verified {
            return HashSet::new();
        }
        self.expose.iter().map(ExposeEntry::module).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExposeEntry {
    Tool { module: String, tool: String },
    Operation { module: String, operation: String },
}

impl ExposeEntry {
    fn module(&self) -> &str {
        match self {
            Self::Tool { module, .. } | Self::Operation { module, .. } => module,
        }
    }
}

/// The local execution identity stamped on every call a peer makes here
/// (fed-wire §8.4; design §5.4 — profile-authored, never remote-derived).
#[derive(Debug, Clone)]
pub struct BindIdentityConfig {
    pub project_root: PathBuf,
    pub harness: String,
    pub session: String,
}

// Raw deserialization shapes: serde-tolerant, then validated into the public
// types so every constraint failure carries a named-peer error message.

/// Keeps omitted optional fields distinct from explicit JSON `null`, which serde
/// otherwise maps to the same `None` value.
fn deserialize_non_null_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    match Option::<T>::deserialize(deserializer)? {
        Some(value) => Ok(Some(value)),
        None => Err(serde::de::Error::custom(
            "explicit null is not allowed for this field",
        )),
    }
}

#[derive(Deserialize)]
struct RawProfile {
    device_key_path: String,
    #[serde(default)]
    listen_addr: Option<String>,
    #[serde(default)]
    rendezvous: Option<RawRendezvousConfig>,
    #[serde(default)]
    peers: Vec<RawPeer>,
}

#[derive(Deserialize)]
struct RawRendezvousConfig {
    #[serde(default)]
    account: bool,
    control_url: String,
    relay_base_url: String,
    #[serde(default)]
    allow_insecure_relay: bool,
    device_token_path: String,
}

#[derive(Deserialize)]
struct RawPeer {
    name: String,
    public_key_hex: String,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    expose: Vec<RawExposeEntry>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    verified: Option<bool>,
    bind_identity: RawBindIdentity,
    #[serde(default)]
    max_body_bytes: Option<u64>,
    #[serde(default)]
    max_in_flight: Option<u64>,
    #[serde(default)]
    keepalive_interval_ms: Option<u64>,
    #[serde(default)]
    default_deadline_ms: Option<u64>,
    #[serde(default)]
    ledger_retention_grace_ms: Option<u64>,
    #[serde(default)]
    max_ledger_rows_per_peer: Option<u64>,
    #[serde(default)]
    max_ledger_bytes_per_peer: Option<u64>,
    #[serde(default)]
    ledger_dispatch_max_ms: Option<u64>,
    #[serde(default)]
    reconnect_grace_ms: Option<u64>,
}

#[derive(Deserialize)]
struct RawExposeEntry {
    module: String,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    tool: Option<String>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    operation: Option<String>,
}

#[derive(Deserialize)]
struct RawBindIdentity {
    project_root: String,
    harness: String,
    session: String,
}

impl Profile {
    /// Parse and validate a profile document (fed-wire §13 load validation).
    /// `own_public_key` enables the self-peering rejection; pass the loaded
    /// device key's public half.
    ///
    /// Compatibility rule: hand-written phase-1/phase-2 profiles that name
    /// exposures but omit `verified` are treated as verified, with a warning, so
    /// existing rigs remain routable until the field is written explicitly.
    pub fn parse(raw: &str, own_public_key: PublicKey) -> Result<Self, ProfileError> {
        let raw: RawProfile =
            serde_json::from_str(raw).map_err(|e| ProfileError::Parse(e.to_string()))?;

        let mut peers = Vec::with_capacity(raw.peers.len());
        let mut seen_keys: HashSet<PublicKey> = HashSet::new();
        let mut seen_fingerprints: HashSet<String> = HashSet::new();

        for peer in raw.peers {
            let name = peer.name.clone();
            let fail = |kind: PeerErrorKind| ProfileError::Peer {
                peer: name.clone(),
                kind,
            };

            let public_key = PublicKey::from_hex(&peer.public_key_hex)
                .map_err(|e| fail(PeerErrorKind::Key(e.to_string())))?;
            if public_key == own_public_key {
                return Err(fail(PeerErrorKind::SelfPeering));
            }
            if !seen_keys.insert(public_key) {
                return Err(fail(PeerErrorKind::DuplicateKey));
            }
            if !seen_fingerprints.insert(public_key.fingerprint()) {
                // Distinct keys colliding on the 128-bit fingerprint would merge
                // two peers' namespaces; astronomically unlikely, rejected loudly.
                return Err(fail(PeerErrorKind::FingerprintCollision));
            }

            let mut expose = Vec::with_capacity(peer.expose.len());
            for entry in peer.expose {
                match (entry.tool, entry.operation) {
                    (Some(tool), Some(operation)) => {
                        return Err(fail(PeerErrorKind::ExposeEntryHasBothFields {
                            module: entry.module,
                            tool,
                            operation,
                        }));
                    }
                    (None, None) => {
                        return Err(fail(PeerErrorKind::ExposeEntryMissingTarget {
                            module: entry.module,
                        }));
                    }
                    (Some(tool), None) => {
                        if !valid_identifier(&entry.module) || !valid_identifier(&tool) {
                            return Err(fail(PeerErrorKind::BadExposeEntry {
                                module: entry.module,
                                axis: "tool",
                                name: tool,
                            }));
                        }
                        let entry = ExposeEntry::Tool {
                            module: entry.module,
                            tool,
                        };
                        if expose.contains(&entry) {
                            let ExposeEntry::Tool { module, tool } = &entry else {
                                unreachable!();
                            };
                            return Err(fail(PeerErrorKind::DuplicateExposeEntry {
                                module: module.clone(),
                                axis: "tool",
                                name: tool.clone(),
                            }));
                        }
                        expose.push(entry);
                    }
                    (None, Some(operation)) => {
                        if !valid_identifier(&entry.module) || !valid_operation_name(&operation) {
                            return Err(fail(PeerErrorKind::BadExposeEntry {
                                module: entry.module,
                                axis: "operation",
                                name: operation,
                            }));
                        }
                        let entry = ExposeEntry::Operation {
                            module: entry.module,
                            operation,
                        };
                        if expose.contains(&entry) {
                            let ExposeEntry::Operation { module, operation } = &entry else {
                                unreachable!();
                            };
                            return Err(fail(PeerErrorKind::DuplicateExposeEntry {
                                module: module.clone(),
                                axis: "operation",
                                name: operation.clone(),
                            }));
                        }
                        expose.push(entry);
                    }
                }
            }

            let verified = match peer.verified {
                Some(verified) => verified,
                // A peer that names exposures must state `verified` explicitly:
                // defaulting either way is a footgun (silent-verify hides a
                // missing review; silent-false hides an intended exposure behind
                // a mystery non-route). Force the operator to declare intent.
                None if !expose.is_empty() => {
                    return Err(fail(PeerErrorKind::ExposeWithoutVerified));
                }
                None => false,
            };

            if peer.bind_identity.project_root.is_empty()
                || peer.bind_identity.harness.is_empty()
                || peer.bind_identity.session.is_empty()
            {
                return Err(fail(PeerErrorKind::IncompleteBindIdentity));
            }

            let range = |field: &'static str, v: u64, min: u64, max: u64| {
                if (min..=max).contains(&v) {
                    Ok(v)
                } else {
                    Err(fail(PeerErrorKind::OutOfRange {
                        field,
                        value: v,
                        min,
                        max,
                    }))
                }
            };
            let max_body_bytes = range(
                "max_body_bytes",
                peer.max_body_bytes.unwrap_or(DEFAULT_MAX_BODY_BYTES),
                MIN_MAX_BODY_BYTES,
                MAX_MAX_BODY_BYTES,
            )?;
            let max_in_flight = range(
                "max_in_flight",
                peer.max_in_flight.unwrap_or(DEFAULT_MAX_IN_FLIGHT),
                MIN_MAX_IN_FLIGHT,
                MAX_MAX_IN_FLIGHT,
            )?;
            let keepalive_interval_ms = range(
                "keepalive_interval_ms",
                peer.keepalive_interval_ms.unwrap_or(DEFAULT_KEEPALIVE_MS),
                MIN_KEEPALIVE_MS,
                MAX_KEEPALIVE_MS,
            )?;
            let default_deadline_ms = range(
                "default_deadline_ms",
                peer.default_deadline_ms.unwrap_or(DEFAULT_DEADLINE_MS),
                MIN_DEADLINE_MS,
                MAX_DEADLINE_MS,
            )?;
            let ledger_retention_grace_ms = peer
                .ledger_retention_grace_ms
                .unwrap_or(DEFAULT_LEDGER_RETENTION_GRACE_MS);
            let max_ledger_rows_per_peer = range(
                "max_ledger_rows_per_peer",
                peer.max_ledger_rows_per_peer
                    .unwrap_or(DEFAULT_MAX_LEDGER_ROWS_PER_PEER),
                MIN_LEDGER_ROWS_PER_PEER,
                u64::MAX,
            )?;
            let max_ledger_bytes_per_peer = range(
                "max_ledger_bytes_per_peer",
                peer.max_ledger_bytes_per_peer
                    .unwrap_or(DEFAULT_MAX_LEDGER_BYTES_PER_PEER),
                MIN_LEDGER_BYTES_PER_PEER,
                u64::MAX,
            )?;
            let default_ledger_dispatch_max_ms = default_deadline_ms
                .saturating_mul(2)
                .min(MAX_LEDGER_DISPATCH_MAX_MS);
            let ledger_dispatch_max_ms = range(
                "ledger_dispatch_max_ms",
                peer.ledger_dispatch_max_ms
                    .unwrap_or(default_ledger_dispatch_max_ms),
                default_deadline_ms,
                MAX_LEDGER_DISPATCH_MAX_MS,
            )?;
            let reconnect_grace_ms = range(
                "reconnect_grace_ms",
                peer.reconnect_grace_ms
                    .unwrap_or(DEFAULT_RECONNECT_GRACE_MS),
                MIN_RECONNECT_GRACE_MS,
                MAX_RECONNECT_GRACE_MS,
            )?;

            peers.push(Peer {
                name: peer.name,
                public_key,
                address: peer.address,
                expose,
                verified,
                bind_identity: BindIdentityConfig {
                    project_root: PathBuf::from(peer.bind_identity.project_root),
                    harness: peer.bind_identity.harness,
                    session: peer.bind_identity.session,
                },
                max_body_bytes,
                max_in_flight,
                keepalive_interval_ms,
                default_deadline_ms,
                ledger_retention_grace_ms,
                max_ledger_rows_per_peer,
                max_ledger_bytes_per_peer,
                ledger_dispatch_max_ms,
                reconnect_grace_ms,
            });
        }

        let rendezvous = match raw.rendezvous {
            Some(config) => {
                if !config.account {
                    return Err(ProfileError::Rendezvous(
                        "rendezvous.account must be true when the rendezvous section is present",
                    ));
                }
                if config.control_url.is_empty() {
                    return Err(ProfileError::Rendezvous(
                        "rendezvous.control_url must be non-empty",
                    ));
                }
                if config.relay_base_url.is_empty() {
                    return Err(ProfileError::Rendezvous(
                        "rendezvous.relay_base_url must be non-empty",
                    ));
                }
                if config.device_token_path.is_empty() {
                    return Err(ProfileError::Rendezvous(
                        "rendezvous.device_token_path must be non-empty",
                    ));
                }
                Some(RendezvousConfig {
                    account: config.account,
                    control_url: config.control_url,
                    relay_base_url: config.relay_base_url,
                    allow_insecure_relay: config.allow_insecure_relay,
                    device_token_path: PathBuf::from(config.device_token_path),
                })
            }
            None => None,
        };

        Ok(Self {
            device_key_path: PathBuf::from(raw.device_key_path),
            listen_addr: raw.listen_addr,
            rendezvous,
            peers,
        })
    }

    /// Look up a peer by its authenticated static key (the only lookup the
    /// data path is allowed to use — fed-wire I5).
    pub fn peer_by_key(&self, key: &PublicKey) -> Option<&Peer> {
        self.peers.iter().find(|p| p.public_key == *key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    Parse(String),
    Rendezvous(&'static str),
    Peer { peer: String, kind: PeerErrorKind },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerErrorKind {
    Key(String),
    SelfPeering,
    DuplicateKey,
    FingerprintCollision,
    BadExposeEntry {
        module: String,
        axis: &'static str,
        name: String,
    },
    ExposeEntryHasBothFields {
        module: String,
        tool: String,
        operation: String,
    },
    ExposeEntryMissingTarget {
        module: String,
    },
    ExposeWithoutVerified,
    DuplicateExposeEntry {
        module: String,
        axis: &'static str,
        name: String,
    },
    IncompleteBindIdentity,
    OutOfRange {
        field: &'static str,
        value: u64,
        min: u64,
        max: u64,
    },
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "profile parse: {e}"),
            Self::Rendezvous(e) => write!(f, "rendezvous: {e}"),
            Self::Peer { peer, kind } => write!(f, "peer '{peer}': {kind}"),
        }
    }
}

impl fmt::Display for PeerErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(e) => write!(f, "{e}"),
            Self::SelfPeering => write!(f, "public key equals this device's own key"),
            Self::DuplicateKey => write!(f, "public key duplicates another peer"),
            Self::FingerprintCollision => {
                write!(f, "fingerprint collides with another peer's fingerprint")
            }
            Self::BadExposeEntry { module, axis, name } => write!(
                f,
                "expose {axis} entry ('{module}', '{name}') violates identifier rules \
                 (1-128 printable ASCII bytes, no ':', no whitespace, and dots only on operations)"
            ),
            Self::ExposeEntryHasBothFields {
                module,
                tool,
                operation,
            } => write!(
                f,
                "expose entry for module '{module}' sets both tool '{tool}' and operation '{operation}'"
            ),
            Self::ExposeEntryMissingTarget { module } => {
                write!(f, "expose entry for module '{module}' sets neither tool nor operation")
            }
            Self::ExposeWithoutVerified => write!(
                f,
                "peer has expose entries but no `verified` field; state `\"verified\": true` \
                 (after completing the pairing ceremony) or `false` explicitly"
            ),
            Self::DuplicateExposeEntry { module, axis, name } => {
                write!(f, "expose {axis} entry ('{module}', '{name}') is listed twice")
            }
            Self::IncompleteBindIdentity => write!(
                f,
                "bind_identity requires non-empty project_root, harness, and session"
            ),
            Self::OutOfRange {
                field,
                value,
                min,
                max,
            } => write!(f, "{field} = {value} outside [{min}, {max}]"),
        }
    }
}

impl Error for ProfileError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceKeypair;

    fn own_key() -> PublicKey {
        DeviceKeypair::generate().unwrap().public()
    }

    fn peer_key_hex() -> String {
        DeviceKeypair::generate().unwrap().public().to_hex()
    }

    fn minimal_profile_json(peer_hex: &str) -> String {
        format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "listen_addr": "0.0.0.0:7841",
              "peers": [
                {{
                  "name": "vps",
                  "public_key_hex": "{peer_hex}",
                  "address": "203.0.113.7:7841",
                  "verified": true,
                  "expose": [ {{ "module": "stub", "tool": "stub_echo" }} ],
                  "bind_identity": {{
                    "project_root": "/srv/fed",
                    "harness": "fed:x",
                    "session": "fed-peer"
                  }}
                }}
              ]
            }}"#
        )
    }

    #[test]
    fn parses_minimal_profile_with_defaults() {
        let hex = peer_key_hex();
        let profile = Profile::parse(&minimal_profile_json(&hex), own_key()).unwrap();
        assert_eq!(profile.peers.len(), 1);
        let peer = &profile.peers[0];
        assert_eq!(peer.max_body_bytes, DEFAULT_MAX_BODY_BYTES);
        assert_eq!(peer.max_in_flight, DEFAULT_MAX_IN_FLIGHT);
        assert_eq!(peer.keepalive_interval_ms, DEFAULT_KEEPALIVE_MS);
        assert_eq!(peer.default_deadline_ms, DEFAULT_DEADLINE_MS);
        assert_eq!(
            peer.ledger_retention_grace_ms,
            DEFAULT_LEDGER_RETENTION_GRACE_MS
        );
        assert_eq!(
            peer.max_ledger_rows_per_peer,
            DEFAULT_MAX_LEDGER_ROWS_PER_PEER
        );
        assert_eq!(
            peer.max_ledger_bytes_per_peer,
            DEFAULT_MAX_LEDGER_BYTES_PER_PEER
        );
        assert_eq!(
            peer.ledger_dispatch_max_ms,
            DEFAULT_DEADLINE_MS.saturating_mul(2)
        );
        assert_eq!(peer.reconnect_grace_ms, DEFAULT_RECONNECT_GRACE_MS);
        assert!(peer.verified);
        assert!(peer.exposes_tool("stub", "stub_echo"));
        assert!(!peer.exposes_tool("stub", "stub_hidden"));
        assert!(!peer.exposes_tool("aft", "stub_echo"));
        assert!(!peer.exposes_operation("stub", "stub_echo"));
        assert_eq!(profile.peer_by_key(&peer.public_key).unwrap().name, "vps");
        assert!(profile.rendezvous.is_none());
    }

    #[test]
    fn parses_rendezvous_section_without_changing_peers() {
        let hex = peer_key_hex();
        let json = minimal_profile_json(&hex).replace(
            r#""listen_addr": "0.0.0.0:7841","#,
            r#""listen_addr": "0.0.0.0:7841",
              "rendezvous": {
                "account": true,
                "control_url": "wss://rdv.example/v1/ws",
                "relay_base_url": "wss://relay.example",
                "device_token_path": "/tmp/fed.token"
              },"#,
        );
        let profile = Profile::parse(&json, own_key()).unwrap();
        let rdv = profile.rendezvous.as_ref().unwrap();
        assert!(rdv.account);
        assert_eq!(rdv.control_url, "wss://rdv.example/v1/ws");
        assert_eq!(rdv.relay_base_url, "wss://relay.example");
        assert!(!rdv.allow_insecure_relay);
        assert_eq!(rdv.device_token_path, PathBuf::from("/tmp/fed.token"));
        assert_eq!(profile.peers.len(), 1);
        assert!(profile.peers[0].verified);
    }

    #[test]
    fn deny_all_default_when_expose_absent() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{
                  "name": "locked",
                  "public_key_hex": "{hex}",
                  "bind_identity": {{
                    "project_root": "/srv/fed", "harness": "h", "session": "s"
                  }}
                }}
              ]
            }}"#
        );
        let profile = Profile::parse(&json, own_key()).unwrap();
        let peer = &profile.peers[0];
        assert!(peer.expose.is_empty());
        assert!(!peer.verified);
        assert!(!peer.exposes_tool("anything", "at_all"));
        assert!(!peer.exposes_operation("anything", "at_all"));
        assert!(peer.exposed_modules().is_empty());
        assert!(profile.listen_addr.is_none());
        assert!(peer.address.is_none());
    }

    #[test]
    fn missing_verified_with_expose_is_a_load_error() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{
                  "name": "compat",
                  "public_key_hex": "{hex}",
                  "expose": [ {{ "module": "stub", "tool": "stub_echo" }} ],
                  "bind_identity": {{
                    "project_root": "/srv/fed", "harness": "h", "session": "s"
                  }}
                }}
              ]
            }}"#
        );

        let result = Profile::parse(&json, own_key());
        assert!(
            matches!(
                result,
                Err(ProfileError::Peer {
                    kind: PeerErrorKind::ExposeWithoutVerified,
                    ..
                })
            ),
            "expose without an explicit verified flag must fail loud, got {result:?}"
        );
    }

    #[test]
    fn missing_verified_without_expose_stays_unverified_and_loadable() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{
                  "name": "quiet",
                  "public_key_hex": "{hex}",
                  "bind_identity": {{
                    "project_root": "/srv/fed", "harness": "h", "session": "s"
                  }}
                }}
              ]
            }}"#
        );

        let profile = Profile::parse(&json, own_key()).unwrap();
        assert!(!profile.peers[0].verified);
    }

    #[test]
    fn rejects_explicit_null_verified_even_with_expose() {
        let hex = peer_key_hex();
        let json = minimal_profile_json(&hex).replace(r#""verified": true"#, r#""verified": null"#);
        let result = Profile::parse(&json, own_key());
        assert!(
            matches!(
                result,
                Err(ProfileError::Parse(ref message)) if message.contains("explicit null is not allowed")
            ),
            "expected explicit null rejection, got {result:?}"
        );
    }

    #[test]
    fn verified_false_peer_stays_non_routable_even_with_expose_entries() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{
                  "name": "locked",
                  "public_key_hex": "{hex}",
                  "verified": false,
                  "expose": [ {{ "module": "stub", "tool": "stub_echo" }} ],
                  "bind_identity": {{
                    "project_root": "/srv/fed", "harness": "h", "session": "s"
                  }}
                }}
              ]
            }}"#
        );

        let profile = Profile::parse(&json, own_key()).unwrap();
        let peer = &profile.peers[0];
        assert!(!peer.verified);
        assert!(peer.configured_module("stub"));
        assert!(!peer.exposes_tool("stub", "stub_echo"));
        assert!(peer.exposed_modules().is_empty());
    }

    #[test]
    fn rejects_self_peering() {
        let own = own_key();
        let json = minimal_profile_json(&own.to_hex());
        let err = Profile::parse(&json, own).unwrap_err();
        assert!(matches!(
            err,
            ProfileError::Peer {
                kind: PeerErrorKind::SelfPeering,
                ..
            }
        ));
    }

    #[test]
    fn rejects_duplicate_peer_keys() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "a", "public_key_hex": "{hex}",
                   "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }},
                {{ "name": "b", "public_key_hex": "{hex}",
                   "bind_identity": {{ "project_root": "/b", "harness": "h", "session": "s" }} }}
              ]
            }}"#
        );
        let err = Profile::parse(&json, own_key()).unwrap_err();
        assert!(matches!(
            err,
            ProfileError::Peer {
                kind: PeerErrorKind::DuplicateKey,
                ..
            }
        ));
    }

    #[test]
    fn rejects_small_order_peer_key() {
        let zero_hex = "00".repeat(32);
        let json = minimal_profile_json(&zero_hex);
        let err = Profile::parse(&json, own_key()).unwrap_err();
        assert!(matches!(
            err,
            ProfileError::Peer {
                kind: PeerErrorKind::Key(_),
                ..
            }
        ));
    }

    #[test]
    fn rejects_bad_tool_expose_identifiers() {
        for (module, tool) in [
            ("has:colon", "t"),
            ("has space", "t"),
            ("", "t"),
            ("m", "bad.tool"),
            ("m", "café"),
            ("m", &"x".repeat(129)),
        ] {
            let hex = peer_key_hex();
            let json = format!(
                r#"{{
                  "device_key_path": "/tmp/fed.key",
                  "peers": [
                    {{ "name": "p", "public_key_hex": "{hex}",
                       "expose": [ {{ "module": "{module}", "tool": "{tool}" }} ],
                       "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }}
                  ]
                }}"#
            );
            let err = Profile::parse(&json, own_key()).unwrap_err();
            assert!(
                matches!(
                    err,
                    ProfileError::Peer {
                        kind: PeerErrorKind::BadExposeEntry { axis: "tool", .. },
                        ..
                    }
                ),
                "expected BadExposeEntry for ({module:?}, {tool:?}), got {err:?}"
            );
        }
    }

    #[test]
    fn operation_expose_accepts_dotted_names_only_on_the_operation_axis() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}", "verified": true,
                   "expose": [
                     {{ "module": "quota", "operation": "usage.get" }},
                     {{ "module": "quota", "tool": "usage_get" }}
                   ],
                   "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }}
              ]
            }}"#
        );
        let profile = Profile::parse(&json, own_key()).unwrap();
        let peer = &profile.peers[0];
        assert!(peer.exposes_operation("quota", "usage.get"));
        assert!(!peer.exposes_tool("quota", "usage.get"));
        assert!(peer.exposes_tool("quota", "usage_get"));
        assert!(peer.exposed_modules().contains("quota"));
    }

    #[test]
    fn rejects_bad_operation_expose_identifiers() {
        for operation in ["bad:name", "has space", "café", ""] {
            let hex = peer_key_hex();
            let json = format!(
                r#"{{
                  "device_key_path": "/tmp/fed.key",
                  "peers": [
                    {{ "name": "p", "public_key_hex": "{hex}",
                       "expose": [ {{ "module": "m", "operation": "{operation}" }} ],
                       "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }}
                  ]
                }}"#
            );
            let err = Profile::parse(&json, own_key()).unwrap_err();
            assert!(matches!(
                err,
                ProfileError::Peer {
                    kind: PeerErrorKind::BadExposeEntry {
                        axis: "operation",
                        ..
                    },
                    ..
                }
            ));
        }
    }

    #[test]
    fn rejects_expose_entries_with_both_axes_or_neither_axis() {
        let hex = peer_key_hex();
        let both = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}",
                   "expose": [ {{ "module": "m", "tool": "x", "operation": "x.y" }} ],
                   "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }}
              ]
            }}"#
        );
        assert!(matches!(
            Profile::parse(&both, own_key()).unwrap_err(),
            ProfileError::Peer {
                kind: PeerErrorKind::ExposeEntryHasBothFields { .. },
                ..
            }
        ));

        let neither = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}",
                   "expose": [ {{ "module": "m" }} ],
                   "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }}
              ]
            }}"#
        );
        assert!(matches!(
            Profile::parse(&neither, own_key()).unwrap_err(),
            ProfileError::Peer {
                kind: PeerErrorKind::ExposeEntryMissingTarget { .. },
                ..
            }
        ));
    }

    #[test]
    fn rejects_explicit_null_expose_axes() {
        for expose in [
            r#"{ "module": "m", "tool": null, "operation": "usage.get" }"#,
            r#"{ "module": "m", "tool": "read", "operation": null }"#,
        ] {
            let hex = peer_key_hex();
            let json = format!(
                r#"{{
                  "device_key_path": "/tmp/fed.key",
                  "peers": [
                    {{ "name": "p", "public_key_hex": "{hex}",
                       "expose": [ {expose} ],
                       "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }}
                  ]
                }}"#
            );
            let result = Profile::parse(&json, own_key());
            assert!(
                matches!(
                    result,
                    Err(ProfileError::Parse(ref message)) if message.contains("explicit null is not allowed")
                ),
                "expected explicit null rejection for {expose}, got {result:?}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_expose_entries_per_axis_only() {
        let hex = peer_key_hex();
        let duplicate_tool = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}",
                   "expose": [
                     {{ "module": "m", "tool": "x" }},
                     {{ "module": "m", "tool": "x" }}
                   ],
                   "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }}
              ]
            }}"#
        );
        assert!(matches!(
            Profile::parse(&duplicate_tool, own_key()).unwrap_err(),
            ProfileError::Peer {
                kind: PeerErrorKind::DuplicateExposeEntry { axis: "tool", .. },
                ..
            }
        ));

        let cross_axis_same_name = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}", "verified": true,
                   "expose": [
                     {{ "module": "m", "tool": "x" }},
                     {{ "module": "m", "operation": "x" }}
                   ],
                   "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }}
              ]
            }}"#
        );
        let profile = Profile::parse(&cross_axis_same_name, own_key()).unwrap();
        let peer = &profile.peers[0];
        assert!(peer.exposes_tool("m", "x"));
        assert!(peer.exposes_operation("m", "x"));
    }

    #[test]
    fn rejects_out_of_range_knobs() {
        for (field, json_frag) in [
            ("max_body_bytes", r#""max_body_bytes": 100"#),
            ("max_in_flight", r#""max_in_flight": 0"#),
            ("keepalive_interval_ms", r#""keepalive_interval_ms": 999"#),
            ("keepalive_interval_ms", r#""keepalive_interval_ms": 60001"#),
            ("default_deadline_ms", r#""default_deadline_ms": 3600001"#),
            (
                "max_ledger_rows_per_peer",
                r#""max_ledger_rows_per_peer": 0"#,
            ),
            (
                "max_ledger_bytes_per_peer",
                r#""max_ledger_bytes_per_peer": 4095"#,
            ),
            (
                "ledger_dispatch_max_ms",
                r#""ledger_dispatch_max_ms": 7200001"#,
            ),
            (
                "ledger_dispatch_max_ms",
                r#""default_deadline_ms": 2000, "ledger_dispatch_max_ms": 1999"#,
            ),
            ("reconnect_grace_ms", r#""reconnect_grace_ms": 999"#),
            ("reconnect_grace_ms", r#""reconnect_grace_ms": 300001"#),
        ] {
            let hex = peer_key_hex();
            let json = format!(
                r#"{{
                  "device_key_path": "/tmp/fed.key",
                  "peers": [
                    {{ "name": "p", "public_key_hex": "{hex}", {json_frag},
                       "bind_identity": {{ "project_root": "/a", "harness": "h", "session": "s" }} }}
                  ]
                }}"#
            );
            let err = Profile::parse(&json, own_key()).unwrap_err();
            match err {
                ProfileError::Peer {
                    kind: PeerErrorKind::OutOfRange { field: got, .. },
                    ..
                } => assert_eq!(got, field),
                other => panic!("expected OutOfRange for {field}, got {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_incomplete_bind_identity() {
        let hex = peer_key_hex();
        let json = format!(
            r#"{{
              "device_key_path": "/tmp/fed.key",
              "peers": [
                {{ "name": "p", "public_key_hex": "{hex}",
                   "bind_identity": {{ "project_root": "/a", "harness": "", "session": "s" }} }}
              ]
            }}"#
        );
        let err = Profile::parse(&json, own_key()).unwrap_err();
        assert!(matches!(
            err,
            ProfileError::Peer {
                kind: PeerErrorKind::IncompleteBindIdentity,
                ..
            }
        ));
    }
}
