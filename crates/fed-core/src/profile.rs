//! Profile v0: the deny-all-default federation config (fed-wire §13).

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

pub const DEFAULT_MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_IN_FLIGHT: u64 = 64;
pub const DEFAULT_KEEPALIVE_MS: u64 = 15_000;
pub const DEFAULT_DEADLINE_MS: u64 = 300_000;

/// Identifier rules from fed-wire §7.1, applied to module ids, tool names, and
/// the profile's expose entries: 1–128 bytes of printable ASCII, no `:`, no
/// whitespace.
pub fn valid_identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b':')
}

/// A validated profile: what `fed-module` runs from.
#[derive(Debug)]
pub struct Profile {
    pub device_key_path: PathBuf,
    /// Absent on a dial-only node.
    pub listen_addr: Option<String>,
    pub peers: Vec<Peer>,
}

#[derive(Debug)]
pub struct Peer {
    /// Display only; never an identity.
    pub name: String,
    pub public_key: PublicKey,
    /// Absent when this peer dials us.
    pub address: Option<String>,
    /// Deny-all default: empty = the peer may connect and call nothing.
    pub expose: Vec<ExposedTool>,
    pub bind_identity: BindIdentityConfig,
    pub max_body_bytes: u64,
    pub max_in_flight: u64,
    pub keepalive_interval_ms: u64,
    pub default_deadline_ms: u64,
}

impl Peer {
    /// True iff the (module, tool) pair is exposed to this peer. The per-call
    /// authority (fed-wire §8.3) — checked against the live profile, never a
    /// catalog snapshot.
    pub fn exposes(&self, module: &str, tool: &str) -> bool {
        self.expose
            .iter()
            .any(|e| e.module == module && e.tool == tool)
    }

    /// Modules with at least one exposed tool (drives §7.2 snapshot filtering).
    pub fn exposed_modules(&self) -> HashSet<&str> {
        self.expose.iter().map(|e| e.module.as_str()).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposedTool {
    pub module: String,
    pub tool: String,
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

#[derive(Deserialize)]
struct RawProfile {
    device_key_path: String,
    #[serde(default)]
    listen_addr: Option<String>,
    #[serde(default)]
    peers: Vec<RawPeer>,
}

#[derive(Deserialize)]
struct RawPeer {
    name: String,
    public_key_hex: String,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    expose: Vec<RawExposedTool>,
    bind_identity: RawBindIdentity,
    #[serde(default)]
    max_body_bytes: Option<u64>,
    #[serde(default)]
    max_in_flight: Option<u64>,
    #[serde(default)]
    keepalive_interval_ms: Option<u64>,
    #[serde(default)]
    default_deadline_ms: Option<u64>,
}

#[derive(Deserialize)]
struct RawExposedTool {
    module: String,
    tool: String,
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
            for e in peer.expose {
                if !valid_identifier(&e.module) || !valid_identifier(&e.tool) {
                    return Err(fail(PeerErrorKind::BadExposeEntry {
                        module: e.module,
                        tool: e.tool,
                    }));
                }
                let entry = ExposedTool {
                    module: e.module,
                    tool: e.tool,
                };
                if expose.contains(&entry) {
                    return Err(fail(PeerErrorKind::DuplicateExposeEntry {
                        module: entry.module,
                        tool: entry.tool,
                    }));
                }
                expose.push(entry);
            }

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

            peers.push(Peer {
                name: peer.name,
                public_key,
                address: peer.address,
                expose,
                bind_identity: BindIdentityConfig {
                    project_root: PathBuf::from(peer.bind_identity.project_root),
                    harness: peer.bind_identity.harness,
                    session: peer.bind_identity.session,
                },
                max_body_bytes,
                max_in_flight,
                keepalive_interval_ms,
                default_deadline_ms,
            });
        }

        Ok(Self {
            device_key_path: PathBuf::from(raw.device_key_path),
            listen_addr: raw.listen_addr,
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
        tool: String,
    },
    DuplicateExposeEntry {
        module: String,
        tool: String,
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
            Self::BadExposeEntry { module, tool } => write!(
                f,
                "expose entry ('{module}', '{tool}') violates identifier rules \
                 (1-128 printable ASCII bytes, no ':', no whitespace)"
            ),
            Self::DuplicateExposeEntry { module, tool } => {
                write!(f, "expose entry ('{module}', '{tool}') is listed twice")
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
        assert!(peer.exposes("stub", "stub_echo"));
        assert!(!peer.exposes("stub", "stub_hidden"));
        assert!(!peer.exposes("aft", "stub_echo"));
        assert_eq!(profile.peer_by_key(&peer.public_key).unwrap().name, "vps");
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
        assert!(!peer.exposes("anything", "at_all"));
        assert!(profile.listen_addr.is_none());
        assert!(peer.address.is_none());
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
    fn rejects_bad_expose_identifiers() {
        for (module, tool) in [
            ("has:colon", "t"),
            ("has space", "t"),
            ("", "t"),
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
                        kind: PeerErrorKind::BadExposeEntry { .. },
                        ..
                    }
                ),
                "expected BadExposeEntry for ({module:?}, {tool:?}), got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_out_of_range_knobs() {
        for (field, json_frag) in [
            ("max_body_bytes", r#""max_body_bytes": 100"#),
            ("max_in_flight", r#""max_in_flight": 0"#),
            ("keepalive_interval_ms", r#""keepalive_interval_ms": 999"#),
            ("keepalive_interval_ms", r#""keepalive_interval_ms": 60001"#),
            ("default_deadline_ms", r#""default_deadline_ms": 3600001"#),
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
