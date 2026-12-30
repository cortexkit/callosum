//! The settings of a peer: a copy of those in the profile, or the defaults for a device that
//! only the account names.

use super::*;

pub(super) fn clone_profile_peer(peer: &Peer) -> Peer {
    Peer {
        name: peer.name.clone(),
        public_key: peer.public_key,
        address: peer.address.clone(),
        expose: peer.expose.clone(),
        share_operations: peer.share_operations.clone(),
        expose_profile: peer.expose_profile.clone(),
        bind_identity: peer.bind_identity.clone(),
        max_body_bytes: peer.max_body_bytes,
        max_in_flight: peer.max_in_flight,
        max_subscriptions: peer.max_subscriptions,
        keepalive_interval_ms: peer.keepalive_interval_ms,
        default_deadline_ms: peer.default_deadline_ms,
        ledger_retention_grace_ms: peer.ledger_retention_grace_ms,
        max_ledger_rows_per_peer: peer.max_ledger_rows_per_peer,
        max_ledger_bytes_per_peer: peer.max_ledger_bytes_per_peer,
        ledger_dispatch_max_ms: peer.ledger_dispatch_max_ms,
        reconnect_grace_ms: peer.reconnect_grace_ms,
    }
}

pub(super) fn synthetic_peer_from_registry(
    shared: &Shared,
    pubkey: PublicKey,
    row: &RegistryRow,
) -> Peer {
    let bind_identity = shared
        .profile
        .peers
        .first()
        .map(|peer| peer.bind_identity.clone())
        .unwrap_or_else(default_synthetic_bind_identity);
    Peer {
        name: if row.name.is_empty() {
            format!("rdv-{}", pubkey.fingerprint())
        } else {
            format!("rdv-{}", row.name)
        },
        public_key: pubkey,
        address: None,
        expose: Vec::<ExposeEntry>::new(),
        share_operations: Vec::new(),
        expose_profile: None,
        bind_identity,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
        keepalive_interval_ms: DEFAULT_KEEPALIVE_MS,
        default_deadline_ms: DEFAULT_DEADLINE_MS,
        ledger_retention_grace_ms: DEFAULT_LEDGER_RETENTION_GRACE_MS,
        max_ledger_rows_per_peer: DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
        max_ledger_bytes_per_peer: DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
        ledger_dispatch_max_ms: DEFAULT_DEADLINE_MS.saturating_mul(2).min(7_200_000),
        reconnect_grace_ms: DEFAULT_RECONNECT_GRACE_MS,
    }
}

fn default_synthetic_bind_identity() -> BindIdentityConfig {
    BindIdentityConfig {
        session: "fed-rendezvous-synthetic".to_string(),
    }
}
