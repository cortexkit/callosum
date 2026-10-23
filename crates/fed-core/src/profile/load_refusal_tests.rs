//! Load-time refusals for rendezvous URLs that carry a query or fragment, and
//! for explicit `null` in the optional numeric knobs, plus a fixture in the
//! shape of a real deployed profile that must keep loading.

use super::*;
use serde_json::{json, Value};

const NUMERIC_PEER_KNOBS: [&str; 10] = [
    "max_body_bytes",
    "max_in_flight",
    "max_subscriptions",
    "keepalive_interval_ms",
    "default_deadline_ms",
    "ledger_retention_grace_ms",
    "max_ledger_rows_per_peer",
    "max_ledger_bytes_per_peer",
    "ledger_dispatch_max_ms",
    "reconnect_grace_ms",
];

fn own_key() -> PublicKey {
    PublicKey::from_hex(&"11".repeat(32)).unwrap()
}

fn peer_key() -> PublicKey {
    PublicKey::from_hex(&"22".repeat(32)).unwrap()
}

/// The structure of a deployed profile: a rendezvous block, one shared
/// expose profile, and peers that name it and set none of the numeric knobs.
/// Values are placeholders.
fn deployed_shape() -> Value {
    json!({
        "device_key_path": "/home/user/.config/cortexkit/fed-device.key",
        "listen_addr": "0.0.0.0:7841",
        "rendezvous": {
            "account": true,
            "control_url": "wss://rdv.example.com/v1/ws",
            "relay_base_url": "wss://relay.example.com",
            "device_token_path": "/home/user/.config/cortexkit/fed-device.token"
        },
        "expose_profiles": {
            "phone": { "expose": [
                { "module": "prefrontal-core", "tool": "board_state" },
                { "module": "prefrontal-core", "operation": "session.transcript_page" }
            ] }
        },
        "peers": [
            {
                "name": "phone",
                "public_key_hex": peer_key().to_hex(),
                "expose_profile": "phone",
                "bind_identity": { "session": "paired", "project_root": "/legacy/root" }
            },
            {
                "name": "laptop",
                "public_key_hex": PublicKey::from_hex(&"33".repeat(32)).unwrap().to_hex(),
                "expose_profile": "phone",
                "bind_identity": { "session": "paired" }
            }
        ]
    })
}

fn parse(doc: &Value) -> Result<Profile, ProfileError> {
    Profile::parse(&doc.to_string(), own_key())
}

#[test]
fn the_deployed_profile_shape_loads_with_every_knob_at_its_default() {
    let profile = parse(&deployed_shape()).expect("the deployed shape must keep loading");
    assert_eq!(profile.peers.len(), 2);
    for peer in &profile.peers {
        assert_eq!(peer.expose.len(), 2);
        assert_eq!(peer.max_body_bytes, DEFAULT_MAX_BODY_BYTES);
        assert_eq!(peer.max_in_flight, DEFAULT_MAX_IN_FLIGHT);
        assert_eq!(peer.max_subscriptions, DEFAULT_MAX_SUBSCRIPTIONS);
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
            derived_ledger_dispatch_max_ms(DEFAULT_DEADLINE_MS)
        );
        assert_eq!(peer.reconnect_grace_ms, DEFAULT_RECONNECT_GRACE_MS);
    }
    assert!(profile.non_default_settings().is_empty());
}

#[test]
fn an_explicit_null_numeric_peer_knob_is_a_load_error() {
    for knob in NUMERIC_PEER_KNOBS {
        let mut doc = deployed_shape();
        doc["peers"][0][knob] = Value::Null;
        let error = parse(&doc).expect_err(knob);
        assert!(
            matches!(&error, ProfileError::Parse(message) if message.contains("explicit null")),
            "{knob}: {error}"
        );
    }
}

#[test]
fn an_explicit_null_audit_knob_is_a_load_error() {
    for knob in ["audit_retention_ms", "audit_max_rows"] {
        let mut doc = deployed_shape();
        doc[knob] = Value::Null;
        assert!(parse(&doc).is_err(), "{knob}");
    }
}

#[test]
fn a_query_or_fragment_in_the_control_url_is_a_load_error() {
    for control_url in [
        "wss://rdv.example.com?x=1",
        "wss://rdv.example.com#frag",
        "wss://rdv.example.com:443?x=1",
        "wss://rdv.example.com/v1/ws?x=1",
    ] {
        let mut doc = deployed_shape();
        doc["rendezvous"]["control_url"] = json!(control_url);
        let error = parse(&doc).expect_err(control_url);
        assert!(
            matches!(
                &error,
                ProfileError::RendezvousField {
                    field: "rendezvous.control_url",
                    ..
                }
            ),
            "{control_url}: {error}"
        );
    }
}

#[test]
fn a_bare_control_origin_is_still_normalized() {
    let mut doc = deployed_shape();
    doc["rendezvous"]["control_url"] = json!("wss://rdv.example.com");
    let profile = parse(&doc).unwrap();
    assert_eq!(
        profile.rendezvous.unwrap().control_url,
        "wss://rdv.example.com/v1/ws"
    );
}

#[test]
fn a_query_or_fragment_in_the_relay_base_url_is_a_load_error() {
    for relay_base_url in [
        "wss://relay.example.com?x=1",
        "wss://relay.example.com#frag",
    ] {
        let mut doc = deployed_shape();
        doc["rendezvous"]["relay_base_url"] = json!(relay_base_url);
        let error = parse(&doc).expect_err(relay_base_url);
        assert!(
            matches!(
                &error,
                ProfileError::RendezvousField {
                    field: "rendezvous.relay_base_url",
                    ..
                }
            ),
            "{relay_base_url}: {error}"
        );
    }
}
