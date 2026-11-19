//! The boot report lists non-default profile settings that relax transport safety.

use super::*;
use crate::identity::DeviceKeypair;

fn profile_json(wan_port_mapping: Option<bool>, allow_insecure_relay: bool) -> String {
    let peer = DeviceKeypair::generate().unwrap().public().to_hex();
    let relay = if allow_insecure_relay {
        "ws://relay.example"
    } else {
        "wss://relay.example"
    };
    let wan = wan_port_mapping
        .map(|value| format!(r#""wan_port_mapping": {value},"#))
        .unwrap_or_default();
    format!(
        r#"{{
          "device_key_path": "/tmp/fed.key",
          {wan}
          "rendezvous": {{
            "account": true,
            "control_url": "wss://control.example/v1/ws",
            "relay_base_url": "{relay}",
            "allow_insecure_relay": {allow_insecure_relay},
            "device_token_path": "/tmp/fed.token"
          }},
          "peers": [
            {{ "name": "p", "public_key_hex": "{peer}", "bind_identity": {{ "project_root": "/srv/fed", "session": "s" }} }}
          ]
        }}"#
    )
}

fn parse(json: &str) -> Profile {
    Profile::parse(json, DeviceKeypair::generate().unwrap().public()).unwrap()
}

#[test]
fn transport_relaxing_flags_are_reported_when_set() {
    let profile = parse(&profile_json(Some(false), true));
    assert!(!profile.wan_port_mapping);
    assert!(profile.rendezvous.as_ref().unwrap().allow_insecure_relay);
    assert_eq!(
        profile.non_default_settings(),
        vec![
            NonDefaultSetting::profile("wan_port_mapping", 0, 1),
            NonDefaultSetting::profile("allow_insecure_relay", 1, 0),
        ]
    );
    assert_eq!(
        NonDefaultSetting::profile("allow_insecure_relay", 1, 0).to_string(),
        "allow_insecure_relay = 1 (default 0)"
    );
}

#[test]
fn transport_flags_at_their_defaults_are_not_reported() {
    for wan in [None, Some(true)] {
        let profile = parse(&profile_json(wan, false));
        assert_eq!(profile.non_default_settings(), Vec::new());
    }
}

#[test]
fn insecure_enrollment_is_independent_and_reported_only_when_enabled() {
    let mut raw: serde_json::Value = serde_json::from_str(&profile_json(None, true)).unwrap();
    let profile = parse(&raw.to_string());
    assert!(!profile.rendezvous.unwrap().allow_insecure_enrollment);

    raw["rendezvous"]["allow_insecure_enrollment"] = true.into();
    let profile = parse(&raw.to_string());
    assert!(
        profile
            .rendezvous
            .as_ref()
            .unwrap()
            .allow_insecure_enrollment
    );
    assert!(profile
        .non_default_settings()
        .contains(&NonDefaultSetting::profile(
            "allow_insecure_enrollment",
            1,
            0,
        )));

    raw["rendezvous"]["allow_insecure_enrollment"] = "true".into();
    assert!(Profile::parse(
        &raw.to_string(),
        DeviceKeypair::generate().unwrap().public()
    )
    .is_err());
}
