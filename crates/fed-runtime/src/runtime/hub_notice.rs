use std::sync::Arc;

use fed_core::{frame::HubChoice, pairing::display_safe, profile::Peer};
use serde_json::Value;

use super::Shared;
use crate::{
    blocking::run_blocking, config_consent::ManagementService, notice, roster::DeviceClass,
    store::FedStore,
};

pub(super) fn spawn(shared: &Shared, peer: &Peer, choice: HubChoice) {
    let own = shared.keypair.public().fingerprint();
    let sender = peer.public_key.fingerprint();
    let peer_name = peer.name.clone();
    let store = Arc::clone(&shared.store);
    let names = Arc::clone(&store);
    let service = ManagementService::new(shared.dispatch.clone(), notice::AGENT_COORDINATION);
    tokio::spawn(async move {
        if let Ok(params) = run_blocking("name the computers in a hub notice", move || {
            parameters(&names, &own, &sender, &peer_name, &choice)
        })
        .await
        {
            notice::post(&store, &service, params).await;
        }
    });
}

pub(super) fn parameters(
    store: &FedStore,
    own: &str,
    sender: &str,
    peer_name: &str,
    choice: &HubChoice,
) -> Value {
    let paired = store.paired_device_name_rows().unwrap_or_default();
    let name = |fingerprint: &str| {
        paired
            .iter()
            .find(|row| {
                row.class == Some(DeviceClass::Computer) && row.key.fingerprint() == fingerprint
            })
            .and_then(|row| row.name.as_deref())
            .and_then(safe_name)
            .or_else(|| {
                store
                    .hub_registry_name(fingerprint)
                    .ok()
                    .flatten()
                    .as_deref()
                    .and_then(safe_name)
            })
    };
    let sender_name = name(sender)
        .or_else(|| safe_name(peer_name))
        .unwrap_or_else(|| sender.to_owned());

    // The session authenticates the sender, not the computer it says made the choice.
    let setter = if choice.set_by == sender {
        Some(sender_name.clone())
    } else if choice.set_by == own {
        None
    } else {
        name(&choice.set_by)
    };
    let hub = choice.fingerprint.as_deref().map(|fingerprint| {
        if fingerprint == own {
            "this computer".to_owned()
        } else {
            let name = name(fingerprint).unwrap_or_else(|| fingerprint.to_owned());
            format!("“{name}”")
        }
    });
    let title = match (setter, hub) {
        (Some(setter), Some(hub)) => {
            format!("“{setter}” made {hub} the main computer for all your computers.")
        }
        (Some(setter), None) => {
            format!("“{setter}” chose that your computers have no main computer.")
        }
        (None, Some(hub)) => {
            let hub = if choice.fingerprint.as_deref() == Some(own) {
                "This computer"
            } else {
                &hub
            };
            format!("{hub} is now the main computer for all your computers.")
        }
        (None, None) => "Your computers have no main computer any more.".to_owned(),
    };
    let told = if choice.set_by == sender {
        String::new()
    } else {
        format!("“{sender_name}” told this computer. ")
    };
    let body = format!(
        "{told}If that wasn't you, change it back under Computers in Alfonso or with `ck hub move`, and unpair “{sender_name}”."
    );
    notice::attention_with_body(&title, "hub-chosen".into(), &body)
}

fn safe_name(name: &str) -> Option<String> {
    let name = display_safe(name);
    (!name.trim().is_empty()).then_some(name)
}
