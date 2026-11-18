use super::*;
use crate::store::RemotePairProfile;
use fed_core::remote_pair::Class;
use sha2::{Digest, Sha256};

const PENDING: &str = "remote_pairing_pending";

pub(crate) fn remote_profile(
    path: &Path,
    store: &Path,
    class: Class,
) -> Result<Option<RemotePairProfile>, CliError> {
    let loaded = load_profile_at_store(path, Some(store.to_path_buf()))?;
    Ok(profile_binding(&loaded.profile, class))
}

fn profile_binding(
    profile: &fed_core::profile::Profile,
    class: Class,
) -> Option<RemotePairProfile> {
    let name = profile.remote_pairing.get(class)?;
    let bytes = serde_json::to_vec(&(
        profile.expose_profiles.get(name)?,
        profile.share_operations.get(name)?,
    ))
    .expect("validated exposure entries serialize");
    Some(RemotePairProfile {
        name: name.to_owned(),
        digest: Sha256::digest(bytes).into(),
    })
}

pub(crate) struct PendingPeer {
    original: Option<Value>,
    committed: Value,
    marker: String,
    key: PublicKey,
}

pub(crate) fn stage_peer(
    path: &Path,
    store: &Path,
    key: PublicKey,
    name: &str,
    class: Class,
    profile: &RemotePairProfile,
) -> Result<PendingPeer, CliError> {
    let mut loaded = load_profile_at_store(path, Some(store.to_path_buf()))?;
    if profile_binding(&loaded.profile, class)
        .is_none_or(|current| current.name != profile.name || current.digest != profile.digest)
    {
        return Err(CliError::usage("the remote pairing profile changed"));
    }
    let peers = peers_array_mut(&mut loaded.document)?;
    let hex = key.to_hex();
    let index = peers
        .iter()
        .position(|peer| peer["public_key_hex"].as_str() == Some(&hex));
    let original = index.map(|index| peers[index].clone());
    let mut staged = match original.clone() {
        Some(peer) => peer,
        None => {
            let base = if name.trim().is_empty() {
                &key.fingerprint()[..8]
            } else {
                name
            };
            let mut unique = base.to_owned();
            let mut suffix = 2;
            while peers
                .iter()
                .any(|peer| peer["name"].as_str() == Some(&unique))
            {
                unique = format!("{base}-{suffix}");
                suffix += 1;
            }
            new_peer_value(&unique, key, None)?
        }
    };
    let marker = uuid::Uuid::new_v4().simple().to_string();
    // Re-pairing an already verified device cannot publish its new exposure
    // early. Stage without exposure so even that row stays closed until grant.
    let fields = staged.as_object_mut().expect("validated profile peer");
    fields.remove("expose");
    fields.remove("expose_profile");
    fields.remove(PENDING);
    let mut committed = staged.clone();
    committed["expose_profile"] = Value::String(profile.name.clone());
    staged[PENDING] = Value::String(marker.clone());
    if let Some(index) = index {
        peers[index] = staged;
    } else {
        peers.push(staged);
    }
    write_loaded_profile(path, &loaded)?;
    Ok(PendingPeer {
        original,
        committed,
        marker,
        key,
    })
}

impl PendingPeer {
    pub(crate) fn settle(self, path: &Path, store: &Path, granted: bool) -> Result<(), CliError> {
        let mut latest = load_profile_at_store(path, Some(store.to_path_buf()))?;
        let peers = peers_array_mut(&mut latest.document)?;
        let hex = self.key.to_hex();
        let Some(index) = peers.iter().position(|peer| {
            peer["public_key_hex"].as_str() == Some(&hex)
                && peer[PENDING].as_str() == Some(&self.marker)
        }) else {
            return Err(CliError::usage("the pending remote pairing entry changed"));
        };
        if let Some(peer) = if granted {
            Some(self.committed)
        } else {
            self.original
        } {
            peers[index] = peer;
        } else {
            peers.remove(index);
        }
        write_loaded_profile(path, &latest)
    }
}
