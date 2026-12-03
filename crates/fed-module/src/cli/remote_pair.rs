use super::*;
use crate::store::FedStore;
#[cfg(test)]
use crate::store::RemotePairProfile;
#[cfg(test)]
use fed_core::remote_pair::Class;
use fed_core::remote_pair::Window;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use sha2::{Digest, Sha256};

const PENDING: &str = "remote_pairing_pending";

#[cfg(test)]
pub(crate) fn remote_profile(
    path: &Path,
    store: &Path,
    class: Class,
) -> Result<Option<RemotePairProfile>, CliError> {
    let loaded = load_profile_at_store(path, Some(store.to_path_buf()))?;
    Ok(profile_binding(&loaded.profile, class))
}

#[cfg(test)]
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

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PendingPeer {
    version: u8,
    id: [u8; 16],
    generation: std::num::NonZeroU64,
    original: Option<Value>,
    committed: Value,
}

#[cfg(test)]
pub(crate) struct ProfilePeer<'a> {
    pub key: PublicKey,
    pub name: &'a str,
    pub class: Class,
    pub profile: &'a RemotePairProfile,
    pub window: Window,
}

#[cfg(test)]
pub(crate) fn stage_peer(
    path: &Path,
    store: &Path,
    pending: ProfilePeer<'_>,
) -> Result<(), CliError> {
    let ProfilePeer {
        key,
        name,
        class,
        profile,
        window,
    } = pending;
    let _edit = ProfileEditLock::acquire(path)?;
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
    if staged.get(PENDING).is_some() {
        return Err(CliError::usage(
            "an earlier remote pairing entry must settle first",
        ));
    }
    // Re-pairing an already verified device cannot publish its new exposure
    // early. Stage without exposure so even that row stays closed until grant.
    let fields = staged.as_object_mut().expect("validated profile peer");
    fields.remove("expose");
    fields.remove("expose_profile");
    fields.remove(PENDING);
    let mut committed = staged.clone();
    committed["expose_profile"] = Value::String(profile.name.clone());
    staged[PENDING] = serde_json::to_value(PendingPeer {
        version: 1,
        id: window.id,
        generation: window.generation,
        original,
        committed,
    })
    .expect("pending entry serializes");
    if let Some(index) = index {
        peers[index] = staged;
    } else {
        peers.push(staged);
    }
    write_loaded_profile(path, &loaded)
}

/// Resolve markers before starting the profile watcher or while holding its
/// writer lock. Only the roster transaction can authorize the proposed entry.
pub(crate) fn recover_profile(
    path: &Path,
    db: &Path,
    store: &FedStore,
) -> Result<String, CliError> {
    let _edit = ProfileEditLock::acquire(path)?;
    let pending = store.remote_pair_pending_profiles().map_err(store_error)?;
    let raw =
        fs::read_to_string(path).map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))?;
    let document = parse_json_object(&raw, path, "profile")?;
    if pending.is_empty()
        && !document
            .get("peers")
            .and_then(Value::as_array)
            .is_some_and(|peers| peers.iter().any(|peer| peer.get(PENDING).is_some()))
    {
        return Ok(raw);
    }
    let mut loaded = load_profile_at_store(path, Some(db.to_path_buf()))?;
    let peers = peers_array_mut(&mut loaded.document)?;
    let mut dirty = false;
    let invalid = || CliError::usage("invalid remote pairing recovery marker");
    for index in (0..peers.len()).rev() {
        let Some(marker) = peers[index].get(PENDING) else {
            continue;
        };
        let pending: PendingPeer = serde_json::from_value(marker.clone()).map_err(|_| invalid())?;
        let hex = peers[index]["public_key_hex"]
            .as_str()
            .ok_or_else(invalid)?;
        let key = PublicKey::from_hex(hex).map_err(|_| invalid())?;
        if pending.version != 1
            || pending.committed["public_key_hex"].as_str() != Some(hex)
            || pending
                .original
                .as_ref()
                .is_some_and(|peer| peer["public_key_hex"].as_str() != Some(hex))
        {
            return Err(invalid());
        }
        let window = Window {
            id: pending.id,
            generation: pending.generation,
        };
        let (committed, has_window) = store
            .remote_pair_profile_resolution(key, window)
            .map_err(store_error)?;
        if committed.is_none() && !has_window {
            tracing::warn!(target: "runtime", fingerprint = %key.fingerprint(), "remote pairing marker had no matching window or grant; restoring the original profile entry");
        }
        let resolved = match committed {
            Some(profile)
                if pending.committed["expose_profile"].as_str() == Some(&profile)
                    && pending.committed.get("expose").is_none()
                    && pending.committed.get(PENDING).is_none() =>
            {
                Some(pending.committed)
            }
            Some(_) => return Err(invalid()),
            None => pending.original,
        };
        if let Some(peer) = resolved {
            peers[index] = peer;
        } else {
            peers.remove(index);
        }
        dirty = true;
    }
    for (_, key, profile) in &pending {
        // A crash can occur after the profile rename but before acknowledging
        // settlement in SQLite. An exact current entry is safe to acknowledge.
        if !peers.iter().any(|peer| {
            peer["public_key_hex"].as_str() == Some(&key.to_hex())
                && peer["expose_profile"].as_str() == Some(profile)
        }) {
            return Err(CliError::usage(
                "the committed remote pairing profile entry is missing",
            ));
        }
    }
    if dirty {
        write_loaded_profile(path, &loaded)?;
    }
    for (window, key, _) in pending {
        store
            .remote_pair_profile_settled(key, window)
            .map_err(store_error)?;
    }
    fs::read_to_string(path).map_err(|error| CliError::new(EXIT_FAILURE, error.to_string()))
}

fn store_error(error: cortexkit_store::StoreError) -> CliError {
    CliError::new(EXIT_FAILURE, error.to_string())
}
