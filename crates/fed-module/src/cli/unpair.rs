//! Unpairing one peer from the daemon's management surface: its entry leaves
//! the live profile and its roster row is retired, in that order.

use super::*;

/// Why an unpair did not complete.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UnpairError {
    /// The fingerprint names no peer in the profile or on the roster.
    UnknownPeer,
    /// The profile or the store could not be read or written. The message
    /// says which step failed and what, if anything, was already changed.
    Storage(String),
}

/// Remove the peer with `fingerprint` from the profile at `profile_path`,
/// then retire its roster row in the store at `store_path`.
///
/// The order is the fail-safe one. Roster retirement refuses a key the
/// profile still names, exactly as `ck callosum roster retire` does, so the
/// profile entry must go first. Removing it can only narrow what the peer is
/// granted: live reload drops its session and exposure. If the retirement
/// then fails, the caller gets a storage error saying the profile entry is
/// already gone, and the peer is still on the roster, so calling unpair
/// again retires the row. The other order would retire trust while the
/// profile still configures the peer, and a failed profile write would leave
/// that peer configured with no roster row.
///
/// The caller must serialize this with every other profile writer in the
/// process, because the profile edit is a read-modify-write of one file; this
/// takes the cross-process profile lock for the whole unpair, so the profile
/// check before the retirement also sees no edit in progress.
pub(crate) fn unpair(
    profile_path: &Path,
    store_path: &Path,
    fingerprint: &str,
) -> Result<(), UnpairError> {
    let storage = |step: &str, error: &dyn std::fmt::Display| {
        UnpairError::Storage(format!("{step}: {error}"))
    };
    let _edit = ProfileEditLock::acquire(profile_path)
        .map_err(|error| storage("could not lock the profile", &error))?;
    let mut loaded = load_profile_at_store(profile_path, Some(store_path.to_path_buf()))
        .map_err(|error| storage("could not read the profile", &error))?;
    let roster = rdv_cli_roster_list(store_path)
        .map_err(|error| storage("could not read the roster", &error))?;
    let in_profile = loaded
        .profile
        .peers
        .iter()
        .map(|peer| peer.public_key)
        .find(|key| key.fingerprint() == fingerprint);
    let on_roster = roster
        .iter()
        .map(|(key, _)| *key)
        .find(|key| key.fingerprint() == fingerprint);
    let Some(peer) = in_profile.or(on_roster) else {
        return Err(UnpairError::UnknownPeer);
    };

    if in_profile.is_some() {
        validate_profile_peer_shape(&mut loaded.document, &loaded.profile)
            .map_err(|error| storage("could not edit the profile", &error))?;
        peers_array_mut(&mut loaded.document)
            .map_err(|error| storage("could not edit the profile", &error))?
            .retain(|entry| {
                entry["public_key_hex"]
                    .as_str()
                    .and_then(|hex| PublicKey::from_hex(hex).ok())
                    != Some(peer)
            });
        write_loaded_profile(profile_path, &loaded)
            .map_err(|error| storage("could not write the profile", &error))?;
    }

    // Read the row's current version just before the retirement, so the
    // retirement's own transaction compares against the newest value and
    // refuses only if the row changes between the two.
    let current = rdv_cli_roster_list(store_path)
        .map_err(|error| retire_failed(in_profile.is_some(), &error))?
        .into_iter()
        .find(|(key, _)| *key == peer);
    let Some((_, entry)) = current else {
        // Nothing on the roster, so removing the profile entry was the whole
        // unpair.
        return Ok(());
    };
    // The same snapshot rule as `roster retire`: whether the key is still
    // configured is read from the profile on disk, not from the copy just
    // written, so a writer outside this process is not overlooked.
    let still_configured = load_profile_at_store(profile_path, Some(store_path.to_path_buf()))
        .map_err(|error| retire_failed(in_profile.is_some(), &error))?
        .profile
        .peers
        .iter()
        .any(|configured| configured.public_key == peer);
    match rdv_cli_retire_roster_entry(
        store_path,
        &peer.to_hex(),
        entry.roster_version,
        still_configured,
    )
    .map_err(|error| retire_failed(in_profile.is_some(), &error))?
    {
        // A row deleted between the read and the retirement is as unpaired
        // as one this call retired.
        RosterRetirementOutcome::Retired | RosterRetirementOutcome::NoSuchRow => Ok(()),
        RosterRetirementOutcome::VersionMismatch { expected, actual } => Err(retire_failed(
            in_profile.is_some(),
            &format!("the roster row changed from version {expected} to {actual}"),
        )),
        RosterRetirementOutcome::StillConfigured => Err(retire_failed(
            in_profile.is_some(),
            &"the profile names the device again",
        )),
    }
}

/// The storage error for a failed roster retirement. It names whether the
/// profile entry was already removed, so a caller is never left believing
/// nothing changed.
fn retire_failed(profile_changed: bool, error: &dyn std::fmt::Display) -> UnpairError {
    let done = if profile_changed {
        "the profile entry was removed, but "
    } else {
        ""
    };
    UnpairError::Storage(format!(
        "{done}the roster row could not be retired ({error}); unpair again to finish"
    ))
}
