//! Remove the paired-device row and retire trust in the same store transaction.

use super::*;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UnpairError {
    UnknownPeer,
    Storage(String),
}

#[cfg(test)]
pub(crate) fn unpair(store: &Path, fingerprint: &str) -> Result<(), UnpairError> {
    unpair_in(store, None, fingerprint)
}

/// `live` is the running service's own store, when it is the one that unpairs.
pub(crate) fn unpair_in(
    store: &Path,
    live: Option<&crate::store::FedStore>,
    fingerprint: &str,
) -> Result<(), UnpairError> {
    fn storage(error: impl std::fmt::Display) -> UnpairError {
        UnpairError::Storage(format!("could not unpair device: {error}"))
    }
    let devices = crate::store::device_configuration_cli_read(store)
        .map_err(storage)?
        .devices;
    let roster = rdv_cli_roster_list(store).map_err(storage)?;
    let peer = devices
        .into_iter()
        .map(|device| device.public_key)
        .chain(roster.into_iter().map(|(key, _)| key))
        .find(|key| key.fingerprint() == fingerprint)
        .ok_or(UnpairError::UnknownPeer)?;
    unpair_key_in(store, live, peer)
}

pub(crate) fn unpair_key_in(
    store: &Path,
    live: Option<&crate::store::FedStore>,
    peer: fed_core::identity::PublicKey,
) -> Result<(), UnpairError> {
    let retired = match live {
        Some(live) => crate::store::unpair_device(live, peer),
        None => crate::store::rdv_cli_unpair_device(store, peer),
    };
    match retired
        .map_err(|error| UnpairError::Storage(format!("could not unpair device: {error}")))?
    {
        RosterRetirementOutcome::Retired | RosterRetirementOutcome::NoSuchRow => Ok(()),
        other => Err(UnpairError::Storage(format!(
            "could not unpair device: roster retirement refused: {other:?}"
        ))),
    }
}
