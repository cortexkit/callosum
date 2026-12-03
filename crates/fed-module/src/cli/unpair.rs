//! Remove the paired-device row and retire trust in the same store transaction.

use super::*;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UnpairError {
    UnknownPeer,
    Storage(String),
}

pub(crate) fn unpair(store: &Path, fingerprint: &str) -> Result<(), UnpairError> {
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
    match crate::store::rdv_cli_unpair_device(store, peer).map_err(storage)? {
        RosterRetirementOutcome::Retired | RosterRetirementOutcome::NoSuchRow => Ok(()),
        other => Err(storage(format!("roster retirement refused: {other:?}"))),
    }
}
