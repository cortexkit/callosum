use fed_core::{cpair::MachineId, identity::PublicKey};

/// What a device knows about one paired computer's id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComputerId {
    pub computer: PublicKey,
    /// The id that the pairing carried, from
    /// [`ClientStore::peer_machine_id`](crate::ClientStore::peer_machine_id).
    pub bound: Option<MachineId>,
    /// The id in the computer's last ordinary hello, from
    /// [`OriginSession::announced_machine_id`](crate::OriginSession::announced_machine_id).
    pub announced: Option<MachineId>,
}

/// The paired computer that `id` means, to show its name (fed-wire §6, `machine_id`).
///
/// Each computer names its own id, so a computer could name another one's. That is
/// why two claims of the same kind mean nobody, and why an announced id never counts
/// against one from a pairing. For `None` show the id itself, never a guess: a person
/// may be about to sign a permission for that computer.
///
/// Only a name depends on the answer. Never allow or skip anything because of it.
pub fn computer_with_id(id: &MachineId, computers: &[ComputerId]) -> Option<PublicKey> {
    let only = |claims: fn(&ComputerId) -> Option<MachineId>| {
        let mut claiming = computers.iter().filter(|row| claims(row) == Some(*id));
        (claiming.next(), claiming.next())
    };
    let claim = match only(|row| row.bound) {
        (None, _) => only(|row| row.announced.filter(|_| row.bound.is_none())),
        bound => bound,
    };
    match claim {
        (Some(row), None) => Some(row.computer),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fed_core::identity::DeviceKeypair;

    const STUDIO: MachineId = [1; 16];
    const LAPTOP: MachineId = [2; 16];

    fn row(bound: Option<MachineId>, announced: Option<MachineId>) -> ComputerId {
        ComputerId {
            computer: DeviceKeypair::generate().unwrap().public(),
            bound,
            announced,
        }
    }

    #[test]
    fn a_single_claim_names_the_computer() {
        let [bound, announced] = [row(Some(STUDIO), None), row(None, Some(LAPTOP))];
        for rows in [[bound, announced], [announced, bound]] {
            assert_eq!(computer_with_id(&STUDIO, &rows), Some(bound.computer));
            assert_eq!(computer_with_id(&LAPTOP, &rows), Some(announced.computer));
            assert_eq!(computer_with_id(&[3; 16], &rows), None);
        }
    }

    #[test]
    fn an_announced_id_never_counts_against_one_from_a_pairing() {
        let studio = row(Some(STUDIO), Some(STUDIO));
        let rows = [row(None, Some(STUDIO)), studio];
        assert_eq!(computer_with_id(&STUDIO, &rows), Some(studio.computer));
        // A computer whose pairing carried an id keeps it, whatever its hello says.
        let rows = [row(Some(LAPTOP), Some(STUDIO))];
        assert_eq!(computer_with_id(&STUDIO, &rows), None);
    }

    #[test]
    fn two_claims_of_the_same_kind_name_nobody() {
        for claim in [row(Some(STUDIO), None), row(None, Some(STUDIO))] {
            let other = ComputerId {
                computer: DeviceKeypair::generate().unwrap().public(),
                ..claim
            };
            assert_eq!(computer_with_id(&STUDIO, &[claim, other]), None);
        }
    }
}
