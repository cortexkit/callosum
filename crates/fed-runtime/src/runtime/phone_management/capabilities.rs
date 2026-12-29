use crate::rdv_control::RendezvousCredential;
use crate::remote_pair_runtime::introduce::MissingLink;
use crate::settings::AccessSettings;
use crate::store::{ApprovalCapability, PhoneApprovalKeyStatus, PhonePageSnapshot};
use std::collections::{BTreeMap, BTreeSet};

pub(super) enum RenameUnavailable {
    NotSignedIn,
    Unreadable,
}

pub(super) fn rename(
    shared: &super::Shared,
) -> Result<(&str, RendezvousCredential), RenameUnavailable> {
    let secrets = shared.secrets.get().ok_or(RenameUnavailable::Unreadable)?;
    let credential = secrets
        .optional_authentication_credential()
        .map_err(|_| RenameUnavailable::Unreadable)?
        .ok_or(RenameUnavailable::NotSignedIn)?;
    // Use the startup endpoint, as the direct rename does. A pending change
    // to the restart settings must not redirect an account credential.
    let endpoint = &shared
        .profile
        .rendezvous
        .as_ref()
        .ok_or(RenameUnavailable::Unreadable)?
        .control_url;
    Ok((endpoint, credential))
}

pub(super) fn unpair(
    is_caller: bool,
    approval: ApprovalCapability,
    caller_key: Option<PhoneApprovalKeyStatus>,
) -> &'static str {
    use PhoneApprovalKeyStatus::{Missing, Registered};

    if is_caller {
        return "self";
    }
    match (approval, caller_key) {
        (ApprovalCapability::CannotApprove, Some(Missing | Registered)) => "yes",
        (ApprovalCapability::CanApprove, Some(Registered)) => "check",
        _ => "unavailable",
    }
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Introduce {
    Yes,
    Waiting,
    Unavailable,
}

/// The runtime policy for starting an introduction, on top of the durable
/// eligibility checks repeated by the store when it records the introduction.
pub(super) struct Introductions {
    allowed_here: bool,
    eligible: BTreeSet<String>,
    running: BTreeMap<String, BTreeSet<String>>,
}

fn ordered<'a>(left: &'a str, right: &'a str) -> (&'a str, &'a str) {
    if left < right {
        (left, right)
    } else {
        (right, left)
    }
}

impl Introductions {
    pub(super) fn new(snapshot: &PhonePageSnapshot, access: Option<AccessSettings>) -> Self {
        let allowed_here =
            access.is_some_and(|access| access.access_changes_from.allows_widening(false));
        let eligible = snapshot
            .management
            .devices
            .iter()
            .filter(|device| device.introduction_eligible == Some(true))
            .map(|device| device.pairing.key.fingerprint())
            .collect();
        let mut running = BTreeMap::<_, BTreeSet<_>>::new();
        for made in snapshot.made.iter().filter(|made| made.ended.is_none()) {
            let left = made.left.key.fingerprint();
            let right = made.right.key.fingerprint();
            let (left, right) = ordered(&left, &right);
            running
                .entry(left.to_owned())
                .or_default()
                .insert(right.to_owned());
        }
        Self {
            allowed_here,
            eligible,
            running,
        }
    }

    pub(super) fn classify(&self, link: &MissingLink) -> Introduce {
        let (left, right) = ordered(&link.left, &link.right);
        match link.state {
            "waiting" => Introduce::Waiting,
            "not_paired" | "refused"
                if self.allowed_here
                    && self.eligible.contains(left)
                    && self.eligible.contains(right)
                    // The store refuses a competing introduction by key even
                    // when the running row belongs to an earlier pairing.
                    && !self.running.get(left).is_some_and(|peers| peers.contains(right)) =>
            {
                Introduce::Yes
            }
            _ => Introduce::Unavailable,
        }
    }
}
