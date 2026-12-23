//! What a person on the computer reads about a phone's Android proof.

use super::ProofState;
use crate::android_attest::Refusal;

/// The end of the question whether to pair the phone. Short, because the whole
/// question may have 200 characters.
pub(crate) fn prompt_suffix(state: ProofState) -> &'static str {
    match state {
        ProofState::Accepted => " (release build verified)",
        ProofState::Waiting => " (it can't approve until Google's key list is loaded)",
        ProofState::Refused(Refusal::Unlocked) => " (bootloader unlocked, so it can't approve)",
        ProofState::Refused(Refusal::NotHardware) => " (no secure hardware, so it can't approve)",
        ProofState::Refused(Refusal::OtherApp) => " (not our app, so it can't approve)",
        ProofState::Refused(Refusal::Revoked) | ProofState::Withdrawn => {
            " (its key was withdrawn, so it can't approve)"
        }
        ProofState::Refused(Refusal::Invalid) | ProofState::WaitedTooLong => {
            " (the app isn't proven, so it can't approve)"
        }
    }
}

/// The sentences for a paired phone, from the `proof` member of a reply. `None`
/// for an accepted proof, and for a state or reason that a newer Callosum sent
/// and this version doesn't know.
pub(crate) fn sentence(proof: &serde_json::Value) -> Option<&'static str> {
    let state = ProofState::parse(proof["state"].as_str()?, proof["reason"].as_str())?;
    Some(match state {
        ProofState::Accepted => return None,
        ProofState::Waiting => {
            "Callosum couldn't load Google's list of withdrawn keys. The phone can approve as soon as it has it; you don't have to do anything."
        }
        ProofState::Refused(Refusal::Unlocked) => {
            "This phone's bootloader is unlocked, so it can't approve anything here. It's paired all the same."
        }
        ProofState::Refused(Refusal::NotHardware) => {
            "This phone has no secure hardware for the proof, so it can't approve anything here. It's paired all the same."
        }
        ProofState::Refused(Refusal::Revoked) => {
            "Google withdrew the key that this phone was made with, so it can't approve anything here. It's paired all the same."
        }
        ProofState::Refused(Refusal::OtherApp) => {
            "The app on this phone isn't the one we publish, so it can't approve anything here. It's paired all the same."
        }
        ProofState::Refused(Refusal::Invalid) => {
            "The app on this phone couldn't prove itself, so it can't approve anything here. It's paired all the same."
        }
        ProofState::WaitedTooLong => {
            "Callosum couldn't load Google's list of withdrawn keys for 30 days, so this phone can't approve anything here. Run ck callosum pair --qr --attest with its fingerprint to try again."
        }
        ProofState::Withdrawn => {
            "Google withdrew a key of this phone, so it can't approve anything here any more. It can still read and write. Run ck callosum pair --qr --attest with its fingerprint to try again."
        }
    })
}
