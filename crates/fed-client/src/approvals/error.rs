use std::fmt;

use crate::renewal::TerminalReason;

/// Why the app's signing hook returned no signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignerError {
    /// The person closed the prompt.
    Cancelled,
    /// The key store no longer has the key, or no longer lets it sign. The phone needs a new
    /// approval key.
    KeyLost,
    /// The key store failed for another reason.
    Failed,
}

/// A refusal from the service's list for the route that was called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The service's code, such as `rate_limited`. It comes from this library's own table, so
    /// it never carries text the service chose.
    ///
    /// `merge_already_committed` means only that a link no longer waits. The service sends it
    /// also when the link was stopped, so never show it as "linked".
    pub code: &'static str,
    pub status: u16,
    /// How long to wait, on the refusals that end by themselves.
    pub retry_after_s: Option<u64>,
}

/// Why a call ended without a result. No text here contains a key, a signature, a token or
/// the name of a device.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApprovalError {
    /// The configured account address can't be used.
    InvalidControlUrl,
    /// The device token can't be read, or it belongs to another device key.
    WrongCredential,
    /// The device token, the registered approval key and the card aren't all of one account
    /// and one device. For a device's own removal, the approval key is of another account or
    /// device than the one to remove.
    AccountMismatch,
    /// A link of two accounts was to be approved. It can only be stopped; if nobody does, it
    /// happens by itself. Nobody was asked and nothing was sent.
    LinkCanOnlyBeStopped,
    /// The saved registration of the approval key is damaged. Register a key.
    InvalidRegistration,
    /// The selected row does not name a canonical account or device key.
    InvalidRemovalTarget,
    /// A phone cannot use direct removal to remove another phone.
    UnsupportedRemovalTarget,
    /// Use the own-removal flow to take this device off the account.
    RemovalIsSelf,
    /// The client or saved key does not match the prepared removal. Prepare and review again.
    PreparedRemovalMismatch,
    /// The original client or saved registration is required to retry this signed removal.
    OtherRemovalRetryMismatch,
    /// The signed removal may have counted, but it is too old to retry.
    OtherRemovalRetryExpired,
    /// This removal warns about the last approver. Nothing was signed; use the reviewed flow.
    RemovalReviewRequired,
    /// The service no longer takes this device token, because it expired or was revoked. Renew
    /// it and start again.
    ///
    /// Don't sign the person out for this: a token is also revoked when a newer one replaced it.
    /// Only the renewal tells whether the device was removed
    /// ([`TerminalReason::DeviceRemoved`]).
    RenewToken,
    /// This account can't be used any more. The only reason here is
    /// [`TerminalReason::AccountDeleted`].
    Terminal(TerminalReason),
    /// The service no longer takes calls from a program this old (HTTP 426). Only an update
    /// helps.
    AppTooOld,
    /// The service refused the call.
    Refused(Refusal),
    /// The service's answer isn't one that belongs to this route.
    InvalidReply,
    /// The service asked for a signature over something else than the card, target or key
    /// being reviewed. Nothing was signed.
    ChallengeMismatch,
    /// The device's own Ed25519 key couldn't sign, or signed with another key than it names.
    DeviceKey,
    /// The app's hook returned no signature. Nothing was sent.
    Signer(SignerError),
    /// The app's hook returned something that isn't a signature of this message by the given
    /// approval key. Nothing was sent.
    WrongSignature,
    /// The challenge expired before signing completed. No signed request was sent.
    TooLate,
    /// The registration was sent twice, but no usable answer came back, so the key may or may
    /// not be registered. Registering the same key again is safe and settles it.
    RegistrationUnconfirmed,
    /// The service couldn't be reached, or its answer was lost.
    Transport,
}

impl fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidControlUrl => "the account address can't be used",
            Self::WrongCredential => "the device token doesn't belong to this device",
            Self::AccountMismatch => {
                "the account, device or approval key doesn't match"
            }
            Self::LinkCanOnlyBeStopped => {
                "a link of two accounts can only be stopped; otherwise it happens by itself"
            }
            Self::InvalidRegistration => "the saved approval key registration is damaged",
            Self::InvalidRemovalTarget => "the selected device or account is invalid",
            Self::UnsupportedRemovalTarget => "a phone cannot directly remove another phone",
            Self::RemovalIsSelf => "use the own-removal flow for this device",
            Self::PreparedRemovalMismatch => "the prepared removal belongs to another client or key",
            Self::OtherRemovalRetryMismatch => "the signed removal belongs to another client or key",
            Self::OtherRemovalRetryExpired => "the signed removal is too old to retry",
            Self::RemovalReviewRequired => {
                "this may remove the last approver; review with prepare_own_removal and confirm_own_removal"
            }
            Self::RenewToken => "the device token must be renewed",
            Self::Terminal(TerminalReason::AccountDeleted) => "the account was deleted",
            Self::Terminal(_) => "the account can't be used any more",
            Self::Refused(refusal) => {
                return write!(
                    f,
                    "the service refused the call: {} (HTTP {})",
                    refusal.code, refusal.status
                )
            }
            Self::AppTooOld => "this version is too old for the account service",
            Self::InvalidReply => "the service's answer couldn't be read",
            Self::ChallengeMismatch => "the service asked to sign something else than was shown",
            Self::DeviceKey => "the device key couldn't sign",
            Self::Signer(SignerError::Cancelled) => "the person closed the prompt",
            Self::Signer(SignerError::KeyLost) => "the approval key can't be used any more",
            Self::Signer(SignerError::Failed) => "the approval key couldn't sign",
            Self::WrongSignature => "the approval key's signature doesn't match",
            Self::TooLate => "the prompt was answered too late",
            Self::RegistrationUnconfirmed => {
                "the approval key was sent, but its registration wasn't confirmed"
            }
            Self::Transport => "the account service couldn't be reached",
        })
    }
}

impl std::error::Error for ApprovalError {}
