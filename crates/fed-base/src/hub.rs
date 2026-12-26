//! What can become of a choice of the hub.

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UnconfirmedSelfChoice {
    AlreadySelected,
    FirstChoice,
    ConfirmationRequired,
}

/// What became of a hub choice that asked to go without a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterPairingChoice {
    AlreadySelected,
    Chosen,
    ConfirmationRequired,
}

/// How long after a person confirmed a pairing the choice of the hub between
/// the two computers can go without a second question.
pub const AFTER_PAIRING_LIFETIME: std::time::Duration = std::time::Duration::from_secs(5 * 60);
