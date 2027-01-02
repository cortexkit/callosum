//! Frames with which a computer introduces two of its paired computers to each
//! other (fed-wire §3.12). They travel on ordinary sessions between computers.
//!
//! Parsing grants nothing: whether the sender may introduce anybody, and
//! whether the named computer is one of this account, needs the live store.

use serde_json::{Map, Value};

use crate::pairing::decode_lower_hex;

pub const FEATURE: &str = "introduce-v1";
pub const ADDED_FEATURE: &str = "introduce-added-v1";

/// The most computers that one `computer_links` frame names.
pub const MAX_LINKS: usize = 50;
/// How long an introduction lives, on the introducer and on each receiver.
pub const LIFETIME_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// How often the introducer repeats an open while a side is `waiting`.
pub const REPEAT_MS: u64 = 10 * 60 * 1000;
/// The most questions that one introducer can cause within
/// [`QUESTION_WINDOW_MS`].
pub const QUESTIONS_PER_WINDOW: usize = 5;
pub const QUESTION_WINDOW_MS: u64 = 60 * 60 * 1000;

const LINKS: &str = "computer_links";
const OPEN: &str = "introduce_open";
const STATE: &str = "introduce_state";
const COMMIT: &str = "introduce_commit";
const CANCEL: &str = "introduce_cancel";

pub(crate) const TYPES: &[&str] = &[LINKS, OPEN, STATE, COMMIT, CANCEL];

pub type IntroductionId = [u8; 16];
/// A computer's fingerprint (fed-wire §4).
pub type Fingerprint = [u8; 16];

macro_rules! words {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $word:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $word),+ }
            }

            pub fn parse(word: &str) -> Option<Self> {
                match word { $($word => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

words!(
    /// Why a side hasn't decided yet.
    Waiting {
        // The named computer isn't in this side's device list yet.
        Account => "account",
        // The question is open, or waits for its turn.
        Person => "person",
        // Nobody can be asked at the moment.
        Surface => "surface",
    }
);

words!(
    /// Why a side ended the introduction. Final for its id.
    Refused {
        Declined => "declined",
        NoAnswer => "no_answer",
        MachineAlreadyPaired => "machine_already_paired",
        Removed => "removed",
        Changed => "changed",
        Ended => "ended",
        Unknown => "unknown",
        TooMany => "too_many",
    }
);

/// What a side reports about one introduction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Waiting(Waiting),
    /// This side agrees. It has given nothing yet.
    Accepted,
    /// The pairing stands on this side, by this introduction or from before.
    Paired,
    Refused(Refused),
}

impl State {
    pub fn word(self) -> &'static str {
        match self {
            Self::Waiting(_) => "waiting",
            Self::Accepted => "accepted",
            Self::Paired => "paired",
            Self::Refused(_) => "refused",
        }
    }

    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Waiting(reason) => Some(reason.as_str()),
            Self::Refused(reason) => Some(reason.as_str()),
            Self::Accepted | Self::Paired => None,
        }
    }

    /// `None` for an unknown word, and for a reason that is missing, unknown
    /// or not allowed with this word.
    pub fn parse(word: &str, reason: Option<&str>) -> Option<Self> {
        match (word, reason) {
            ("waiting", Some(reason)) => Waiting::parse(reason).map(Self::Waiting),
            ("refused", Some(reason)) => Refused::parse(reason).map(Self::Refused),
            ("accepted", None) => Some(Self::Accepted),
            ("paired", None) => Some(Self::Paired),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// The computers that the sender is paired with, for the person's page
    /// only. Ascending, without repeats, at most [`MAX_LINKS`].
    Links(Vec<Fingerprint>),
    Open {
        introduction_id: IntroductionId,
        device_key: [u8; 32],
        /// The named computer's machine id, as bound at its pairing with the
        /// introducer.
        machine_id: [u8; 16],
        /// The introduction comes from a computer addition, not a six-digit pairing.
        added: bool,
    },
    State {
        introduction_id: IntroductionId,
        state: State,
    },
    Commit(IntroductionId),
    Cancel(IntroductionId),
}

impl Frame {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Links(_) => LINKS,
            Self::Open { .. } => OPEN,
            Self::State { .. } => STATE,
            Self::Commit(_) => COMMIT,
            Self::Cancel(_) => CANCEL,
        }
    }

    pub fn header(&self) -> String {
        let kind = self.type_name();
        match self {
            Self::Links(computers) => {
                let computers: Vec<_> = computers.iter().map(hex::encode).collect();
                format!(
                    r#"{{"type":"{kind}","computers":{}}}"#,
                    serde_json::to_string(&computers).expect("JSON strings")
                )
            }
            Self::Open {
                introduction_id,
                device_key,
                machine_id,
                added,
            } => {
                let added = if *added { r#","added":true"# } else { "" };
                format!(
                    r#"{{"type":"{kind}","introduction_id":"{}","device_key":"{}","machine_id":"{}"{added}}}"#,
                    hex::encode(introduction_id),
                    hex::encode(device_key),
                    hex::encode(machine_id),
                )
            }
            Self::State {
                introduction_id,
                state,
            } => {
                let reason = state
                    .reason()
                    .map(|reason| format!(r#","reason":"{reason}""#))
                    .unwrap_or_default();
                format!(
                    r#"{{"type":"{kind}","introduction_id":"{}","state":"{}"{reason}}}"#,
                    hex::encode(introduction_id),
                    state.word(),
                )
            }
            Self::Commit(introduction_id) | Self::Cancel(introduction_id) => format!(
                r#"{{"type":"{kind}","introduction_id":"{}"}}"#,
                hex::encode(introduction_id)
            ),
        }
    }

    /// `None` for anything but exactly the members of the type, each in its
    /// one accepted form.
    pub(crate) fn parse(kind: &str, members: &Map<String, Value>) -> Option<Self> {
        let text = |name: &str| members.get(name)?.as_str();
        if kind == LINKS {
            let computers = members.get("computers")?.as_array()?;
            if members.len() != 2 || computers.len() > MAX_LINKS {
                return None;
            }
            let computers = computers
                .iter()
                .map(|computer| decode_lower_hex(computer.as_str()?))
                .collect::<Option<Vec<Fingerprint>>>()?;
            return computers
                .windows(2)
                .all(|pair| pair[0] < pair[1])
                .then_some(Self::Links(computers));
        }
        let introduction_id = decode_lower_hex(text("introduction_id")?)?;
        match kind {
            OPEN => {
                let added = match members.get("added") {
                    None => false,
                    Some(Value::Bool(true)) => true,
                    Some(_) => return None,
                };
                let machine_id = text("machine_id")?;
                if members.len() != 4 + usize::from(added)
                    || !crate::frame::valid_machine_id(machine_id)
                {
                    return None;
                }
                Some(Self::Open {
                    introduction_id,
                    device_key: decode_lower_hex(text("device_key")?)?,
                    machine_id: decode_lower_hex(machine_id)?,
                    added,
                })
            }
            STATE => {
                let reason = match members.get("reason") {
                    Some(reason) => Some(reason.as_str()?),
                    None => None,
                };
                if members.len() != 3 + usize::from(reason.is_some()) {
                    return None;
                }
                Some(Self::State {
                    introduction_id,
                    state: State::parse(text("state")?, reason)?,
                })
            }
            COMMIT if members.len() == 2 => Some(Self::Commit(introduction_id)),
            CANCEL if members.len() == 2 => Some(Self::Cancel(introduction_id)),
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "introduce_tests.rs"]
mod tests;
