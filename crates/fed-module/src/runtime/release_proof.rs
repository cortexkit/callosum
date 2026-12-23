//! What a session's proof of the genuine app gives it (fed-wire §3.6.1).

use std::sync::atomic::{AtomicU8, Ordering};

/// Two different questions hang on the proof, so they are never one flag: a
/// phone whose proof was withdrawn keeps the first and loses the second.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ProofLevel {
    /// No valid proof in this session.
    #[default]
    None,
    /// The phone holds the key of a proof that was accepted once and withdrawn
    /// later. A share connection has this level at most: there the pairing
    /// proved the genuine app, but the connection itself did not.
    OffersOnly,
    Full,
}

impl ProofLevel {
    /// In the order of [`Self::index`].
    pub(super) const ALL: [Self; Self::COUNT] = [Self::None, Self::OffersOnly, Self::Full];
    pub(crate) const COUNT: usize = 3;

    /// Whether the actions that modules declare for phones are offered.
    pub(crate) fn offers_declared_actions(self) -> bool {
        self != Self::None
    }

    /// Whether the session carries the mark for modules (`build_class:
    /// production`). Everything that approves, registers a key or touches the
    /// vault asks this.
    pub(crate) fn carries_mark(self) -> bool {
        self == Self::Full
    }

    /// A place in an array with one entry for each level.
    pub(super) fn index(self) -> usize {
        self as usize
    }

    fn from_index(index: u8) -> Self {
        match index {
            1 => Self::OffersOnly,
            2 => Self::Full,
            _ => Self::None,
        }
    }
}

const CLOSED: u8 = u8::MAX;

/// The level of one live session. It starts at [`ProofLevel::None`], is raised
/// at most once by the session's own signature, and ends with the session.
#[derive(Debug, Default)]
pub(crate) struct ReleaseProof(AtomicU8);

impl ReleaseProof {
    pub(crate) fn level(&self) -> ProofLevel {
        ProofLevel::from_index(self.0.load(Ordering::Acquire))
    }

    /// Record what the session's signature proved. Returns whether it counts:
    /// not after [`Self::close`].
    pub(crate) fn raise(&self, level: ProofLevel) -> bool {
        self.0
            .compare_exchange(0, level as u8, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Take the level away for good. The phone's stored proof changed, and a
    /// signature that is still being checked against the old one must not
    /// raise this session again.
    pub(crate) fn close(&self) {
        self.0.store(CLOSED, Ordering::Release);
    }
}

/// Many tests only need a session with the full proof or with none, so they
/// pass `true` or `false`.
#[cfg(test)]
impl ReleaseProof {
    pub(crate) fn new(proven: bool) -> Self {
        let proof = Self::default();
        proof.store(proven, Ordering::Release);
        proof
    }

    pub(crate) fn store(&self, proven: bool, order: Ordering) {
        let level = if proven {
            ProofLevel::Full
        } else {
            ProofLevel::None
        };
        self.0.store(level as u8, order);
    }

    pub(crate) fn load(&self, _order: Ordering) -> bool {
        self.level().carries_mark()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_withdrawn_proof_answers_the_two_questions_differently() {
        for (level, offers, mark) in [
            (ProofLevel::None, false, false),
            (ProofLevel::OffersOnly, true, false),
            (ProofLevel::Full, true, true),
        ] {
            let proof = ReleaseProof::default();
            assert_eq!(proof.level(), ProofLevel::None);
            assert!(proof.raise(level));
            assert_eq!(proof.level(), level);
            assert_eq!(level.offers_declared_actions(), offers);
            assert_eq!(level.carries_mark(), mark);
            assert!(level.index() < ProofLevel::COUNT);
        }
    }

    #[test]
    fn a_closed_session_is_never_raised_again() {
        let proof = ReleaseProof::default();
        assert!(proof.raise(ProofLevel::Full));
        assert!(!proof.raise(ProofLevel::OffersOnly), "one signature counts");
        proof.close();
        assert_eq!(proof.level(), ProofLevel::None);
        assert!(!proof.raise(ProofLevel::Full));
        assert_eq!(proof.level(), ProofLevel::None);
    }
}
