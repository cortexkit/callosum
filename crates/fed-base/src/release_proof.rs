//! What a session's proof of the genuine app gives it (fed-wire §3.6.1).

use std::sync::atomic::{AtomicU8, Ordering};

/// A session's proof decides which actions it may use and whether its routes
/// carry the mark that modules require for things like approvals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProofLevel {
    /// No valid proof in this session.
    #[default]
    None,
    /// A share connection has this level at most: the pairing proved the
    /// genuine app, but the connection itself did not.
    OffersOnly,
    Full,
}

impl ProofLevel {
    /// In the order of [`Self::index`].
    pub const ALL: [Self; Self::COUNT] = [Self::None, Self::OffersOnly, Self::Full];
    pub const COUNT: usize = 3;

    /// Whether the actions that modules declare for phones are offered.
    pub fn offers_declared_actions(self) -> bool {
        self != Self::None
    }

    /// Whether the session carries the mark for modules (`build_class:
    /// production`). Everything that approves, registers a key or touches the
    /// vault asks this.
    pub fn carries_mark(self) -> bool {
        self == Self::Full
    }

    /// A place in an array with one entry for each level.
    pub fn index(self) -> usize {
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
pub struct ReleaseProof(AtomicU8);

impl ReleaseProof {
    pub fn level(&self) -> ProofLevel {
        ProofLevel::from_index(self.0.load(Ordering::Acquire))
    }

    /// Record what the session's signature proved. Returns whether it counts:
    /// not after [`Self::close`].
    pub fn raise(&self, level: ProofLevel) -> bool {
        self.0
            .compare_exchange(0, level as u8, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Take the level away for good. The phone's stored proof changed, and a
    /// signature that is still being checked against the old one must not
    /// raise this session again.
    pub fn close(&self) {
        self.0.store(CLOSED, Ordering::Release);
    }
}

/// Many tests only need a session with the full proof or with none, so they
/// pass `true` or `false`.
#[cfg(any(test, feature = "fault-hooks"))]
impl ReleaseProof {
    pub fn new(proven: bool) -> Self {
        let proof = Self::default();
        proof.store(proven, Ordering::Release);
        proof
    }

    pub fn store(&self, proven: bool, order: Ordering) {
        let level = if proven {
            ProofLevel::Full
        } else {
            ProofLevel::None
        };
        self.0.store(level as u8, order);
    }

    pub fn load(&self, _order: Ordering) -> bool {
        self.level().carries_mark()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_full_proof_marks_a_route_and_offers_only_does_not() {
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
