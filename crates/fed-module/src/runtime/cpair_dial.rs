//! Where a computer pairing dialer may reach the computer its window names
//! (fed-wire §3.8, "Who dials"). The target isn't a peer yet, so there is no
//! profile address and no peer runtime: the candidates are the ones the
//! rendezvous service published for that key, fresh and planned exactly as an
//! ordinary dial plans them, in the same order (LAN, then public).

use super::*;

/// One place to try, in dial order. The relay is not listed here: the dialer
/// asks for a relay grant itself (see `crate::cpair_runtime`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CpairDirectCandidate {
    pub(crate) addr: String,
}

/// The target's fresh direct candidates, in ordinary dial order. A store
/// failure reads as no candidates, so the dialer keeps waiting for the device.
pub(crate) fn cpair_direct_candidates(
    store: &FedStore,
    target: PublicKey,
    now_ms: u64,
) -> Vec<CpairDirectCandidate> {
    let stored = match store.rdv_candidates_with_timing(target) {
        Ok(stored) => stored,
        Err(error) => {
            tracing::warn!(target: "runtime",
                "computer pairing: could not read candidates for {}: {error}",
                &target.fingerprint()[..8]
            );
            return Vec::new();
        }
    };
    let fresh: Vec<_> = stored
        .into_iter()
        .filter(|(candidate, received_at_ms)| {
            dial::candidate_is_fresh(candidate, *received_at_ms, now_ms)
        })
        .map(|(candidate, _)| candidate)
        .collect();
    let sources = vec![CandidateSource::PersistedDiscovery; fresh.len()];
    let set = CandidateSet {
        // The target isn't verified here, which is what the planner's
        // `peer_verified` flag says.
        direct: dial::plan_rendezvous_candidates(&fresh, &sources, false),
    };
    dial::filter_dialable_candidates(&set, false, None)
        .into_iter()
        .filter_map(|candidate| candidate.addr.map(|addr| CpairDirectCandidate { addr }))
        .collect()
}
