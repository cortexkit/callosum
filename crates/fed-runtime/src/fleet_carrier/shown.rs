//! Display-only copies never enter the delivery or result-report paths.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{fingerprint, result::State, Grant, Refusal, Signer};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{
    inventory::DELIVERY_RETRY,
    keybook::FleetKeyBook,
    protocol::CLOCK_SKEW_MS,
    status::{Lookup, Results},
    FleetCarrier, FleetLease, Guard, GuardResync, HubLink,
};

pub(super) const LIMIT: usize = 256;
pub(super) const METHOD: &str = "fleet.record_shown";

/// Checks that remain after the library stops at `signer_unknown`.
/// The library has already decoded and checked the shape and canonical record,
/// including the computer list and the shape of any signed list of digests.
pub(super) fn check_unknown(
    grant: &Grant,
    bytes: &[u8],
    digest: &str,
    book: &FleetKeyBook,
    now: u64,
) -> Result<(), Refusal> {
    // The library checks at most seven days in verify_with, after the signature.
    const MAX_DELIVERY_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1000;
    #[derive(Deserialize)]
    struct Outer {
        signer: Signer,
        digests: Option<Vec<String>>,
        payload: Option<String>,
    }
    let outer: Outer = serde_json::from_slice(bytes).map_err(|_| Refusal::RecordInvalid)?;
    let Signer::Device {
        fingerprint: signer,
    } = outer.signer
    else {
        return Err(Refusal::SignerFormRefused);
    };
    // The verifier can report a removed device or an ambiguous registration as
    // unknown. A fingerprint already in the key book is not an unknown device.
    if book.devices.contains_key(&signer) || book.tap_devices.contains_key(&signer) {
        return Err(Refusal::SignerRemoved);
    }
    if outer
        .digests
        .is_some_and(|digests| !digests.iter().any(|entry| entry == digest))
    {
        return Err(Refusal::SignatureInvalid);
    }
    if grant.issued_at_ms > now.saturating_add(CLOCK_SKEW_MS) {
        return Err(Refusal::IssuedInFuture);
    }
    if grant.deliver_until_ms > grant.issued_at_ms.saturating_add(MAX_DELIVERY_WINDOW_MS) {
        return Err(Refusal::WindowTooLong);
    }
    let payload = outer.payload.ok_or(Refusal::PayloadMissing)?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| Refusal::RecordInvalid)?;
    // Match the library's RFC 8785 payload check, including serde_json's depth limit.
    let canonical =
        serde_json::from_slice::<Value>(&payload).and_then(|value| serde_jcs::to_vec(&value));
    if !canonical.is_ok_and(|bytes| bytes == payload) {
        return Err(Refusal::PayloadNotCanonical);
    }
    if fingerprint(&payload) != grant.payload_digest {
        return Err(Refusal::PayloadDigestMismatch);
    }
    Ok(())
}

pub(super) fn witnessed(
    lease: &FleetLease,
    book: &FleetKeyBook,
    results: &Results,
    own: &str,
    grant: &Grant,
    digest: &str,
) -> bool {
    let cortexkit_fleet_records::Computers::Listed(targets) = &grant.computers else {
        return false;
    };
    let lookup = Lookup {
        id: grant.id.clone(),
        digest: digest.into(),
    };
    results.fleet == lease.id
        && results
            .verify_result(lease, book, &lookup, &grant.issuer)
            .into_iter()
            .any(|(machine, answer)| {
                machine != own
                    && targets.contains(&machine)
                    && book.paired_computers.contains(&machine)
                    && matches!(answer.state, State::Applied | State::AppliedOverridden)
            })
}

#[derive(PartialEq, Eq)]
pub(super) struct Start {
    token: String,
    serial: u64,
}

impl Start {
    pub(super) fn of(guard: &Guard, resync: Option<&GuardResync>) -> Self {
        let token = guard.token();
        let serial = resync
            .filter(|entry| entry.token == token)
            .map_or(0, |entry| entry.serial);
        Self { token, serial }
    }
}

pub(super) struct Lane {
    pub start: Start,
    pub pause_until: Option<Instant>,
    /// Only successful calls, indexed by bucket key and canonical digest.
    pub sent: BTreeSet<(String, String)>,
}

impl Lane {
    pub(super) fn new(start: Start) -> Self {
        Self {
            start,
            pause_until: None,
            sent: BTreeSet::new(),
        }
    }
}

pub(super) struct Offer {
    pub binding: (String, String),
    pub bytes: Arc<[u8]>,
}

pub(super) struct Batch {
    pub lane: Arc<Mutex<Lane>>,
    pub offers: Vec<Offer>,
}

impl FleetCarrier {
    pub(super) async fn show_batch(
        self: &Arc<Self>,
        lease: &FleetLease,
        guard: &Guard,
        link: Option<HubLink>,
        batch: Batch,
        pass: CancellationToken,
    ) {
        for offer in batch.offers {
            if pass.is_cancelled()
                || !self
                    .show(lease, guard, link.clone(), &batch.lane, offer, &pass)
                    .await
            {
                break;
            }
        }
    }

    async fn show(
        self: &Arc<Self>,
        lease: &FleetLease,
        guard: &Guard,
        link: Option<HubLink>,
        lane: &Mutex<Lane>,
        offer: Offer,
        pass: &CancellationToken,
    ) -> bool {
        let mut standing = self.store.management_signals.subscribe_shared_permissions();
        if !self
            .read_footing(link.clone())
            .await
            .is_ok_and(|now| !now.standing.outside)
            || self
                .bucket
                .as_ref()
                .and_then(|bucket| bucket.link(&lease.id))
                != link
            || !self.is_current(lease)
            || !self.is_live(guard)
            || pass.is_cancelled()
        {
            return false;
        }
        let start = Start::of(
            guard,
            self.resyncs
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&guard.module),
        );
        if lane.lock().unwrap_or_else(|p| p.into_inner()).start != start {
            return false;
        }
        let result = tokio::select! {
            biased;
            () = lease.cancelled.cancelled() => return false,
            _ = standing.changed() => return false,
            result = tokio::time::timeout(super::CALL_TIMEOUT, self.caller.call(guard, METHOD, params(&offer.bytes))) => result,
        };
        let mut lane = lane.lock().unwrap_or_else(|p| p.into_inner());
        match result {
            Ok(Ok(_)) => {
                lane.sent.insert(offer.binding);
                lane.pause_until = None;
                true
            }
            _ => {
                lane.pause_until = Some(Instant::now() + DELIVERY_RETRY);
                false
            }
        }
    }
}

pub(super) fn params(bytes: &[u8]) -> Value {
    json!({"container_b64url": URL_SAFE_NO_PAD.encode(bytes)})
}
