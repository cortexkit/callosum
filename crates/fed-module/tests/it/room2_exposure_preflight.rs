//! Executes the producer's exposure-preflight vectors against fed's own path.
//!
//! WHY THIS FILE EXISTS RATHER THAN MORE HAND-WRITTEN CASES: a fixture written
//! here encodes what THIS repository believes the account service emits, and so
//! agrees with its own misunderstanding. Vectors minted by the producer disagree
//! out loud. That is not theoretical -- an epoch field typed as a string on one
//! side and emitted as a number on the other survived in several implementations
//! at once, each with a green suite, because every fixture involved had been
//! written by the consumer.
//!
//! The vendored family is PURE DATA: plain exposure arrays with an expected
//! outcome, carrying no JWT, no signature and no time semantics. Nothing here
//! pins a clock, and no wrong-key failure can masquerade as a cardinality
//! refusal, because no key is involved.
//!
//! THE PATH UNDER TEST IS TWO-STAGE, and mirroring it matters. Shape,
//! identifier and duplicate rules live in `parse_federation_exposure`;
//! CARDINALITY lives in `digest_exposure_set`. `preflight_legacy_exposure_tx`
//! runs both, so a test calling only the parser would report the 257-entry
//! vector as ACCEPTED and prove the opposite of what it claims.
//!
//! Regenerate from the source commit recorded in
//! `test-vectors/room2-exposure-preflight.json` rather than editing either file
//! by hand. A diff after regeneration is real producer drift, not noise.

use fed_core::authority_digest::{digest_exposure_set, DigestError};
use fed_core::profile::{parse_federation_exposure, FederationExposureError};
use serde_json::Value;

/// What the preflight decided, mirroring the production two-stage chain.
#[derive(Debug)]
enum Preflight {
    Accepted(usize),
    RefusedByParser(FederationExposureError),
    RefusedByDigest(DigestError),
}

fn vectors() -> Value {
    let raw = include_str!("../../../../test-vectors/room2-exposure-preflight.json");
    serde_json::from_str(raw).expect("vendored preflight vectors must parse")
}

fn case(name: &str) -> (Vec<u8>, String, usize) {
    let doc = vectors();
    let case = doc["cases"][name].clone();
    assert!(
        !case.is_null(),
        "vector `{name}` is absent -- the vendored corpus drifted from what this \
         test expects, which is a real change rather than a missing file"
    );
    let exposure = &case["exposure"];
    let declared = exposure.as_array().map(Vec::len).unwrap_or(0);
    let reason = case["expect"]["reason"]
        .as_str()
        .unwrap_or("accept")
        .to_string();
    (
        serde_json::to_vec(exposure).expect("exposure must serialize"),
        reason,
        declared,
    )
}

/// Run both stages in the order `preflight_legacy_exposure_tx` runs them.
fn preflight(bytes: &[u8]) -> Preflight {
    match parse_federation_exposure(bytes) {
        Err(error) => Preflight::RefusedByParser(error),
        Ok(entries) => match digest_exposure_set(&entries) {
            Err(error) => Preflight::RefusedByDigest(error),
            Ok(_) => Preflight::Accepted(entries.len()),
        },
    }
}

/// The accept boundary, deliberately first: every refusal below is satisfied by
/// an implementation that refuses everything, which would be a total inability
/// to accept org exposure rather than a working bound.
#[test]
fn the_producer_boundary_set_is_accepted_whole() {
    let (bytes, reason, declared) = case("valid_256");
    assert_eq!(reason, "accept");
    assert_eq!(declared, 256, "the vector must carry the boundary count");

    match preflight(&bytes) {
        Preflight::Accepted(count) => assert_eq!(
            count, 256,
            "every entry must survive, not a truncated prefix"
        ),
        other => panic!("the 256-entry boundary set must be accepted: {other:?}"),
    }
}

/// One entry past the boundary is refused WHOLE.
///
/// The assertion is that the refusal is on CARDINALITY and names the observed
/// count -- not that a particular stage produced it. Both stages bound it and
/// they are MUTUALLY SHADOWING here: the parser refuses first, and the digest
/// would refuse anything reaching canonical bytes by another route. Either
/// alone satisfies this vector, so this test fences neither individually; both
/// are kept because they guard different entry points, and the A2 claim path
/// reaches only the parser.
///
/// The parser bound was ADDED after this test first passed against the digest
/// alone. That is why the stage is deliberately not pinned: pinning it would
/// have made a defence-in-depth improvement look like a regression.
///
/// An implementation that truncated to 256 and continued would also stop short
/// of applying 257, and would be far worse than an outright refusal -- the
/// caller would hold a silently narrowed authority set it believed was
/// complete.
#[test]
fn one_entry_past_the_boundary_is_refused_whole_not_truncated() {
    let (bytes, reason, declared) = case("oversized_257");
    assert_eq!(reason, "exposure_too_many_entries");
    assert_eq!(
        declared, 257,
        "the vector must actually carry 257 entries or this proves nothing"
    );

    match preflight(&bytes) {
        Preflight::RefusedByParser(FederationExposureError::TooManyEntries { actual })
        | Preflight::RefusedByDigest(DigestError::TooManyExposureEntries { actual }) => {
            assert_eq!(actual, 257, "the refusal must name the observed count");
        }
        other => panic!("257 entries must be refused on cardinality: {other:?}"),
    }
}

/// A duplicate blocks and is never silently collapsed.
///
/// Deduplicating would let two different claims produce one identical digest,
/// so a narrowing edit could be presented as an unchanged set.
///
/// MUTUALLY SHADOWING: both stages reject duplicates -- the parser by identity
/// and the digest by canonical ordering. Either alone would refuse this vector,
/// so neither is individually fenced by it. Both are kept deliberately: the
/// parser refuses claims, the digest refuses anything reaching canonical bytes
/// by another route. Do not delete either because "the other catches it".
#[test]
fn a_duplicate_entry_blocks_rather_than_being_collapsed() {
    let (bytes, reason, _) = case("duplicate");
    assert_eq!(reason, "duplicate_exposure");

    assert!(
        matches!(
            preflight(&bytes),
            Preflight::RefusedByParser(FederationExposureError::ConsumedService { module })
                if module == "claustrum"
        ),
        "the original vector's consumed-service grant must be refused first"
    );
    // Keep test-vectors/room2-exposure-preflight.json unchanged: its duplicate
    // entries name claustrum, which callosum consumes and must never expose.
    // Swap in an allowed module in this test-local copy so the remaining assertions
    // still check that duplicate entries are refused rather than silently collapsed.
    let mut allowed: Value = serde_json::from_slice(&bytes).unwrap();
    for entry in allowed.as_array_mut().unwrap() {
        entry["module"] = serde_json::json!("remote");
    }
    let allowed = serde_json::to_vec(&allowed).unwrap();
    match preflight(&allowed) {
        Preflight::RefusedByParser(FederationExposureError::DuplicateEntry { .. })
        | Preflight::RefusedByDigest(DigestError::DuplicateExposureEntry { .. }) => {}
        other => panic!("a duplicate must be refused by name: {other:?}"),
    }
}

/// A malformed identifier is refused, and refused for the same REASON the
/// producer records.
///
/// Matching the reason rather than merely the refusal is the point: an entry
/// naming a bad tool could also be rejected for its module, its shape, or its
/// position, and any of those would satisfy a bare "is refused" assertion while
/// meaning the two sides disagree about what is wrong with it.
#[test]
fn a_malformed_identifier_is_refused() {
    let (bytes, reason, _) = case("malformed_identifier");
    assert_eq!(reason, "bad_tool");

    match preflight(&bytes) {
        Preflight::RefusedByParser(FederationExposureError::BadEntry { axis, .. }) => {
            assert_eq!(
                axis, "tool",
                "must refuse on the TOOL axis, matching the producer's own reason"
            );
        }
        other => panic!("a malformed identifier must be refused: {other:?}"),
    }
}

/// An entry carrying both a tool and an operation is refused.
///
/// Accepting one and ignoring the other would silently authorise a target the
/// producer never named.
#[test]
fn an_entry_with_both_targets_is_refused() {
    let (bytes, reason, _) = case("malformed_shape");
    assert_eq!(reason, "exactly_one_of_tool_or_operation");

    match preflight(&bytes) {
        Preflight::RefusedByParser(FederationExposureError::EntryHasBothFields { .. }) => {}
        other => panic!("an ambiguous entry must be refused: {other:?}"),
    }
}

/// Every vendored case is executed by this file.
///
/// Without this, adding a case to the corpus silently adds a vector nobody runs
/// -- a file with the FORM of a cross-repository contract and the FORCE of
/// nothing, which is the failure this whole file exists to avoid.
#[test]
fn every_vendored_case_has_a_consumer() {
    let doc = vectors();
    let present: Vec<String> = doc["cases"]
        .as_object()
        .expect("cases must be an object")
        .keys()
        .cloned()
        .collect();
    let executed = [
        "valid_256",
        "oversized_257",
        "duplicate",
        "malformed_identifier",
        "malformed_shape",
    ];
    for name in &present {
        assert!(
            executed.contains(&name.as_str()),
            "vendored case `{name}` has no test executing it; add one rather \
             than widening this list"
        );
    }
    assert_eq!(present.len(), executed.len(), "case count drifted");
}
