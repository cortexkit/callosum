//! Made-up device-list rows for this crate's unit tests.

use cortexkit_fed_client::{
    control::{account_binding_for_pin, RegistryUpdateView},
    enrollment::enrollment_account,
    CredentialStore,
};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    rdv::{
        AccountSigningKeyPin, Candidate, CandidateKind, CandidateProvenance, LocalTombstoneRecord,
        RegistryChange, RegistryRow, FED_SERVE_CAPABILITY,
    },
};

use crate::MemoryStore;

pub(crate) const ACCOUNT: &str = "example-account-binding";

/// Give the store the sign-in that a join leaves there, and return the
/// binding of that account.
pub(crate) fn sign_in(store: &MemoryStore) -> String {
    // Only the account in a token's readable part matters here:
    // {"account_id":"example"}
    let token = "eyJhY2NvdW50X2lkIjoiZXhhbXBsZSJ9.unsigned";
    assert_eq!(enrollment_account(token).unwrap(), "example");
    let pin = AccountSigningKeyPin {
        key_id: "example-key".into(),
        ed25519_pubkey_hex: "11".repeat(32),
    };
    store.publish_sign_in(token.into(), pin.clone()).unwrap();
    account_binding_for_pin("example", &pin)
}

pub(crate) fn key() -> PublicKey {
    DeviceKeypair::generate().unwrap().public()
}

fn candidate(kind: CandidateKind, addr: Option<&str>) -> Candidate {
    Candidate {
        kind,
        provenance: CandidateProvenance::SelfReported,
        addr: addr.map(str::to_owned),
        generation: 1u64.into(),
        observed_at_ms: 1u64.into(),
        expires_at_ms: u64::MAX.into(),
    }
}

pub(crate) fn row(peer: PublicKey, addresses: &[&str], relay: bool) -> RegistryRow {
    let direct = addresses
        .iter()
        .map(|addr| candidate(CandidateKind::Lan, Some(addr)));
    RegistryRow {
        x25519_pubkey_hex: peer.to_hex(),
        ed25519_pubkey_hex: "11".repeat(32),
        name: "Example computer".into(),
        platform: "linux".into(),
        capabilities: vec![FED_SERVE_CAPABILITY.into()],
        candidates: direct
            .chain(relay.then(|| candidate(CandidateKind::Relay, None)))
            .collect(),
        last_seen_ms: 1u64.into(),
        online: true,
        reenrolled_after_tombstone: false,
        enrollment_id: "example-enrollment".into(),
        supersession_generation: None,
    }
}

pub(crate) fn snapshot(rows: Vec<RegistryRow>) -> RegistryUpdateView {
    RegistryUpdateView::Snapshot {
        server_seq: 1,
        rows,
        retained: Default::default(),
    }
}

pub(crate) fn delta(change: RegistryChange, row: RegistryRow) -> RegistryUpdateView {
    RegistryUpdateView::Delta {
        server_seq: 2,
        change,
        row,
    }
}

pub(crate) fn tombstone(peer: PublicKey) -> RegistryUpdateView {
    RegistryUpdateView::Tombstone(LocalTombstoneRecord {
        x25519_pubkey_hex: peer.to_hex(),
        enrollment_id: "example-enrollment".into(),
        generation: 1u64.into(),
        supersession_generation: None,
        issued_at_ms: 1u64.into(),
    })
}
