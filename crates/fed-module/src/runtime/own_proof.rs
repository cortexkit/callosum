//! `callosum.own_proof_read`: a phone reads what its proof of the genuine app
//! is worth on this computer. It answers about the calling phone only.

use super::*;
use crate::store::SessionProofRow;
use serde_json::{json, Value};

pub(crate) const READ: &str = "callosum.own_proof_read";

/// `Err` is a failed store read. Blocking.
pub(super) fn read(store: &FedStore, phone: PublicKey) -> Result<Value, StoreError> {
    if let Some(proof) = store.android_proof(phone)? {
        return Ok(proof.state.to_json());
    }
    let state = match store.session_proof_row(phone)? {
        SessionProofRow::AppAttest(..) => "accepted",
        SessionProofRow::Absent | SessionProofRow::Android(..) => "none",
    };
    Ok(json!({ "state": state }))
}
