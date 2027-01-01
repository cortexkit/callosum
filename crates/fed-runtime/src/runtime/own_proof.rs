//! `callosum.own_proof_read`: a phone reads what its proof of the genuine app
//! is worth on this computer. It answers about the calling phone only.

use super::*;
use crate::store::SessionProofRow;
use serde_json::{json, Value};

pub(crate) const READ: &str = "callosum.own_proof_read";

/// `session` is the level of the session that asks. `Err` is a failed store
/// read. Blocking.
pub(super) fn read(
    store: &FedStore,
    phone: PublicKey,
    session: ProofLevel,
) -> Result<Value, StoreError> {
    let mut answer = if let Some(proof) = store.android_proof(phone)? {
        proof.state.to_json()
    } else {
        let state = match store.session_proof_row(phone)? {
            SessionProofRow::AppAttest(..) => "accepted",
            SessionProofRow::Absent | SessionProofRow::Android(..) => "none",
        };
        json!({ "state": state })
    };
    answer["session_proven"] = session.carries_mark().into();
    // The catalog leaves the vault's operations out while nobody here has allowed them, so
    // this tells the phone why.
    if store.remote_pair_vault_hold(phone)?.is_some() {
        answer["vault_held"] = true.into();
    }
    Ok(answer)
}
