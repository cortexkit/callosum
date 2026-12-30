use super::{mutations::mutation_params, mutations::MutationRefusal, PhoneManagement, UNPAIR};
use crate::forwarder::{AdmittedPhoneMutation, DispatchOutcome};
use crate::store::{PhoneRetirementError, PhoneUnpairApproval};
use fed_core::{remote_pair_batch::Fingerprint, strict_json::MAX_SAFE_INT};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnpairParams {
    fingerprint: Fingerprint,
    pairing_id: String,
    approval: Option<Approval>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    issued_at_ms: i64,
    signature_b64url: String,
}

impl UnpairParams {
    fn parse(body: &[u8]) -> Result<Self, MutationRefusal> {
        let value = mutation_params(UNPAIR, body)?;
        let bad_request = || {
            MutationRefusal::BadRequest("expected fingerprint, pairing_id and optional approval")
        };
        // A missing approval is unsigned; an explicit null or array is malformed.
        if value
            .get("approval")
            .is_some_and(|value| !value.is_object())
        {
            return Err(bad_request());
        }
        let params: Self = serde_json::from_value(value).map_err(|_| bad_request())?;
        if params
            .approval
            .as_ref()
            .is_some_and(|approval| approval.issued_at_ms.unsigned_abs() > MAX_SAFE_INT)
        {
            return Err(bad_request());
        }
        Ok(params)
    }
}

fn audit_target(body: &[u8], admitted: &AdmittedPhoneMutation) {
    #[derive(Deserialize)]
    struct Document {
        params: Target,
    }

    #[derive(Deserialize)]
    struct Target {
        fingerprint: Fingerprint,
    }

    // Keep the safe target even when another field makes the request invalid.
    // This projection is for audit only; it cannot authorize a retirement.
    if let Ok(doc) = serde_json::from_slice::<Document>(body) {
        admitted.remember_target_fingerprints([&hex::encode(doc.params.fingerprint.0), ""]);
    }
}

impl PhoneManagement {
    pub(super) async fn unpair(
        &self,
        body: &[u8],
        admitted: &Arc<AdmittedPhoneMutation>,
    ) -> DispatchOutcome {
        audit_target(body, admitted);
        let params = UnpairParams::parse(body);
        let phone = self.clone();
        let admitted = Arc::clone(admitted);
        let (params, pairing) = match (params, self.shared.local_pairing.get()) {
            (Ok(params), Some(pairing)) => (params, pairing),
            (params, _) => {
                let refusal = params.err().unwrap_or(MutationRefusal::NotAvailable(
                    "computer pairing is not ready",
                ));
                let _ = crate::blocking::run_blocking("read unpair caller name", move || {
                    phone.remember_mutation_caller_name(&admitted);
                })
                .await;
                return refusal.outcome();
            }
        };
        let result = pairing
            .run_profile_write("phone unpair", move |pairing| {
                phone.remember_mutation_caller_name(&admitted);
                let approval = params.approval.map(|approval| PhoneUnpairApproval {
                    issued_at_ms: approval.issued_at_ms,
                    signature_b64url: approval.signature_b64url,
                });
                phone.shared.store.guarded_phone_unpair(
                    phone.shared.keypair.public(),
                    (phone.caller, phone.pairing_counter),
                    params.fingerprint,
                    &params.pairing_id,
                    approval.as_ref(),
                    || {
                        phone
                            .shared
                            .transient_tombstones
                            .allows_without_waiting(phone.caller)
                    },
                )?;
                pairing.refresh_after_unpair();
                Ok(())
            })
            .await;
        match result {
            Ok(Ok(())) => DispatchOutcome::Response {
                body: b"{}".to_vec(),
                binary: false,
            },
            Ok(Err(error)) => retirement_error(error),
            // A blocking worker failure can follow the commit, even if it did
            // not return the store result to the waiting dispatch.
            Err(_) => unknown_retirement(),
        }
    }
}

fn retirement_error(error: PhoneRetirementError) -> DispatchOutcome {
    use PhoneRetirementError::*;

    let (code, message) = match error {
        PairingChanged => ("pairing_changed", "the pairing has changed"),
        ApprovalRequired => ("approval_required", "this device removal needs approval"),
        ApprovalInvalid => ("approval_invalid", "the phone approval is not valid"),
        NotAvailable | TakenBack | BeforeRetirement(_) => {
            ("not_available", "could not unpair this device")
        }
        Unknown => return unknown_retirement(),
    };
    DispatchOutcome::BuiltinError {
        code,
        message: message.into(),
    }
}

fn unknown_retirement() -> DispatchOutcome {
    DispatchOutcome::Ambiguous("could not determine whether this device was unpaired".into())
}
