use super::{mutations::mutation_params, mutations::MutationRefusal, PhoneManagement, LEAVE};
use crate::forwarder::{AdmittedPhoneMutation, DispatchOutcome};
use crate::store::PhoneRetirementError;
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaveParams {
    pairing_id: String,
}

impl LeaveParams {
    fn parse(body: &[u8]) -> Result<Self, MutationRefusal> {
        serde_json::from_value(mutation_params(LEAVE, body)?)
            .map_err(|_| MutationRefusal::BadRequest("expected pairing_id"))
    }
}

impl PhoneManagement {
    pub(super) async fn leave(
        &self,
        body: &[u8],
        admitted: &Arc<AdmittedPhoneMutation>,
    ) -> DispatchOutcome {
        admitted.remember_targets([Some(self.caller), None]);
        let phone = self.clone();
        let admitted = Arc::clone(admitted);
        let (params, pairing) = match (LeaveParams::parse(body), self.shared.local_pairing.get()) {
            (Ok(params), Some(pairing)) => (params, pairing),
            (params, _) => {
                let refusal = params.err().unwrap_or(MutationRefusal::NotAvailable(
                    "computer pairing is not ready",
                ));
                let _ = crate::blocking::run_blocking("read leave caller name", move || {
                    phone.remember_mutation_caller_name(&admitted);
                })
                .await;
                return refusal.outcome();
            }
        };

        let result = pairing
            .run_profile_write("phone leave", move |pairing| {
                phone.remember_mutation_caller_name(&admitted);
                // Keep the hold outside the transaction's return value so a
                // failed commit can distinguish repair from an unknown outcome.
                let mut hold = None;
                let retirement = phone.shared.store.guarded_phone_leave(
                    phone.caller,
                    phone.pairing_counter,
                    &params.pairing_id,
                    || {
                        phone
                            .shared
                            .transient_tombstones
                            .allows_without_waiting(phone.caller)
                    },
                    || hold = Some(phone.begin_leave_hold()),
                );
                match retirement {
                    Ok(()) => {
                        let hold = hold.expect("committed leave must have a teardown hold");
                        hold.committed();
                        admitted.keep_leave_hold(hold);
                        pairing.refresh_after_unpair();
                        Ok(())
                    }
                    Err(error) => {
                        if let Some(hold) = hold {
                            if matches!(error, PhoneRetirementError::Unknown) {
                                admitted.keep_leave_hold(hold);
                            } else {
                                hold.rollback();
                            }
                        }
                        Err(error)
                    }
                }
            })
            .await;

        match result {
            Ok(Ok(())) => DispatchOutcome::Response {
                body: b"{}".to_vec(),
                binary: false,
            },
            Ok(Err(PhoneRetirementError::PairingChanged)) => {
                MutationRefusal::PairingChanged("this phone's pairing has changed").outcome()
            }
            Ok(Err(PhoneRetirementError::Unknown)) | Err(_) => {
                DispatchOutcome::Ambiguous("could not determine whether this phone left".into())
            }
            Ok(Err(_)) => MutationRefusal::NotAvailable("could not leave this computer").outcome(),
        }
    }
}
