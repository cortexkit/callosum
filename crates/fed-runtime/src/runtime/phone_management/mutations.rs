use super::{capabilities, PhoneManagement, INTRODUCE, LEAVE, RENAME, UNPAIR};
use crate::device_name::{self, PhoneNameReply, Rename};
use crate::forwarder::{AdmittedPhoneMutation, DispatchOutcome};
use crate::store::CurrentPhoneStatus;
use serde_json::Value;
use std::sync::Arc;

pub(super) enum MutationRefusal {
    BadRequest(&'static str),
    PairingChanged(&'static str),
    NotAvailable(&'static str),
}

impl MutationRefusal {
    pub(super) fn outcome(self) -> DispatchOutcome {
        let (code, message) = match self {
            Self::BadRequest(message) => ("fed_bad_request", message),
            Self::PairingChanged(message) => ("pairing_changed", message),
            Self::NotAvailable(message) => ("not_available", message),
        };
        DispatchOutcome::BuiltinError {
            code,
            message: message.into(),
        }
    }
}

pub(super) fn mutation_params(name: &str, body: &[u8]) -> Result<Value, MutationRefusal> {
    let bad_request = || MutationRefusal::BadRequest("expected an object for params");
    crate::forwarder::canonicalize_management_body(body)
        .ok()
        .filter(|call| call.name == name)
        .ok_or_else(bad_request)?;
    let mut doc: Value = serde_json::from_slice(body).map_err(|_| bad_request())?;
    Ok(doc["params"].take())
}

impl PhoneManagement {
    pub(crate) async fn serve_mutation(
        &self,
        operation: &str,
        body: &[u8],
        admitted: &Arc<AdmittedPhoneMutation>,
    ) -> DispatchOutcome {
        match operation {
            RENAME => self.rename(body, admitted).await,
            INTRODUCE => self.introduce(body, admitted).await,
            UNPAIR => self.unpair(body, admitted).await,
            LEAVE => self.leave(body, admitted).await,
            super::DELIVER => self.computer_approval_deliver(body).await,
            _ => DispatchOutcome::NotExposed,
        }
    }

    pub(super) fn remember_mutation_caller_name(&self, admitted: &AdmittedPhoneMutation) {
        let name = self
            .shared
            .store
            .paired_device_name_rows()
            .ok()
            .and_then(|rows| {
                rows.into_iter()
                    .find(|row| row.key == self.caller)
                    .and_then(|row| row.name)
            });
        if let Some(name) = name {
            admitted.remember_caller_name(name, &self.caller.fingerprint());
        }
    }

    fn current_mutation_caller(&self) -> Result<(), MutationRefusal> {
        match self
            .shared
            .store
            .current_phone(self.caller, self.pairing_counter)
        {
            Ok(CurrentPhoneStatus::PairingChanged) => Err(MutationRefusal::PairingChanged(
                "this phone's pairing has changed",
            )),
            Ok(CurrentPhoneStatus::Current)
                if self.shared.transient_tombstones.allows(self.caller) =>
            {
                Ok(())
            }
            _ => Err(MutationRefusal::NotAvailable(
                "this phone is no longer authorized",
            )),
        }
    }

    async fn rename(&self, body: &[u8], admitted: &Arc<AdmittedPhoneMutation>) -> DispatchOutcome {
        admitted.remember_targets([Some(self.shared.keypair.public()), None]);
        let rename = mutation_params(RENAME, body).and_then(|params| {
            Rename::parse(params)
                .map_err(|_| MutationRefusal::BadRequest("expected a valid device name"))
        });
        let phone = self.clone();
        let request = crate::blocking::run_blocking("prepare phone rename", {
            // The forwarder retains the audit through settlement, so caller
            // identity can be captured before a mutation removes its row.
            let admitted = Arc::clone(admitted);
            move || {
                phone.remember_mutation_caller_name(&admitted);
                let rename = rename?;
                phone.current_mutation_caller()?;
                let request = phone.prepare_rename(&rename);
                // Loading credentials and building the request can wait.
                // Only current, stored authority authorizes the PUT. The session
                // can end without invalidating the pairing that authorized it.
                phone.current_mutation_caller()?;
                request
            }
        })
        .await
        .unwrap_or(Err(MutationRefusal::NotAvailable(
            "could not prepare the rename",
        )));
        let request = match request {
            Ok(request) => request,
            Err(error) => return error.outcome(),
        };
        match device_name::phone_name_reply(request).await {
            PhoneNameReply::Renamed => DispatchOutcome::Response {
                body: b"{}".to_vec(),
                binary: false,
            },
            PhoneNameReply::Refused => {
                MutationRefusal::NotAvailable("the account service refused the rename").outcome()
            }
            PhoneNameReply::NotSent => {
                MutationRefusal::NotAvailable("could not connect to the account service").outcome()
            }
            PhoneNameReply::Unknown => DispatchOutcome::Ambiguous(
                "the account service did not give a definitive rename reply".into(),
            ),
        }
    }

    fn prepare_rename(&self, rename: &Rename) -> Result<reqwest::RequestBuilder, MutationRefusal> {
        let (endpoint, credential) = capabilities::rename(&self.shared).map_err(|error| {
            MutationRefusal::NotAvailable(match error {
                capabilities::RenameUnavailable::NotSignedIn => "this computer is not signed in",
                capabilities::RenameUnavailable::Unreadable => {
                    "this computer's account is not available"
                }
            })
        })?;
        device_name::phone_name_request(endpoint, &credential.device_token, rename)
            .map_err(|_| MutationRefusal::NotAvailable("could not prepare the rename"))
    }
}
