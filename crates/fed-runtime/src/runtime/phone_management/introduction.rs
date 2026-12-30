use super::{
    capabilities::{Introduce, Introductions},
    mutations::{mutation_params, MutationRefusal},
    DeviceClass, PhoneManagement, PublicKey, INTRODUCE,
};
use crate::{
    blocking::run_blocking,
    forwarder::{AdmittedPhoneMutation, DispatchOutcome},
    remote_pair_runtime::introduction_question,
    store::{CurrentPhoneStatus, PhoneIntroductionError},
};
use fed_core::{frame::valid_machine_id, time::now_ms};
use std::sync::Arc;

const BAD_PARAMS: &str = "expected two distinct computer fingerprints in left and right";
const NOT_READY: &str = "introductions are not ready";
const NO_LINK: &str = "these computers do not currently have a missing link";
const NOT_CURRENT: &str = "a device is no longer paired as expected";
const APP_ONLY: &str = "this computer allows this change only from the Alfonso app";
const NOT_AVAILABLE: &str = "an introduction cannot be started for these computers now";
type ComputerPairings = [(PublicKey, u64); 2];

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    left: String,
    right: String,
}

impl Params {
    fn parse(body: &[u8]) -> Result<Self, MutationRefusal> {
        let params: Self = serde_json::from_value(mutation_params(INTRODUCE, body)?)
            .map_err(|_| MutationRefusal::BadRequest(BAD_PARAMS))?;
        if params.left != params.right && params.fingerprints().into_iter().all(valid_machine_id) {
            Ok(params)
        } else {
            Err(MutationRefusal::BadRequest(BAD_PARAMS))
        }
    }

    fn fingerprints(&self) -> [&str; 2] {
        [&self.left, &self.right]
    }
}

impl PhoneManagement {
    pub(super) async fn introduce(
        &self,
        body: &[u8],
        admitted: &Arc<AdmittedPhoneMutation>,
    ) -> DispatchOutcome {
        let params = Params::parse(body);
        if let Ok(params) = &params {
            admitted.remember_target_fingerprints(params.fingerprints());
        }
        let phone = self.clone();
        let admitted = Arc::clone(admitted);
        let prepared = run_blocking("prepare phone introduction", move || {
            phone.remember_mutation_caller_name(&admitted);
            let params = params?;
            let pair = phone.check_introduction(&params, None)?;
            Ok::<_, MutationRefusal>((params, pair))
        })
        .await;
        let (params, pair) = match prepared {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(refusal)) => return refusal.outcome(),
            Err(_) => return MutationRefusal::NotAvailable(NOT_READY).outcome(),
        };

        // The admitted effect owns this wait, not the requesting session. If
        // dispatch is abandoned, dropping the local call withdraws the question.
        if let Err(message) =
            introduction_question::ask(self.shared.dispatch.as_ref(), pair[0].0, pair[1].0).await
        {
            return MutationRefusal::NotAvailable(message).outcome();
        }

        let phone = self.clone();
        run_blocking("store phone introduction", move || {
            if let Err(refusal) = phone.check_introduction(&params, Some(pair)) {
                return refusal.outcome();
            }
            match phone.shared.store.guarded_phone_introduction_make(
                (phone.caller, phone.pairing_counter),
                pair[0],
                pair[1],
                now_ms(),
                || {
                    phone.shared.live_settings().is_some_and(|settings| {
                        settings.access.access_changes_from.allows_widening(false)
                    })
                },
            ) {
                Ok(_) => DispatchOutcome::Response {
                    body: b"{}".to_vec(),
                    binary: false,
                },
                Err(PhoneIntroductionError::SameComputer) => {
                    MutationRefusal::BadRequest(BAD_PARAMS).outcome()
                }
                Err(PhoneIntroductionError::PairingChanged) => {
                    MutationRefusal::PairingChanged(NOT_CURRENT).outcome()
                }
                Err(PhoneIntroductionError::NotAvailable) => {
                    MutationRefusal::NotAvailable(NOT_AVAILABLE).outcome()
                }
                Err(PhoneIntroductionError::Unknown) => unknown_outcome(),
            }
        })
        .await
        .unwrap_or_else(|_| unknown_outcome())
    }

    fn check_introduction(
        &self,
        params: &Params,
        expected: Option<ComputerPairings>,
    ) -> Result<ComputerPairings, MutationRefusal> {
        use MutationRefusal::{NotAvailable, PairingChanged};
        let shared = &self.shared;
        let own = shared.keypair.public();
        let snapshot = shared
            .store
            .phone_page_snapshot(own, self.caller, self.pairing_counter, now_ms())
            .map_err(|_| NotAvailable(NOT_READY))?;
        let tombstones = shared
            .transient_tombstones
            .active_keys()
            .ok_or(NotAvailable(NOT_READY))?;
        match snapshot.management.caller {
            CurrentPhoneStatus::PairingChanged => return Err(PairingChanged(NOT_CURRENT)),
            CurrentPhoneStatus::Current if !tombstones.contains(&self.caller) => {}
            _ => return Err(NotAvailable("this phone is no longer authorized")),
        }
        let computer = |fingerprint: &str| {
            snapshot
                .management
                .devices
                .iter()
                .map(|row| &row.pairing)
                .find(|pairing| {
                    pairing.class == Some(DeviceClass::Computer)
                        && pairing.key != own
                        && !tombstones.contains(&pairing.key)
                        && pairing.key.fingerprint() == fingerprint
                })
                .map(|pairing| (pairing.key, pairing.ceremony_counter))
                .ok_or(PairingChanged(NOT_CURRENT))
        };
        let pair = [computer(&params.left)?, computer(&params.right)?];
        if expected.is_some_and(|expected| expected != pair) {
            return Err(PairingChanged(NOT_CURRENT));
        }
        let hub = shared.remote_pairing.get().ok_or(NotAvailable(NOT_READY))?;
        let link = hub
            .missing_link_for_pair(pair, &snapshot.made)
            .ok_or(NotAvailable(NO_LINK))?;
        // Check the same policy the page shows. The store checks the setting
        // again inside its transaction in case acquiring the write lock waits.
        let access = shared.live_settings().map(|settings| settings.access);
        match Introductions::new(&snapshot, access).classify(&link) {
            Introduce::Yes => Ok(pair),
            Introduce::Waiting => Err(NotAvailable("an introduction is already running")),
            Introduce::Unavailable
                if access
                    .is_some_and(|access| !access.access_changes_from.allows_widening(false)) =>
            {
                Err(NotAvailable(APP_ONLY))
            }
            Introduce::Unavailable => Err(NotAvailable(NOT_AVAILABLE)),
        }
    }
}

fn unknown_outcome() -> DispatchOutcome {
    DispatchOutcome::Ambiguous("could not determine whether the introduction was stored".into())
}
