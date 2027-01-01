//! Operations that a paired production phone can use to manage this computer.

use super::{
    DeviceClass, DispatchAuthoritySnapshot, PeerAdmission, PeerSession, PublicKey, ReleaseProof,
    Shared,
};
use crate::forwarder::{CallSurfaceKind, DispatchOutcome};
use crate::store::CurrentPhoneStatus;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

mod capabilities;
mod computer_approval;
mod introduction;
mod leave;
mod mutations;
mod page;
mod unpair;
mod watch;

pub(crate) const READ: &str = "callosum.computer_page_read";
pub(crate) const WATCH: &str = "callosum.computer_page_watch";
pub(crate) const RENAME: &str = "callosum.phone_rename";
pub(crate) const INTRODUCE: &str = "callosum.phone_introduce";
pub(crate) const UNPAIR: &str = "callosum.phone_unpair";
pub(crate) const LEAVE: &str = "callosum.phone_leave";
pub(crate) use super::computer_approval::{DELIVER, READY};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Query,
    Watch,
    Mutation,
}

fn kind(name: &str) -> Option<Operation> {
    Some(match name {
        READ | READY => Operation::Query,
        WATCH => Operation::Watch,
        RENAME | INTRODUCE | UNPAIR | LEAVE | DELIVER => Operation::Mutation,
        _ => return None,
    })
}

pub(crate) fn reserved(name: &str) -> bool {
    kind(name).is_some()
}

pub(crate) fn requires_ledger(name: &str) -> bool {
    kind(name) == Some(Operation::Mutation)
}

pub(crate) fn operation(module: &str, surface: CallSurfaceKind, name: &str) -> Option<Operation> {
    (module == crate::consent_key::MODULE && surface == CallSurfaceKind::Management)
        .then(|| kind(name))
        .flatten()
}

/// A malformed params value must not reveal that the named operation exists
/// to someone who can't call it. Recognize the name for admission only; the
/// handler still requires the ordinary strict management document.
pub(crate) fn malformed_call(module: &str, body: &[u8]) -> Option<crate::forwarder::CanonicalCall> {
    if module != crate::consent_key::MODULE {
        return None;
    }
    #[derive(serde::Deserialize)]
    struct MethodOnly {
        method: String,
    }
    let MethodOnly { method } = serde_json::from_slice(body).ok()?;
    kind(&method)?;
    Some(crate::forwarder::CanonicalCall {
        name: method,
        bytes: body.to_vec(),
        payload_len: None,
    })
}

/// Never let a profile or daemon declaration publish one of these names. An
/// admitted session gets the in-process operations instead.
pub(super) fn project_catalog(
    snapshot: &mut Value,
    version: &str,
    admitted: bool,
    subscriptions: bool,
) {
    if let Some(modules) = snapshot["modules"].as_array_mut() {
        for module in modules
            .iter_mut()
            .filter(|module| module["module_id"] == crate::consent_key::MODULE)
        {
            if let Some(operations) = module
                .get_mut("management")
                .and_then(|management| management.get_mut("operations"))
                .and_then(Value::as_array_mut)
            {
                operations.retain(|op| !op["name"].as_str().is_some_and(reserved));
            }
        }
    }
    if admitted {
        let mut operations = vec![
            json!({"name": READ, "kind": "query"}),
            json!({"name": RENAME, "kind": "mutation"}),
            json!({"name": INTRODUCE, "kind": "mutation"}),
            json!({"name": UNPAIR, "kind": "mutation"}),
            json!({"name": LEAVE, "kind": "mutation"}),
            json!({"name": DELIVER, "kind": "mutation"}),
            json!({"name": READY, "kind": "query"}),
        ];
        if subscriptions {
            operations.push(json!({"name": WATCH, "kind": "query", "delivery": "watch"}));
        }
        crate::consent_key::add_management_operations(snapshot, version, operations);
    }
}

/// The caller key and generation come from the authenticated ordinary
/// session, never the request body or a profile's claimed class.
#[derive(Clone)]
pub(crate) struct PhoneManagement {
    shared: Arc<Shared>,
    admission: Arc<PeerAdmission>,
    session_fence: CancellationToken,
    session_authority: DispatchAuthoritySnapshot,
    release_proof: Arc<ReleaseProof>,
    caller: PublicKey,
    pairing_counter: u64,
}

impl PhoneManagement {
    pub(crate) fn begin_leave_hold(&self) -> super::leave_teardown::LeaveHold {
        self.shared.roster.leave_teardown.begin(
            Arc::clone(&self.shared.store),
            self.caller,
            self.pairing_counter,
        )
    }

    pub(super) fn for_session(session: &PeerSession) -> Option<Self> {
        Some(Self {
            shared: Arc::clone(&session.shared),
            admission: Arc::clone(&session.link.admission),
            session_fence: session.session_fence.clone(),
            session_authority: DispatchAuthoritySnapshot {
                session_generation: session.admission_generation,
                authority_generation: session.authority_generation,
                local_membership_generation: session.local_membership_generation,
                ..session.link.admission.authority_snapshot()
            },
            release_proof: Arc::clone(&session.release_build),
            caller: session.peer().public_key,
            pairing_counter: session.pairing_counter?,
        })
    }

    fn proof_is_live(&self) -> bool {
        self.admission.effective_verified()
            && self.shared.transient_tombstones.allows(self.caller)
            && self
                .admission
                .roster_entry()
                .and_then(|entry| entry.device_class)
                == Some(DeviceClass::Phone)
            && self.release_proof.level().carries_mark()
    }

    pub(crate) async fn admitted(&self) -> bool {
        if self.session_fence.is_cancelled() || !self.proof_is_live() {
            return false;
        }
        let store = Arc::clone(&self.shared.store);
        let (caller, counter) = (self.caller, self.pairing_counter);
        matches!(
            crate::blocking::run_blocking("phone management authority", move || {
                store.current_phone(caller, counter)
            })
            .await,
            Ok(Ok(CurrentPhoneStatus::Current))
        ) && !self.session_fence.is_cancelled()
            && self.proof_is_live()
    }

    pub(crate) async fn serve(&self, name: &str, body: &[u8]) -> DispatchOutcome {
        if name == READY {
            return self.computer_approval_ready(body).await;
        }
        if name != READ {
            return DispatchOutcome::NotExposed;
        }
        let valid_params = crate::forwarder::canonicalize_management_body(body)
            .is_ok_and(|call| call.name == name)
            && serde_json::from_slice::<Value>(body)
                .is_ok_and(|doc| super::declared_operations::empty_params(&doc["params"]));
        match self.read_page(valid_params).await {
            Ok(page) => DispatchOutcome::Response {
                body: page.body(),
                binary: false,
            },
            Err("fed_not_exposed") => DispatchOutcome::NotExposed,
            Err(code) => DispatchOutcome::BuiltinError {
                code,
                message: match code {
                    "fed_session_closed" => "this session has ended",
                    "fed_bad_request" => "params must be {}",
                    _ => "could not read this computer's page",
                }
                .into(),
            },
        }
    }

    async fn read_page(&self, valid_params: bool) -> Result<page::Page, &'static str> {
        if self.session_fence.is_cancelled() {
            return Err("fed_session_closed");
        }
        if !self.proof_is_live() {
            return Err("fed_not_exposed");
        }
        let service = self.clone();
        let page = crate::blocking::run_blocking("computer page read", move || {
            service.project_page(valid_params)
        })
        .await
        .unwrap_or(Err("fed_target_unavailable"));
        if self.session_fence.is_cancelled() {
            Err("fed_session_closed")
        } else if !self.proof_is_live() {
            Err("fed_not_exposed")
        } else {
            page
        }
    }
}
