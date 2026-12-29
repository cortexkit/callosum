//! Operations that a paired production phone can use to manage this computer.

use super::{DeviceClass, PeerAdmission, PeerSession, PublicKey, ReleaseProof, Shared};
use crate::forwarder::{CallSurfaceKind, DispatchOutcome};
use crate::store::CurrentPhoneStatus;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

mod capabilities;
mod page;

pub(crate) const READ: &str = "callosum.computer_page_read";
pub(crate) const WATCH: &str = "callosum.computer_page_watch";
const RENAME: &str = "callosum.phone_rename";
const INTRODUCE: &str = "callosum.phone_introduce";
const UNPAIR: &str = "callosum.phone_unpair";
const LEAVE: &str = "callosum.phone_leave";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Query,
    Watch,
    Mutation,
}

fn kind(name: &str) -> Option<Operation> {
    Some(match name {
        READ => Operation::Query,
        WATCH => Operation::Watch,
        RENAME | INTRODUCE | UNPAIR | LEAVE => Operation::Mutation,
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
    let doc: Value = serde_json::from_slice(body).ok()?;
    let name = doc.get("method")?.as_str()?;
    kind(name)?;
    Some(crate::forwarder::CanonicalCall {
        name: name.to_owned(),
        bytes: body.to_vec(),
        payload_len: None,
    })
}

/// Never let a profile or daemon declaration publish one of these names. An
/// admitted session gets the in-process operations instead.
pub(super) fn project_catalog(snapshot: &mut Value, version: &str, admitted: bool) {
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
        crate::consent_key::add_management_operations(
            snapshot,
            version,
            vec![json!({"name": READ, "kind": "query"})],
        );
    }
}

/// The caller key and generation come from the authenticated ordinary
/// session, never the request body or a profile's claimed class.
#[derive(Clone)]
pub(crate) struct PhoneManagement {
    shared: Arc<Shared>,
    admission: Arc<PeerAdmission>,
    session_fence: CancellationToken,
    release_proof: Arc<ReleaseProof>,
    caller: PublicKey,
    pairing_counter: u64,
}

impl PhoneManagement {
    pub(super) fn for_session(session: &PeerSession) -> Option<Self> {
        Some(Self {
            shared: Arc::clone(&session.shared),
            admission: Arc::clone(&session.link.admission),
            session_fence: session.session_fence.clone(),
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
        if name != READ {
            return DispatchOutcome::NotExposed;
        }
        if self.session_fence.is_cancelled() {
            return session_closed();
        }
        if !self.proof_is_live() {
            return DispatchOutcome::NotExposed;
        }
        let valid_params = crate::forwarder::canonicalize_management_body(body)
            .is_ok_and(|call| call.name == name)
            && serde_json::from_slice::<Value>(body)
                .is_ok_and(|doc| super::declared_operations::empty_params(&doc["params"]));
        let service = self.clone();
        let outcome =
            crate::blocking::run_blocking("computer page read", move || service.read(valid_params))
                .await
                .unwrap_or_else(|_| unavailable());
        if self.session_fence.is_cancelled() {
            session_closed()
        } else if !self.proof_is_live() {
            DispatchOutcome::NotExposed
        } else {
            outcome
        }
    }
}

fn unavailable() -> DispatchOutcome {
    DispatchOutcome::BuiltinError {
        code: "fed_target_unavailable",
        message: "could not read this computer's page".into(),
    }
}

fn session_closed() -> DispatchOutcome {
    DispatchOutcome::BuiltinError {
        code: "fed_session_closed",
        message: "this session has ended".into(),
    }
}
