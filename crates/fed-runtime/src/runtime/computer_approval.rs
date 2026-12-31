use super::{DeviceClass, PublicKey, Shared};
use crate::store::{
    ApprovalDevice, ApprovalDeviceClass, ApprovalReason, ApprovalSource, ApprovalState,
    ComputerApproval, ComputerApprovalRow, SaveApproval, SaveStatement,
};
use cortexkit_add_computer::{verify_recipient, Recipient, Statement};
use cortexkit_fed_client::control::account_binding_for_pin;
use cortexkit_store::StoreError;
use fed_core::time::now_ms;
use serde_json::{json, Value};
use subc_protocol::MachineId;

pub(crate) const DELIVER: &str = "callosum.computer_approval_deliver";
pub(crate) const READY: &str = "callosum.computer_approval_ready";
pub(crate) const MAX_STATEMENTS_BYTES: usize = 36_864;

pub(super) fn adding(store: &crate::store::FedStore) -> Result<Vec<Value>, StoreError> {
    Ok(store
        .computer_approvals_waiting()?
        .into_iter()
        .filter_map(|row| {
            let ApprovalState::Waiting(reason) = row.state else {
                return None;
            };
            if reason == ApprovalReason::Accept {
                return None;
            }
            let mut value = json!({
                "name": fed_core::pairing::display_safe(&row.name),
                "state": "waiting",
                "reason": reason.as_str(),
                "allowed_by": fed_core::pairing::display_safe(&row.allowed_by),
            });
            if reason == ApprovalReason::Time {
                value["works_at_ms"] = json!(row.effective_ms);
            }
            Some(value)
        })
        .collect())
}

pub(crate) enum Delivery {
    State(ApprovalState, Option<u64>),
    NotForHere,
    Unavailable,
}

impl Delivery {
    pub(crate) fn reply(&self) -> Option<Value> {
        use ApprovalState::{Granted, Refused, Waiting};
        Some(match *self {
            Self::State(Granted, _) => json!({"state": "granted"}),
            Self::State(Waiting(ApprovalReason::Time), Some(works_at_ms)) => {
                json!({"state": "waiting", "reason": "time", "works_at_ms": works_at_ms})
            }
            Self::State(Waiting(reason), _) => {
                json!({"state": "waiting", "reason": reason.as_str()})
            }
            Self::State(Refused(reason), _) => json!({"state": "refused", "reason": match reason {
                ApprovalReason::Cancelled | ApprovalReason::Declined => "ended",
                reason => reason.as_str(),
            }}),
            _ => return None,
        })
    }
}

fn row_result(row: ComputerApprovalRow) -> Delivery {
    Delivery::State(row.state, Some(row.effective_ms))
}

fn refused(reason: ApprovalReason) -> Delivery {
    Delivery::State(ApprovalState::Refused(reason), None)
}

fn phone_allowed(shared: &Shared) -> Option<bool> {
    shared
        .live_settings()
        .map(|settings| settings.access.access_changes_from.allows_widening(false))
}

pub(crate) fn ready(
    shared: &Shared,
    phone: PublicKey,
    generation: u64,
) -> Result<Value, StoreError> {
    let pairing = shared
        .store
        .computer_approval_statement_key(phone, generation)?;
    let reason = match pairing {
        None => "pairing",
        Some(_) if !shared.transient_tombstones.allows(phone) => "pairing",
        Some((_, key)) => match phone_allowed(shared) {
            Some(false) => "app_only",
            Some(true) if key.is_none() => "no_approval_key",
            Some(true) => return Ok(json!({"ready": true})),
            None => {
                return Err(StoreError::Backend(
                    "computer approval settings are unavailable".into(),
                ))
            }
        },
    };
    Ok(json!({"ready": false, "reason": reason}))
}

pub(crate) fn receive(
    shared: &Shared,
    bundle: &[u8],
    caller: Option<(PublicKey, u64)>,
) -> Result<Delivery, StoreError> {
    receive_at(shared, bundle, caller, now_ms)
}

fn receive_at(
    shared: &Shared,
    bundle: &[u8],
    caller: Option<(PublicKey, u64)>,
    clock: impl Fn() -> u64,
) -> Result<Delivery, StoreError> {
    if bundle.len() > MAX_STATEMENTS_BYTES {
        return Ok(Delivery::NotForHere);
    }
    if let Some((phone, generation)) = caller {
        return receive_from_phone(shared, bundle, phone, generation, &clock);
    }
    // The carrier's metadata is not authority. Try local approval keys, and
    // only use one if its verified statement names the phone that owns it.
    for (phone, row) in shared.store.roster_entries()? {
        if row.device_class != Some(DeviceClass::Phone) || !row.effective_verified() {
            continue;
        }
        if let Some(generation) = shared
            .store
            .remote_pair_verified_generation(phone, "phone")?
        {
            let result = receive_from_phone(shared, bundle, phone, generation, &clock)?;
            match result {
                Delivery::NotForHere
                | Delivery::State(ApprovalState::Refused(ApprovalReason::Ended), _) => continue,
                _ => return Ok(result),
            }
        }
    }
    Ok(Delivery::NotForHere)
}

fn receive_from_phone(
    shared: &Shared,
    bundle: &[u8],
    phone: PublicKey,
    generation: u64,
    clock: &impl Fn() -> u64,
) -> Result<Delivery, StoreError> {
    if !shared.transient_tombstones.allows(phone) {
        return Ok(refused(ApprovalReason::Ended));
    }
    let Some((pairing_id, key)) = shared
        .store
        .computer_approval_statement_key(phone, generation)?
    else {
        return Ok(refused(ApprovalReason::Ended));
    };
    let Some(key) = key else {
        return Ok(Delivery::NotForHere);
    };
    let own = shared.keypair.public();
    let recipient = Recipient {
        device_key: own.to_hex(),
        pairing_id,
    };
    let Ok(statement) = verify_recipient(bundle, &recipient, &key) else {
        return Ok(Delivery::NotForHere);
    };
    if statement.claims().approver != phone.to_hex() {
        return Ok(Delivery::NotForHere);
    }
    let Some(pin) = shared
        .store
        .enrollment_field("account_signing_key")?
        .and_then(|pin| serde_json::from_value(pin).ok())
    else {
        return Ok(refused(ApprovalReason::Changed));
    };
    let name = shared
        .store
        .paired_device_name_rows()?
        .into_iter()
        .find(|row| row.key == phone)
        .and_then(|row| row.name);
    let Some(approval) = approval(
        &statement,
        phone,
        generation,
        name.unwrap_or_else(|| phone.fingerprint()),
        account_binding_for_pin(&statement.claims().account, &pin),
    ) else {
        return Ok(Delivery::NotForHere);
    };
    let result = shared.store.computer_approval_save_statement(
        own,
        &approval,
        &key,
        clock,
        |now| statement.check_first_acceptance(now).is_ok(),
        || {
            phone_allowed(shared)
                .map(|allowed| allowed && shared.transient_tombstones.allows(phone))
        },
    )?;
    match result {
        SaveStatement::Refused(reason) => Ok(refused(reason)),
        SaveStatement::Saved(SaveApproval::Changed) => Ok(refused(ApprovalReason::Changed)),
        SaveStatement::Saved(SaveApproval::Invalid) => Ok(Delivery::NotForHere),
        SaveStatement::Saved(SaveApproval::Capacity) => Ok(Delivery::Unavailable),
        SaveStatement::Saved(SaveApproval::Stored(mut rows)) => {
            if let Some(runtime) = shared
                .remote_pairing
                .get()
                .and_then(|hub| hub.approval_runtime())
            {
                runtime.evaluate_computer_approvals_at(clock)?;
                rows = shared.store.computer_approval_state(approval.id)?;
            }
            Ok(rows.pop().map_or(Delivery::Unavailable, row_result))
        }
    }
}

#[cfg(test)]
#[path = "computer_approval_tests.rs"]
mod tests;

fn approval(
    statement: &Statement,
    phone: PublicKey,
    generation: u64,
    name: String,
    account_binding: String,
) -> Option<ComputerApproval> {
    let claims = statement.claims();
    let computer = &claims.computer;
    Some(ComputerApproval {
        id: hex::decode(&claims.approval_id).ok()?.try_into().ok()?,
        run: hex::decode(&claims.run).ok()?.try_into().ok()?,
        account_binding,
        request: Some(claims.request.clone()),
        approver: phone,
        approver_name: name,
        approver_class: ApprovalDeviceClass::Phone,
        source: ApprovalSource::Statement {
            approver_generation: generation,
        },
        effective_after_ms: claims.effective_after_ms,
        devices: vec![ApprovalDevice {
            key: PublicKey::from_hex(&computer.device_key).ok()?,
            class: ApprovalDeviceClass::Computer,
            ed25519: Some(hex::decode(&computer.ed25519).ok()?.try_into().ok()?),
            machine_key: Some(hex::decode(&computer.machine_key).ok()?.try_into().ok()?),
            machine_id: Some(MachineId::parse(&computer.machine_id).ok()?),
            name: computer.name.clone(),
            enrollment_id: Some(claims.enrollment_id.clone()),
            replaces: match claims.replaces.as_deref() {
                Some(key) => Some(PublicKey::from_hex(key).ok()?),
                None => None,
            },
            phone_proof: None,
        }],
    })
}
