use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{value::RawValue, Value};
use subc_protocol::Principal;

use super::{
    management::{params, Error},
    protocol::id_hex,
    GuardRoute, ENTORHINAL_MODULE,
};

pub const RECOVERY_HOLD: &str = "callosum.permission_recovery_hold";
pub const RECOVERY_START: &str = "callosum.permission_recovery_start";
pub const RECOVERY_PREVIEW: &str = "callosum.permission_recovery_preview";
pub const RECOVERY_OVERRIDE: &str = "callosum.permission_recovery_override";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hold {
    incident_id: String,
    fleet_id: String,
    hub_id: String,
    origin: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    incident_id: String,
    fleet_id: String,
    hub_id: String,
    origin: String,
    recovery_id: String,
    witnesses: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    incident_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Override {
    incident_id: String,
    preview_digest: String,
}

fn object<T: DeserializeOwned>(request: &[u8]) -> Result<T, Error> {
    let raw: Box<RawValue> = params(request)?;
    if !raw.get().starts_with('{') {
        return Err(Error::bad("params must be an object"));
    }
    serde_json::from_str(raw.get()).map_err(|error| Error::bad(error.to_string()))
}

fn hex(field: &str, value: &str, digits: usize) -> Result<(), Error> {
    if id_hex(value, digits) {
        Ok(())
    } else {
        Err(Error::bad(format!(
            "{field} must be {digits} lowercase hex digits"
        )))
    }
}

fn scope(incident: &str, fleet: &str, hub: &str, origin: &str) -> Result<(), Error> {
    hex("incident_id", incident, 32)?;
    hex("fleet_id", fleet, 32)?;
    hex("hub_id", hub, 64)?;
    hex("origin", origin, 32)
}

pub(super) fn refuse(
    caller: Option<&Principal>,
    route: Option<&GuardRoute>,
    method: &str,
    request: &[u8],
) -> Result<Option<Value>, Error> {
    match method {
        RECOVERY_HOLD | RECOVERY_START => {
            if !matches!(caller, Some(Principal::Reserved { module_id }) if module_id == ENTORHINAL_MODULE)
            {
                return Err(Error::denied());
            }
            let _open = route
                .ok_or_else(Error::denied)?
                .check_caller(ENTORHINAL_MODULE)?;
            if method == RECOVERY_HOLD {
                let Hold {
                    incident_id,
                    fleet_id,
                    hub_id,
                    origin,
                } = object(request)?;
                scope(&incident_id, &fleet_id, &hub_id, &origin)?;
            } else {
                let Start {
                    incident_id,
                    fleet_id,
                    hub_id,
                    origin,
                    recovery_id,
                    witnesses,
                } = object(request)?;
                scope(&incident_id, &fleet_id, &hub_id, &origin)?;
                hex("recovery_id", &recovery_id, 64)?;
                if !witnesses.iter().all(|witness| id_hex(witness, 32))
                    || witnesses.windows(2).any(|pair| pair[0] >= pair[1])
                {
                    return Err(Error::bad("witnesses must be sorted, unique machine ids"));
                }
            }
        }
        RECOVERY_PREVIEW | RECOVERY_OVERRIDE => {
            if !matches!(caller, Some(Principal::Direct)) {
                return Err(Error::denied());
            }
            if method == RECOVERY_PREVIEW {
                let Preview { incident_id } = object(request)?;
                hex("incident_id", &incident_id, 32)?;
            } else {
                let Override {
                    incident_id,
                    preview_digest,
                } = object(request)?;
                hex("incident_id", &incident_id, 32)?;
                hex("preview_digest", &preview_digest, 64)?;
            }
        }
        _ => return Err(Error::bad("unknown recovery operation")),
    }
    // The reader can serve status, but never creates or releases an incident.
    Err(Error::new(
        "recovery_not_ready",
        "shared permissions recovery is not available",
    ))
}
