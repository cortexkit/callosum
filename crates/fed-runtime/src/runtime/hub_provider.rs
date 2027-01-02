//! Pinned management calls for hub selection, leave and recovery.

use crate::{
    fleet_carrier::ENTORHINAL_MODULE,
    subc::{allows_non_dispatch_proof, CatalogClient, ConsumerDispatchShared},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;
use subc_client_rs::CallError;
use subc_control::RouteTargetPin;

const CALL_TIMEOUT: Duration = Duration::from_secs(10);
const OWN_HUB_READ: &str = "ckbus.own_hub_read";
const OWN_LISTS: &str = "hub-own-lists/v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProviderRequirement {
    TargetAdmission,
    LegacyCancellation,
    Leave,
    OwnHubRead,
}

impl ProviderRequirement {
    fn module(self) -> &'static str {
        match self {
            Self::OwnHubRead => "ckbus",
            Self::TargetAdmission | Self::LegacyCancellation | Self::Leave => ENTORHINAL_MODULE,
        }
    }
}

/// A capability check authorizes only this registration, even if a question or
/// another local operation runs before the call is sent.
#[derive(Clone, Debug)]
pub(crate) struct HubProvider {
    requirement: ProviderRequirement,
    pin: RouteTargetPin,
    checks_membership: bool,
    supports_own_lists: bool,
}

impl HubProvider {
    pub(crate) async fn connect(
        catalog: &CatalogClient,
        requirement: ProviderRequirement,
    ) -> Result<Self, ProviderError> {
        let registration = catalog
            .running_module_registration(requirement.module())
            .await
            .map_err(|_| ProviderError::Unavailable)?
            .ok_or(ProviderError::Unavailable)?;
        let pin = registration.pin.ok_or(ProviderError::Unavailable)?;
        let supported = match requirement {
            ProviderRequirement::TargetAdmission => {
                registration.capabilities.contains("hub-admit-target/v1")
            }
            ProviderRequirement::LegacyCancellation => {
                registration.capabilities.contains("hub-move-callosum/v1")
            }
            ProviderRequirement::Leave => registration.capabilities.contains("hub-leave/v1"),
            // Only a cancelled join reads this. Agents and Projects then asks the bus for the
            // chosen hub, too, and only a bus with this capability answers it.
            ProviderRequirement::OwnHubRead => {
                registration.management_operations.contains(OWN_HUB_READ)
                    && registration.capabilities.contains("bus-hub-renew/v1")
            }
        };
        // A pinned registration that lacks the required support is incompatible,
        // not temporarily unavailable.
        if !supported {
            return Err(ProviderError::Unsupported);
        }
        Ok(Self {
            requirement,
            pin,
            checks_membership: registration.capabilities.contains("hub-admit-member/v1"),
            supports_own_lists: registration.capabilities.contains(OWN_LISTS),
        })
    }

    pub(crate) fn pin(&self) -> &RouteTargetPin {
        &self.pin
    }

    /// Whether this registration can refuse a target that isn't in the shared list.
    pub(crate) fn checks_membership(&self) -> bool {
        self.checks_membership
    }

    pub(crate) fn supports_own_lists(&self) -> bool {
        self.supports_own_lists
    }

    pub(crate) async fn call(
        &self,
        dispatch: &ConsumerDispatchShared,
        request: HubRequest<'_>,
    ) -> Result<HubReply, ProviderError> {
        if self.requirement != request.requirement() {
            return Err(ProviderError::Unsupported);
        }
        let operation = request.operation();
        let answer = dispatch
            .call_management_pinned(
                self.requirement.module(),
                self.pin.clone(),
                request.encode()?,
                CALL_TIMEOUT,
            )
            .await;
        operation.decode(answer)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ArchivedNames {
    pub(crate) shown: Vec<String>,
    pub(crate) total: usize,
}

/// The caller maps typed codes to local text. No provider error message or
/// arbitrary detail crosses the adapter.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProviderError {
    Unavailable,
    Unsupported,
    InvalidRequest,
    MalformedReply,
    NotSent(Option<String>),
    Unclear(Option<String>),
    Refused {
        code: String,
        hold_until_ms: Option<i64>,
        retry_after_ms: Option<u64>,
        archived_names: Option<ArchivedNames>,
    },
}

impl From<CallError> for ProviderError {
    fn from(error: CallError) -> Self {
        // A route failure may describe only the last attempt. Forget a fresh
        // admission key only when the SDK proves non-delivery of the whole call.
        if allows_non_dispatch_proof(error.never_forwarded(), error.not_sent_cause()) {
            return Self::NotSent(error.code().map(str::to_owned));
        }
        match error {
            CallError::Module(body)
                if matches!(
                    body.code.as_str(),
                    "target_changed" | "module_reloading" | "unknown_channel" | "stale_route_epoch"
                ) =>
            {
                Self::Unclear(Some(body.code))
            }
            CallError::Module(body) => {
                let detail = body.detail.as_ref();
                let hold_until_ms = (body.code == "hub_move_held")
                    .then(|| detail?.get("hold_until_ms")?.as_i64())
                    .flatten();
                let retry_after_ms = (body.code == "not_ready")
                    .then(|| detail?.get("retry_after_ms")?.as_u64())
                    .flatten();
                let archived_names = matches!(
                    body.code.as_str(),
                    "join_archived_agents_present" | "join_agent_archived_in_fleet"
                )
                .then(|| {
                    let agents = detail?.get("agents")?.as_array()?;
                    let mut names = ArchivedNames {
                        shown: Vec::new(),
                        total: 0,
                    };
                    for agent in agents {
                        let Some(name) = agent.get("name").and_then(Value::as_str) else {
                            continue;
                        };
                        let safe = fed_core::pairing::display_safe(name);
                        let safe: String = safe.chars().take(60).collect();
                        if safe.trim().is_empty() {
                            continue;
                        }
                        names.total += 1;
                        if names.shown.len() < 5 {
                            names.shown.push(safe);
                        }
                    }
                    Some(names)
                })
                .flatten();
                Self::Refused {
                    code: body.code,
                    hold_until_ms,
                    retry_after_ms,
                    archived_names,
                }
            }
            _ => Self::Unclear(error.code().map(str::to_owned)),
        }
    }
}

pub(crate) enum HubRequest<'a> {
    AdmitMove {
        request_key: &'a str,
        target_machine_id: Option<&'a str>,
        /// Refuse a target that isn't a member of the shared list yet. Only for a move of
        /// the main computer: a join names such a target by its nature.
        target_must_be_member: bool,
        own_lists: bool,
        /// A first cancellation can admit only the join that was described to the operator.
        join_id: Option<&'a str>,
    },
    CancelMove {
        request_key: &'a str,
        targeted: bool,
    },
    MoveCommitted {
        request_key: &'a str,
        target_hub_id: Option<&'a str>,
    },
    LeavePreview,
    LeavePreviewForOwnLists,
    LeavePrepare {
        request_key: &'a str,
        preview: &'a LeavePreview,
    },
    LeaveAbort {
        request_key: &'a str,
    },
    LeaveFinalize {
        request_key: &'a str,
        reservation_id: &'a str,
    },
    OwnHubRead,
    HubStatus,
}

impl HubRequest<'_> {
    fn operation(&self) -> Operation {
        match self {
            Self::AdmitMove { .. } => Operation::AdmitMove,
            Self::CancelMove { .. } => Operation::CancelMove,
            Self::MoveCommitted { .. } => Operation::MoveCommitted,
            Self::LeavePreview => Operation::LeavePreview,
            Self::LeavePreviewForOwnLists => Operation::LeavePreviewForOwnLists,
            Self::LeavePrepare { .. } => Operation::LeavePrepare,
            Self::LeaveAbort { .. } => Operation::LeaveAbort,
            Self::LeaveFinalize { .. } => Operation::LeaveFinalize,
            Self::OwnHubRead => Operation::OwnHubRead,
            Self::HubStatus => Operation::HubStatus,
        }
    }

    fn requirement(&self) -> ProviderRequirement {
        match self {
            Self::CancelMove {
                targeted: false, ..
            } => ProviderRequirement::LegacyCancellation,
            Self::AdmitMove { .. } | Self::CancelMove { .. } | Self::MoveCommitted { .. } => {
                ProviderRequirement::TargetAdmission
            }
            Self::LeavePreview
            | Self::LeavePreviewForOwnLists
            | Self::LeavePrepare { .. }
            | Self::LeaveAbort { .. }
            | Self::LeaveFinalize { .. } => ProviderRequirement::Leave,
            Self::OwnHubRead | Self::HubStatus => ProviderRequirement::OwnHubRead,
        }
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>, ProviderError> {
        let params = match *self {
            Self::AdmitMove {
                request_key,
                target_machine_id,
                target_must_be_member,
                own_lists,
                join_id,
            } if valid_local_id(request_key)
                && target_machine_id.is_none_or(valid_local_id)
                && (!own_lists || (target_machine_id.is_some() && !target_must_be_member))
                && join_id.is_none_or(|id| own_lists && valid_local_id(id)) =>
            {
                let mut params =
                    json!({"request_key": request_key, "target_machine_id": target_machine_id});
                if target_must_be_member {
                    params["target_must_be_member"] = json!(true);
                }
                if own_lists {
                    params["own_lists"] = json!(true);
                }
                if let Some(join_id) = join_id {
                    params["join_id"] = json!(join_id);
                }
                params
            }
            Self::MoveCommitted {
                request_key,
                target_hub_id,
            } if valid_local_id(request_key) && target_hub_id.is_none_or(valid_hub_id) => {
                json!({"request_key": request_key, "target_hub_id": target_hub_id})
            }
            // Legacy cancellation must send the stored key as it was recorded.
            Self::CancelMove {
                request_key,
                targeted: false,
            } => json!({"request_key": request_key}),
            Self::CancelMove {
                request_key,
                targeted: true,
            }
            | Self::LeaveAbort { request_key }
                if valid_local_id(request_key) =>
            {
                json!({"request_key": request_key})
            }
            Self::LeavePrepare {
                request_key,
                preview,
            } if valid_local_id(request_key) && preview.valid() => {
                let mut params = json!({"request_key": request_key,
                    "hub_id": preview.hub_id, "installed_hub_id": preview.installed_hub_id,
                    "join_id": preview.join_id});
                if let Some(fleet_id) = &preview.fleet_id {
                    params["fleet_id"] = json!(fleet_id);
                }
                params
            }
            Self::LeaveFinalize {
                request_key,
                reservation_id,
            } if valid_local_id(request_key) && valid_local_id(reservation_id) => {
                json!({"request_key": request_key, "reservation_id": reservation_id})
            }
            Self::LeavePreviewForOwnLists => json!({"own_lists": true}),
            Self::LeavePreview | Self::OwnHubRead | Self::HubStatus => json!({}),
            _ => return Err(ProviderError::InvalidRequest),
        };
        Ok(
            serde_json::to_vec(&json!({"method": self.operation().name(), "params": params}))
                .expect("a JSON value serializes"),
        )
    }

    #[cfg(test)]
    pub(super) fn decode_success(&self, body: &[u8]) -> Result<HubReply, ProviderError> {
        self.operation()
            .decode_success(body)
            .ok_or(ProviderError::MalformedReply)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HubReply {
    Admission(AdmissionHold),
    Cleared(bool),
    Acknowledged,
    LeavePreview(LeavePreview),
    JoinId(String),
    LeavePrepared(LeavePrepared),
    OwnHub(Option<OwnHub>),
    HubStatus(HubStatus),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AdmissionHold {
    Timed(i64),
    Persistent,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct LeavePreview {
    #[serde(default, deserialize_with = "decode_present_fleet_id")]
    pub(crate) fleet_id: Option<String>,
    pub(crate) hub_id: String,
    pub(crate) installed_hub_id: String,
    pub(crate) join_id: String,
}

impl LeavePreview {
    fn valid(&self) -> bool {
        self.fleet_id.as_deref().is_none_or(valid_local_id)
            && valid_hub_id(&self.hub_id)
            && valid_hub_id(&self.installed_hub_id)
            && valid_local_id(&self.join_id)
    }
}

fn decode_present_fleet_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    // Missing means unknown, but an explicit null is not a fleet ID.
    String::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct LeavePrepared {
    pub(crate) reservation_id: String,
    pub(crate) installed_hub_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OwnHub {
    pub(crate) hub_id: String,
    pub(crate) generation: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HubStatus {
    pub(crate) linked: bool,
    /// The named hub's generation and ID, even if the bus can't reach it.
    pub(crate) generation: Option<String>,
    pub(crate) hub_id: Option<String>,
    /// Only a pending leave may include this already display-safe detail.
    pub(crate) hub_setup_error: Option<String>,
}

fn valid_local_id(id: &str) -> bool {
    fed_core::frame::valid_machine_id(id)
}

fn valid_hub_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Clone, Copy, Debug)]
enum Operation {
    AdmitMove,
    CancelMove,
    MoveCommitted,
    LeavePreview,
    LeavePreviewForOwnLists,
    LeavePrepare,
    LeaveAbort,
    LeaveFinalize,
    OwnHubRead,
    HubStatus,
}

impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::AdmitMove => "hub.admit_move",
            Self::CancelMove => "hub.cancel_move",
            Self::MoveCommitted => "hub.move_committed",
            Self::LeavePreview | Self::LeavePreviewForOwnLists => "hub.leave_preview",
            Self::LeavePrepare => "hub.leave_prepare",
            Self::LeaveAbort => "hub.leave_abort",
            Self::LeaveFinalize => "hub.leave_finalize",
            Self::OwnHubRead => OWN_HUB_READ,
            Self::HubStatus => "ckbus.hub_status",
        }
    }

    fn decode(self, answer: Result<Vec<u8>, CallError>) -> Result<HubReply, ProviderError> {
        let body = answer?;
        self.decode_success(&body)
            .ok_or(ProviderError::MalformedReply)
    }

    fn decode_success(self, body: &[u8]) -> Option<HubReply> {
        match self {
            Self::AdmitMove => decode_admission(body).map(HubReply::Admission),
            Self::CancelMove => decode_cleared(body).map(HubReply::Cleared),
            Self::MoveCommitted | Self::LeaveAbort | Self::LeaveFinalize => {
                (ento_result(body)?.as_object()?.is_empty()).then_some(HubReply::Acknowledged)
            }
            Self::LeavePreview => {
                let preview: LeavePreview = serde_json::from_value(ento_result(body)?).ok()?;
                preview.valid().then_some(HubReply::LeavePreview(preview))
            }
            Self::LeavePreviewForOwnLists => {
                let result = ento_result(body)?;
                let join_id = result.get("join_id")?.as_str()?;
                valid_local_id(join_id).then(|| HubReply::JoinId(join_id.to_owned()))
            }
            Self::LeavePrepare => {
                let prepared: LeavePrepared = serde_json::from_value(ento_result(body)?).ok()?;
                (valid_local_id(&prepared.reservation_id)
                    && valid_hub_id(&prepared.installed_hub_id))
                .then_some(HubReply::LeavePrepared(prepared))
            }
            Self::OwnHubRead => decode_own_hub(&bus_result(body)?).map(HubReply::OwnHub),
            Self::HubStatus => decode_hub_status(&bus_result(body)?).map(HubReply::HubStatus),
        }
    }
}

fn ento_result(body: &[u8]) -> Option<Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        result: Value,
    }

    let reply: Envelope = serde_json::from_slice(body).ok()?;
    // Never unwrap a second time, even if a nested result imitates a valid body.
    let object = reply.result.as_object()?;
    (!object.contains_key("result")).then_some(reply.result)
}

fn decode_admission(body: &[u8]) -> Option<AdmissionHold> {
    let result = ento_result(body)?;
    if result["admitted"] != true {
        return None;
    }
    match (result.get("persistent"), result.get("hold_until_ms")) {
        (Some(Value::Bool(true)), None) => Some(AdmissionHold::Persistent),
        (None, Some(until)) => until.as_i64().map(AdmissionHold::Timed),
        _ => None,
    }
}

fn decode_cleared(body: &[u8]) -> Option<bool> {
    ento_result(body)?.get("cleared")?.as_bool()
}

pub(super) fn bus_result(body: &[u8]) -> Option<Value> {
    let mut value: Value = serde_json::from_slice(body).ok()?;
    let result = value
        .as_object_mut()
        .filter(|object| object.len() == 1)
        .and_then(|object| object.remove("result"));
    Some(result.unwrap_or(value))
}

fn decode_own_hub(body: &Value) -> Option<Option<OwnHub>> {
    let own_hub = body.get("own_hub")?;
    if own_hub.is_null() {
        return Some(None);
    }
    let hub_id = own_hub.get("hub_id")?.as_str()?.to_owned();
    let generation = match own_hub.get("generation")? {
        Value::Null => None,
        other => Some(other.as_str()?.to_owned()),
    };
    valid_hub_id(&hub_id).then_some(Some(OwnHub { hub_id, generation }))
}

fn decode_hub_status(body: &Value) -> Option<HubStatus> {
    let linked = body.get("linked")?.as_bool()?;
    let (hub_id, generation) = match body.get("hub") {
        None | Some(Value::Null) if !linked => (None, None),
        Some(hub) => {
            let id = hub.get("id")?.as_str().filter(|id| valid_hub_id(id))?;
            let generation = hub.get("generation")?.as_str()?;
            (Some(id.to_owned()), Some(generation.to_owned()))
        }
        None => return None,
    };
    let hub_setup_error = body
        .get("hub_setup_error")
        .and_then(Value::as_str)
        .filter(|text| {
            text.len() <= 512
                && !text.contains(['\n', '\r', '\u{0085}', '\u{2028}', '\u{2029}'])
                && fed_core::pairing::display_safe(text) == *text
        })
        .map(str::to_owned);
    Some(HubStatus {
        linked,
        generation,
        hub_id,
        hub_setup_error,
    })
}

#[cfg(test)]
#[path = "hub_provider_tests.rs"]
mod tests;
