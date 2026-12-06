//! Daemon-derived origin claims and admission-time validation of peer claims.

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_protocol::{
    scope::{FederatedProject, RemoteClaim, ScopeKind, ScopeStamp},
    Principal,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Origin {
    pub(crate) principal: Principal,
    pub(crate) project: Option<FederatedProject>,
}

impl Origin {
    pub(crate) fn derive(
        principal: Option<&Principal>,
        scope: Option<&ScopeStamp>,
    ) -> Option<Self> {
        let principal = principal?;
        if !matches!(principal, Principal::Direct | Principal::Reserved { .. }) {
            return None;
        }
        let project = scope.and_then(|scope| {
            Some(FederatedProject::new(
                scope.project_id.as_ref()?,
                scope.root_key.clone()?,
            ))
        });
        Some(Self {
            principal: principal.clone(),
            project,
        })
    }

    pub(crate) fn parse(value: &Value) -> Result<Self, String> {
        if !value.is_object()
            || value.get("project").is_some_and(|project| {
                !project.is_object() || !project.get("root_key").is_some_and(Value::is_object)
            })
        {
            return Err("origin, project and root_key must be objects".into());
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireOrigin {
            principal: String,
            project: Option<FederatedProject>,
        }
        let wire: WireOrigin = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
        let principal = if wire.principal == "direct" {
            Principal::Direct
        } else if let Some(module_id) = wire.principal.strip_prefix("reserved:") {
            subc_protocol::manifest::validate_module_id(module_id).map_err(|e| e.to_string())?;
            Principal::Reserved {
                module_id: module_id.into(),
            }
        } else {
            return Err("invalid origin principal".into());
        };
        if let Some(project) = &wire.project {
            project.validate()?;
        }
        Ok(Self {
            principal,
            project: wire.project,
        })
    }

    pub(crate) fn wire(&self) -> Value {
        let principal = match &self.principal {
            Principal::Direct => "direct".into(),
            Principal::Reserved { module_id } => format!("reserved:{module_id}"),
            _ => unreachable!("origin principal is verified"),
        };
        let mut value = json!({"principal": principal});
        if let Some(project) = &self.project {
            value["project"] = json!(project);
        }
        value
    }
}

#[derive(Clone, Default)]
pub(crate) struct Attribution {
    pub(crate) claim: Option<Claim>,
    pub(crate) origin: Option<Origin>,
}

impl Attribution {
    pub(crate) fn call_header(&self, header: &[u8], on_behalf: bool, call_origin: bool) -> Vec<u8> {
        let call_origin = on_behalf && call_origin;
        let claim = self.claim.as_ref().filter(|_| on_behalf).map(|claim| {
            let mut wire = claim.wire();
            if !call_origin {
                strip_call_origin_members(&mut wire);
            }
            wire
        });
        let header = fed_core::session::call_header_with_claim(header, claim.as_ref());
        if let Some(origin) = self.origin.as_ref().filter(|_| call_origin) {
            fed_core::session::call_header_with_origin(&header, &origin.wire())
        } else {
            header
        }
    }
}

fn call_origin_claim_member(value: &Value) -> Option<&'static str> {
    match value.get("kind").and_then(Value::as_str) {
        Some("run") => Some("run_id"),
        Some("flow") => Some("agent_id"),
        _ => None,
    }
}

fn strip_call_origin_members(value: &mut Value) {
    if let Some(member) = call_origin_claim_member(value) {
        value.as_object_mut().expect("claim object").remove(member);
    }
}

pub(crate) fn validate_call_origin(
    supported: bool,
    claim: Option<&Value>,
    origin: Option<&Value>,
) -> Result<Option<Origin>, String> {
    if !supported
        && (origin.is_some()
            || claim.is_some_and(|value| {
                call_origin_claim_member(value).is_some_and(|member| value.get(member).is_some())
            }))
    {
        return Err("call origin facts without call-origin-v1".into());
    }
    origin.map(Origin::parse).transpose()
}

/// Keep legacy ledger metadata byte-compatible. An array cannot be mistaken for
/// even a malformed wire claim, since `on_behalf_of` must be an object.
pub(crate) fn replay_identity(claim: Option<Value>, origin: Option<&Value>) -> Option<Value> {
    let claim = identity(&claim);
    match origin {
        Some(origin) => Some(json!([claim, origin])),
        None => claim,
    }
}

pub(crate) fn canonical_replay_identity(value: &Value) -> Result<Value, String> {
    match value.as_array().map(Vec::as_slice) {
        Some([claim, origin]) => {
            let origin = Origin::parse(origin)?.wire();
            let claim = if claim.is_null() {
                Value::Null
            } else {
                Claim::parse(claim)?.canonical_value()
            };
            Ok(json!([claim, origin]))
        }
        _ => Ok(Claim::parse(value)?.canonical_value()),
    }
}

/// Names are deliberately absent from equality, ledger metadata and scope keys.
pub(crate) fn identity(claim: &Option<Value>) -> Option<Value> {
    claim.as_ref().map(|value| {
        Claim::parse(value)
            .map(|claim| claim.canonical_value())
            // Keep invalid claims present so comparisons with existing claim
            // metadata detect mismatches. Admission never stores invalid claims.
            .unwrap_or_else(|_| without_display_names(value))
    })
}

fn without_display_names(value: &Value) -> Value {
    let mut value = value.clone();
    if let Some(object) = value.as_object_mut() {
        object.remove("agent_name");
        object.remove("flow_name");
    }
    value
}

#[derive(Debug, Clone)]
pub(crate) struct Claim {
    // Keep the identity name-free; attach display names only for wire and scope stamps.
    remote: RemoteClaim,
    agent_name: Option<String>,
    flow_name: Option<String>,
}

impl Claim {
    pub(crate) fn parse(value: &Value) -> Result<Self, String> {
        if value
            .get("on_behalf_of")
            .is_some_and(|value| !value.is_string())
        {
            return Err("worker on_behalf_of must be an opaque token".into());
        }
        if let Some(member) = call_origin_claim_member(value) {
            if value.get(member).is_some_and(|value| !value.is_string()) {
                return Err(format!("{member} must be an opaque token"));
            }
        }
        let remote: RemoteClaim = serde_json::from_value(without_display_names(value))
            .map_err(|error| error.to_string())?;
        remote.validate()?;
        let name = |field: &str| {
            value
                .get(field)
                .and_then(Value::as_str)
                .filter(|name| {
                    subc_protocol::scope::FederatedAttributes::new(
                        subc_protocol::scope::FederatedPeerClass::Computer,
                        "0".repeat(32),
                        "display-check".into(),
                        (*name).into(),
                    )
                    .validate()
                    .is_ok()
                })
                .map(str::to_owned)
        };
        let agent_name = match &remote {
            RemoteClaim::Agent { .. }
            | RemoteClaim::Run { .. }
            | RemoteClaim::Worker {
                on_behalf_of: Some(_),
                ..
            } => name("agent_name"),
            _ => None,
        };
        let flow_name = matches!(remote, RemoteClaim::Flow { .. })
            .then(|| name("flow_name"))
            .flatten();
        Ok(Self {
            remote,
            agent_name,
            flow_name,
        })
    }

    pub(crate) fn remote_claim(&self) -> RemoteClaim {
        self.add_display_names(self.remote.clone())
    }

    fn add_display_names(&self, mut remote: RemoteClaim) -> RemoteClaim {
        if let Some(name) = &self.agent_name {
            remote = remote.with_agent_name(name);
        }
        if let Some(name) = &self.flow_name {
            remote = remote.with_flow_name(name);
        }
        remote
    }

    pub(crate) fn refreshed_display_names(&self, stored: &RemoteClaim) -> Option<RemoteClaim> {
        self.display_names_over(stored)
            .filter(|updated| updated != stored)
    }

    /// `stored` with this claim's display names, whether or not they differ:
    /// `None` when this claim carries none, since omission never erases a
    /// label.
    pub(crate) fn display_names_over(&self, stored: &RemoteClaim) -> Option<RemoteClaim> {
        (self.agent_name.is_some() || self.flow_name.is_some())
            .then(|| self.add_display_names(stored.clone()))
    }

    pub(crate) fn canonical_value(&self) -> Value {
        serde_json::to_value(&self.remote).expect("claim identity serializes")
    }

    #[cfg(test)]
    pub(crate) fn legacy_identity(&self) -> Value {
        let mut value = self.canonical_value();
        strip_call_origin_members(&mut value);
        value
    }

    pub(crate) fn wire(&self) -> Value {
        serde_json::to_value(self.remote_claim()).expect("wire claim serializes")
    }

    pub(crate) fn requires_support(&self) -> bool {
        matches!(
            self.remote,
            RemoteClaim::Flow { .. } | RemoteClaim::Run { .. }
        )
    }

    pub(crate) fn name_subject(&self) -> Option<(&'static str, &str)> {
        match &self.remote {
            RemoteClaim::Agent { agent_id, .. } | RemoteClaim::Run { agent_id, .. } => {
                Some(("agent", agent_id))
            }
            RemoteClaim::Worker {
                on_behalf_of: Some(agent),
                ..
            } => Some(("agent", agent)),
            RemoteClaim::Flow { flow_id, .. } => Some(("flow", flow_id)),
            _ => None,
        }
    }

    pub(crate) fn with_name(mut self, name: Option<&str>) -> Self {
        let name = name
            .map(|name| {
                fed_core::pairing::display_safe(name)
                    .chars()
                    .take(80)
                    .collect::<String>()
            })
            .filter(|name| !name.is_empty());
        if matches!(self.remote, RemoteClaim::Flow { .. }) {
            self.flow_name = name;
        } else {
            self.agent_name = name;
        }
        self
    }
}

pub(crate) fn derive(scope: Option<&ScopeStamp>) -> Result<Option<Claim>, String> {
    let Some(scope) = scope.filter(|scope| scope.owner_authorized) else {
        return Ok(None);
    };
    let attributes = &scope.attributes;
    let missing = || "authorized scope cannot be represented as a federation claim".to_string();
    let remote = if let Some(flow) = &attributes.flow_id {
        let remote = RemoteClaim::flow(
            flow,
            attributes.flow_version.ok_or_else(missing)?,
            attributes.flow_install_id.as_ref().ok_or_else(missing)?,
            attributes.flow_code_hash.as_ref().ok_or_else(missing)?,
        );
        if let Some(agent_id) = &attributes.agent_id {
            remote.with_flow_agent(agent_id)
        } else {
            remote
        }
    } else if let Some(run_id) = &attributes.run_id {
        RemoteClaim::run(
            attributes
                .agent_id
                .as_ref()
                .or(attributes.on_behalf_of_agent.as_ref())
                .ok_or_else(missing)?,
        )
        .with_run_id(run_id)
    } else if scope.kind == ScopeKind::Worker {
        let Principal::Reserved { module_id } = &scope.owner else {
            return Err(missing());
        };
        let mut digest = Sha256::new();
        digest.update(module_id.as_bytes());
        digest.update([0]);
        digest.update(scope.scope_ref.as_bytes());
        RemoteClaim::worker(
            module_id,
            hex::encode(digest.finalize()),
            attributes.on_behalf_of_agent.clone(),
        )
    } else if scope.kind == ScopeKind::Head && attributes.delegates {
        RemoteClaim::agent(attributes.agent_id.as_ref().ok_or_else(missing)?)
    } else {
        return Err(missing());
    };
    remote.validate()?;
    Ok(Some(Claim {
        remote,
        agent_name: None,
        flow_name: None,
    }))
}

pub(crate) async fn with_local_name(
    claim: Claim,
    records: &dyn crate::subc::LocalManagementCall,
) -> Claim {
    let Some((kind, id)) = claim.name_subject() else {
        return claim;
    };
    let name = if kind == "agent" {
        let request = serde_json::json!({"method": "agent.fleet_identity", "params": {}});
        records
            .call_management(
                "entorhinal",
                request.to_string().into_bytes(),
                std::time::Duration::from_secs(2),
            )
            .await
            .ok()
            .and_then(|body| serde_json::from_slice::<Value>(&body).ok())
            .and_then(|value| {
                value["result"]["agents"].as_array().and_then(|agents| {
                    agents
                        .iter()
                        .find(|agent| agent["agentId"].as_str() == Some(id))
                        .and_then(|agent| agent["displayName"].as_str())
                        .map(str::to_owned)
                })
            })
    } else {
        let request = serde_json::json!({"method":"flow.display","params":{
            "flow_id":id,"flow_version":claim.canonical_value()["flow_version"],
        }});
        records
            .call_management(
                // Basal owns flow installs and approvals, so it holds the
                // title the person sees for a flow.
                "basal",
                request.to_string().into_bytes(),
                std::time::Duration::from_secs(2),
            )
            .await
            .ok()
            .and_then(|body| serde_json::from_slice::<Value>(&body).ok())
            .and_then(|value| value["result"]["title"].as_str().map(str::to_owned))
    };
    claim.with_name(name.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use subc_protocol::scope::{FederatedAttributes, FederatedPeerClass, ScopeAttributes};

    fn stamp(kind: ScopeKind) -> ScopeStamp {
        ScopeStamp::new(
            Principal::Reserved {
                module_id: "prefrontal".into(),
            },
            "same-worker-ref",
            1,
            kind,
        )
        .with_owner_authorized(true)
    }

    #[test]
    fn claims_derivation_first_match_and_fail_closed_rules() {
        assert!(derive(None).unwrap().is_none());
        let head = stamp(ScopeKind::Head).with_attributes(
            ScopeAttributes::new()
                .with_agent_id(Some("sage".into()))
                .with_delegates(true),
        );
        assert_eq!(
            derive(Some(&head)).unwrap().unwrap().wire(),
            json!({"kind":"agent","agent_id":"sage"})
        );
        let unauthorized = head.clone().with_owner_authorized(false);
        assert!(derive(Some(&unauthorized)).unwrap().is_none());
        let flow = head.clone().with_attributes(
            head.attributes
                .clone()
                .with_flow_id(Some("digest".into()))
                .with_flow_version(Some(3))
                .with_flow_install_id(Some("install".into()))
                .with_flow_code_hash(Some("a".repeat(64))),
        );
        assert_eq!(
            derive(Some(&flow)).unwrap().unwrap().wire(),
            json!({"kind":"flow","flow_id":"digest",
            "flow_version":3,"flow_install_id":"install","flow_code_hash":"a".repeat(64),"agent_id":"sage"})
        );
        let global = flow
            .clone()
            .with_attributes(flow.attributes.clone().with_agent_id(None));
        assert!(derive(Some(&global))
            .unwrap()
            .unwrap()
            .wire()
            .get("agent_id")
            .is_none());
        for attributes in [
            flow.attributes.clone().with_flow_version(None),
            flow.attributes.clone().with_flow_install_id(None),
            flow.attributes.clone().with_flow_code_hash(None),
        ] {
            assert!(derive(Some(&flow.clone().with_attributes(attributes))).is_err());
        }
        let run = head.clone().with_attributes(
            head.attributes
                .clone()
                .with_delegates(false)
                .with_run_id(Some("run".into())),
        );
        assert_eq!(
            derive(Some(&run)).unwrap().unwrap().wire(),
            json!({"kind":"run","agent_id":"sage","run_id":"run"})
        );
        assert!(derive(Some(&run.clone().with_attributes(
            ScopeAttributes::new().with_run_id(Some("run".into()))
        )))
        .is_err());
        assert!(derive(Some(
            &head
                .clone()
                .with_attributes(head.attributes.clone().with_delegates(false))
        ))
        .is_err());
        assert!(derive(Some(&stamp(ScopeKind::Ephemeral))).is_err());
        assert!(derive(Some(&stamp(ScopeKind::Head).with_attributes(
            ScopeAttributes::new().with_on_behalf_of_agent(Some("sage".into()))
        )))
        .is_err());
    }

    #[test]
    fn call_origin_uses_route_principal_and_a_complete_project_pair_only() {
        use subc_protocol::scope::{RootKey, RootKeyKind};
        let root = RootKey::new(RootKeyKind::Remote, "team/repo");
        let scope = stamp(ScopeKind::Head).with_workdir(Some("/sender-only/path".into()));
        let project_only = scope.clone().with_project_id(Some("project-1".into()));
        let root_only = scope.clone().with_root_key(Some(root.clone()));
        let whole = project_only.clone().with_root_key(Some(root));
        assert!(Origin::derive(None, Some(&whole)).is_none());
        assert!(Origin::derive(Some(&Principal::Unverified), Some(&whole)).is_none());
        for stamp in [None, Some(&scope), Some(&project_only), Some(&root_only)] {
            assert_eq!(
                Origin::derive(Some(&Principal::Direct), stamp)
                    .unwrap()
                    .wire(),
                json!({"principal":"direct"})
            );
        }
        let caller = Principal::Reserved {
            module_id: "route-opener".into(),
        };
        assert_eq!(
            Origin::derive(Some(&caller), Some(&whole)).unwrap().wire(),
            json!({
                "principal":"reserved:route-opener",
                "project":{"project_id":"project-1","root_key":{"kind":"remote","key":"team/repo"}}
            })
        );
    }

    #[test]
    fn call_origin_vectors_match_production_builders() {
        use fed_core::{
            frame::{encode_frame, parse_header, CallSurface, FedHeader},
            session::{call_header, call_header_with_claim, call_header_with_origin},
        };
        let run = json!({"kind":"run","agent_id":"sage","run_id":"run-1"});
        let flow = json!({"kind":"flow","flow_id":"flow-1","flow_version":1,"flow_install_id":"install-1","flow_code_hash":"a".repeat(64),"agent_id":"sage"});
        let direct = json!({"principal":"direct"});
        let reserved = json!({"principal":"reserved:scope-origin","project":{"project_id":"project-1","root_key":{"kind":"label","key":"primary"}}});
        let wire = call_header(
            "00112233-4455-6677-8899-aabbccddeeff",
            1,
            "fixture-module",
            Some(&CallSurface::Tool),
            Some(false),
            None,
            30_000,
        );
        let body = br#"{"name":"stamp","arguments":{}}"#;
        let mut rows = Vec::new();
        let mut add = |name, header: Vec<u8>, negotiated, valid| {
            let FedHeader::Call {
                origin,
                on_behalf_of,
                ..
            } = parse_header(&header).unwrap()
            else {
                panic!("expected call header")
            };
            let accepted = validate_call_origin(negotiated, on_behalf_of.as_ref(), origin.as_ref())
                .is_ok()
                && on_behalf_of
                    .as_ref()
                    .is_none_or(|claim| Claim::parse(claim).is_ok());
            assert_eq!(accepted, valid, "{name}");
            rows.push(json!({"name":name,"negotiated":negotiated,
                "expected":if valid {"accepted"} else {"fed_bad_call"},
                "header":serde_json::from_slice::<Value>(&header).unwrap(),"body":serde_json::from_slice::<Value>(body).unwrap(),
                "frame_hex":hex::encode(encode_frame(&header,body).unwrap())}));
        };
        for (name, claim, origin, negotiated) in [
            ("direct", None, Some(&direct), true),
            ("reserved_project", None, Some(&reserved), true),
            ("run_with_id", Some(&run), Some(&reserved), true),
            ("flow_with_agent", Some(&flow), Some(&direct), true),
            ("legacy_run", Some(&run), Some(&reserved), false),
            ("legacy_flow", Some(&flow), Some(&direct), false),
        ] {
            let attribution = Attribution {
                claim: claim.map(|claim| Claim::parse(claim).unwrap()),
                origin: origin.map(|origin| Origin::parse(origin).unwrap()),
            };
            let header = attribution.call_header(&wire, true, negotiated);
            if !negotiated {
                let expected = attribution.claim.as_ref().unwrap().legacy_identity();
                assert_eq!(header, call_header_with_claim(&wire, Some(&expected)));
            }
            add(name, header, negotiated, true);
        }
        for (name, origin, negotiated) in [
            ("origin_without_feature", direct.clone(), false),
            ("null_origin", Value::Null, true),
            ("non_object_origin", json!(["direct"]), true),
            (
                "unknown_origin_member",
                json!({"principal":"direct","path":"/local"}),
                true,
            ),
            ("missing_principal", json!({}), true),
            ("invalid_principal_type", json!({"principal":true}), true),
            (
                "unverified_principal",
                json!({"principal":"unverified"}),
                true,
            ),
            (
                "invalid_module_id",
                json!({"principal":"reserved:../module"}),
                true,
            ),
            (
                "null_project",
                json!({"principal":"direct","project":null}),
                true,
            ),
        ] {
            add(
                name,
                call_header_with_origin(&wire, &origin),
                negotiated,
                false,
            );
        }
        for (name, project) in [
            ("non_object_project", json!("project")),
            (
                "missing_project_id",
                json!({"root_key":{"kind":"remote","key":"team/repo"}}),
            ),
            (
                "invalid_project_id",
                json!({"project_id":"has space","root_key":{"kind":"remote","key":"team/repo"}}),
            ),
            ("missing_root_key", json!({"project_id":"project"})),
            (
                "non_object_root_key",
                json!({"project_id":"project","root_key":"team/repo"}),
            ),
            (
                "invalid_root_kind",
                json!({"project_id":"project","root_key":{"kind":"future","key":"team/repo"}}),
            ),
            (
                "invalid_root_key",
                json!({"project_id":"project","root_key":{"kind":"remote","key":"x".repeat(129)}}),
            ),
            (
                "unknown_project_member",
                json!({"project_id":"project","root_key":{"kind":"remote","key":"team/repo"},"path":"/local"}),
            ),
            (
                "unknown_root_member",
                json!({"project_id":"project","root_key":{"kind":"remote","key":"team/repo","path":"/local"}}),
            ),
        ] {
            add(
                name,
                call_header_with_origin(&wire, &json!({"principal":"direct","project":project})),
                true,
                false,
            );
        }
        for (name, claim) in [
            ("run_id_without_feature", &run),
            ("flow_agent_without_feature", &flow),
        ] {
            add(
                name,
                call_header_with_claim(&wire, Some(claim)),
                false,
                false,
            );
        }
        for (name, original, member, value) in [
            ("invalid_run_id", &run, "run_id", json!("has space")),
            ("null_run_id", &run, "run_id", Value::Null),
            (
                "invalid_flow_agent",
                &flow,
                "agent_id",
                json!("x".repeat(257)),
            ),
            ("null_flow_agent", &flow, "agent_id", Value::Null),
        ] {
            let mut claim = original.clone();
            claim[member] = value;
            add(
                name,
                call_header_with_claim(&wire, Some(&claim)),
                true,
                false,
            );
        }
        let text = rows
            .iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>();
        let sums = format!(
            "{}  calls.jsonl\n",
            hex::encode(Sha256::digest(text.as_bytes()))
        );
        let directory =
            if let Some(output) = std::env::var_os("CALLOSUM_GENERATE_CALL_ORIGIN_VECTORS") {
                let output = std::path::PathBuf::from(output);
                std::fs::create_dir_all(&output).unwrap();
                std::fs::write(output.join("calls.jsonl"), &text).unwrap();
                std::fs::write(output.join("SHA256SUMS"), &sums).unwrap();
                output
            } else {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../test-vectors/call-origin-v1")
            };
        assert_eq!(
            std::fs::read_to_string(directory.join("calls.jsonl")).unwrap(),
            text
        );
        assert_eq!(
            std::fs::read_to_string(directory.join("SHA256SUMS")).unwrap(),
            sums
        );
    }

    #[test]
    fn claims_workers_digest_the_owner_and_entire_ref() {
        let worker = stamp(ScopeKind::Worker);
        let first = derive(Some(&worker)).unwrap().unwrap().wire();
        let mut other = worker.clone();
        other.owner = Principal::Reserved {
            module_id: "other-owner".into(),
        };
        let second = derive(Some(&other)).unwrap().unwrap().wire();
        assert_ne!(first["worker_ref"], second["worker_ref"]);
        assert_eq!(first["worker_ref"].as_str().unwrap().len(), 64);
        let mut digest = Sha256::new();
        digest.update(b"prefrontal\0same-worker-ref");
        assert_eq!(first["worker_ref"], hex::encode(digest.finalize()));
        other.scope_ref = "x".repeat(4096);
        assert_eq!(
            derive(Some(&other)).unwrap().unwrap().wire()["worker_ref"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
        assert!(first.get("on_behalf_of").is_none());
    }

    #[test]
    fn claims_remote_claim_carries_agent_and_flow_display_names() {
        for value in [
            json!({"kind":"agent","agent_id":"sage","agent_name":"Sage"}),
            json!({"kind":"flow","flow_id":"digest","flow_version":1,
                "flow_install_id":"install","flow_code_hash":"a".repeat(64),
                "flow_name":"Morning digest"}),
        ] {
            let claim = Claim::parse(&value).unwrap();
            assert_eq!(serde_json::to_value(claim.remote_claim()).unwrap(), value);
        }
    }

    #[test]
    fn claims_names_are_display_only_and_current_daemon_claims_accept_them() {
        let named = json!({"kind":"agent","agent_id":"sage","agent_name":"Sage"});
        let unnamed = json!({"kind":"agent","agent_id":"sage"});
        let renamed = json!({"kind":"agent","agent_id":"sage","agent_name":"Another name"});
        assert_eq!(identity(&Some(named.clone())), identity(&Some(renamed)));
        assert_eq!(identity(&Some(named.clone())), Some(unnamed.clone()));
        let claim = Claim::parse(&named).unwrap();
        assert_eq!(claim.canonical_value(), unnamed);
        assert!(claim
            .remote_claim()
            .same_identity(&Claim::parse(&unnamed).unwrap().remote_claim()));
        assert_eq!(claim.wire(), named);
        let facts = FederatedAttributes::new(
            FederatedPeerClass::Computer,
            "a".repeat(32),
            "pairing".into(),
            "Computer".into(),
        )
        .with_remote_claim(Some(claim.remote_claim()));
        let daemon: FederatedAttributes =
            serde_json::from_value(serde_json::to_value(facts).unwrap()).unwrap();
        daemon.validate().unwrap();
        assert_eq!(serde_json::to_value(daemon.remote_claim).unwrap(), named);
        for bad_name in [
            json!("bad\nname"),
            json!("\u{202e}Spoof"),
            json!("x".repeat(81)),
            json!(0),
            json!(null),
        ] {
            let mut value = named.clone();
            value["agent_name"] = bad_name;
            assert!(Claim::parse(&value)
                .unwrap()
                .wire()
                .get("agent_name")
                .is_none());
        }
        let sanitized = Claim::parse(&json!({"kind":"agent","agent_id":"sage"}))
            .unwrap()
            .with_name(Some(&format!("\u{202e}{}", "é".repeat(100))))
            .wire();
        assert_eq!(
            sanitized["agent_name"].as_str().unwrap().chars().count(),
            80
        );
        let flow=Claim::parse(&json!({"kind":"flow","flow_id":"digest","flow_version":1,
            "flow_install_id":"install","flow_code_hash":"a".repeat(64),"flow_name":"Morning digest"})).unwrap();
        let encoded = serde_json::to_value(flow.remote_claim()).unwrap();
        assert_eq!(encoded["flow_name"], "Morning digest");
        serde_json::from_value::<subc_protocol::scope::RemoteClaim>(encoded)
            .unwrap()
            .validate()
            .unwrap();
    }

    struct NameRecords(bool);
    #[async_trait::async_trait]
    impl crate::subc::LocalManagementCall for NameRecords {
        async fn call_management(
            &self,
            module: &str,
            body: Vec<u8>,
            _: std::time::Duration,
        ) -> Result<Vec<u8>, String> {
            assert_eq!(module, "entorhinal");
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"method":"agent.fleet_identity","params":{}})
            );
            if self.0 {
                Ok(
                    json!({"result":{"agents":[{"agentId":"sage","displayName":"Sage"}]}})
                        .to_string()
                        .into_bytes(),
                )
            } else {
                Err("identity service unavailable".into())
            }
        }
    }

    #[tokio::test]
    async fn claims_local_fleet_names_are_optional_and_lookup_failure_keeps_identity() {
        let claim = Claim::parse(&json!({"kind":"agent","agent_id":"sage"})).unwrap();
        assert_eq!(
            with_local_name(claim.clone(), &NameRecords(true))
                .await
                .wire()["agent_name"],
            "Sage"
        );
        assert_eq!(
            with_local_name(claim.clone(), &NameRecords(false))
                .await
                .wire(),
            claim.wire()
        );
    }

    struct FlowNameRecords(u8);

    #[async_trait::async_trait]
    impl crate::subc::LocalManagementCall for FlowNameRecords {
        async fn call_management(
            &self,
            module: &str,
            body: Vec<u8>,
            timeout: std::time::Duration,
        ) -> Result<Vec<u8>, String> {
            assert_eq!(module, "basal");
            assert_eq!(timeout, std::time::Duration::from_secs(2));
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"method":"flow.display","params":{"flow_id":"digest","flow_version":3}})
            );
            match self.0 {
                0 => Ok(json!({"result":{"title":"Morning digest"}})
                    .to_string()
                    .into_bytes()),
                1 => Ok(json!({"result":{"title":null}}).to_string().into_bytes()),
                _ => Err("flow display unavailable".into()),
            }
        }
    }

    #[tokio::test]
    async fn claims_flow_display_name_is_optional_and_does_not_change_identity() {
        let claim = Claim::parse(&json!({"kind":"flow","flow_id":"digest","flow_version":3,
            "flow_install_id":"install","flow_code_hash":"a".repeat(64)}))
        .unwrap();
        let named = with_local_name(claim.clone(), &FlowNameRecords(0))
            .await
            .wire();
        assert_eq!(named["flow_name"], "Morning digest");
        assert_eq!(identity(&Some(named)), Some(claim.canonical_value()));
        for reply in [1, 2] {
            assert_eq!(
                with_local_name(claim.clone(), &FlowNameRecords(reply))
                    .await
                    .wire(),
                claim.wire()
            );
        }
    }

    #[test]
    fn claims_schema_bounds_and_unexpected_members_are_admission_errors() {
        for value in [
            json!({"kind":"agent","agent_id":"a".repeat(256)}),
            json!({"kind":"flow","flow_id":"flow","flow_version":9_007_199_254_740_991_u64,
                "flow_install_id":"install","flow_code_hash":"a".repeat(64),"flow_name":"Digest"}),
        ] {
            assert_eq!(Claim::parse(&value).unwrap().wire(), value);
        }
        for value in [
            json!({"kind":"unknown"}),
            json!({"kind":"agent","agent_id":"a","extra":true}),
            json!({"kind":"agent","agent_id":"a".repeat(257)}),
            json!({"kind":"worker","owner_module_id":"owner","worker_ref":"a".repeat(64),"on_behalf_of":null}),
            json!({"kind":"flow","flow_id":"flow","flow_version":9_007_199_254_740_992_u64,
                "flow_install_id":"install","flow_code_hash":"a".repeat(64)}),
        ] {
            assert!(Claim::parse(&value).is_err(), "{value}");
        }
    }
}
