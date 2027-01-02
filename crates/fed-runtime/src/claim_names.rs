//! The display name that this computer's own modules know for a claim. The
//! claims themselves are in `fed_base::claims`.

use serde_json::Value;

#[cfg(test)]
pub(crate) use fed_base::claims::identity;
pub(crate) use fed_base::claims::{
    compact_identity, derive, replay_identity, validate_call_origin, Attribution, Claim, Origin,
};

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
}
