use std::{collections::HashMap, sync::Mutex};

use fed_runtime::fleet_carrier::GuardRoute;
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_control::RouteTargetPin;
use subc_protocol::{peer::CallerClaim, Principal};

fn attested_guard(req: &RouteBindRequest, principal: &Principal) -> Option<GuardRoute> {
    let Principal::Reserved { module_id } = principal else {
        return None;
    };
    let caller = req.peer.caller.as_ref()?;
    if !matches!(caller.claim, CallerClaim::Own) || caller.incarnation.is_empty() {
        return None;
    }
    Some(GuardRoute::from_own_caller(
        module_id.clone(),
        RouteTargetPin {
            incarnation: caller.incarnation.clone(),
            spawn: caller.spawn,
        },
    ))
}

struct Caller {
    principal: Principal,
    guard: Option<GuardRoute>,
}

impl Drop for Caller {
    fn drop(&mut self) {
        if let Some(guard) = &self.guard {
            guard.close();
        }
    }
}

#[derive(Default)]
pub(super) struct ManagementCallers(Mutex<HashMap<(u16, u32), Caller>>);

impl ManagementCallers {
    pub(super) fn bind(&self, req: &RouteBindRequest) {
        let mut routes = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let key = (req.handle.channel, req.handle.epoch);
        routes.remove(&key);
        if let Some(principal) = &req.principal {
            routes.insert(
                key,
                Caller {
                    principal: principal.clone(),
                    guard: attested_guard(req, principal),
                },
            );
        }
    }

    pub(super) fn get(&self, route: &RouteHandle) -> (Option<Principal>, Option<GuardRoute>) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&(route.channel, route.epoch))
            .map(|caller| (Some(caller.principal.clone()), caller.guard.clone()))
            .unwrap_or_default()
    }

    pub(super) fn remove(&self, route: &RouteHandle) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&(route.channel, route.epoch));
    }

    pub(super) fn clear(&self) {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use subc_protocol::{peer::CallerAttestation, BindIdentity, RouteTarget};

    #[test]
    fn recovery_guard_route_requires_a_reserved_own_attestation() {
        let routes = ManagementCallers::default();
        let route = RouteHandle::detached(7, 3);
        let mut bind = RouteBindRequest::new(
            route,
            RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            BindIdentity::new("test", "recovery"),
        )
        .with_principal(Principal::Reserved {
            module_id: "claustrum".into(),
        });
        for (claim, incarnation, accepted) in [
            (None, "daemon", false),
            (Some("brokered"), "daemon", false),
            (Some("relay"), "daemon", false),
            (Some("own"), "", false),
            (Some("own"), "daemon", true),
        ] {
            bind.peer.caller = claim.map(|claim| serde_json::from_value::<CallerAttestation>(
                serde_json::json!({
                    "claim": claim, "incarnation": incarnation, "spawn": 2, "authority_epoch": 1,
                    "first_party": true, "origin": "release", "approved_declarations_digest": "approved"
                })
            ).unwrap());
            routes.bind(&bind);
            let (principal, proof) = routes.get(&route);
            assert_eq!(principal, bind.principal);
            assert_eq!(proof.is_some(), accepted);
        }
        bind.principal = Some(Principal::Direct);
        routes.bind(&bind);
        assert!(routes.get(&route).1.is_none());
        routes.remove(&route);
        assert!(routes.get(&route).0.is_none());
    }
}
