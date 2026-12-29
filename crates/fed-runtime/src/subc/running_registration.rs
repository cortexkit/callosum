use super::{
    CatalogClient, CatalogClientError, CatalogEntry, CatalogState, ProviderRole, RouteTargetPin,
    CONTROL_TIMEOUT,
};
use std::collections::BTreeSet;

pub(crate) struct RunningModuleRegistration {
    pub(crate) capabilities: BTreeSet<String>,
    pub(crate) management_operations: BTreeSet<String>,
    pub(crate) pin: Option<RouteTargetPin>,
}

impl From<CatalogEntry> for RunningModuleRegistration {
    fn from(entry: CatalogEntry) -> Self {
        Self {
            capabilities: entry
                .capabilities
                .into_iter()
                .flat_map(|caps| caps.provides)
                .collect(),
            management_operations: entry
                .roles
                .into_iter()
                .filter_map(|role| match role {
                    ProviderRole::ManagementSurface { operations, .. } => Some(operations),
                    _ => None,
                })
                .flatten()
                .map(|operation| operation.name)
                .collect(),
            pin: entry
                .incarnation
                .filter(|incarnation| !incarnation.is_empty())
                .zip(entry.spawn)
                .map(|(incarnation, spawn)| RouteTargetPin { incarnation, spawn }),
        }
    }
}

impl CatalogClient {
    /// Permissions and the route pin must come from the same running entry.
    /// Ask the daemon directly: the catalog shown to peers can retain offers
    /// while a module is restarting.
    pub(crate) async fn running_module_registration(
        &self,
        module: &str,
    ) -> Result<Option<RunningModuleRegistration>, CatalogClientError> {
        let (_, entries, _) = self.catalog_read(None, CONTROL_TIMEOUT).await?;
        Ok(entries
            .into_iter()
            .find(|entry| is_running(entry, module))
            .map(Into::into))
    }

    /// The legacy path only asks whether the running module provides each capability.
    pub(crate) async fn running_module_provides<const N: usize>(
        &self,
        module: &str,
        capabilities: [&str; N],
    ) -> Option<[bool; N]> {
        let (_, entries, _) = self.catalog_read(None, CONTROL_TIMEOUT).await.ok()?;
        Some(capabilities.map(|capability| {
            entries.iter().any(|entry| {
                is_running(entry, module)
                    && entry
                        .capabilities
                        .as_ref()
                        .is_some_and(|caps| caps.provides.iter().any(|name| name == capability))
            })
        }))
    }
}

fn is_running(entry: &CatalogEntry, module: &str) -> bool {
    entry.module_id == module && matches!(entry.state, None | Some(CatalogState::Running))
}
