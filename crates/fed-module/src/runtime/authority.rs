use super::*;

impl RuntimeAuthorityAxis {
    /// Whether this axis admits: the tier admits and the axis has been
    /// refreshed since it was booted.
    pub(super) fn usable(self) -> bool {
        self.admits && self.fresh
    }
}

impl RuntimeAuthorityAxis {
    /// The one way an axis is built, at boot and in a test alike.
    // org plane deliberately unwired; boot read kept per owner ruling
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn booted(generation: u64, admits: bool) -> Self {
        Self {
            generation,
            admits,
            fresh: false,
        }
    }

    // org plane deliberately unwired; boot read kept per owner ruling
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn status(self) -> AuthorityAxisStatus {
        if !self.admits {
            AuthorityAxisStatus::Fenced
        } else if !self.fresh {
            AuthorityAxisStatus::Stale
        } else {
            AuthorityAxisStatus::Usable
        }
    }
}

impl Default for AuthorityDomainState {
    fn default() -> Self {
        Self {
            boot_status: AuthorityBootStatus::Loading,
            accounts: HashMap::new(),
            devices: HashMap::new(),
            local_orgs: HashMap::new(),
            org_floors: HashMap::new(),
            regressions: HashMap::new(),
            legacy_unattributed_fence: None,
        }
    }
}

impl AuthorityDomains {
    /// The domain state the store's durable authority rows describe.
    ///
    /// The org plane is deliberately unwired: nothing writes those rows yet,
    /// so this read finds none and every org-domain admission below stays
    /// shut. It is the boot read that will start carrying rows once the plane
    /// is switched on, so it stays in the shipped build.
    // org plane deliberately unwired; boot read kept per owner ruling
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn reconstruct(store: &FedStore) -> Arc<Self> {
        let authority = Arc::new(Self::default());
        match store.authority_boot_snapshot() {
            Ok(snapshot) => authority.install_boot_snapshot(snapshot),
            Err(error) => authority.fail_boot(error.to_string()),
        }
        authority
    }

    #[cfg(test)]
    pub(super) fn ready_for_test() -> Arc<Self> {
        let authority = Arc::new(Self::default());
        authority.install_boot_snapshot(AuthorityBootSnapshot {
            accounts: Vec::new(),
            devices: Vec::new(),
            local_orgs: Vec::new(),
            org_floors: Vec::new(),
            regressions: Vec::new(),
            legacy_unattributed_fence: None,
        });
        authority
    }

    // org plane deliberately unwired; boot read kept per owner ruling
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn install_boot_snapshot(&self, snapshot: AuthorityBootSnapshot) {
        let mut next = AuthorityDomainState::default();
        for account in snapshot.accounts {
            let key = (account.org, account.account);
            let admits = account.severity == AuthoritySeverity::Member
                && account.conflict_at_version.is_none();
            next.accounts.insert(
                key,
                RuntimeAuthorityAxis::booted(account.generation, admits),
            );
        }
        for device in snapshot.devices {
            let key = (device.peer_static, device.account);
            next.devices
                .insert(key, RuntimeAuthorityAxis::booted(device.generation, true));
        }
        for local in snapshot.local_orgs {
            let key = local.org;
            let admits = local.severity == AuthoritySeverity::Member;
            next.local_orgs
                .insert(key, RuntimeAuthorityAxis::booted(local.generation, admits));
        }
        for (org, floor) in snapshot.org_floors {
            next.org_floors.insert(org, floor);
        }
        for regression in snapshot.regressions {
            next.regressions.insert(regression.org.clone(), regression);
        }
        next.legacy_unattributed_fence = snapshot.legacy_unattributed_fence;
        next.boot_status = if next.legacy_unattributed_fence.is_some() {
            AuthorityBootStatus::AuthorityLocked
        } else {
            AuthorityBootStatus::Ready
        };

        // Tier 2: these domains decide org admission, so a poisoned lock keeps
        // failing closed. The snapshot stays exactly as it was.
        let Ok(mut state) = crate::lock_poison::lock_or_refuse_write(&self.state) else {
            tracing::error!(target: "runtime",
                "authority domain lock is poisoned; org admission remains closed"
            );
            return;
        };
        *state = next;
    }

    // org plane deliberately unwired; boot read kept per owner ruling
    #[cfg_attr(not(test), allow(dead_code))]
    fn fail_boot(&self, error: String) {
        let Ok(mut state) = crate::lock_poison::lock_or_refuse_write(&self.state) else {
            tracing::error!(target: "runtime",
                "authority domain lock is poisoned; org admission remains closed: {error}"
            );
            return;
        };
        *state = AuthorityDomainState {
            boot_status: AuthorityBootStatus::Failed(error.clone()),
            ..AuthorityDomainState::default()
        };
        tracing::error!(target: "runtime",
            "durable authority reconstruction failed; org admission remains closed: {error}"
        );
    }

    pub(crate) fn snapshot(
        &self,
        org: &str,
        account: &str,
        peer_static: &str,
    ) -> Option<OrgAuthoritySnapshot> {
        let state = crate::lock_poison::lock_or_refuse_read(&self.state).ok()?;
        if state.boot_status != AuthorityBootStatus::Ready || state.regressions.contains_key(org) {
            return None;
        }
        let local = state.local_orgs.get(org)?;
        let account_axis = state
            .accounts
            .get(&(org.to_string(), account.to_string()))?;
        let device = state
            .devices
            .get(&(peer_static.to_string(), account.to_string()))?;
        if [local, account_axis, device]
            .into_iter()
            .any(|axis| !axis.usable())
        {
            return None;
        }
        Some(OrgAuthoritySnapshot {
            org: org.to_string(),
            generations: DomainGenerationSet {
                local_generation: local.generation,
                account_authority_generation: account_axis.generation,
                device_binding_generation: device.generation,
            },
        })
    }
}

/// What a unit test can ask of the domain state directly, plus what the boot
/// read above leaves resting on a test-only caller.
///
/// `boot_status`, `org_floor`, `regression_latch`, `local_axis_status`,
/// `account_axis_status`, `device_axis_status` and the three `mark_*_fresh`
/// writers have no production caller: production reads the state through
/// `snapshot` and the admission gate. They exist so a test can set up one axis
/// and assert on another, so one `#[cfg(test)]` seals the whole `impl`.
#[cfg(test)]
impl AuthorityDomains {
    pub(crate) fn boot_status(&self) -> AuthorityBootStatus {
        let Ok(state) = crate::lock_poison::lock_or_refuse_read(&self.state) else {
            return AuthorityBootStatus::Failed("authority domain lock is poisoned".into());
        };
        state.boot_status.clone()
    }

    pub(crate) fn org_floor(&self, org: &str) -> Option<u64> {
        let state = crate::lock_poison::lock_or_refuse_read(&self.state).ok()?;
        state.org_floors.get(org).copied()
    }

    pub(crate) fn regression_latch(&self, org: &str) -> Option<AuthorityRegressionLatch> {
        let state = crate::lock_poison::lock_or_refuse_read(&self.state).ok()?;
        state.regressions.get(org).cloned()
    }

    pub(crate) fn local_axis_status(&self, org: &str) -> AuthorityAxisStatus {
        let Ok(state) = crate::lock_poison::lock_or_refuse_read(&self.state) else {
            return AuthorityAxisStatus::Stale;
        };
        state
            .local_orgs
            .get(org)
            .copied()
            .map_or(AuthorityAxisStatus::Missing, RuntimeAuthorityAxis::status)
    }

    pub(crate) fn account_axis_status(&self, org: &str, account: &str) -> AuthorityAxisStatus {
        let Ok(state) = crate::lock_poison::lock_or_refuse_read(&self.state) else {
            return AuthorityAxisStatus::Stale;
        };
        state
            .accounts
            .get(&(org.to_string(), account.to_string()))
            .copied()
            .map_or(AuthorityAxisStatus::Missing, RuntimeAuthorityAxis::status)
    }

    pub(crate) fn device_axis_status(
        &self,
        peer_static: &str,
        account: &str,
    ) -> AuthorityAxisStatus {
        let Ok(state) = crate::lock_poison::lock_or_refuse_read(&self.state) else {
            return AuthorityAxisStatus::Stale;
        };
        state
            .devices
            .get(&(peer_static.to_string(), account.to_string()))
            .copied()
            .map_or(AuthorityAxisStatus::Missing, RuntimeAuthorityAxis::status)
    }

    pub(crate) fn mark_local_fresh(&self, org: &str, generation: u64) -> bool {
        let Ok(mut state) = crate::lock_poison::lock_or_refuse_write(&self.state) else {
            return false;
        };
        let Some(axis) = state.local_orgs.get_mut(org) else {
            return false;
        };
        if axis.generation != generation {
            return false;
        }
        axis.fresh = true;
        true
    }

    pub(crate) fn mark_account_fresh(&self, org: &str, account: &str, generation: u64) -> bool {
        let Ok(mut state) = crate::lock_poison::lock_or_refuse_write(&self.state) else {
            return false;
        };
        let Some(axis) = state
            .accounts
            .get_mut(&(org.to_string(), account.to_string()))
        else {
            return false;
        };
        if axis.generation != generation {
            return false;
        }
        axis.fresh = true;
        true
    }

    pub(crate) fn mark_device_fresh(
        &self,
        peer_static: &str,
        account: &str,
        generation: u64,
    ) -> bool {
        let Ok(mut state) = crate::lock_poison::lock_or_refuse_write(&self.state) else {
            return false;
        };
        let Some(axis) = state
            .devices
            .get_mut(&(peer_static.to_string(), account.to_string()))
        else {
            return false;
        };
        if axis.generation != generation {
            return false;
        }
        axis.fresh = true;
        true
    }
}
