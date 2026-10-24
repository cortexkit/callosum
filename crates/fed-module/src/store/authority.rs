use super::*;

impl AuthoritySeverity {
    pub(super) fn as_sql(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Suspended => "suspended",
            Self::Tombstoned => "tombstoned",
            Self::Dissolved => "dissolved",
        }
    }

    pub(super) fn from_sql(value: &str) -> rusqlite::Result<Self> {
        match value {
            "member" => Ok(Self::Member),
            "suspended" => Ok(Self::Suspended),
            "tombstoned" => Ok(Self::Tombstoned),
            "dissolved" => Ok(Self::Dissolved),
            other => Err(authority_corruption(format!(
                "unknown authority severity {other}"
            ))),
        }
    }

    fn is_fenced(self) -> bool {
        self != Self::Member
    }
}

/// Classify one legacy roster row without repairing absent or contradictory facts.
///
/// See `F12-LEGACY-CLASSIFIER` in `.cortexkit/internal-docs/designs/f12-authority-domains.md`.
pub fn classify_legacy_orggrant(entry: &RosterEntry) -> LegacyOrgGrantClassification {
    let Provenance::OrgGrant(membership) = entry.provenance else {
        return LegacyOrgGrantClassification::LocalTrust;
    };
    let severity = match membership {
        OrgMembership::Member => {
            return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::Member);
        }
        OrgMembership::Suspended => AuthoritySeverity::Suspended,
        OrgMembership::Tombstoned => AuthoritySeverity::Tombstoned,
        OrgMembership::Dissolved => AuthoritySeverity::Dissolved,
    };
    let Some(org) = entry.org.as_deref() else {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::MissingOrg);
    };
    if validate_authority_key(org, "org").is_err() {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::InvalidOrg);
    }
    let Some(account) = entry.account.as_deref() else {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::MissingAccount);
    };
    if validate_authority_key(account, "account").is_err() {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::InvalidAccount);
    }
    let Some(membership_epoch) = entry.membership_epoch else {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::MissingMembershipEpoch);
    };
    if membership_epoch > MAX_SAFE_INT {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::InvalidMembershipEpoch);
    }
    let Some(grant_ref) = entry.grant_ref.as_deref() else {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::MissingGrantRef);
    };
    if grant_ref != format!("epoch-push:{membership_epoch}") {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::GrantRefMismatch);
    }
    LegacyOrgGrantClassification::Migratable { severity }
}

impl AuthorityCeiling {
    pub(super) fn as_sql(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Allowed => "allowed",
        }
    }

    fn as_digest_value(self) -> u8 {
        match self {
            Self::Ask => 0,
            Self::Allowed => 1,
        }
    }

    pub(super) fn from_sql(value: &str, column: &'static str) -> rusqlite::Result<Self> {
        match value {
            "ask" => Ok(Self::Ask),
            "allowed" => Ok(Self::Allowed),
            other => Err(authority_corruption(format!(
                "unknown {column} authority ceiling {other}"
            ))),
        }
    }
}

impl AuthorityPolicyInput {
    /// Returns the authority-payload digest used to compare policies.
    pub fn payload_hash(&self) -> Result<Digest, StoreError> {
        Ok(prepare_authority_policy(self)?.payload_hash)
    }
}

/// Compare an arriving authority artifact with one durable account row.
///
/// Regression diagnosis against the org aggregate is separate from this
/// per-account comparison.
pub fn compare_authority_version(
    current: Option<&AuthorityAccountStanding>,
    observed: AuthorityVersionInput,
) -> AuthorityVersionComparison {
    let Some(current) = current else {
        return AuthorityVersionComparison::NewLineage;
    };
    if observed.membership_epoch < current.membership_epoch {
        return AuthorityVersionComparison::StaleLineage;
    }
    if observed.membership_epoch > current.membership_epoch {
        return if observed.authority_version < current.authority_version_floor {
            AuthorityVersionComparison::ProducerConflict
        } else {
            AuthorityVersionComparison::NewLineage
        };
    }
    if observed.authority_version < current.authority_version_floor {
        return AuthorityVersionComparison::Stale;
    }
    if observed.authority_version > current.authority_version_floor {
        return if current.policy.as_ref().map(|policy| policy.payload_hash) == observed.payload_hash
        {
            AuthorityVersionComparison::AdvanceWatermark
        } else {
            AuthorityVersionComparison::ReplacePolicy
        };
    }
    if current.conflict_at_version == Some(observed.authority_version) {
        return AuthorityVersionComparison::AuthorityVersionConflict;
    }
    if current.policy.as_ref().map(|policy| policy.payload_hash) == observed.payload_hash {
        AuthorityVersionComparison::Refresh
    } else {
        AuthorityVersionComparison::AuthorityVersionConflict
    }
}
impl FedStore {
    /// Loads the bounded durable input for runtime authority reconstruction.
    ///
    /// This is intentionally a boot-only aggregate rather than a general table
    /// enumeration surface (`F12-BOOT-BEFORE-ADMIT`).
    // org plane deliberately unwired; boot read kept per owner ruling
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn authority_boot_snapshot(&self) -> Result<AuthorityBootSnapshot, StoreError> {
        self.store.with_conn(authority_boot_snapshot_conn)
    }

    /// Returns one durable account-standing row.
    pub fn authority_account_standing(
        &self,
        org: &str,
        account: &str,
    ) -> Result<Option<AuthorityAccountStanding>, StoreError> {
        validate_authority_key(org, "org")?;
        validate_authority_key(account, "account")?;
        self.store
            .with_conn(|conn| authority_account_standing_conn(conn, org, account))
    }

    /// Returns the canonical exposure-set row identified by its SQLite id.
    pub fn authority_exposure_set(
        &self,
        id: i64,
    ) -> Result<Option<AuthorityExposureSet>, StoreError> {
        if id <= 0 {
            return Err(StoreError::Backend(
                "authority exposure id must be positive".to_string(),
            ));
        }
        self.store
            .with_conn(|conn| authority_exposure_set_conn(conn, id))
    }

    /// Returns the canonical exposure-set row identified by its content digest.
    pub fn authority_exposure_set_by_hash(
        &self,
        content_hash: Digest,
    ) -> Result<Option<AuthorityExposureSet>, StoreError> {
        self.store
            .with_conn(|conn| authority_exposure_set_by_hash_conn(conn, &content_hash))
    }

    /// Reclaims expired orphan authority rows and collects unreferenced exposure
    /// sets in one serialized transaction.
    pub fn authority_retention_sweep(
        &self,
        now_ms: u64,
    ) -> Result<AuthorityRetentionResult, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let result = authority_retention_sweep_tx(&tx, now_ms)?;
            // Validate the uncommitted pages even for a no-op; an empty sweep
            // must not make unavailable budget measurements fail open.
            enforce_authority_bounds(self, &tx)?;
            if result != AuthorityRetentionResult::default() {
                tx.commit()?;
                #[cfg(test)]
                self.durable_transaction_commits
                    .fetch_add(1, Ordering::SeqCst);
            }
            Ok(result)
        })
    }

    #[cfg(test)]
    pub(super) fn set_authority_byte_limit_for_test(&self, limit: u64) {
        self.authority_byte_limit.store(limit, Ordering::SeqCst);
    }

    /// Returns one durable device-to-account binding.
    pub fn authority_device_binding(
        &self,
        peer_static: &str,
        account: &str,
    ) -> Result<Option<AuthorityDeviceBinding>, StoreError> {
        validate_authority_key(peer_static, "peer_static")?;
        validate_authority_key(account, "account")?;
        self.store
            .with_conn(|conn| authority_device_binding_conn(conn, peer_static, account))
    }

    /// Returns the local authority row for one organization.
    pub fn authority_local_org(&self, org: &str) -> Result<Option<AuthorityLocalOrg>, StoreError> {
        validate_authority_key(org, "org")?;
        self.store
            .with_conn(|conn| authority_local_org_conn(conn, org))
    }

    /// Returns the durable aggregate receive floor for one organization.
    pub fn authority_org_floor(&self, org: &str) -> Result<Option<u64>, StoreError> {
        validate_authority_key(org, "org")?;
        self.store
            .with_conn(|conn| authority_org_floor_conn(conn, org))
    }

    /// Returns the durable regression latch for one organization.
    pub fn authority_regression_latch(
        &self,
        org: &str,
    ) -> Result<Option<AuthorityRegressionLatch>, StoreError> {
        validate_authority_key(org, "org")?;
        self.store
            .with_conn(|conn| authority_regression_latch_conn(conn, org))
    }

    /// Returns the irreversible legacy fence timestamp when one was recorded.
    pub fn authority_legacy_unattributed_fence(&self) -> Result<Option<u64>, StoreError> {
        self.store
            .with_conn(authority_legacy_unattributed_fence_conn)
    }

    /// Writes one account-standing row and advances the org floor in the same
    /// durable transaction.
    pub fn authority_write_account_standing(
        &self,
        write: &AuthorityAccountStandingWrite,
    ) -> Result<AuthorityAccountStanding, StoreError> {
        validate_authority_account_write(write)?;
        let prepared_policy = write
            .policy
            .as_ref()
            .map(prepare_authority_policy)
            .transpose()?;
        with_authority_write_transaction(self, |tx| {
            let current = authority_account_standing_conn(tx, &write.org, &write.account)?;
            validate_authority_account_transition(current.as_ref(), write)?;
            let previous_exposure_id = current
                .as_ref()
                .and_then(|row| row.policy.as_ref())
                .map(|policy| policy.exposure_id);
            let policy = prepared_policy
                .as_ref()
                .map(|policy| ensure_authority_exposure_set_tx(tx, policy))
                .transpose()?;
            let comparison = compare_authority_version(
                current.as_ref(),
                AuthorityVersionInput {
                    membership_epoch: write.membership_epoch,
                    authority_version: write.authority_version,
                    payload_hash: policy.as_ref().map(|policy| policy.payload_hash),
                },
            );
            validate_authority_account_write_comparison(current.as_ref(), comparison, write)?;
            let standing = AuthorityAccountStanding {
                org: write.org.clone(),
                account: write.account.clone(),
                membership_epoch: write.membership_epoch,
                authority_version: write.authority_version,
                authority_version_floor: current.as_ref().map_or(
                    write.authority_version_floor,
                    |row| {
                        row.authority_version_floor
                            .max(write.authority_version_floor)
                    },
                ),
                conflict_at_version: write.conflict_at_version,
                severity: write.severity,
                generation: write.generation,
                provenance: write.provenance.clone(),
                policy,
                last_verified_ms: write.last_verified_ms,
                fenced_at_ms: write.fenced_at_ms,
                retain_until_ms: write.retain_until_ms,
            };
            validate_authority_account_shape(&standing)?;
            write_authority_account_standing_tx(tx, &standing)?;
            authority_fault_after_account_write(self)?;
            advance_authority_org_floor_tx(tx, &standing.org, standing.authority_version_floor)?;
            if previous_exposure_id != standing.policy.as_ref().map(|policy| policy.exposure_id) {
                collect_unreferenced_exposure_sets_tx(tx)?;
            }
            Ok(standing)
        })
    }

    /// Records a restrictive account transition without letting a later caller
    /// observe a fence, its epoch, and its generation independently.
    pub fn authority_fence_account(
        &self,
        fence: &AuthorityAccountFence,
    ) -> Result<AuthorityAccountStanding, StoreError> {
        validate_authority_fence(fence)?;
        with_authority_write_transaction(self, |tx| {
            let current = authority_account_standing_conn(tx, &fence.org, &fence.account)?;
            let severity = current
                .as_ref()
                .map_or(fence.severity, |row| row.severity.max(fence.severity));
            let membership_epoch = current.as_ref().map_or(fence.membership_epoch, |row| {
                row.membership_epoch.max(fence.membership_epoch)
            });
            let authority_version = current.as_ref().map_or(fence.authority_version, |row| {
                row.authority_version.max(fence.authority_version)
            });
            let authority_version_floor = current.as_ref().map_or(fence.authority_version, |row| {
                row.authority_version_floor.max(fence.authority_version)
            });
            let changed = current.as_ref().is_none_or(|row| {
                row.severity != severity
                    || row.membership_epoch != membership_epoch
                    || row.authority_version != authority_version
            });
            let generation = match current.as_ref() {
                Some(row) if changed => row.generation.checked_add(1).ok_or_else(|| {
                    domain_error(
                        StoreDomain::Authority,
                        "authority account generation overflow",
                    )
                })?,
                Some(row) => row.generation,
                None => 1,
            };
            let retain_until_ms = match severity {
                AuthoritySeverity::Suspended => current
                    .as_ref()
                    .filter(|row| row.severity == AuthoritySeverity::Suspended)
                    .and_then(|row| row.retain_until_ms)
                    .or(fence.retain_until_ms),
                AuthoritySeverity::Tombstoned | AuthoritySeverity::Dissolved => None,
                AuthoritySeverity::Member => unreachable!("a fence is always restrictive"),
            };
            let standing = AuthorityAccountStanding {
                org: fence.org.clone(),
                account: fence.account.clone(),
                membership_epoch,
                authority_version,
                authority_version_floor,
                conflict_at_version: current.as_ref().and_then(|row| row.conflict_at_version),
                severity,
                generation,
                provenance: fence
                    .provenance
                    .clone()
                    .or_else(|| current.as_ref().and_then(|row| row.provenance.clone())),
                policy: current.as_ref().and_then(|row| row.policy.clone()),
                last_verified_ms: None,
                fenced_at_ms: current
                    .as_ref()
                    .filter(|row| row.severity.is_fenced())
                    .and_then(|row| row.fenced_at_ms)
                    .or(Some(fence.fenced_at_ms)),
                retain_until_ms,
            };
            validate_authority_account_shape(&standing)?;
            write_authority_account_standing_tx(tx, &standing)?;
            authority_fault_after_account_write(self)?;
            advance_authority_org_floor_tx(tx, &standing.org, standing.authority_version_floor)?;
            Ok(standing)
        })
    }

    /// Records a same-version payload conflict. A recorded conflict remains until
    /// a later account row carries a strictly higher authority version.
    pub fn authority_record_version_conflict(
        &self,
        org: &str,
        account: &str,
        observed: AuthorityVersionInput,
    ) -> Result<AuthorityVersionComparison, StoreError> {
        validate_authority_key(org, "org")?;
        validate_authority_key(account, "account")?;
        with_authority_write_transaction(self, |tx| {
            let current = authority_account_standing_conn(tx, org, account)?;
            let comparison = compare_authority_version(current.as_ref(), observed);
            if comparison == AuthorityVersionComparison::AuthorityVersionConflict {
                tx.execute(
                    "UPDATE account_standing
                        SET conflict_at_version = ?3
                      WHERE org = ?1 AND account = ?2",
                    rusqlite::params![
                        org,
                        account,
                        sql_seq(observed.authority_version, "authority_version")?
                    ],
                )?;
            }
            Ok(comparison)
        })
    }

    /// Writes a device binding after checking that its epoch and generation do
    /// not move backwards.
    pub fn authority_write_device_binding(
        &self,
        binding: &AuthorityDeviceBinding,
    ) -> Result<AuthorityDeviceBinding, StoreError> {
        validate_authority_device_binding(binding)?;
        with_authority_write_transaction(self, |tx| {
            let current =
                authority_device_binding_conn(tx, &binding.peer_static, &binding.account)?;
            if let Some(current) = &current {
                if binding.device_epoch < current.device_epoch {
                    return Err(authority_corruption("device epoch must not regress"));
                }
                if binding.generation < current.generation {
                    return Err(authority_corruption(
                        "device binding generation must not regress",
                    ));
                }
            }
            tx.execute(
                "INSERT INTO device_binding
                    (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(peer_static, account) DO UPDATE SET
                    device_epoch = excluded.device_epoch,
                    generation = excluded.generation,
                    last_seen_ms = excluded.last_seen_ms,
                    retain_until_ms = excluded.retain_until_ms",
                rusqlite::params![
                    binding.peer_static,
                    binding.account,
                    sql_seq(binding.device_epoch, "device_epoch")?,
                    sql_seq(binding.generation, "device_binding.generation")?,
                    sql_seq(binding.last_seen_ms, "device_binding.last_seen_ms")?,
                    sql_seq(binding.retain_until_ms, "device_binding.retain_until_ms")?,
                ],
            )?;
            Ok(binding.clone())
        })
    }

    /// Writes the local-org axis and advances the same org aggregate in one
    /// transaction.
    pub fn authority_write_local_org(
        &self,
        write: &AuthorityLocalOrg,
    ) -> Result<AuthorityLocalOrg, StoreError> {
        validate_authority_local_org(write)?;
        with_authority_write_transaction(self, |tx| {
            let current = authority_local_org_conn(tx, &write.org)?;
            if let Some(current) = &current {
                if write.membership_epoch < current.membership_epoch {
                    return Err(authority_corruption(
                        "local membership epoch must not regress",
                    ));
                }
                if write.authority_version < current.authority_version {
                    return Err(authority_corruption(
                        "local authority version must not regress",
                    ));
                }
                if write.generation < current.generation {
                    return Err(authority_corruption(
                        "local authority generation must not regress",
                    ));
                }
                if write.severity < current.severity {
                    return Err(authority_corruption(
                        "local authority severity must not weaken",
                    ));
                }
            }
            let local = AuthorityLocalOrg {
                authority_version_floor: current.as_ref().map_or(
                    write.authority_version_floor,
                    |row| {
                        row.authority_version_floor
                            .max(write.authority_version_floor)
                    },
                ),
                ..write.clone()
            };
            tx.execute(
                "INSERT INTO local_org_authority
                    (org, membership_epoch, authority_version, authority_version_floor,
                     severity, generation, fenced_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(org) DO UPDATE SET
                    membership_epoch = excluded.membership_epoch,
                    authority_version = excluded.authority_version,
                    authority_version_floor = excluded.authority_version_floor,
                    severity = excluded.severity,
                    generation = excluded.generation,
                    fenced_at_ms = excluded.fenced_at_ms",
                rusqlite::params![
                    local.org,
                    sql_seq(local.membership_epoch, "local membership_epoch")?,
                    sql_seq(local.authority_version, "local authority_version")?,
                    sql_seq(
                        local.authority_version_floor,
                        "local authority_version_floor"
                    )?,
                    local.severity.as_sql(),
                    sql_seq(local.generation, "local authority generation")?,
                    local
                        .fenced_at_ms
                        .map(|value| sql_seq(value, "local fenced_at_ms"))
                        .transpose()?,
                ],
            )?;
            authority_fault_after_local_write(self)?;
            advance_authority_org_floor_tx(tx, &local.org, local.authority_version_floor)?;
            Ok(local)
        })
    }

    /// Records the first confirmed regression for an organization. This API has
    /// no clearing path.
    pub fn authority_latch_regression(
        &self,
        latch: &AuthorityRegressionLatch,
    ) -> Result<AuthorityRegressionLatch, StoreError> {
        validate_authority_regression_latch(latch)?;
        with_authority_write_transaction(self, |tx| {
            if let Some(existing) = authority_regression_latch_conn(tx, &latch.org)? {
                return Ok(existing);
            }
            tx.execute(
                "INSERT INTO org_authority_regression
                    (org, observed_version, required_floor, latched_at_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    latch.org,
                    sql_seq(latch.observed_version, "observed_version")?,
                    sql_seq(latch.required_floor, "required_floor")?,
                    sql_seq(latch.latched_at_ms, "latched_at_ms")?,
                ],
            )?;
            authority_fault_after_regression_write(self)?;
            Ok(latch.clone())
        })
    }

    /// Records the legacy unattributed fence once. This API deliberately has no
    /// clearing path.
    pub fn authority_record_legacy_unattributed_fence(
        &self,
        latched_at_ms: u64,
    ) -> Result<u64, StoreError> {
        with_authority_write_transaction(self, |tx| {
            let existing = authority_legacy_unattributed_fence_conn(tx)?;
            if let Some(existing) = existing {
                return Ok(existing);
            }
            tx.execute(
                "INSERT INTO legacy_unattributed_fence (id, latched_at_ms) VALUES (1, ?1)",
                rusqlite::params![sql_seq(latched_at_ms, "latched_at_ms")?],
            )?;
            Ok(latched_at_ms)
        })
    }

    /// Preflight and atomically split legacy roster authority into the v26 tables.
    ///
    /// `local_peer` identifies this node's roster row. Only a classifier-approved
    /// `OrgGrant` for that peer may create local-org authority; ordinary local trust
    /// is deliberately left on its existing axis.
    pub fn migrate_legacy_authority(
        &self,
        local_peer: Option<PublicKey>,
        migration_time_ms: u64,
    ) -> Result<LegacyAuthorityMigration, StoreError> {
        with_authority_write_transaction(self, |tx| {
            if authority_migration_marker_exists(tx)? {
                return Ok(LegacyAuthorityMigration::default());
            }
            preflight_legacy_exposure_tx(tx)?;
            ensure_authority_migration_targets_empty_tx(tx)?;

            let rows = legacy_roster_rows_tx(tx)?;
            let mut candidates = Vec::new();
            let mut local_candidate = None;
            let local_peer = local_peer.map(PublicKey::to_hex);
            for (peer, entry) in rows {
                let severity = match classify_legacy_orggrant(&entry) {
                    LegacyOrgGrantClassification::LocalTrust => continue,
                    LegacyOrgGrantClassification::Migratable { severity } => severity,
                    LegacyOrgGrantClassification::Blocks(reason) => {
                        return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                            StoreError::Backend(format!(
                                "legacy authority migration blocked for {}: {reason:?}",
                                peer.to_hex()
                            )),
                        )));
                    }
                };
                // MUTUALLY SHADOWING: this range check and the v26 database CHECK on
                // `device_binding.device_epoch` reject the same invalid legacy value
                // through different paths. Each is individually removable only because
                // the other still rejects it; removing both admits it. Keep this check
                // for its auditable rollout-blocking reason, and keep the CHECK as the
                // storage backstop for INSERTs that bypass classification. Do not delete
                // either unless the other path is shown unreachable for this input.
                if entry.device_epoch > MAX_SAFE_INT {
                    return Err(authority_corruption(format!(
                        "legacy authority migration blocked for {}: device_epoch exceeds MAX_SAFE_INT",
                        peer.to_hex()
                    )));
                }
                let candidate = LegacyAuthorityCandidate {
                    peer_static: peer.to_hex(),
                    org: entry.org.expect("classifier requires org"),
                    account: entry.account.expect("classifier requires account"),
                    membership_epoch: entry
                        .membership_epoch
                        .expect("classifier requires membership_epoch"),
                    severity,
                    device_epoch: entry.device_epoch,
                };
                if local_peer.as_deref() == Some(candidate.peer_static.as_str()) {
                    local_candidate = Some(candidate.clone());
                }
                candidates.push(candidate);
            }

            let account_rows = merge_legacy_authority_candidates(&candidates)?;
            let device_retain_until_ms = migration_time_ms
                .checked_add(A4_TTL_MS)
                .and_then(|deadline| deadline.checked_add(AUTHORITY_RETENTION_SKEW_MS))
                .ok_or_else(|| authority_corruption("legacy device retention deadline overflow"))?;
            let mut outcome = LegacyAuthorityMigration {
                migrated: true,
                account_standings: u64::try_from(account_rows.len())
                    .map_err(|_| authority_corruption("too many legacy account rows"))?,
                device_bindings: u64::try_from(candidates.len())
                    .map_err(|_| authority_corruption("too many legacy device rows"))?,
                ..LegacyAuthorityMigration::default()
            };
            let mut org_floors = BTreeSet::new();
            for candidate in &account_rows {
                let standing = legacy_account_standing(candidate, migration_time_ms)?;
                validate_authority_account_shape(&standing)?;
                write_authority_account_standing_tx(tx, &standing)?;
                org_floors.insert(standing.org);
            }
            for candidate in &candidates {
                let binding = AuthorityDeviceBinding {
                    peer_static: candidate.peer_static.clone(),
                    account: candidate.account.clone(),
                    device_epoch: candidate.device_epoch,
                    generation: 0,
                    last_seen_ms: migration_time_ms,
                    retain_until_ms: device_retain_until_ms,
                };
                validate_authority_device_binding(&binding)
                    .map_err(|error| authority_corruption(error.to_string()))?;
                insert_authority_device_binding_tx(tx, &binding)?;
            }
            if let Some(candidate) = local_candidate {
                let local = AuthorityLocalOrg {
                    org: candidate.org.clone(),
                    membership_epoch: candidate.membership_epoch,
                    authority_version: 0,
                    authority_version_floor: 0,
                    severity: candidate.severity,
                    generation: 0,
                    fenced_at_ms: Some(migration_time_ms),
                };
                validate_authority_local_org(&local)
                    .map_err(|error| authority_corruption(error.to_string()))?;
                insert_authority_local_org_tx(tx, &local)?;
                org_floors.insert(local.org);
                outcome.local_org_authorities = 1;
                if candidate.severity == AuthoritySeverity::Tombstoned {
                    tx.execute(
                        "INSERT INTO legacy_unattributed_fence (id, latched_at_ms) VALUES (1, ?1)",
                        rusqlite::params![sql_seq(
                            migration_time_ms,
                            "legacy_unattributed_fence.latched_at_ms"
                        )?],
                    )?;
                    outcome.legacy_unattributed_fence = true;
                }
            }
            for org in org_floors {
                tx.execute(
                    "INSERT INTO org_authority_floor (org, max_floor) VALUES (?1, 0)",
                    [org],
                )?;
            }
            verify_authority_migration_reconstruction_tx(tx)?;
            tx.execute(
                "INSERT INTO fed_migration_markers (name, applied_ms) VALUES (?1, ?2)",
                rusqlite::params![
                    LEGACY_AUTHORITY_MIGRATION_MARKER,
                    sql_seq(migration_time_ms, "legacy migration time")?
                ],
            )?;
            Ok(outcome)
        })
    }
}

fn authority_migration_marker_exists(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT 1 FROM fed_migration_markers WHERE name = ?1",
        [LEGACY_AUTHORITY_MIGRATION_MARKER],
        |_| Ok(()),
    )
    .optional()
    .map(|marker| marker.is_some())
}

fn preflight_legacy_exposure_tx(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    let peer_keys = {
        let mut statement =
            tx.prepare("SELECT peer_pubkey_hex FROM fed_exposure ORDER BY peer_pubkey_hex")?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    for peer_key in peer_keys {
        PublicKey::from_hex(&peer_key).map_err(|error| {
            authority_corruption(format!(
                "legacy exposure has invalid peer key {peer_key}: {error}"
            ))
        })?;
        let Some(record) = exposure_record_conn(tx, &peer_key)? else {
            return Err(authority_corruption(
                "legacy exposure row disappeared during migration preflight",
            ));
        };
        if let Some(entries) = record.org_grant_exposure {
            digest_exposure_set(&entries).map_err(|error| {
                authority_corruption(format!(
                    "legacy exposure for {peer_key} is invalid: {error}"
                ))
            })?;
        }
    }
    Ok(())
}

fn ensure_authority_migration_targets_empty_tx(
    tx: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<()> {
    for table in [
        "account_standing",
        "device_binding",
        "local_org_authority",
        "org_authority_floor",
        "org_authority_regression",
        "legacy_unattributed_fence",
    ] {
        let exists: Option<i64> = tx
            .query_row(&format!("SELECT 1 FROM {table} LIMIT 1"), [], |row| {
                row.get(0)
            })
            .optional()?;
        if exists.is_some() {
            return Err(authority_corruption(format!(
                "legacy authority migration requires an empty {table}"
            )));
        }
    }
    Ok(())
}

fn legacy_roster_rows_tx(
    tx: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<Vec<(PublicKey, RosterEntry)>> {
    let peer_keys = {
        let mut statement =
            tx.prepare("SELECT peer_pubkey_hex FROM roster ORDER BY peer_pubkey_hex ASC")?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    peer_keys
        .into_iter()
        .map(|peer_key| {
            let peer = PublicKey::from_hex(&peer_key).map_err(|error| {
                authority_corruption(format!(
                    "legacy roster has invalid peer key {peer_key}: {error}"
                ))
            })?;
            let entry = roster_entry_conn(tx, &peer_key)?.ok_or_else(|| {
                authority_corruption("legacy roster row disappeared during migration preflight")
            })?;
            Ok((peer, entry))
        })
        .collect()
}

fn merge_legacy_authority_candidates(
    candidates: &[LegacyAuthorityCandidate],
) -> rusqlite::Result<Vec<LegacyAuthorityCandidate>> {
    let mut by_account = BTreeMap::<(String, String), Vec<&LegacyAuthorityCandidate>>::new();
    for candidate in candidates {
        by_account
            .entry((candidate.org.clone(), candidate.account.clone()))
            .or_default()
            .push(candidate);
    }
    let mut merged = Vec::with_capacity(by_account.len());
    for ((org, account), candidates) in by_account {
        let max_epoch = candidates
            .iter()
            .map(|candidate| candidate.membership_epoch)
            .max()
            .ok_or_else(|| authority_corruption("legacy account group unexpectedly empty"))?;
        let max_epoch_severities = candidates
            .iter()
            .filter(|candidate| candidate.membership_epoch == max_epoch)
            .map(|candidate| candidate.severity)
            .collect::<BTreeSet<_>>();
        if max_epoch_severities.len() != 1 {
            return Err(authority_corruption(format!(
                "legacy authority migration found conflicting max-epoch rows for ({org}, {account})"
            )));
        }
        let severity = candidates
            .iter()
            .map(|candidate| candidate.severity)
            .max()
            .ok_or_else(|| authority_corruption("legacy account group unexpectedly empty"))?;
        merged.push(LegacyAuthorityCandidate {
            peer_static: String::new(),
            org,
            account,
            membership_epoch: max_epoch,
            severity,
            device_epoch: 0,
        });
    }
    Ok(merged)
}

fn legacy_account_standing(
    candidate: &LegacyAuthorityCandidate,
    migration_time_ms: u64,
) -> rusqlite::Result<AuthorityAccountStanding> {
    let (fenced_at_ms, retain_until_ms) = match candidate.severity {
        AuthoritySeverity::Suspended => (
            Some(migration_time_ms),
            Some(
                migration_time_ms
                    .checked_add(AUTHORITY_RETAIN_MS)
                    .ok_or_else(|| {
                        authority_corruption("legacy suspended retention deadline overflow")
                    })?,
            ),
        ),
        AuthoritySeverity::Tombstoned | AuthoritySeverity::Dissolved => {
            (Some(migration_time_ms), None)
        }
        AuthoritySeverity::Member => {
            return Err(authority_corruption(
                "legacy authority classifier admitted a member row",
            ));
        }
    };
    Ok(AuthorityAccountStanding {
        org: candidate.org.clone(),
        account: candidate.account.clone(),
        membership_epoch: candidate.membership_epoch,
        authority_version: 0,
        authority_version_floor: 0,
        conflict_at_version: None,
        severity: candidate.severity,
        generation: 0,
        provenance: None,
        policy: None,
        last_verified_ms: None,
        fenced_at_ms,
        retain_until_ms,
    })
}

fn insert_authority_device_binding_tx(
    tx: &rusqlite::Transaction<'_>,
    binding: &AuthorityDeviceBinding,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO device_binding
            (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            binding.peer_static,
            binding.account,
            sql_seq(binding.device_epoch, "device_epoch")?,
            sql_seq(binding.generation, "device_binding.generation")?,
            sql_seq(binding.last_seen_ms, "device_binding.last_seen_ms")?,
            sql_seq(binding.retain_until_ms, "device_binding.retain_until_ms")?,
        ],
    )?;
    Ok(())
}

fn insert_authority_local_org_tx(
    tx: &rusqlite::Transaction<'_>,
    local: &AuthorityLocalOrg,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO local_org_authority
            (org, membership_epoch, authority_version, authority_version_floor,
             severity, generation, fenced_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![
            local.org,
            sql_seq(local.membership_epoch, "local membership_epoch")?,
            sql_seq(local.authority_version, "local authority_version")?,
            sql_seq(
                local.authority_version_floor,
                "local authority_version_floor"
            )?,
            local.severity.as_sql(),
            sql_seq(local.generation, "local authority generation")?,
            local
                .fenced_at_ms
                .map(|value| sql_seq(value, "local fenced_at_ms"))
                .transpose()?,
        ],
    )?;
    Ok(())
}

pub(super) fn verify_authority_migration_reconstruction_tx(
    tx: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<()> {
    let account_keys = {
        let mut statement =
            tx.prepare("SELECT org, account FROM account_standing ORDER BY org, account")?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    let mut expected_floors = BTreeMap::<String, u64>::new();
    for (org, account) in account_keys {
        let standing = authority_account_standing_conn(tx, &org, &account)?.ok_or_else(|| {
            authority_corruption("authority account row disappeared during reconstruction")
        })?;
        if let Some(policy) = standing.policy {
            let exposure =
                authority_exposure_set_conn(tx, policy.exposure_id)?.ok_or_else(|| {
                    authority_corruption("authority policy references a missing exposure set")
                })?;
            if *blake3::hash(&exposure.canonical_bytes).as_bytes() != exposure.content_hash {
                return Err(authority_corruption(
                    "authority exposure content hash does not match its canonical bytes",
                ));
            }
            if rederive_authority_payload_hash(&policy, exposure.content_hash)?
                != policy.payload_hash
            {
                return Err(authority_corruption(
                    "authority policy payload hash does not match durable columns",
                ));
            }
        }
        expected_floors
            .entry(standing.org)
            .and_modify(|floor| *floor = (*floor).max(standing.authority_version_floor))
            .or_insert(standing.authority_version_floor);
    }
    let local_rows = {
        let mut statement = tx
            .prepare("SELECT org, authority_version_floor FROM local_org_authority ORDER BY org")?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    nonnegative_i64(row.get(1)?, "local authority_version_floor")?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    for (org, floor) in local_rows {
        expected_floors
            .entry(org)
            .and_modify(|current| *current = (*current).max(floor))
            .or_insert(floor);
    }
    let actual_floors = {
        let mut statement =
            tx.prepare("SELECT org, max_floor FROM org_authority_floor ORDER BY org")?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    nonnegative_i64(row.get(1)?, "org_authority_floor.max_floor")?,
                ))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        rows
    };
    if actual_floors != expected_floors {
        return Err(authority_corruption(
            "org authority floors do not match their account and local rows",
        ));
    }
    Ok(())
}

pub(super) fn rederive_authority_payload_hash(
    policy: &AuthorityPolicyRecord,
    exposure_hash: Digest,
) -> rusqlite::Result<Digest> {
    if policy.role.is_empty() {
        return Err(authority_corruption(
            "authority policy role must not be empty",
        ));
    }
    digest_authority_payload_from_exposure_hash(
        AuthorityPayload {
            role: &policy.role,
            ceiling_tier: policy.ceiling_tier,
            ceiling_credential: policy.ceiling_credential.as_digest_value(),
            ceiling_financial: policy.ceiling_financial.as_digest_value(),
        },
        &exposure_hash,
    )
    .map(|digest| *digest.hash())
    .map_err(|error| authority_corruption(error.to_string()))
}

fn prepare_authority_policy(
    policy: &AuthorityPolicyInput,
) -> Result<PreparedAuthorityPolicy, StoreError> {
    if policy.role.is_empty() {
        return Err(StoreError::Backend(
            "authority role must not be empty".to_string(),
        ));
    }
    let exposure = digest_exposure_set(&policy.exposure)
        .map_err(|error| StoreError::Backend(format!("invalid authority exposure: {error}")))?;
    let payload = digest_authority_payload(
        AuthorityPayload {
            role: &policy.role,
            ceiling_tier: policy.ceiling_tier,
            ceiling_credential: policy.ceiling_credential.as_digest_value(),
            ceiling_financial: policy.ceiling_financial.as_digest_value(),
        },
        &exposure,
    )
    .map_err(|error| StoreError::Backend(format!("invalid authority policy: {error}")))?;
    Ok(PreparedAuthorityPolicy {
        exposure,
        payload_hash: *payload.hash(),
        role: policy.role.clone(),
        ceiling_tier: policy.ceiling_tier,
        ceiling_credential: policy.ceiling_credential,
        ceiling_financial: policy.ceiling_financial,
    })
}

fn authority_corruption(message: impl Into<String>) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            message.into(),
        )),
    )
}

/// The SQLite INTEGER value for an unsigned sequence, generation, floor or
/// timestamp. A value past `i64::MAX` would wrap to a negative number, which
/// reads back as a different seq, so it is refused instead of stored.
pub(super) fn sql_seq(value: u64, name: &str) -> rusqlite::Result<i64> {
    i64::try_from(value).map_err(|_| counter_error(&format!("{name} exceeds SQLite INTEGER")))
}

fn validate_authority_key(value: &str, name: &str) -> Result<(), StoreError> {
    if value.is_empty() || value.bytes().any(|byte| byte == 0) {
        return Err(StoreError::Backend(format!(
            "authority {name} must be non-empty text"
        )));
    }
    Ok(())
}

fn validate_authority_account_write(
    write: &AuthorityAccountStandingWrite,
) -> Result<(), StoreError> {
    validate_authority_key(&write.org, "org")?;
    validate_authority_key(&write.account, "account")?;
    if let Some(conflict_at_version) = write.conflict_at_version {
        if conflict_at_version != write.authority_version {
            return Err(StoreError::Backend(
                "authority conflict version must equal authority_version".to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_authority_fence(fence: &AuthorityAccountFence) -> Result<(), StoreError> {
    validate_authority_key(&fence.org, "org")?;
    validate_authority_key(&fence.account, "account")?;
    if !fence.severity.is_fenced() {
        return Err(StoreError::Backend(
            "an authority fence must use a restrictive severity".to_string(),
        ));
    }
    if fence.severity == AuthoritySeverity::Suspended
        && fence
            .retain_until_ms
            .is_none_or(|retain_until_ms| retain_until_ms < fence.fenced_at_ms)
    {
        return Err(StoreError::Backend(
            "a suspended authority fence needs a retention deadline".to_string(),
        ));
    }
    if matches!(
        fence.severity,
        AuthoritySeverity::Tombstoned | AuthoritySeverity::Dissolved
    ) && fence.retain_until_ms.is_some()
    {
        return Err(StoreError::Backend(
            "a permanent authority fence must not have a retention deadline".to_string(),
        ));
    }
    Ok(())
}

fn validate_authority_device_binding(binding: &AuthorityDeviceBinding) -> Result<(), StoreError> {
    validate_authority_key(&binding.peer_static, "peer_static")?;
    validate_authority_key(&binding.account, "account")?;
    if binding.retain_until_ms < binding.last_seen_ms {
        return Err(StoreError::Backend(
            "device binding retention precedes last_seen".to_string(),
        ));
    }
    Ok(())
}

fn validate_authority_local_org(write: &AuthorityLocalOrg) -> Result<(), StoreError> {
    validate_authority_key(&write.org, "org")?;
    if (write.severity == AuthoritySeverity::Member) != write.fenced_at_ms.is_none() {
        return Err(StoreError::Backend(
            "local authority severity and fence timestamp disagree".to_string(),
        ));
    }
    Ok(())
}

fn validate_authority_regression_latch(latch: &AuthorityRegressionLatch) -> Result<(), StoreError> {
    validate_authority_key(&latch.org, "org")?;
    if latch.required_floor <= latch.observed_version {
        return Err(StoreError::Backend(
            "regression required floor must exceed observed version".to_string(),
        ));
    }
    Ok(())
}

fn validate_authority_account_transition(
    current: Option<&AuthorityAccountStanding>,
    write: &AuthorityAccountStandingWrite,
) -> rusqlite::Result<()> {
    let Some(current) = current else {
        return Ok(());
    };
    if write.membership_epoch < current.membership_epoch {
        return Err(authority_corruption(
            "authority membership epoch must not regress",
        ));
    }
    if write.authority_version < current.authority_version {
        return Err(authority_corruption("authority version must not regress"));
    }
    if write.generation < current.generation {
        return Err(authority_corruption(
            "authority generation must not regress",
        ));
    }
    if write.severity < current.severity {
        return Err(authority_corruption("authority severity must not weaken"));
    }
    if let Some(conflict_at_version) = current.conflict_at_version {
        if write.authority_version <= conflict_at_version
            && write.conflict_at_version != Some(conflict_at_version)
        {
            return Err(authority_corruption(
                "a same-version authority conflict requires a strictly higher resolution version",
            ));
        }
    }
    Ok(())
}

fn validate_authority_account_write_comparison(
    current: Option<&AuthorityAccountStanding>,
    comparison: AuthorityVersionComparison,
    write: &AuthorityAccountStandingWrite,
) -> rusqlite::Result<()> {
    match comparison {
        AuthorityVersionComparison::StaleLineage
        | AuthorityVersionComparison::Stale
        | AuthorityVersionComparison::AuthorityVersionConflict
        | AuthorityVersionComparison::ProducerConflict => {
            return Err(authority_corruption(
                "authority write is not accepted by the authority-version comparison",
            ));
        }
        AuthorityVersionComparison::Refresh | AuthorityVersionComparison::AdvanceWatermark => {
            if let Some(current) = current {
                if write.generation != current.generation {
                    return Err(authority_corruption(
                        "an unchanged authority payload must not bump generation",
                    ));
                }
            }
        }
        AuthorityVersionComparison::NewLineage | AuthorityVersionComparison::ReplacePolicy => {
            if let Some(current) = current {
                let expected_generation = current.generation.checked_add(1).ok_or_else(|| {
                    domain_error(
                        StoreDomain::Authority,
                        "authority account generation overflow",
                    )
                })?;
                if write.generation != expected_generation {
                    return Err(authority_corruption(
                        "a changed authority payload must advance generation exactly once",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_authority_account_shape(standing: &AuthorityAccountStanding) -> rusqlite::Result<()> {
    let policy_present = standing.policy.is_some();
    match standing.severity {
        AuthoritySeverity::Member => {
            if !policy_present
                || standing.last_verified_ms.is_none()
                || standing.fenced_at_ms.is_some()
                || standing.retain_until_ms.is_none()
            {
                return Err(authority_corruption(
                    "member authority row has an invalid policy or anchor",
                ));
            }
        }
        AuthoritySeverity::Suspended => {
            if standing.last_verified_ms.is_some()
                || standing.fenced_at_ms.is_none()
                || standing.retain_until_ms.is_none()
            {
                return Err(authority_corruption(
                    "suspended authority row has invalid anchors",
                ));
            }
        }
        AuthoritySeverity::Tombstoned | AuthoritySeverity::Dissolved => {
            if standing.last_verified_ms.is_some()
                || standing.fenced_at_ms.is_none()
                || standing.retain_until_ms.is_some()
            {
                return Err(authority_corruption(
                    "permanent authority row has invalid anchors",
                ));
            }
        }
    }
    let anchor = standing.fenced_at_ms.or(standing.last_verified_ms);
    if standing
        .retain_until_ms
        .zip(anchor)
        .is_some_and(|(retain_until_ms, anchor)| retain_until_ms < anchor)
    {
        return Err(authority_corruption(
            "authority retention precedes its anchor",
        ));
    }
    Ok(())
}

// org plane deliberately unwired; boot read kept per owner ruling
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn authority_boot_snapshot_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<AuthorityBootSnapshot> {
    enforce_authority_row_bounds(conn)?;

    let accounts = {
        let mut statement = conn.prepare(
            "SELECT org, account, membership_epoch, authority_version, authority_version_floor,
                    conflict_at_version, severity, generation, provenance, role, ceiling_tier,
                    ceiling_credential, ceiling_financial, exposure_id, payload_hash,
                    last_verified_ms, fenced_at_ms, retain_until_ms
               FROM account_standing ORDER BY org, account",
        )?;
        let rows = statement
            .query_map([], row_to_authority_account_standing)?
            .map(|row| {
                let row = row?;
                validate_authority_boot_key(&row.org, "account_standing.org")?;
                validate_authority_boot_key(&row.account, "account_standing.account")?;
                Ok(AuthorityBootAccount {
                    org: row.org,
                    account: row.account,
                    conflict_at_version: row.conflict_at_version,
                    severity: row.severity,
                    generation: row.generation,
                })
            })
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    let devices = {
        let mut statement = conn.prepare(&format!(
            "SELECT {DEVICE_BINDING_COLUMNS}
               FROM device_binding ORDER BY peer_static, account"
        ))?;
        let rows = statement
            .query_map([], |row| {
                let binding = row_to_authority_device_binding(row)?;
                validate_authority_boot_key(&binding.peer_static, "device_binding.peer_static")?;
                validate_authority_boot_key(&binding.account, "device_binding.account")?;
                Ok(binding)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    let local_orgs = {
        let mut statement = conn.prepare(&format!(
            "SELECT {LOCAL_ORG_AUTHORITY_COLUMNS} FROM local_org_authority ORDER BY org"
        ))?;
        let rows = statement
            .query_map([], |row| {
                let local = row_to_authority_local_org(row)?;
                validate_authority_boot_key(&local.org, "local_org_authority.org")?;
                Ok(local)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    let org_floors = {
        let mut statement =
            conn.prepare("SELECT org, max_floor FROM org_authority_floor ORDER BY org")?;
        let rows = statement
            .query_map([], |row| {
                let org: String = row.get(0)?;
                validate_authority_boot_key(&org, "org_authority_floor.org")?;
                Ok((
                    org,
                    nonnegative_i64(row.get(1)?, "org_authority_floor.max_floor")?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    let regressions = {
        let mut statement = conn.prepare(
            "SELECT org, observed_version, required_floor, latched_at_ms
               FROM org_authority_regression ORDER BY org",
        )?;
        let rows = statement
            .query_map([], |row| {
                let regression = AuthorityRegressionLatch {
                    org: row.get(0)?,
                    observed_version: nonnegative_i64(row.get(1)?, "observed_version")?,
                    required_floor: nonnegative_i64(row.get(2)?, "required_floor")?,
                    latched_at_ms: nonnegative_i64(row.get(3)?, "latched_at_ms")?,
                };
                validate_authority_boot_key(&regression.org, "org_authority_regression.org")?;
                Ok(regression)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    Ok(AuthorityBootSnapshot {
        accounts,
        devices,
        local_orgs,
        org_floors,
        regressions,
        legacy_unattributed_fence: authority_legacy_unattributed_fence_conn(conn)?,
    })
}

// org plane deliberately unwired; boot read kept per owner ruling
#[cfg_attr(not(test), allow(dead_code))]
fn validate_authority_boot_key(value: &str, name: &'static str) -> rusqlite::Result<()> {
    validate_authority_key(value, name)
        .map_err(|error| authority_corruption(format!("invalid {name} at boot: {error}")))
}

fn authority_account_standing_conn(
    conn: &rusqlite::Connection,
    org: &str,
    account: &str,
) -> rusqlite::Result<Option<AuthorityAccountStanding>> {
    conn.query_row(
        "SELECT org, account, membership_epoch, authority_version, authority_version_floor,
                conflict_at_version, severity, generation, provenance, role, ceiling_tier,
                ceiling_credential, ceiling_financial, exposure_id, payload_hash,
                last_verified_ms, fenced_at_ms, retain_until_ms
           FROM account_standing WHERE org = ?1 AND account = ?2",
        rusqlite::params![org, account],
        row_to_authority_account_standing,
    )
    .optional()
}

fn row_to_authority_account_standing(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AuthorityAccountStanding> {
    let role = row.get::<_, Option<String>>(9)?;
    let ceiling_tier = row.get::<_, Option<i64>>(10)?;
    let ceiling_credential = row.get::<_, Option<String>>(11)?;
    let ceiling_financial = row.get::<_, Option<String>>(12)?;
    let exposure_id = row.get::<_, Option<i64>>(13)?;
    let payload_hash = row.get::<_, Option<Vec<u8>>>(14)?;
    let policy = match (
        role,
        ceiling_tier,
        ceiling_credential,
        ceiling_financial,
        exposure_id,
        payload_hash,
    ) {
        (None, None, None, None, None, None) => None,
        (
            Some(role),
            Some(ceiling_tier),
            Some(ceiling_credential),
            Some(ceiling_financial),
            Some(exposure_id),
            Some(payload_hash),
        ) if exposure_id > 0 => Some(AuthorityPolicyRecord {
            role,
            ceiling_tier: u8::try_from(ceiling_tier)
                .map_err(|_| authority_corruption("authority ceiling tier is invalid"))?,
            ceiling_credential: AuthorityCeiling::from_sql(&ceiling_credential, "credential")?,
            ceiling_financial: AuthorityCeiling::from_sql(&ceiling_financial, "financial")?,
            exposure_id,
            payload_hash: authority_digest_from_bytes(&payload_hash, "payload_hash")?,
        }),
        _ => {
            return Err(authority_corruption(
                "authority policy tuple is partial or invalid",
            ))
        }
    };
    let standing = AuthorityAccountStanding {
        org: row.get(0)?,
        account: row.get(1)?,
        membership_epoch: nonnegative_i64(row.get(2)?, "membership_epoch")?,
        authority_version: nonnegative_i64(row.get(3)?, "authority_version")?,
        authority_version_floor: nonnegative_i64(row.get(4)?, "authority_version_floor")?,
        conflict_at_version: row
            .get::<_, Option<i64>>(5)?
            .map(|value| nonnegative_i64(value, "conflict_at_version"))
            .transpose()?,
        severity: AuthoritySeverity::from_sql(&row.get::<_, String>(6)?)?,
        generation: nonnegative_i64(row.get(7)?, "authority generation")?,
        provenance: row.get(8)?,
        policy,
        last_verified_ms: row
            .get::<_, Option<i64>>(15)?
            .map(|value| nonnegative_i64(value, "last_verified_ms"))
            .transpose()?,
        fenced_at_ms: row
            .get::<_, Option<i64>>(16)?
            .map(|value| nonnegative_i64(value, "fenced_at_ms"))
            .transpose()?,
        retain_until_ms: row
            .get::<_, Option<i64>>(17)?
            .map(|value| nonnegative_i64(value, "retain_until_ms"))
            .transpose()?,
    };
    validate_authority_account_shape(&standing)?;
    Ok(standing)
}

fn authority_digest_from_bytes(value: &[u8], field: &str) -> rusqlite::Result<Digest> {
    value
        .try_into()
        .map_err(|_| authority_corruption(format!("{field} must be a 32-byte digest")))
}

fn authority_exposure_set_conn(
    conn: &rusqlite::Connection,
    id: i64,
) -> rusqlite::Result<Option<AuthorityExposureSet>> {
    conn.query_row(
        "SELECT id, content_hash, entry_count, payload FROM exposure_set WHERE id = ?1",
        [id],
        row_to_authority_exposure_set,
    )
    .optional()
}

fn authority_exposure_set_by_hash_conn(
    conn: &rusqlite::Connection,
    content_hash: &Digest,
) -> rusqlite::Result<Option<AuthorityExposureSet>> {
    conn.query_row(
        "SELECT id, content_hash, entry_count, payload FROM exposure_set WHERE content_hash = ?1",
        [content_hash.as_slice()],
        row_to_authority_exposure_set,
    )
    .optional()
}

fn row_to_authority_exposure_set(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AuthorityExposureSet> {
    let id = row.get::<_, i64>(0)?;
    if id <= 0 {
        return Err(authority_corruption(
            "authority exposure id must be positive",
        ));
    }
    let entry_count = row.get::<_, i64>(2)?;
    let entry_count = u32::try_from(entry_count)
        .map_err(|_| authority_corruption("authority exposure entry count is invalid"))?;
    Ok(AuthorityExposureSet {
        id,
        content_hash: authority_digest_from_bytes(&row.get::<_, Vec<u8>>(1)?, "content_hash")?,
        entry_count,
        canonical_bytes: row.get(3)?,
    })
}

fn ensure_authority_exposure_set_tx(
    tx: &rusqlite::Transaction<'_>,
    policy: &PreparedAuthorityPolicy,
) -> rusqlite::Result<AuthorityPolicyRecord> {
    if let Some(existing) = authority_exposure_set_by_hash_conn(tx, policy.exposure.hash())? {
        if !policy.exposure.matches_stored(
            &existing.content_hash,
            existing.entry_count,
            &existing.canonical_bytes,
        ) {
            return Err(authority_corruption(
                "authority exposure hash hit failed canonical verification",
            ));
        }
        return Ok(AuthorityPolicyRecord {
            role: policy.role.clone(),
            ceiling_tier: policy.ceiling_tier,
            ceiling_credential: policy.ceiling_credential,
            ceiling_financial: policy.ceiling_financial,
            exposure_id: existing.id,
            payload_hash: policy.payload_hash,
        });
    }
    tx.execute(
        "INSERT INTO exposure_set (content_hash, entry_count, payload) VALUES (?1, ?2, ?3)",
        rusqlite::params![
            policy.exposure.hash().as_slice(),
            i64::from(policy.exposure.entry_count()),
            policy.exposure.canonical_bytes(),
        ],
    )?;
    let exposure_id = tx.last_insert_rowid();
    if exposure_id <= 0 {
        return Err(authority_corruption(
            "authority exposure insert returned an invalid id",
        ));
    }
    Ok(AuthorityPolicyRecord {
        role: policy.role.clone(),
        ceiling_tier: policy.ceiling_tier,
        ceiling_credential: policy.ceiling_credential,
        ceiling_financial: policy.ceiling_financial,
        exposure_id,
        payload_hash: policy.payload_hash,
    })
}

fn write_authority_account_standing_tx(
    tx: &rusqlite::Transaction<'_>,
    standing: &AuthorityAccountStanding,
) -> rusqlite::Result<()> {
    let (role, ceiling_tier, ceiling_credential, ceiling_financial, exposure_id, payload_hash) =
        match &standing.policy {
            Some(policy) => (
                Some(policy.role.as_str()),
                Some(i64::from(policy.ceiling_tier)),
                Some(policy.ceiling_credential.as_sql()),
                Some(policy.ceiling_financial.as_sql()),
                Some(policy.exposure_id),
                Some(policy.payload_hash.as_slice()),
            ),
            None => (None, None, None, None, None, None),
        };
    tx.execute(
        "INSERT INTO account_standing (
            org, account, membership_epoch, authority_version, authority_version_floor,
            conflict_at_version, severity, generation, provenance, role, ceiling_tier,
            ceiling_credential, ceiling_financial, exposure_id, payload_hash,
            last_verified_ms, fenced_at_ms, retain_until_ms
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18
         ) ON CONFLICT(org, account) DO UPDATE SET
            membership_epoch = excluded.membership_epoch,
            authority_version = excluded.authority_version,
            authority_version_floor = excluded.authority_version_floor,
            conflict_at_version = excluded.conflict_at_version,
            severity = excluded.severity,
            generation = excluded.generation,
            provenance = excluded.provenance,
            role = excluded.role,
            ceiling_tier = excluded.ceiling_tier,
            ceiling_credential = excluded.ceiling_credential,
            ceiling_financial = excluded.ceiling_financial,
            exposure_id = excluded.exposure_id,
            payload_hash = excluded.payload_hash,
            last_verified_ms = excluded.last_verified_ms,
            fenced_at_ms = excluded.fenced_at_ms,
            retain_until_ms = excluded.retain_until_ms",
        rusqlite::params![
            &standing.org,
            &standing.account,
            sql_seq(standing.membership_epoch, "membership_epoch")?,
            sql_seq(standing.authority_version, "authority_version")?,
            sql_seq(standing.authority_version_floor, "authority_version_floor")?,
            standing
                .conflict_at_version
                .map(|value| sql_seq(value, "conflict_at_version"))
                .transpose()?,
            standing.severity.as_sql(),
            sql_seq(standing.generation, "authority generation")?,
            &standing.provenance,
            role,
            ceiling_tier,
            ceiling_credential,
            ceiling_financial,
            exposure_id,
            payload_hash,
            standing
                .last_verified_ms
                .map(|value| sql_seq(value, "last_verified_ms"))
                .transpose()?,
            standing
                .fenced_at_ms
                .map(|value| sql_seq(value, "fenced_at_ms"))
                .transpose()?,
            standing
                .retain_until_ms
                .map(|value| sql_seq(value, "retain_until_ms"))
                .transpose()?,
        ],
    )?;
    Ok(())
}

pub(super) fn row_to_authority_device_binding(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AuthorityDeviceBinding> {
    Ok(AuthorityDeviceBinding {
        peer_static: row.get(0)?,
        account: row.get(1)?,
        device_epoch: nonnegative_i64(row.get(2)?, "device_epoch")?,
        generation: nonnegative_i64(row.get(3)?, "device_binding.generation")?,
        last_seen_ms: nonnegative_i64(row.get(4)?, "device_binding.last_seen_ms")?,
        retain_until_ms: nonnegative_i64(row.get(5)?, "device_binding.retain_until_ms")?,
    })
}

fn authority_device_binding_conn(
    conn: &rusqlite::Connection,
    peer_static: &str,
    account: &str,
) -> rusqlite::Result<Option<AuthorityDeviceBinding>> {
    conn.query_row(
        &format!(
            "SELECT {DEVICE_BINDING_COLUMNS}
               FROM device_binding WHERE peer_static = ?1 AND account = ?2"
        ),
        rusqlite::params![peer_static, account],
        row_to_authority_device_binding,
    )
    .optional()
}

fn row_to_authority_local_org(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuthorityLocalOrg> {
    Ok(AuthorityLocalOrg {
        org: row.get(0)?,
        membership_epoch: nonnegative_i64(row.get(1)?, "local membership_epoch")?,
        authority_version: nonnegative_i64(row.get(2)?, "local authority_version")?,
        authority_version_floor: nonnegative_i64(row.get(3)?, "local authority_version_floor")?,
        severity: AuthoritySeverity::from_sql(&row.get::<_, String>(4)?)?,
        generation: nonnegative_i64(row.get(5)?, "local authority generation")?,
        fenced_at_ms: row
            .get::<_, Option<i64>>(6)?
            .map(|value| nonnegative_i64(value, "local fenced_at_ms"))
            .transpose()?,
    })
}

fn authority_local_org_conn(
    conn: &rusqlite::Connection,
    org: &str,
) -> rusqlite::Result<Option<AuthorityLocalOrg>> {
    conn.query_row(
        &format!("SELECT {LOCAL_ORG_AUTHORITY_COLUMNS} FROM local_org_authority WHERE org = ?1"),
        [org],
        row_to_authority_local_org,
    )
    .optional()
}

fn authority_org_floor_conn(
    conn: &rusqlite::Connection,
    org: &str,
) -> rusqlite::Result<Option<u64>> {
    conn.query_row(
        "SELECT max_floor FROM org_authority_floor WHERE org = ?1",
        [org],
        |row| nonnegative_i64(row.get(0)?, "org_authority_floor.max_floor"),
    )
    .optional()
}

fn advance_authority_org_floor_tx(
    tx: &rusqlite::Transaction<'_>,
    org: &str,
    floor: u64,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO org_authority_floor (org, max_floor) VALUES (?1, ?2)
         ON CONFLICT(org) DO UPDATE SET max_floor = MAX(max_floor, excluded.max_floor)",
        rusqlite::params![org, sql_seq(floor, "org_authority_floor.max_floor")?],
    )?;
    Ok(())
}

fn authority_regression_latch_conn(
    conn: &rusqlite::Connection,
    org: &str,
) -> rusqlite::Result<Option<AuthorityRegressionLatch>> {
    conn.query_row(
        "SELECT org, observed_version, required_floor, latched_at_ms
           FROM org_authority_regression WHERE org = ?1",
        [org],
        |row| {
            Ok(AuthorityRegressionLatch {
                org: row.get(0)?,
                observed_version: nonnegative_i64(row.get(1)?, "observed_version")?,
                required_floor: nonnegative_i64(row.get(2)?, "required_floor")?,
                latched_at_ms: nonnegative_i64(row.get(3)?, "latched_at_ms")?,
            })
        },
    )
    .optional()
}

fn authority_legacy_unattributed_fence_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Option<u64>> {
    conn.query_row(
        "SELECT latched_at_ms FROM legacy_unattributed_fence WHERE id = 1",
        [],
        |row| nonnegative_i64(row.get(0)?, "legacy_unattributed_fence.latched_at_ms"),
    )
    .optional()
}

fn authority_fault_after_account_write(_store: &FedStore) -> rusqlite::Result<()> {
    #[cfg(feature = "fault-hooks")]
    if _store
        .fault_hooks
        .fail(FaultPoint::AuthorityAfterAccountBeforeOrgFloor)
    {
        return Err(fault_error(FaultPoint::AuthorityAfterAccountBeforeOrgFloor));
    }
    Ok(())
}

fn authority_fault_after_local_write(_store: &FedStore) -> rusqlite::Result<()> {
    #[cfg(feature = "fault-hooks")]
    if _store
        .fault_hooks
        .fail(FaultPoint::AuthorityAfterLocalBeforeOrgFloor)
    {
        return Err(fault_error(FaultPoint::AuthorityAfterLocalBeforeOrgFloor));
    }
    Ok(())
}

fn authority_fault_after_regression_write(_store: &FedStore) -> rusqlite::Result<()> {
    #[cfg(feature = "fault-hooks")]
    if _store
        .fault_hooks
        .fail(FaultPoint::AuthorityAfterRegressionBeforeCommit)
    {
        return Err(fault_error(
            FaultPoint::AuthorityAfterRegressionBeforeCommit,
        ));
    }
    Ok(())
}

fn authority_capacity_error(message: impl Into<String>) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(format!("node_authority_capacity: {}", message.into()))
}

fn measure_authority_bytes_from_source(
    conn: &rusqlite::Connection,
    source: &str,
) -> rusqlite::Result<u64> {
    // The source is an internal relation name. Keeping it as a parameter makes
    // the unavailable-measurement path testable without weakening the boot probe.
    let query = format!(
        "SELECT COALESCE(SUM(pgsize), 0) FROM {source}
          WHERE name IN (
              SELECT name FROM sqlite_master
               WHERE tbl_name IN (
                   'account_standing', 'exposure_set', 'device_binding',
                   'local_org_authority', 'org_authority_floor',
                   'org_authority_regression', 'legacy_unattributed_fence'
               )
          )"
    );
    let bytes: i64 = conn.query_row(&query, [], |row| row.get(0))?;
    u64::try_from(bytes)
        .map_err(|_| authority_corruption("authority dbstat byte count is negative"))
}

pub(super) fn measure_authority_bytes(conn: &rusqlite::Connection) -> rusqlite::Result<u64> {
    measure_authority_bytes_from_source(conn, "dbstat")
}

pub(super) fn probe_authority_byte_budget_from_source(
    conn: &rusqlite::Connection,
    source: &str,
    limit: u64,
) -> rusqlite::Result<()> {
    let bytes = measure_authority_bytes_from_source(conn, source)?;
    if bytes > limit {
        return Err(authority_capacity_error(format!(
            "authority tables occupy {bytes} bytes at boot"
        )));
    }
    Ok(())
}

pub(super) fn probe_authority_byte_budget(store: &SqliteStore) -> Result<(), StoreError> {
    store.with_conn(|conn| {
        probe_authority_byte_budget_from_source(conn, "dbstat", MAX_AUTHORITY_BYTES)
    })
}

fn enforce_authority_row_bounds(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    for table in AUTHORITY_TABLES {
        let count: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })?;
        if count > MAX_AUTHORITY_ROWS {
            return Err(authority_capacity_error(format!(
                "authority table {table} has {count} rows, exceeding limit {MAX_AUTHORITY_ROWS}"
            )));
        }
    }
    Ok(())
}

pub(super) fn probe_authority_row_budget(store: &SqliteStore) -> Result<(), StoreError> {
    store.with_conn(enforce_authority_row_bounds)
}

#[cfg(test)]
pub(super) fn authority_byte_limit(store: &FedStore) -> u64 {
    store.authority_byte_limit.load(Ordering::SeqCst)
}

#[cfg(not(test))]
pub(super) fn authority_byte_limit(_store: &FedStore) -> u64 {
    MAX_AUTHORITY_BYTES
}

fn enforce_authority_bounds(
    store: &FedStore,
    tx: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<()> {
    let bytes = measure_authority_bytes(tx)?;
    let limit = authority_byte_limit(store);
    if bytes > limit {
        return Err(authority_capacity_error(format!(
            "authority tables occupy {bytes} bytes, exceeding limit {limit}"
        )));
    }
    enforce_authority_row_bounds(tx)
}

fn with_authority_write_transaction<T, F>(store: &FedStore, f: F) -> Result<T, StoreError>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
{
    store.store.with_conn(|conn| {
        let transaction =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let value = f(&transaction)?;
        // F12-CLASS-BUDGET checks the transaction's uncommitted authority pages
        // before commit, so an over-limit candidate rolls back when it is dropped.
        enforce_authority_bounds(store, &transaction)?;
        transaction.commit()?;
        #[cfg(test)]
        store
            .durable_transaction_commits
            .fetch_add(1, Ordering::SeqCst);
        Ok(value)
    })
}

fn collect_unreferenced_exposure_sets_tx(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute(
        counted_sql(
            "DELETE FROM exposure_set
          WHERE NOT EXISTS (
              SELECT 1 FROM account_standing
               WHERE account_standing.exposure_id = exposure_set.id
          )",
        ),
        [],
    )?;
    Ok(())
}

fn authority_retention_sweep_tx(
    tx: &rusqlite::Transaction<'_>,
    now_ms: u64,
) -> rusqlite::Result<AuthorityRetentionResult> {
    let account_candidates = {
        let mut statement = tx.prepare(
            "SELECT org, account, severity, last_verified_ms, fenced_at_ms,
                    retain_until_ms
               FROM account_standing
              ORDER BY org, account",
        )?;
        let rows = statement
            .query_map([], |row| {
                // F12-CLASS-RETENTION requires severity to determine disposition
                // before the deadline is read; NULL is not a permanent marker.
                let severity = AuthoritySeverity::from_sql(&row.get::<_, String>(2)?)?;
                let last_verified_ms = row.get::<_, Option<i64>>(3)?;
                let fenced_at_ms = row.get::<_, Option<i64>>(4)?;
                let (anchor, retain_until_ms) = match severity {
                    AuthoritySeverity::Member => {
                        if last_verified_ms.is_none() || fenced_at_ms.is_some() {
                            return Err(authority_corruption(
                                "member authority row has invalid retention anchors",
                            ));
                        }
                        (last_verified_ms, row.get::<_, Option<i64>>(5)?)
                    }
                    AuthoritySeverity::Suspended => {
                        if last_verified_ms.is_some() || fenced_at_ms.is_none() {
                            return Err(authority_corruption(
                                "suspended authority row has invalid retention anchors",
                            ));
                        }
                        (fenced_at_ms, row.get::<_, Option<i64>>(5)?)
                    }
                    AuthoritySeverity::Tombstoned | AuthoritySeverity::Dissolved => {
                        let retain_until_ms = row.get::<_, Option<i64>>(5)?;
                        if last_verified_ms.is_some()
                            || fenced_at_ms.is_none()
                            || retain_until_ms.is_some()
                        {
                            return Err(authority_corruption(
                                "permanent authority row has invalid retention anchors",
                            ));
                        }
                        return Ok(None);
                    }
                };
                let anchor = anchor.ok_or_else(|| {
                    authority_corruption("reclaimable authority row is missing its anchor")
                })?;
                let retain_until_ms = retain_until_ms.ok_or_else(|| {
                    authority_corruption(
                        "reclaimable authority row is missing its retention deadline",
                    )
                })?;
                if retain_until_ms < anchor {
                    return Err(authority_corruption(
                        "authority retention deadline precedes its anchor",
                    ));
                }
                let anchor = nonnegative_i64(anchor, "authority retention anchor")?;
                let retain_until_ms =
                    nonnegative_i64(retain_until_ms, "authority retention deadline")?;
                if now_ms < anchor as u64 || now_ms < retain_until_ms as u64 {
                    return Ok(None);
                }
                Ok(Some((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    severity,
                )))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().flatten().collect::<Vec<_>>()
    };

    let device_candidates = {
        let mut statement = tx.prepare(
            "SELECT peer_static, account, last_seen_ms, retain_until_ms
               FROM device_binding
              ORDER BY peer_static, account",
        )?;
        let rows = statement
            .query_map([], |row| {
                let last_seen_ms = nonnegative_i64(row.get(2)?, "device_binding.last_seen_ms")?;
                let retain_until_ms =
                    nonnegative_i64(row.get(3)?, "device_binding.retain_until_ms")?;
                if retain_until_ms < last_seen_ms {
                    return Err(authority_corruption(
                        "device binding retention deadline precedes last_seen",
                    ));
                }
                // A clock rollback retains the row when now precedes last_seen.
                if now_ms < last_seen_ms as u64 || now_ms < retain_until_ms as u64 {
                    return Ok(None);
                }
                Ok(Some((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().flatten().collect::<Vec<_>>()
    };

    let mut result = AuthorityRetentionResult::default();
    let mut delete_device =
        tx.prepare("DELETE FROM device_binding WHERE peer_static = ?1 AND account = ?2")?;
    let mut device_reference =
        tx.prepare_cached("SELECT EXISTS(SELECT 1 FROM device_binding WHERE account = ?1)")?;
    let mut delete_account = tx.prepare(
        "DELETE FROM account_standing WHERE org = ?1 AND account = ?2 AND severity = ?3",
    )?;
    for (peer_static, account) in device_candidates {
        result.device_bindings_reclaimed +=
            u64::try_from(delete_device.execute(rusqlite::params![peer_static, account])?)
                .map_err(|_| authority_corruption("device retention count overflow"))?;
    }

    for (org, account, severity) in account_candidates {
        // The v26 schema has no durable session-reference relation, so this
        // predicate evaluates the stored device bindings only.
        let has_device: bool = device_reference.query_row([&account], |row| row.get(0))?;
        if has_device {
            continue;
        }
        result.account_standings_reclaimed +=
            u64::try_from(delete_account.execute(rusqlite::params![
                org,
                account,
                severity.as_sql()
            ])?)
            .map_err(|_| authority_corruption("account retention count overflow"))?;
    }
    result.exposure_sets_collected = u64::try_from({
        let before: i64 =
            tx.query_row("SELECT COUNT(*) FROM exposure_set", [], |row| row.get(0))?;
        collect_unreferenced_exposure_sets_tx(tx)?;
        let after: i64 = tx.query_row("SELECT COUNT(*) FROM exposure_set", [], |row| row.get(0))?;
        before.saturating_sub(after)
    })
    .map_err(|_| authority_corruption("exposure collection count overflow"))?;
    Ok(result)
}
