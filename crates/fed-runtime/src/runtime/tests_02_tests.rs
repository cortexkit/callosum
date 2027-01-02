#[cfg(test)]
fn mark_domain_fixture_fresh(authority: &AuthorityDomains, device_present: bool) {
    assert!(authority.mark_local_fresh(DOMAIN_TEST_ORG, DOMAIN_TEST_LOCAL_GENERATION));
    assert!(authority.mark_account_fresh(
        DOMAIN_TEST_ORG,
        DOMAIN_TEST_ACCOUNT,
        DOMAIN_TEST_ACCOUNT_GENERATION
    ));
    if device_present {
        assert!(authority.mark_device_fresh(
            DOMAIN_TEST_PEER,
            DOMAIN_TEST_ACCOUNT,
            DOMAIN_TEST_DEVICE_GENERATION
        ));
    }
}
#[cfg(test)]
fn runtime_authority_policy() -> AuthorityPolicyInput {
    AuthorityPolicyInput {
        role: "member".to_string(),
        ceiling_tier: 3,
        ceiling_credential: AuthorityCeiling::Allowed,
        ceiling_financial: AuthorityCeiling::Ask,
        exposure: Vec::new(),
    }
}
/// The hello's display name must come from the OS, not from `$HOSTNAME`.
/// Under launchd and systemd that variable is unset, so an env-based read
/// announces the sentinel on every real session while every developer
/// shell -- where HOSTNAME is set -- shows a correct name.
///
/// Changing the environment of this process would race every other test
/// running in parallel, so the test re-runs itself in a child process
/// whose environment is set up at spawn: once with HOSTNAME removed (the
/// supervised condition) and once with HOSTNAME naming a decoy that no
/// OS hostname matches, which an environment read would announce.
#[cfg(test)]
#[test]
fn hello_device_name_is_read_from_the_os_not_the_shell_environment() {
    const DECOY: &str = "callosum-test-decoy-not-the-os-hostname";
    const CHILD: &str = "CALLOSUM_TEST_HOSTNAME_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let announced = hostname();
        assert_ne!(
            announced, "unknown-device",
            "with HOSTNAME unset the daemon must still announce the host's real name"
        );
        assert_ne!(announced, DECOY, "the announced name came from $HOSTNAME");
        assert_eq!(
            announced,
            hostname::get().unwrap().to_string_lossy(),
            "the announced name is the OS hostname"
        );
        return;
    }
    let mut failed = Vec::new();
    for decoy in [None, Some(DECOY)] {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "runtime::tests::hello_device_name_is_read_from_the_os_not_the_shell_environment",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1");
        match decoy {
            Some(decoy) => child.env("HOSTNAME", decoy),
            None => child.env_remove("HOSTNAME"),
        };
        let output = child.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        // The filter must have selected exactly this test, or a renamed
        // test would make the child pass without checking anything.
        if !output.status.success() || !stdout.contains("1 passed") {
            failed.push(format!(
                "HOSTNAME={decoy:?}: {}\n{stdout}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
#[cfg(test)]
#[test]
fn f12_dispatch_own_generations_and_axis_fences_remain_independent() {
    let clean = authority_domain_fixture(
        AuthoritySeverity::Member,
        AuthoritySeverity::Member,
        false,
        true,
        false,
        false,
    );
    assert_eq!(
        clean.local_axis_status(DOMAIN_TEST_ORG),
        AuthorityAxisStatus::Stale
    );
    assert_eq!(
        clean.account_axis_status(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Stale
    );
    assert_eq!(
        clean.device_axis_status(DOMAIN_TEST_PEER, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Stale
    );
    assert_eq!(
        clean.device_axis_status("absent-peer", DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Missing
    );
    assert!(clean
        .snapshot(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT, DOMAIN_TEST_PEER)
        .is_none());

    assert!(!clean.mark_local_fresh(DOMAIN_TEST_ORG, 18));
    assert!(!clean.mark_account_fresh(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT, 12));
    assert!(!clean.mark_device_fresh(DOMAIN_TEST_PEER, DOMAIN_TEST_ACCOUNT, 14));
    mark_domain_fixture_fresh(&clean, true);
    let admitted = clean
        .snapshot(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT, DOMAIN_TEST_PEER)
        .expect("clean authority is the positive control");
    assert_eq!(admitted.org, DOMAIN_TEST_ORG);
    assert_eq!(
        admitted.generations,
        DomainGenerationSet {
            local_generation: DOMAIN_TEST_LOCAL_GENERATION,
            account_authority_generation: DOMAIN_TEST_ACCOUNT_GENERATION,
            device_binding_generation: DOMAIN_TEST_DEVICE_GENERATION,
        }
    );
    let session = AuthoritySnapshot {
        session_generation: 23,
        domains: HashMap::from([(admitted.org.clone(), admitted)]),
    };
    assert_eq!(session.domains[DOMAIN_TEST_ORG].org, DOMAIN_TEST_ORG);

    let local_fenced = authority_domain_fixture(
        AuthoritySeverity::Suspended,
        AuthoritySeverity::Member,
        false,
        true,
        false,
        false,
    );
    mark_domain_fixture_fresh(&local_fenced, true);
    assert_eq!(
        local_fenced.local_axis_status(DOMAIN_TEST_ORG),
        AuthorityAxisStatus::Fenced
    );
    assert_eq!(
        local_fenced.account_axis_status(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Usable
    );
    assert_eq!(
        local_fenced.device_axis_status(DOMAIN_TEST_PEER, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Usable
    );
    assert!(local_fenced
        .snapshot(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT, DOMAIN_TEST_PEER)
        .is_none());

    let account_fenced = authority_domain_fixture(
        AuthoritySeverity::Member,
        AuthoritySeverity::Suspended,
        false,
        true,
        false,
        false,
    );
    mark_domain_fixture_fresh(&account_fenced, true);
    assert_eq!(
        account_fenced.local_axis_status(DOMAIN_TEST_ORG),
        AuthorityAxisStatus::Usable
    );
    assert_eq!(
        account_fenced.account_axis_status(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Fenced
    );
    assert_eq!(
        account_fenced.device_axis_status(DOMAIN_TEST_PEER, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Usable
    );
    assert!(account_fenced
        .snapshot(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT, DOMAIN_TEST_PEER)
        .is_none());

    let account_conflicted = authority_domain_fixture(
        AuthoritySeverity::Member,
        AuthoritySeverity::Member,
        true,
        true,
        false,
        false,
    );
    mark_domain_fixture_fresh(&account_conflicted, true);
    assert_eq!(
        account_conflicted.local_axis_status(DOMAIN_TEST_ORG),
        AuthorityAxisStatus::Usable
    );
    assert_eq!(
        account_conflicted.account_axis_status(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Fenced
    );
    assert_eq!(
        account_conflicted.device_axis_status(DOMAIN_TEST_PEER, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Usable
    );
    assert!(account_conflicted
        .snapshot(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT, DOMAIN_TEST_PEER)
        .is_none());

    let local_missing = authority_domain_fixture(
        AuthoritySeverity::Member,
        AuthoritySeverity::Member,
        false,
        true,
        false,
        false,
    );
    mark_domain_fixture_fresh(&local_missing, true);
    local_missing
        .state
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .local_orgs
        .remove(DOMAIN_TEST_ORG);
    assert_eq!(
        local_missing.local_axis_status(DOMAIN_TEST_ORG),
        AuthorityAxisStatus::Missing
    );
    assert_eq!(
        local_missing.account_axis_status(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Usable
    );
    assert_eq!(
        local_missing.device_axis_status(DOMAIN_TEST_PEER, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Usable
    );
    assert!(local_missing
        .snapshot(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT, DOMAIN_TEST_PEER)
        .is_none());

    let account_missing = authority_domain_fixture(
        AuthoritySeverity::Member,
        AuthoritySeverity::Member,
        false,
        true,
        false,
        false,
    );
    mark_domain_fixture_fresh(&account_missing, true);
    account_missing
        .state
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .accounts
        .remove(&(DOMAIN_TEST_ORG.to_string(), DOMAIN_TEST_ACCOUNT.to_string()));
    assert_eq!(
        account_missing.local_axis_status(DOMAIN_TEST_ORG),
        AuthorityAxisStatus::Usable
    );
    assert_eq!(
        account_missing.account_axis_status(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Missing
    );
    assert_eq!(
        account_missing.device_axis_status(DOMAIN_TEST_PEER, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Usable
    );
    assert!(account_missing
        .snapshot(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT, DOMAIN_TEST_PEER)
        .is_none());

    let device_missing = authority_domain_fixture(
        AuthoritySeverity::Member,
        AuthoritySeverity::Member,
        false,
        false,
        false,
        false,
    );
    mark_domain_fixture_fresh(&device_missing, false);
    assert_eq!(
        device_missing.local_axis_status(DOMAIN_TEST_ORG),
        AuthorityAxisStatus::Usable
    );
    assert_eq!(
        device_missing.account_axis_status(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Usable
    );
    assert_eq!(
        device_missing.device_axis_status(DOMAIN_TEST_PEER, DOMAIN_TEST_ACCOUNT),
        AuthorityAxisStatus::Missing
    );
    assert!(device_missing
        .snapshot(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT, DOMAIN_TEST_PEER)
        .is_none());
}
#[cfg(test)]
#[test]
fn boot_guards_refuse_individually_and_jointly_with_a_positive_control() {
    let clean = authority_domain_fixture(
        AuthoritySeverity::Member,
        AuthoritySeverity::Member,
        false,
        true,
        false,
        false,
    );
    mark_domain_fixture_fresh(&clean, true);
    assert!(clean
        .snapshot(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT, DOMAIN_TEST_PEER)
        .is_some());
    assert_eq!(clean.boot_status(), AuthorityBootStatus::Ready);
    assert_eq!(clean.org_floor(DOMAIN_TEST_ORG), Some(7));

    for (regression, sentinel) in [(true, false), (false, true), (true, true)] {
        let authority = authority_domain_fixture(
            AuthoritySeverity::Member,
            AuthoritySeverity::Member,
            false,
            true,
            regression,
            sentinel,
        );
        mark_domain_fixture_fresh(&authority, true);
        assert_eq!(
            authority.regression_latch(DOMAIN_TEST_ORG).is_some(),
            regression
        );
        assert_eq!(
            authority.boot_status(),
            if sentinel {
                AuthorityBootStatus::AuthorityLocked
            } else {
                AuthorityBootStatus::Ready
            }
        );
        assert!(authority
            .snapshot(DOMAIN_TEST_ORG, DOMAIN_TEST_ACCOUNT, DOMAIN_TEST_PEER)
            .is_none());
    }
}
#[cfg(test)]
#[test]
fn an_orphan_fence_survives_restart_before_admission_opens() {
    let root = temp_dir("authority-orphan-restart");
    let store = FedStore::open(&descriptor(&root)).unwrap();
    store
        .authority_write_account_standing(&AuthorityAccountStandingWrite {
            org: DOMAIN_TEST_ORG.to_string(),
            account: "good-account".to_string(),
            membership_epoch: 1,
            authority_version: 7,
            authority_version_floor: 7,
            conflict_at_version: None,
            severity: AuthoritySeverity::Member,
            generation: DOMAIN_TEST_ACCOUNT_GENERATION,
            provenance: Some("a2".to_string()),
            policy: Some(runtime_authority_policy()),
            last_verified_ms: Some(1),
            fenced_at_ms: None,
            retain_until_ms: Some(2),
        })
        .unwrap();
    store
        .authority_fence_account(&AuthorityAccountFence {
            org: DOMAIN_TEST_ORG.to_string(),
            account: "blocked-account".to_string(),
            membership_epoch: 1,
            authority_version: 8,
            severity: AuthoritySeverity::Suspended,
            provenance: Some("epoch_push".to_string()),
            fenced_at_ms: 1,
            retain_until_ms: Some(2),
        })
        .unwrap();
    store
        .authority_write_local_org(&AuthorityLocalOrg {
            org: DOMAIN_TEST_ORG.to_string(),
            membership_epoch: 1,
            authority_version: 7,
            authority_version_floor: 7,
            severity: AuthoritySeverity::Member,
            generation: DOMAIN_TEST_LOCAL_GENERATION,
            fenced_at_ms: None,
        })
        .unwrap();
    store
        .authority_write_device_binding(&AuthorityDeviceBinding {
            peer_static: "good-peer".to_string(),
            account: "good-account".to_string(),
            device_epoch: 1,
            generation: DOMAIN_TEST_DEVICE_GENERATION,
            last_seen_ms: 1,
            retain_until_ms: 2,
        })
        .unwrap();
    drop(store);

    let store = FedStore::open(&descriptor(&root)).unwrap();
    let authority = AuthorityDomains::reconstruct(&store);
    assert_eq!(authority.boot_status(), AuthorityBootStatus::Ready);
    assert_eq!(authority.org_floor(DOMAIN_TEST_ORG), Some(8));
    assert!(authority.mark_local_fresh(DOMAIN_TEST_ORG, DOMAIN_TEST_LOCAL_GENERATION));
    assert!(authority.mark_account_fresh(
        DOMAIN_TEST_ORG,
        "good-account",
        DOMAIN_TEST_ACCOUNT_GENERATION
    ));
    assert!(authority.mark_device_fresh(
        "good-peer",
        "good-account",
        DOMAIN_TEST_DEVICE_GENERATION
    ));
    assert!(authority
        .snapshot(DOMAIN_TEST_ORG, "good-account", "good-peer")
        .is_some());

    assert_eq!(
        authority.account_axis_status(DOMAIN_TEST_ORG, "blocked-account"),
        AuthorityAxisStatus::Fenced
    );
    {
        let mut state = authority
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.devices.insert(
            ("new-peer".to_string(), "blocked-account".to_string()),
            RuntimeAuthorityAxis::booted(19, true),
        );
    }
    assert!(authority.mark_account_fresh(DOMAIN_TEST_ORG, "blocked-account", 1));
    assert!(authority.mark_device_fresh("new-peer", "blocked-account", 19));
    assert_eq!(
        authority.device_axis_status("new-peer", "blocked-account"),
        AuthorityAxisStatus::Usable
    );
    assert!(authority
        .snapshot(DOMAIN_TEST_ORG, "blocked-account", "new-peer")
        .is_none());

    drop(store);
    std::fs::remove_dir_all(root).ok();
}
#[cfg(test)]
fn local_catalog(generation: u64) -> LocalCatalog {
    LocalCatalog {
        outbound_projection_revision: None,
        phone_declarations: Default::default(),
        operation_metadata: Default::default(),
        drain_offers: None,
        sharing: Default::default(),
        generation,
        modules: Vec::new(),
    }
}
#[cfg(test)]
impl Shared {
    /// A `Shared` for unit tests: no daemon connection or relay, a catalog
    /// client whose connection file does not exist, and fresh health,
    /// shutdown and budget state. Tests override the fields they care
    /// about with struct-update syntax (`Shared { health, ..for_test }`),
    /// so a new `Shared` field needs a test default here only.
    pub(crate) fn for_test(
        keypair: Arc<DeviceKeypair>,
        profile: Profile,
        store: Arc<FedStore>,
        root: &Path,
    ) -> Self {
        Self {
            settings: None,
            secrets: Default::default(),
            local_pairing: Default::default(),
            remote_pairing: Default::default(),
            keypair,
            profile,
            store,
            roster: RosterAuthority::new(),
            transient_tombstones: Arc::default(),
            local_membership: LocalMembershipAuthority::new(),
            authority_domains: AuthorityDomains::ready_for_test(),
            catalog: CatalogClient::new(&root.join("missing-connection.json")),
            catalog_tx: new_catalog_watch(),
            active_peers: Default::default(),
            sharing: Default::default(),
            catalog_hub_wake: Default::default(),
            dispatch: ConsumerDispatchShared::disconnected(),
            relay_control: None,
            connection_file: root.join("missing-connection.json"),
            own_module_id: "fed-test".to_string(),
            health: Arc::new(HealthState::default()),
            probe_watch: ProbeWatch::default(),
            shutdown: CancellationToken::new(),
            catalog_credit_pool: new_catalog_credit_pool(),
            catalog_parse_permits: new_catalog_parse_permits(),
            startup_buffer_budget: new_startup_buffer_budget(),
            effect_rollback: Default::default(),
            leaf_bridges: Default::default(),
        }
    }
}
#[cfg(test)]
fn catalog_test_shared(label: &str, results: Vec<ScriptedCatalogResult>) -> (PathBuf, Arc<Shared>) {
    let root = temp_dir(label);
    let keypair = Arc::new(DeviceKeypair::generate().unwrap());
    let profile = Profile::parse(
        r#"{
              "device_key_path": "/tmp/fed-catalog-hub-test.key",
              "peers": []
            }"#,
        keypair.public(),
    )
    .unwrap();
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    (
        root.clone(),
        Arc::new(Shared {
            settings: None,
            remote_pairing: Default::default(),
            secrets: Default::default(),
            catalog: CatalogClient::scripted(results),
            connection_file: root.join("unused-connection.json"),
            own_module_id: "fed-catalog-hub-test".to_string(),
            ..Shared::for_test(keypair, profile, store, &root)
        }),
    )
}

#[cfg(test)]
async fn wait_for_catalog_io<T>(operation: &str, io: impl std::future::Future<Output = T>) -> T {
    // Socket and store work can leave the executor idle. Keep it runnable so
    // the paused clock can't jump ahead to a test timeout or to the catalog
    // hub's retry and five-minute backstop timers.
    let started = std::time::Instant::now();
    tokio::select! {
        biased;
        result = io => result,
        () = async {
            while started.elapsed() < Duration::from_secs(30) {
                tokio::task::yield_now().await;
            }
        } => panic!("catalog test timed out waiting for {operation}"),
    }
}

#[cfg(test)]
async fn catalog_watch_test_shared(
    label: &str,
    results: Vec<ScriptedCatalogResult>,
) -> (
    PathBuf,
    Arc<Shared>,
    crate::subc::scripted_daemon::ScriptedDaemon,
) {
    let (root, mut shared) = catalog_test_shared(label, results);
    let (dispatch, daemon) = wait_for_catalog_io(
        "the scripted daemon connection",
        crate::subc::scripted_daemon::start(label),
    )
    .await;
    Arc::get_mut(&mut shared).unwrap().dispatch = dispatch;
    let mut peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
    peer.keepalive_interval_ms = 1_000;
    shared.register_active_peer(&peer);
    wait_for_catalog_io("the initial catalog", seed_catalog_hub(&shared))
        .await
        .unwrap();
    (root, shared, daemon)
}

#[cfg(test)]
async fn next_catalog_watch(daemon: &mut crate::subc::scripted_daemon::ScriptedDaemon) -> u64 {
    let frame = daemon.next_of(subc_protocol::FrameType::Request).await;
    assert_eq!(frame.header.channel, 0);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["op"],
        "catalog.watch"
    );
    frame.header.corr
}

#[cfg(test)]
async fn next_catalog_watch_while_paused(
    daemon: &mut crate::subc::scripted_daemon::ScriptedDaemon,
) -> u64 {
    wait_for_catalog_io("a catalog.watch request", next_catalog_watch(daemon)).await
}

#[cfg(test)]
fn push_catalog_generation(
    daemon: &crate::subc::scripted_daemon::ScriptedDaemon,
    corr: u64,
    generation: u64,
) {
    daemon.send(crate::subc::scripted_daemon::reply(
        subc_protocol::FrameType::StreamData,
        0,
        0,
        corr,
        serde_json::to_vec(&subc_control::CatalogWatchResponse::new(generation)).unwrap(),
    ));
}

#[cfg(test)]
async fn wait_for_catalog_condition(mut condition: impl FnMut() -> bool) {
    // Keep paused time fixed while the real socket and blocking store work run.
    let started = std::time::Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "catalog hub made no progress"
        );
        tokio::task::yield_now().await;
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn catalog_hub_watch_generation_triggers_one_read_and_fans_out() {
    let (root, shared, mut daemon) = catalog_watch_test_shared(
        "catalog-watch-push",
        vec![
            ScriptedCatalogResult::Catalog(local_catalog(1)),
            ScriptedCatalogResult::Catalog(local_catalog(2)),
        ],
    )
    .await;
    let mut first = shared.catalog_tx.subscribe();
    let mut second = shared.catalog_tx.subscribe();
    let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
    let corr = next_catalog_watch_while_paused(&mut daemon).await;
    push_catalog_generation(&daemon, corr, 1);
    wait_for_catalog_condition(|| shared.catalog.watch_generation() == 1).await;
    assert_eq!(
        shared.catalog.poll_count(),
        1,
        "the seeded generation needs no reread"
    );
    push_catalog_generation(&daemon, corr, 2);
    wait_for_catalog_condition(
        || matches!(&*shared.catalog_tx.borrow(), Some(Ok(catalog)) if catalog.generation == 2),
    )
    .await;
    assert_eq!(shared.catalog.poll_count(), 2);
    assert!(first.has_changed().unwrap());
    assert!(second.has_changed().unwrap());
    assert_eq!(
        first
            .borrow_and_update()
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .generation,
        2
    );
    assert_eq!(
        second
            .borrow_and_update()
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .generation,
        2
    );
    push_catalog_generation(&daemon, corr, 2);
    tokio::time::advance(Duration::from_secs(10)).await;
    wait_for_catalog_condition(|| shared.catalog.watch_updates() == 3).await;
    assert_eq!(
        shared.catalog.poll_count(),
        2,
        "duplicate generations must not reread"
    );
    shared.shutdown.cancel();
    hub.await.unwrap();
    drop((shared, first, second, daemon));
    std::fs::remove_dir_all(root).ok();
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn catalog_hub_watch_burst_queues_at_most_one_followup_read() {
    let gate = Arc::new(Semaphore::new(0));
    let (root, shared, mut daemon) = catalog_watch_test_shared(
        "catalog-watch-burst",
        vec![
            ScriptedCatalogResult::Catalog(local_catalog(1)),
            ScriptedCatalogResult::Blocked(local_catalog(2), Arc::clone(&gate)),
            ScriptedCatalogResult::Catalog(local_catalog(20)),
        ],
    )
    .await;
    let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
    let corr = next_catalog_watch_while_paused(&mut daemon).await;
    push_catalog_generation(&daemon, corr, 2);
    wait_for_catalog_condition(|| shared.catalog.poll_count() == 2).await;
    for generation in 3..=20 {
        push_catalog_generation(&daemon, corr, generation);
    }
    wait_for_catalog_condition(|| shared.catalog.watch_generation() == 20).await;
    assert_eq!(
        shared.catalog.poll_count(),
        2,
        "only one read may be in flight"
    );
    gate.add_permits(1);
    wait_for_catalog_condition(
        || matches!(&*shared.catalog_tx.borrow(), Some(Ok(catalog)) if catalog.generation == 20),
    )
    .await;
    assert_eq!(
        shared.catalog.poll_count(),
        3,
        "the burst needs only one follow-up read"
    );
    shared.shutdown.cancel();
    hub.await.unwrap();
    drop((shared, daemon));
    std::fs::remove_dir_all(root).ok();
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn catalog_watch_does_not_delay_recovery_from_a_transient_choice_load_failure() {
    let (root, shared, mut daemon) = catalog_watch_test_shared(
        "access-choice-retry-with-live-catalog-watch",
        vec![ScriptedCatalogResult::Catalog(local_catalog(1))],
    )
    .await;
    let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
    let corr = next_catalog_watch_while_paused(&mut daemon).await;
    push_catalog_generation(&daemon, corr, 1);
    wait_for_catalog_condition(|| shared.catalog.watch_updates() == 1).await;

    let peer = DeviceKeypair::generate().unwrap().public();
    let roster = shared
        .store
        .roster_upsert(peer, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    crate::store::roster_cli_set_class(
        &root.join("store.db"),
        peer,
        roster.roster_version,
        None,
        "app",
    )
    .unwrap();
    let roster = shared.store.roster_entry(peer).unwrap().unwrap();
    let admission = PeerAdmission::new();
    admission.publish_roster_entry(roster);
    let pairing = shared
        .store
        .device_access_choices(peer)
        .unwrap()
        .unwrap()
        .pairing_id;
    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO device_access_choices (peer_pubkey_hex, pairing_id, position, choice) VALUES (?1, ?2, 1, 'null')",
        rusqlite::params![peer.to_hex(), pairing],
    ).unwrap();
    assert!(shared
        .sharing
        .register(&shared.store, peer, &admission)
        .is_err());
    assert!(admission.authority_snapshot().device_access_pending);
    conn.execute(
        "DELETE FROM device_access_choices WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()],
    )
    .unwrap();
    drop(conn);

    wait_for_catalog_io(
        "the device's choices to recover without a catalog read",
        async {
            loop {
                let change = admission.catalog_authority_changed.notified();
                tokio::pin!(change);
                change.as_mut().enable();
                if !admission.authority_snapshot().device_access_pending {
                    break;
                }
                change.await;
            }
        },
    )
    .await;
    assert_eq!(shared.catalog.poll_count(), 1);
    shared.shutdown.cancel();
    hub.await.unwrap();
    drop((shared, daemon));
    std::fs::remove_dir_all(root).ok();
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn catalog_hub_watch_stays_idle_until_five_minute_backstop() {
    let (root, shared, mut daemon) = catalog_watch_test_shared(
        "catalog-watch-backstop",
        vec![
            ScriptedCatalogResult::Catalog(local_catalog(1)),
            ScriptedCatalogResult::Catalog(local_catalog(2)),
        ],
    )
    .await;
    let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
    let corr = next_catalog_watch_while_paused(&mut daemon).await;
    push_catalog_generation(&daemon, corr, 1);
    wait_for_catalog_condition(|| shared.catalog.watch_generation() == 1).await;
    tokio::time::advance(Duration::from_secs(299)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        shared.catalog.poll_count(),
        1,
        "keepalives must not read while the watch is live"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    wait_for_catalog_condition(
        || matches!(&*shared.catalog_tx.borrow(), Some(Ok(catalog)) if catalog.generation == 2),
    )
    .await;
    assert_eq!(shared.catalog.poll_count(), 2);
    shared.shutdown.cancel();
    hub.await.unwrap();
    drop((shared, daemon));
    std::fs::remove_dir_all(root).ok();
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn catalog_hub_watch_retries_a_failed_read_before_the_backstop() {
    let (root, shared, mut daemon) = catalog_watch_test_shared(
        "catalog-watch-read-retry",
        vec![
            ScriptedCatalogResult::Catalog(local_catalog(1)),
            ScriptedCatalogResult::Transient("daemon busy".to_string()),
            ScriptedCatalogResult::Catalog(local_catalog(2)),
        ],
    )
    .await;
    let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
    let corr = next_catalog_watch_while_paused(&mut daemon).await;
    push_catalog_generation(&daemon, corr, 2);
    wait_for_catalog_condition(|| shared.catalog.poll_count() == 2).await;
    // The watch reports generation 2 only once, so only a retry of the failed
    // read can publish it before the five-minute backstop. The first retry is
    // jittered between 0.8 and 1.2 seconds.
    tokio::time::advance(Duration::from_secs(2)).await;
    wait_for_catalog_condition(
        || matches!(&*shared.catalog_tx.borrow(), Some(Ok(catalog)) if catalog.generation == 2),
    )
    .await;
    assert_eq!(shared.catalog.poll_count(), 3);
    shared.shutdown.cancel();
    hub.await.unwrap();
    drop((shared, daemon));
    std::fs::remove_dir_all(root).ok();
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn catalog_hub_watch_refusal_keeps_keepalive_cadence() {
    let (root, shared, mut daemon) = catalog_watch_test_shared(
        "catalog-watch-refused",
        vec![
            ScriptedCatalogResult::Catalog(local_catalog(1)),
            ScriptedCatalogResult::Catalog(local_catalog(2)),
            ScriptedCatalogResult::Catalog(local_catalog(3)),
        ],
    )
    .await;
    let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
    let corr = next_catalog_watch_while_paused(&mut daemon).await;
    daemon.send(crate::subc::scripted_daemon::reply(
        subc_protocol::FrameType::Error,
        0,
        0,
        corr,
        br#"{"code":"unknown_op","message":"catalog.watch unavailable"}"#.to_vec(),
    ));
    // The first retry is jittered between 0.8 and 1.2 seconds. A refused
    // watch must not postpone the independent one-second fallback read.
    tokio::time::advance(Duration::from_secs(1)).await;
    wait_for_catalog_condition(
        || matches!(&*shared.catalog_tx.borrow(), Some(Ok(catalog)) if catalog.generation == 2),
    )
    .await;
    assert_eq!(shared.catalog.poll_count(), 2);
    tokio::time::advance(Duration::from_secs(1)).await;
    wait_for_catalog_condition(
        || matches!(&*shared.catalog_tx.borrow(), Some(Ok(catalog)) if catalog.generation == 3),
    )
    .await;
    assert_eq!(shared.catalog.poll_count(), 3);
    shared.shutdown.cancel();
    hub.await.unwrap();
    drop((shared, daemon));
    std::fs::remove_dir_all(root).ok();
}

#[cfg(test)]
#[tokio::test]
async fn catalog_hub_watch_resubscribes_after_close_and_refreshes_same_generation() {
    let (root, shared, mut daemon) = catalog_watch_test_shared(
        "catalog-watch-reopen",
        vec![
            ScriptedCatalogResult::Catalog(local_catalog(1)),
            ScriptedCatalogResult::Catalog(local_catalog(1)),
        ],
    )
    .await;
    let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
    let corr = next_catalog_watch(&mut daemon).await;
    push_catalog_generation(&daemon, corr, 1);
    wait_for_catalog_condition(|| shared.catalog.watch_generation() == 1).await;
    daemon.send(crate::subc::scripted_daemon::reply(
        subc_protocol::FrameType::StreamEnd,
        0,
        0,
        corr,
        Vec::new(),
    ));
    // Use the default keepalive so no fallback read races the retry backoff.
    shared.active_peers.lock().unwrap().clear();
    let reopened = next_catalog_watch(&mut daemon).await;
    assert_ne!(corr, reopened);
    push_catalog_generation(&daemon, reopened, 1);
    wait_for_catalog_condition(|| shared.catalog.poll_count() == 2).await;
    shared.shutdown.cancel();
    hub.await.unwrap();
    drop((shared, daemon));
    std::fs::remove_dir_all(root).ok();
}
#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn startup_catalog_seed_exhausts_transient_retries_without_fabricating_catalog() {
    let (root, shared) = catalog_test_shared(
        "catalog-seed-transient",
        vec![
            ScriptedCatalogResult::Transient("first".to_string()),
            ScriptedCatalogResult::Transient("second".to_string()),
            ScriptedCatalogResult::Transient("third".to_string()),
        ],
    );
    let seeded = tokio::spawn({
        let shared = Arc::clone(&shared);
        async move { seed_catalog_hub(&shared).await }
    });
    tokio::task::yield_now().await;
    tokio::time::advance(CATALOG_SEED_RETRY_DELAY).await;
    tokio::task::yield_now().await;
    tokio::time::advance(CATALOG_SEED_RETRY_DELAY).await;

    let error = seeded.await.unwrap().unwrap_err();
    assert!(error.contains("failed after 3 attempts"), "{error}");
    assert_eq!(shared.catalog.poll_count(), CATALOG_SEED_ATTEMPTS);
    assert!(shared.catalog_tx.borrow().is_none());
    assert_eq!(shared.health.snapshot()["last_successful_poll_ms"], 0);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}
#[cfg(test)]
#[tokio::test]
async fn incompatible_catalog_seed_fails_startup_without_retry() {
    let (root, shared) = catalog_test_shared(
        "catalog-seed-incompatible",
        vec![ScriptedCatalogResult::Incompatible(
            "wire version mismatch".to_string(),
        )],
    );

    let error = seed_catalog_hub(&shared).await.unwrap_err();
    assert!(error.contains("refusing startup"), "{error}");
    assert_eq!(shared.catalog.poll_count(), 1);
    assert!(shared.catalog_tx.borrow().is_none());
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}
#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn catalog_hub_short_join_retimes_one_poll_and_fans_out_one_generation() {
    let (root, shared) = catalog_test_shared(
        "catalog-single-flight",
        vec![
            ScriptedCatalogResult::Catalog(local_catalog(1)),
            ScriptedCatalogResult::Catalog(local_catalog(2)),
        ],
    );
    seed_catalog_hub(&shared).await.unwrap();
    let mut first_rx = shared.catalog_tx.subscribe();
    let mut second_rx = shared.catalog_tx.subscribe();
    assert!(matches!(
        &*first_rx.borrow_and_update(),
        Some(Ok(catalog)) if catalog.generation == 1
    ));
    assert!(matches!(
        &*second_rx.borrow_and_update(),
        Some(Ok(catalog)) if catalog.generation == 1
    ));

    let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
    tokio::task::yield_now().await;
    let mut long_peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
    long_peer.keepalive_interval_ms = 10_000;
    shared.register_active_peer(&long_peer);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(shared.catalog.poll_count(), 1);

    let mut short_peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
    short_peer.keepalive_interval_ms = 1_000;
    shared.register_active_peer(&short_peer);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(999)).await;
    assert_eq!(shared.catalog.poll_count(), 1);
    tokio::time::advance(Duration::from_millis(1)).await;
    first_rx.changed().await.unwrap();
    second_rx.changed().await.unwrap();

    assert_eq!(
        shared.catalog.poll_count(),
        2,
        "one hub tick must issue one RPC"
    );
    assert!(matches!(
        &*first_rx.borrow_and_update(),
        Some(Ok(catalog)) if catalog.generation == 2
    ));
    assert!(matches!(
        &*second_rx.borrow_and_update(),
        Some(Ok(catalog)) if catalog.generation == 2
    ));
    assert_eq!(
        shared
            .active_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len(),
        2
    );

    shared.shutdown.cancel();
    hub.await.unwrap();
    drop(first_rx);
    drop(second_rx);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}
#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn unchanged_success_refreshes_health_and_transient_poll_retains_catalog() {
    let (root, shared) = catalog_test_shared(
        "catalog-health-retain",
        vec![
            ScriptedCatalogResult::Catalog(local_catalog(4)),
            ScriptedCatalogResult::Catalog(local_catalog(4)),
            ScriptedCatalogResult::Transient("temporary control failure".to_string()),
        ],
    );
    seed_catalog_hub(&shared).await.unwrap();
    shared.health.set_last_successful_poll_ms(1);
    let mut rx = shared.catalog_tx.subscribe();
    let _ = rx.borrow_and_update();
    let mut peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
    peer.keepalive_interval_ms = 1_000;
    shared.register_active_peer(&peer);
    let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_secs(1)).await;
    // The hub records the health poll on its own task, in the same turn as
    // the read, before its publication goes to the blocking pool.
    timeout(Duration::from_secs(30), shared.catalog.wait_for_polls(2))
        .await
        .expect("the hub reads the catalog once the first poll is due");
    assert_eq!(shared.catalog.poll_count(), 2);
    assert!(
        shared.health.snapshot()["last_successful_poll_ms"]
            .as_u64()
            .unwrap()
            > 1,
        "an unchanged generation is still a successful health poll"
    );
    assert!(
        !rx.has_changed().unwrap(),
        "unchanged generation must not wake peers"
    );

    let health_after_success = shared.health.snapshot()["last_successful_poll_ms"]
        .as_u64()
        .unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    // Publishing even an unchanged catalog finishes on the blocking pool,
    // which runs on real threads while this test's clock is paused. The hub
    // starts its next read only after that publication returns, so wait for
    // the read itself rather than for a number of scheduler turns.
    timeout(Duration::from_secs(30), shared.catalog.wait_for_polls(3))
        .await
        .expect("the hub reads again once the unchanged publication returns");
    assert_eq!(shared.catalog.poll_count(), 3);
    assert_eq!(
        shared.health.snapshot()["last_successful_poll_ms"],
        health_after_success
    );
    assert!(matches!(
        &*shared.catalog_tx.borrow(),
        Some(Ok(catalog)) if catalog.generation == 4
    ));
    assert!(
        !rx.has_changed().unwrap(),
        "transient error must retain the watch value"
    );

    shared.shutdown.cancel();
    hub.await.unwrap();
    drop(rx);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}
#[cfg(test)]
#[tokio::test]
async fn seeded_catalog_is_force_sent_and_failed_entry_send_retries_on_prune_tick() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, events, _dispatch, _link) = harness.peer_session(None, None);
    session
        .shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(local_catalog(7)))));
    session.snapshot_send_failures.store(1, Ordering::Relaxed);
    let attempts = Arc::clone(&session.snapshot_send_attempts);
    let shutdown = session.shared.shutdown.clone();
    let task = tokio::spawn(session.run(events));

    let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
    assert!(matches!(frame.header, FedHeader::Catalog { .. }));
    assert_eq!(
        attempts.load(Ordering::Relaxed),
        2,
        "entry send failure must leave the generation stale for prune retry"
    );

    shutdown.cancel();
    let reason = task.await.unwrap();
    assert!(matches!(reason, CloseReason::LocalBye { ref code } if code == SHUTDOWN_BYE));
    harness.cleanup();
}
#[cfg(test)]
#[tokio::test]
async fn hub_terminal_reaches_peer_wire_before_process_shutdown() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (session, events, _dispatch, _link) = harness.peer_session_with_catalog(
        None,
        None,
        CatalogClient::scripted(vec![
            ScriptedCatalogResult::Catalog(local_catalog(1)),
            ScriptedCatalogResult::Incompatible("wire version mismatch".to_string()),
        ]),
    );
    seed_catalog_hub(&session.shared).await.unwrap();
    session
        .shared
        .active_peers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            session.peer.public_key.fingerprint(),
            (std::ptr::from_ref(session.peer.as_ref()) as usize, 1),
        );
    let shared = Arc::clone(&session.shared);
    let task = tokio::spawn(session.run(events));
    assert!(matches!(
        harness
            .next_peer_frame(Duration::from_secs(30))
            .await
            .header,
        FedHeader::Catalog { .. }
    ));

    let (published_tx, published_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let hub = tokio::spawn(run_catalog_hub_loop(
        Arc::clone(&shared),
        Some(BeforeIncompatibleCancel {
            published: published_tx,
            release: release_rx,
        }),
    ));
    timeout(Duration::from_secs(30), published_rx)
        .await
        .expect("hub did not publish terminal")
        .unwrap();
    assert!(
        !shared.shutdown.is_cancelled(),
        "terminal publication must precede process cancellation"
    );
    let bye = harness.next_peer_frame(Duration::from_secs(30)).await;
    assert!(matches!(
        bye.header,
        FedHeader::Bye { ref code, .. } if code == INCOMPATIBLE_DAEMON_BYE
    ));

    release_tx.send(()).unwrap();
    hub.await.unwrap();
    assert!(shared.shutdown.is_cancelled());
    let reason = task.await.unwrap();
    assert!(matches!(
        reason,
        CloseReason::LocalBye { ref code } if code == INCOMPATIBLE_DAEMON_BYE
    ));
    harness.cleanup();
}
#[cfg(test)]
fn registry_test_manager(shared: Arc<Shared>) -> ConnectionManager {
    let peer = Arc::new(peer_for_tombstone_test(
        DeviceKeypair::generate().unwrap().public(),
    ));
    let (_accepted_tx, accepted_rx) = mpsc::channel(1);
    let (_control_tx, control_rx) = mpsc::channel(1);
    ConnectionManager::new(PeerRuntime {
        shared,
        peer,
        origin: PeerOrigin::StaticProfile,
        admission: PeerAdmission::new(),
        mutating_lane: Arc::new(Mutex::new(())),
        accepted_rx,
        control_rx,
    })
}
#[cfg(test)]
fn registry_test_manager_with_reconnect_authority(shared: Arc<Shared>) -> ConnectionManager {
    let peer = Arc::new(peer_for_tombstone_test(
        DeviceKeypair::generate().unwrap().public(),
    ));
    let admission =
        PeerAdmission::seed_verified_fixture(PeerAdmission::new_for_peer_with_reconnect_authority(
            Arc::clone(&shared.store),
            peer.public_key,
            Arc::clone(&shared.health),
            peer.name.clone(),
            peer.max_body_bytes,
            Arc::clone(&shared.roster),
            shared.shutdown.clone(),
        ));
    let (_accepted_tx, accepted_rx) = mpsc::channel(1);
    let (_control_tx, control_rx) = mpsc::channel(1);
    ConnectionManager::new(PeerRuntime {
        shared,
        peer,
        origin: PeerOrigin::StaticProfile,
        admission,
        mutating_lane: Arc::new(Mutex::new(())),
        accepted_rx,
        control_rx,
    })
}
#[cfg(test)]
fn active_registry_len(shared: &Shared) -> usize {
    shared
        .active_peers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .len()
}
#[cfg(test)]
async fn finish_test_active(
    active: ActivePeerSession,
    peer: tokio::task::JoinHandle<CloseReason>,
    code: &str,
) {
    let _ = active.handle.bye(code).await;
    let _ = active.task.await.unwrap();
    let _ = peer.await.unwrap();
}

pub(crate) fn pairing_sample_hub(
    runtime: &RendezvousRuntime,
) -> Arc<crate::cpair_runtime::CpairHub> {
    runtime.router.cpair()
}

pub(crate) async fn install_pairing_sample_session(
    runtime: &RendezvousRuntime,
    peer: PublicKey,
) -> impl std::future::Future<Output = ()> + use<> {
    let health = Arc::clone(&runtime.shared.health);
    let (active, other_end) = active_tcp_session(20_000).await;
    let mut slot = None;
    assert!(health
        .hub_sessions
        .install(peer, &mut slot, active, || true)
        .is_none());
    async move {
        let active = health.hub_sessions.take(peer, &mut slot).unwrap();
        finish_test_active(active, other_end, "sample_finished").await;
    }
}

#[tokio::test]
async fn cpair_replacement_fences_a_prepared_session_trying_to_install_after_commit() {
    let (root, shared) = catalog_test_shared("cpair-replacement-install-fence", Vec::new());
    let manager = registry_test_manager(Arc::clone(&shared));
    let peer = manager.peer().public_key;
    let admission = Arc::clone(&manager.runtime.admission);
    let (prepared, remote) = active_tcp_session(20_000).await;
    let installer_ready = tokio::sync::oneshot::channel();
    let committed = tokio::sync::oneshot::channel();
    let writer = tokio::task::spawn_blocking({
        let shared = Arc::clone(&shared);
        let root = root.clone();
        move || {
            let mut connection = rusqlite::Connection::open(root.join("fence.db")).unwrap();
            let tx = connection
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .unwrap();
            let _guard = shared.health.hub_sessions.lock_idle(peer).unwrap();
            tx.execute_batch("CREATE TABLE committed (id INTEGER)")
                .unwrap();
            tx.commit().unwrap();
            committed.0.send(()).unwrap();
            let (attempted, ready) = std::sync::mpsc::channel();
            installer_ready.0.send(attempted).unwrap();
            ready.recv_timeout(Duration::from_secs(30)).unwrap();
            let mut revoked = RosterEntry::local(LocalTrust::Revoked, 2);
            revoked.device_class = Some(DeviceClass::Computer);
            admission.withdraw_roster_entry(revoked);
        }
    });
    timeout(Duration::from_secs(30), committed.1)
        .await
        .unwrap()
        .unwrap();
    let attempted = timeout(Duration::from_secs(30), installer_ready.1)
        .await
        .unwrap()
        .unwrap();
    let installed = tokio::task::spawn_blocking(move || {
        let mut active = None;
        attempted.send(()).unwrap();
        manager.install_active_session(&mut active, prepared);
        active.is_some()
    });
    writer.await.unwrap();
    assert!(!installed.await.unwrap());
    assert!(shared.health.hub_sessions.lock_idle(peer).is_some());
    timeout(Duration::from_secs(30), remote)
        .await
        .unwrap()
        .unwrap();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}
#[cfg(test)]
#[tokio::test]
async fn active_registry_tracks_ordinary_dormant_tombstone_replacement_and_shutdown_teardown() {
    let (root, shared) = catalog_test_shared("active-registry-audit", Vec::new());
    let mut manager = registry_test_manager(Arc::clone(&shared));
    let mut active = None;

    let (ordinary, ordinary_peer) = active_tcp_session(1_000).await;
    manager.install_active_session(&mut active, ordinary);
    assert_eq!(active_registry_len(&shared), 1);
    let ordinary = manager.take_active_session(&mut active).unwrap();
    assert_eq!(active_registry_len(&shared), 0);
    finish_test_active(ordinary, ordinary_peer, "ordinary_close").await;

    let (mut dormant, dormant_peer) = active_tcp_session(1_000).await;
    dormant.carrier = CarrierKind::RelayWs;
    manager.install_active_session(&mut active, dormant);
    assert_eq!(active_registry_len(&shared), 1);
    let dormant = manager.take_active_session(&mut active).unwrap();
    let dormant_state = manager.enter_dormant(dormant.negotiated.clone());
    assert_eq!(active_registry_len(&shared), 0);
    finish_test_active(dormant, dormant_peer, "dormant_transition").await;
    manager
        .close_active_for_snapshot_withdrawal(&mut active, &mut Some(dormant_state))
        .await;
    assert_eq!(active_registry_len(&shared), 0);

    let (tombstoned, tombstoned_peer) = active_tcp_session(1_000).await;
    manager.install_active_session(&mut active, tombstoned);
    assert_eq!(active_registry_len(&shared), 1);
    manager
        .close_active_for_tombstone(&mut active, &mut None)
        .await;
    assert_eq!(active_registry_len(&shared), 0);
    let _ = tombstoned_peer.await.unwrap();

    let (replaced, replaced_peer) = active_tcp_session(1_000).await;
    manager.install_active_session(&mut active, replaced);
    let replaced = manager.take_active_session(&mut active).unwrap();
    finish_test_active(replaced, replaced_peer, DUPLICATE_SESSION_BYE).await;
    let (replacement, replacement_peer) = active_tcp_session(1_000).await;
    manager.install_active_session(&mut active, replacement);
    assert_eq!(
        active_registry_len(&shared),
        1,
        "replacement must leave exactly its survivor registered"
    );
    let replacement = manager.take_active_session(&mut active).unwrap();
    finish_test_active(replacement, replacement_peer, "replacement_close").await;
    assert_eq!(active_registry_len(&shared), 0);

    let (shutdown_active, shutdown_peer) = active_tcp_session(1_000).await;
    manager.install_active_session(&mut active, shutdown_active);
    assert_eq!(active_registry_len(&shared), 1);
    manager.close_active_for_shutdown(active, None).await;
    assert_eq!(active_registry_len(&shared), 0);
    let _ = shutdown_peer.await.unwrap();

    drop(shared);
    std::fs::remove_dir_all(root).ok();
}
#[cfg(test)]
#[tokio::test]
async fn hub_session_capture_checks_installed_pairing_and_driver_after_sqlite_lock() {
    let (root, shared) = catalog_test_shared("hub-session-lock", Vec::new());
    let manager = registry_test_manager(Arc::clone(&shared));
    let peer = manager.peer().public_key;
    let sessions = &shared.health.hub_sessions;
    let (mut original, original_peer) = active_tcp_session(1_000).await;
    original.hub_pairing = Some(7);
    original.negotiated.peer_announcement.hub_detached = true;
    let mut active = None;
    manager.install_active_session(&mut active, original);
    let expected = sessions.read(peer, Some(7)).unwrap();
    assert!(expected.detached);
    assert!(expected.hub.is_none());
    assert!(sessions.read(peer, Some(8)).is_none());
    assert!(sessions.lock_current(peer, Some(8), &expected).is_none());

    let path = root.join("write-lock.db");
    let mut sqlite = rusqlite::Connection::open(&path).unwrap();
    sqlite
        .execute_batch("CREATE TABLE writes (value INTEGER)")
        .unwrap();
    let held = sqlite
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    type BusyBarrier = (oneshot::Sender<()>, std::sync::mpsc::Receiver<()>);
    thread_local! {
        static BUSY: std::cell::RefCell<Option<BusyBarrier>> = const { std::cell::RefCell::new(None) };
    }
    let (waiting_tx, waiting) = oneshot::channel();
    let (unlock, unblocked) = std::sync::mpsc::channel();
    let (before_check_tx, before_check) = oneshot::channel();
    let (check, checked) = std::sync::mpsc::channel();
    let waiting_writer = {
        let shared = Arc::clone(&shared);
        let path = path.clone();
        tokio::task::spawn_blocking(move || {
            let mut connection = rusqlite::Connection::open(path).unwrap();
            BUSY.with(|busy| busy.replace(Some((waiting_tx, unblocked))));
            connection
                .busy_handler(Some(|_| {
                    BUSY.with(|busy| {
                        let Some((waiting, unblocked)) = busy.take() else {
                            return false;
                        };
                        waiting.send(()).unwrap();
                        unblocked.recv_timeout(Duration::from_secs(30)).is_ok()
                    })
                }))
                .unwrap();
            let tx = connection
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .unwrap();
            before_check_tx.send(()).unwrap();
            checked.recv_timeout(Duration::from_secs(30)).unwrap();
            let Some(_session) = shared
                .health
                .hub_sessions
                .lock_current(peer, Some(7), &expected)
            else {
                return false;
            };
            tx.execute("INSERT INTO writes VALUES (1)", []).unwrap();
            tx.commit().unwrap();
            true
        })
    };
    timeout(Duration::from_secs(30), waiting)
        .await
        .unwrap()
        .unwrap();
    // Both changes must proceed while the writer is inside SQLite's busy handler.
    let original = manager.take_active_session(&mut active).unwrap();
    assert!(sessions.read(peer, Some(7)).is_none());
    let (mut replacement, replacement_peer) = active_tcp_session(1_000).await;
    replacement.hub_pairing = Some(7);
    replacement.negotiated.peer_announcement = original.negotiated.peer_announcement.clone();
    manager.install_active_session(&mut active, replacement);
    finish_test_active(original, original_peer, DUPLICATE_SESSION_BYE).await;
    held.rollback().unwrap();
    unlock.send(()).unwrap();
    timeout(Duration::from_secs(30), before_check)
        .await
        .unwrap()
        .unwrap();
    check.send(()).unwrap();
    assert!(
        !waiting_writer.await.unwrap(),
        "an identical hello from a new session cannot authorize the write"
    );

    let expected = sessions.read(peer, Some(7)).unwrap();
    let (checked_tx, checked) = oneshot::channel();
    let (commit, ready) = std::sync::mpsc::channel();
    let successful_writer = {
        let shared = Arc::clone(&shared);
        let path = path.clone();
        let expected = expected.clone();
        tokio::task::spawn_blocking(move || {
            let mut connection = rusqlite::Connection::open(path).unwrap();
            let tx = connection
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .unwrap();
            let _session = shared
                .health
                .hub_sessions
                .lock_current(peer, Some(7), &expected)
                .unwrap();
            checked_tx.send(()).unwrap();
            ready.recv_timeout(Duration::from_secs(30)).unwrap();
            tx.execute("INSERT INTO writes VALUES (2)", []).unwrap();
            tx.commit().unwrap();
        })
    };
    timeout(Duration::from_secs(30), checked)
        .await
        .unwrap()
        .unwrap();
    let replacement = active.as_mut().unwrap();
    replacement.handle.bye("closed_after_check").await.unwrap();
    (&mut replacement.task).await.unwrap();
    replacement_peer.await.unwrap();
    assert!(replacement.handle.is_closed());
    commit.send(()).unwrap();
    successful_writer.await.unwrap();
    assert!(
        sessions.lock_current(peer, Some(7), &expected).is_none(),
        "a driver already closed at the check stops the next commit"
    );
    assert_eq!(
        sqlite
            .query_row("SELECT sum(value) FROM writes", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    manager.take_active_session(&mut active);
    drop(sqlite);
    drop(manager);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[cfg(test)]
#[tokio::test]
async fn mutation_guard_state_is_authority_owned_across_external_close() {
    fn effect(seq: u64) -> EffectRef {
        EffectRef {
            incarnation: INC_B.to_string(),
            seq,
        }
    }

    let pre_intent = PeerAdmission::new();
    {
        let _guard = pre_intent.mint_guard(0);
        // A proven pre-intent exit has no effect identity and must be vacuous.
    }
    assert!(pre_intent.obligations_clear());
    assert!(pre_intent.recovery_effects().is_empty());

    let externally_closed_pre_intent = PeerAdmission::new();
    let guard = externally_closed_pre_intent.mint_guard(0);
    externally_closed_pre_intent.close("test pre-intent close");
    drop(guard);
    assert!(
        externally_closed_pre_intent.obligations_clear(),
        "a handed-off guard with no possible effect identity is vacuous"
    );

    let maybe_committed = PeerAdmission::new();
    {
        let mut guard = maybe_committed.mint_guard(0);
        guard.set_effect(effect(1));
        // Once intent I/O may have started, Drop must create a probeable obligation.
    }
    assert_eq!(maybe_committed.recovery_effects(), vec![effect(1)]);
    assert!(!maybe_committed.obligations_clear());
    maybe_committed.resolve_recovery(&effect(1));
    assert!(maybe_committed.obligations_clear());

    let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let generation = harness
        .admission
        .state
        .lock()
        .expect("peer admission lock poisoned")
        .session_generation;
    let mut guard = harness.admission.mint_guard(generation);
    guard.set_effect(effect(2));
    assert!(guard.commit_succeeded());

    // External close must transition the same authority entry that a late terminal disarms.
    harness.admission.close("test external close");
    assert_eq!(harness.admission.recovery_effects(), vec![effect(2)]);
    assert!(
        !harness.admission.obligations_clear(),
        "Complete must remain impossible until the handed-off guard is disarmed"
    );
    guard.disarm();
    assert!(harness.admission.obligations_clear());
    assert!(harness.admission.recovery_effects().is_empty());
    drop(guard);
    harness.cleanup();
}
#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_mint_session_swap_refuses_stale_generation_without_wire() {
    let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let mut second = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (entered_tx, entered_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(0);
    first
        .store
        .fault_hooks()
        .arm_callback(FaultPoint::BeforeTransmitTokenMint, move || {
            let _ = entered_tx.send(());
            resume_rx.recv().expect("test activation resume dropped");
        });
    let handler = first.handler(true, 1_000);
    let task = tokio::spawn(async move {
        handler
            .handle_request(CancellationToken::new(), call_body("mutate"))
            .await
    });
    entered_rx.await.unwrap();

    let (replacement_generation, _, _) = first
        .admission
        .bind_session(second.handle.clone(), &second.negotiated, false)
        .expect("replacement session binds through admission activation");
    let replacement_budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
    assert!(first.admission.final_install(
        replacement_generation,
        &first.link_handle,
        &replacement_budget,
        DEFAULT_MAX_IN_FLIGHT as usize,
    ));
    resume_tx.send(()).unwrap();

    assert!(first.no_peer_frame_for(Duration::from_millis(100)).await);
    assert!(
        second.no_peer_frame_for(Duration::from_millis(100)).await,
        "a stale guard must never transmit through the replacement session"
    );
    assert!(matches!(
        task.await.unwrap(),
        subc_client_rs::HandlerOutcome::Error { ref code, ref message }
            if code == "fed_partition" && message.contains("session changed before transmission")
    ));
    let rows = first
        .store
        .send_log_unsettled_for_peer(&first.peer_fp)
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, "intent");
    assert_eq!(first.admission.recovery_effects().len(), 1);
    first.cleanup();
    second.cleanup();
}
#[cfg(test)]
#[tokio::test]
async fn minted_token_stays_bound_to_the_fenced_original_session() {
    let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let mut second = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let effect = EffectRef {
        incarnation: first.store.incarnation().to_string(),
        seq: first.store.next_seq().unwrap(),
    };
    let generation = first
        .admission
        .state
        .lock()
        .expect("peer admission lock poisoned")
        .session_generation;
    let mut guard = first.admission.mint_guard(generation);
    guard.set_effect(effect.clone());
    first
        .store
        .send_log_intent(
            &first.peer_fp,
            "peer-incarnation",
            "peer-ledger-epoch",
            &effect,
            "remote",
            "mutate",
        )
        .unwrap();
    assert!(guard.commit_succeeded());
    let token = guard.transmit_token().unwrap();

    let (replacement_generation, _, _) = first
        .admission
        .bind_session(second.handle.clone(), &second.negotiated, false)
        .expect("replacement session binds through admission activation");
    let replacement_budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
    assert!(first.admission.final_install(
        replacement_generation,
        &first.link_handle,
        &replacement_budget,
        DEFAULT_MAX_IN_FLIGHT as usize,
    ));

    assert!(
        token
            .send(outbound_catalog(2), Duration::from_secs(1))
            .await
            .is_err(),
        "the token must fail closed on its fenced original session"
    );
    assert!(first.no_peer_frame_for(Duration::from_millis(100)).await);
    assert!(
        second.no_peer_frame_for(Duration::from_millis(100)).await,
        "an already-minted token must not route through the replacement"
    );
    assert_eq!(
        first.store.send_log_get(&effect).unwrap().unwrap().state,
        "intent"
    );
    guard.handoff("fenced exact session requires recovery");
    assert_eq!(first.admission.recovery_effects(), vec![effect]);
    first.cleanup();
    second.cleanup();
}
#[cfg(test)]
#[tokio::test]
async fn mutating_cancel_stays_on_the_transmitted_session_after_slot_swap() {
    let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let mut second = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let _pump = first.spawn_origin_pump();
    let handler = first.handler(true, 30_000);
    let cancellation = CancellationToken::new();
    let task = tokio::spawn({
        let cancellation = cancellation.clone();
        async move {
            handler
                .handle_request(cancellation, call_body("mutate"))
                .await
        }
    });
    let call = first.next_peer_call_frame(Duration::from_secs(30)).await;
    let (effect, _, _) = take_call(call);
    first.link_handle.install(second.handle.clone());
    cancellation.cancel();

    // Real await_outcome cancellation must follow the CALL's exact session, not the slot.
    let cancel = first.next_peer_frame(Duration::from_secs(30)).await;
    assert!(matches!(
        cancel.header,
        FedHeader::CallCancel { effect: ref received } if received == &effect
    ));
    assert!(second.no_peer_frame_for(Duration::from_millis(100)).await);
    first
        .send_terminal(
            &effect,
            "error",
            serde_json::to_vec(&subc_protocol::ErrorBody::new(
                "fed_cancelled".to_string(),
                "serving side acknowledged cancellation".to_string(),
            ))
            .unwrap(),
        )
        .await;
    assert!(matches!(
        task.await.unwrap(),
        subc_client_rs::HandlerOutcome::Error { ref code, .. } if code == "fed_cancelled"
    ));
    first.cleanup();
    second.cleanup();
}
#[cfg(test)]
#[tokio::test]
async fn tombstone_revokes_existing_and_future_inbound_permits() {
    let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (generation, authority_generation) = {
        let state = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned");
        (state.session_generation, state.authority_generation)
    };
    let permit = harness
        .admission
        .inbound_permit(generation, authority_generation)
        .expect("active session admits inbound calls");

    // Publication between permit mint and dispatch must win the authority linearization.
    harness.admission.publish_tombstone();
    let dispatch_count = StdMutex::new(0usize);
    if let Some(_dispatch) = permit.admit_dispatch() {
        *dispatch_count.lock().unwrap() += 1;
    }
    assert_eq!(*dispatch_count.lock().unwrap(), 0);
    assert!(harness
        .admission
        .inbound_permit(generation, authority_generation)
        .is_none());
    harness.cleanup();
}
#[cfg(test)]
#[tokio::test]
async fn local_hard_fence_closes_admission_without_remote_tombstone_before_terminal() {
    let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (generation, authority_generation) = {
        let state = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned");
        (state.session_generation, state.authority_generation)
    };
    let permit = harness
        .admission
        .inbound_permit(generation, authority_generation)
        .expect("active session admits inbound calls");
    let entry = RosterEntry::local(LocalTrust::Revoked, 2);
    assert!(harness
        .admission
        .local_membership
        .latch_downgrade(entry, true)
        .is_some());
    harness.admission.publish_local_membership_downgrade(true);
    assert!(harness
        .admission
        .state
        .lock()
        .expect("peer admission lock poisoned")
        .session
        .as_ref()
        .is_some_and(|session| {
            !session.serving_admission_open && !session.fence.is_cancelled()
        }));
    assert!(!harness.admission.is_tombstoned());
    assert!(permit.admit_dispatch().is_none());
    assert!(harness
        .admission
        .inbound_permit(generation, authority_generation)
        .is_none());
    harness.cleanup();
}
#[cfg(test)]
#[test]
fn serving_replay_header_marks_an_omitted_body() {
    let header = call_frame_header(INC_B, 7, "response", false, true, true);
    let value: serde_json::Value = serde_json::from_slice(&header).unwrap();

    assert_eq!(value["body_omitted"], true);
    assert_eq!(value["effect"]["seq"], 7);
    assert_eq!(value["k"], "response");
}
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
enum ArbitrationCarrier {
    Tcp,
    Ws,
}
#[cfg(test)]
struct ActivationPeer {
    stream: DuplexStream,
    noise: NoiseSession,
    /// Receives race a deadline, so a partly read record must outlive the
    /// receive that timed out.
    records: RecordReader,
    assembler: FrameAssembler,
    pending: VecDeque<FedFrame>,
}
#[cfg(test)]
impl ActivationPeer {
    async fn next_frame(&mut self, within: Duration) -> FedFrame {
        self.next_frame_with_message(within, "activation peer frame timed out or closed")
            .await
    }

    async fn next_frame_with_message(&mut self, within: Duration, failure: &str) -> FedFrame {
        if let Some(frame) = self.pending.pop_front() {
            return frame;
        }
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let mut plaintext = Vec::new();
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            timeout(
                remaining,
                self.records
                    .recv_chunk(&mut self.noise, &mut self.stream, &mut plaintext),
            )
            .await
            .expect(failure)
            .expect(failure);
            self.pending
                .extend(self.assembler.feed(&plaintext).unwrap());
            if let Some(frame) = self.pending.pop_front() {
                return frame;
            }
        }
    }

    async fn next_effect_frame(&mut self, within: Duration) -> FedFrame {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = self.next_frame(remaining).await;
            if matches!(
                &frame.header,
                FedHeader::Call { .. } | FedHeader::EffectStatus { .. }
            ) {
                return frame;
            }
        }
    }

    async fn no_effect_frame_for(&mut self, duration: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + duration;
        loop {
            while let Some(frame) = self.pending.pop_front() {
                if matches!(
                    &frame.header,
                    FedHeader::Call { .. } | FedHeader::EffectStatus { .. }
                ) {
                    return false;
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return true;
            }
            let mut plaintext = Vec::new();
            match timeout(
                remaining,
                self.records
                    .recv_chunk(&mut self.noise, &mut self.stream, &mut plaintext),
            )
            .await
            {
                Err(_) => return true,
                Ok(Ok(_)) => self
                    .pending
                    .extend(self.assembler.feed(&plaintext).unwrap()),
                Ok(Err(_)) => return true,
            }
        }
    }

    async fn send_terminal(&mut self, effect: &EffectRef, body: &[u8]) {
        let header = call_frame_header(
            &effect.incarnation,
            effect.seq,
            "response",
            false,
            true,
            false,
        );
        self.noise
            .send_all(&mut self.stream, &encode_frame(&header, body).unwrap())
            .await
            .unwrap();
    }

    async fn send_bye(&mut self) {
        let header = serde_json::to_vec(&serde_json::json!({
            "type": "bye",
            "code": "test_done",
        }))
        .unwrap();
        self.noise
            .send_all(&mut self.stream, &encode_frame(&header, &[]).unwrap())
            .await
            .unwrap();
    }
}
/// What the test phone says as its hello.
#[cfg(test)]
enum PhoneHello {
    /// A hello built from these parameters, negotiated as usual.
    Params(HelloParams),
    /// A dial-only hello that asks to subscribe but serves no watches.
    Leaf(HelloParams),
    /// These exact plaintext frame bytes, as a recorded transcript holds
    /// them. Callosum's hello is read but not checked.
    Raw(Vec<u8>),
}
#[cfg(test)]
impl PhoneHello {
    /// Exchange hellos from the phone's side. Returns the body cap the
    /// phone advertised, which bounds every frame callosum sends it.
    async fn exchange(self, stream: &mut DuplexStream, noise: &mut NoiseSession) -> u64 {
        match self {
            Self::Params(params) => {
                exchange_hello(stream, noise, &params).await.unwrap();
                params.max_body_bytes
            }
            Self::Leaf(params) => {
                fed_core::session::exchange_leaf_hello(stream, noise, &params)
                    .await
                    .unwrap();
                params.max_body_bytes
            }
            Self::Raw(frame) => {
                let header_len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
                let FedHeader::Hello(hello) =
                    fed_core::frame::parse_header(&frame[4..4 + header_len]).unwrap()
                else {
                    panic!("the recorded phone hello is not a hello");
                };
                noise.send_all(stream, &frame).await.unwrap();
                // Callosum's hello is its first record, and its driver
                // sends nothing more until both hellos are through.
                let mut plaintext = Vec::new();
                noise.recv_chunk(stream, &mut plaintext).await.unwrap();
                let frames = FrameAssembler::new(0).feed(&plaintext).unwrap();
                assert!(
                    matches!(
                        &frames[..],
                        [FedFrame {
                            header: FedHeader::Hello(_),
                            ..
                        }]
                    ),
                    "callosum must answer with exactly its hello: {frames:?}"
                );
                hello.max_body_bytes
            }
        }
    }
}
#[cfg(test)]
struct Harness {
    root: PathBuf,
    store: Arc<FedStore>,
    settings: Option<watch::Receiver<Option<crate::settings::Settings>>>,
    rendezvous: Option<fed_core::profile::RendezvousConfig>,
    handle: SessionHandle,
    link_handle: PeerLinkHandle,
    admission: Arc<PeerAdmission>,
    health: Arc<HealthState>,
    events: Option<mpsc::Receiver<SessionEvent>>,
    outbound: Arc<Mutex<HashMap<EffectRef, OutboundEffect>>>,
    lane: Arc<Mutex<()>>,
    /// Shared by the handlers this harness builds and its origin pump, which
    /// routes `effect_status` results to it.
    live_recovery: LiveRecovery,
    peer_fp: String,
    peer_public: PublicKey,
    phone_keypair: DeviceKeypair,
    /// This side's device key, for a test that opens a second session to the
    /// same peer, as a reconnect does.
    origin_keypair: DeviceKeypair,
    /// Vector tests use the same fixed computer key in the handshake and runtime.
    serving_identity: Option<DeviceKeypair>,
    negotiated: NegotiatedSession,
    peer_stream: DuplexStream,
    peer_noise: NoiseSession,
    /// Peer-side receives race deadlines, so a partly read record must
    /// outlive the receive that timed out.
    peer_records: RecordReader,
    peer_assembler: FrameAssembler,
    peer_pending: VecDeque<FedFrame>,
    catalog_credit_pool: CatalogCreditPool,
    driver_task: tokio::task::JoinHandle<()>,
    // Fields drop in declaration order: release every store owner first.
    _directory_cleanup: StoreDirectoryCleanup,
}
#[cfg(test)]
impl Harness {
    async fn new(peer_features: &[&str]) -> Self {
        Self::new_with_exposure_context(peer_features, false).await
    }

    async fn new_with_exposure_context(peer_features: &[&str], with_exposure: bool) -> Self {
        Self::new_with_peer_body_cap(peer_features, with_exposure, DEFAULT_MAX_BODY_BYTES).await
    }

    async fn new_with_peer_body_cap(
        peer_features: &[&str],
        with_exposure: bool,
        peer_max_body: u64,
    ) -> Self {
        let serving: &[&str] = if peer_features.contains(&fed_core::session::FEATURE_SUBSCRIBE_V1) {
            &[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]
        } else {
            &[]
        };
        let mut peer_params = params("peer", INC_B, peer_features, 60_000);
        peer_params.max_body_bytes = peer_max_body;
        Self::new_with_phone_hello(serving, with_exposure, PhoneHello::Params(peer_params)).await
    }

    /// A harness whose callosum side announces `serving_features` on top
    /// of the effects features, and whose phone says `phone` as its hello.
    async fn new_with_phone_hello(
        serving_features: &[&str],
        with_exposure: bool,
        phone: PhoneHello,
    ) -> Self {
        Self::new_with_phone_identity(serving_features, with_exposure, phone, None).await
    }

    async fn new_with_phone_identity(
        serving_features: &[&str],
        with_exposure: bool,
        phone: PhoneHello,
        fixture_identity: Option<(DeviceKeypair, &str)>,
    ) -> Self {
        Self::new_with_identities(
            serving_features,
            with_exposure,
            phone,
            fixture_identity,
            None,
        )
        .await
    }

    async fn new_with_identities(
        serving_features: &[&str],
        with_exposure: bool,
        phone: PhoneHello,
        fixture_identity: Option<(DeviceKeypair, &str)>,
        serving_identity: Option<DeviceKeypair>,
    ) -> Self {
        let root = temp_dir("runtime");
        Self::new_at(
            root, false, serving_features, with_exposure, phone, fixture_identity, serving_identity,
        )
        .await
    }

    async fn new_at(
        root: PathBuf,
        starts_serving: bool,
        serving_features: &[&str],
        with_exposure: bool,
        phone: PhoneHello,
        fixture_identity: Option<(DeviceKeypair, &str)>,
        serving_identity: Option<DeviceKeypair>,
    ) -> Self {
        let desc = descriptor(&root);
        let open = if starts_serving { FedStore::open_for_serving } else { FedStore::open };
        let mut store = open(&desc).unwrap();
        let bob = match fixture_identity {
            Some((key, incarnation)) => {
                drop(store);
                rusqlite::Connection::open(root.join("store.db"))
                    .unwrap()
                    .execute(
                        "UPDATE fed_identity SET incarnation = ?1 WHERE id = 0",
                        [incarnation],
                    )
                    .unwrap();
                store = open(&desc).unwrap();
                key
            }
            None => DeviceKeypair::generate().unwrap(),
        };
        let store = Arc::new(store);
        let alice = serving_identity
            .clone()
            .unwrap_or_else(|| DeviceKeypair::generate().unwrap());
        // The serving ledger refuses a device the store shows as removed, so
        // the remote peer is paired in the store as well as in memory.
        store.pair_device_for_test(bob.public()).unwrap();
        let peer_fp = bob.public().fingerprint();
        let (mut origin_stream, mut peer_stream) = tokio::io::duplex(1 << 20);
        let bob_pub = bob.public();
        let pinned = [alice.public()];
        let (origin_noise, peer_noise) = tokio::join!(
            initiate(
                &mut origin_stream,
                std::sync::Arc::new(alice.clone()),
                bob_pub
            ),
            respond(&mut peer_stream, std::sync::Arc::new(bob.clone()), &pinned),
        );
        let (mut origin_noise, mut peer_noise) = (origin_noise.unwrap(), peer_noise.unwrap());

        let mut origin_params = params(
            "origin",
            store.incarnation(),
            &[FEATURE_EFFECTS_V1, fed_core::session::FEATURE_EFFECTS_V2],
            1000,
        );
        origin_params
            .features
            .extend(serving_features.iter().map(|feature| feature.to_string()));
        let (origin_negotiated, peer_max_body) = tokio::join!(
            exchange_hello(&mut origin_stream, &mut origin_noise, &origin_params),
            phone.exchange(&mut peer_stream, &mut peer_noise),
        );
        let origin_negotiated = origin_negotiated.unwrap();
        let catalog_credit_pool = new_catalog_credit_pool();
        let (driver, handle, events) = SessionDriver::new_with_catalog_credit_pool(
            origin_stream,
            origin_noise,
            origin_negotiated.clone(),
            origin_params,
            catalog_credit_pool.clone(),
        );
        let driver_task = tokio::spawn(driver.run());
        let link_handle = PeerLinkHandle::with_session(handle.clone());
        let health = Arc::new(HealthState::default());
        health.set_established_for_peer(bob_pub, "peer", CarrierKind::Tcp, true);
        let admission = if with_exposure {
            PeerAdmission::new_for_peer_with_exposure_seeding_verified(
                Arc::clone(&store),
                bob_pub,
                Arc::clone(&health),
                "peer".to_string(),
                DEFAULT_MAX_BODY_BYTES,
            )
        } else {
            PeerAdmission::seed_verified_fixture(PeerAdmission::new_for_peer(
                bob_pub,
                Arc::clone(&health),
                "peer".to_string(),
                DEFAULT_MAX_BODY_BYTES,
            ))
        };
        admission.reconstruct_origin_send_log_capacity(&store, &peer_fp);
        let (generation, _, _) = admission
            .bind_session(handle.clone(), &origin_negotiated, false)
            .expect("test peer is not tombstoned");
        let execution_budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        assert!(admission.final_install(
            generation,
            &link_handle,
            &execution_budget,
            DEFAULT_MAX_IN_FLIGHT as usize,
        ));

        let directory_cleanup = StoreDirectoryCleanup(root.clone());
        Self {
            root,
            store,
            settings: None,
            rendezvous: None,
            handle,
            link_handle,
            admission,
            health,
            events: Some(events),
            outbound: Arc::new(Mutex::new(HashMap::new())),
            lane: Arc::new(Mutex::new(())),
            live_recovery: LiveRecovery::new(),
            peer_fp,
            peer_public: bob_pub,
            phone_keypair: bob,
            origin_keypair: alice,
            serving_identity,
            negotiated: origin_negotiated,
            peer_stream,
            peer_noise,
            peer_records: RecordReader::new(),
            peer_assembler: FrameAssembler::new(peer_max_body as usize),
            peer_pending: VecDeque::new(),
            catalog_credit_pool,
            driver_task,
            _directory_cleanup: directory_cleanup,
        }
    }

    fn peer_session(
        &mut self,
        startup_barrier: Option<StartupBarrier>,
        startup_buffered: Option<Arc<Notify>>,
    ) -> (
        PeerSession,
        mpsc::Receiver<SessionEvent>,
        Arc<ConsumerDispatchShared>,
        Arc<PeerLink>,
    ) {
        let catalog = CatalogClient::new(&self.root.join("missing-connection.json"));
        self.peer_session_with_catalog(startup_barrier, startup_buffered, catalog)
    }

    fn peer_session_with_catalog(
        &mut self,
        startup_barrier: Option<StartupBarrier>,
        startup_buffered: Option<Arc<Notify>>,
        catalog: CatalogClient,
    ) -> (
        PeerSession,
        mpsc::Receiver<SessionEvent>,
        Arc<ConsumerDispatchShared>,
        Arc<PeerLink>,
    ) {
        self.peer_session_with_catalog_and_exposure(
            startup_barrier,
            startup_buffered,
            &[ExposeEntry::Tool {
                module: "remote".to_string(),
                tool: "mutate".to_string(),
            }],
            catalog,
        )
    }

    fn register_access_catalog(&self, session: &PeerSession, local: &LocalCatalog) {
        if self.store.roster_entry(self.peer_public).unwrap().is_none() {
            let entry = self
                .admission
                .roster_entry()
                .expect("test peer has a roster entry");
            self.commit_access_fixture_roster(entry);
        }
        session.shared.sharing.install_access_catalog(local);
        session
            .shared
            .sharing
            .register(&self.store, self.peer_public, &self.admission)
            .unwrap();
    }

    fn commit_access_fixture_roster(&self, entry: RosterEntry) -> RosterEntry {
        let class = entry.device_class;
        let stored = self.store.roster_commit(self.peer_public, entry).unwrap();
        if let Some(class) = class {
            // Roster commits preserve the class; it is recorded separately by pairing.
            crate::store::roster_cli_set_class(
                &self.root.join("store.db"),
                self.peer_public,
                stored.roster_version,
                None,
                class.as_str(),
            )
            .unwrap();
        }
        self.store.roster_entry(self.peer_public).unwrap().unwrap()
    }

    fn peer_session_with_catalog_and_exposure(
        &mut self,
        startup_barrier: Option<StartupBarrier>,
        startup_buffered: Option<Arc<Notify>>,
        exposure: &[ExposeEntry],
        catalog: CatalogClient,
    ) -> (
        PeerSession,
        mpsc::Receiver<SessionEvent>,
        Arc<ConsumerDispatchShared>,
        Arc<PeerLink>,
    ) {
        self.peer_session_with_dispatch(
            startup_barrier,
            startup_buffered,
            exposure,
            catalog,
            ConsumerDispatchShared::disconnected(),
        )
    }

    fn peer_session_with_dispatch(
        &mut self,
        startup_barrier: Option<StartupBarrier>,
        startup_buffered: Option<Arc<Notify>>,
        exposure: &[ExposeEntry],
        catalog: CatalogClient,
        dispatch: Arc<ConsumerDispatchShared>,
    ) -> (
        PeerSession,
        mpsc::Receiver<SessionEvent>,
        Arc<ConsumerDispatchShared>,
        Arc<PeerLink>,
    ) {
        let own_keypair = Arc::new(
            self.serving_identity
                .clone()
                .unwrap_or_else(|| DeviceKeypair::generate().unwrap()),
        );
        let exposure_json = serde_json::to_string(exposure).unwrap();
        let raw_profile = format!(
            r#"{{
                  "device_key_path": "/tmp/fed-test.key",
                  "listen_addr": "127.0.0.1:7841",
                   "expose_profiles": {{"test": {{"expose": {}}}}},
                   "peers": [{{
                     "name": "peer",
                     "public_key_hex": "{}",
                     "expose_profile": "test",
                    "bind_identity": {{
                      "project_root": ".",
                      "session": "peer-session"
                    }}
                  }}]
                }}"#,
            exposure_json,
            self.peer_public.to_hex()
        );
        let mut profile = Profile::parse(&raw_profile, own_keypair.public()).unwrap();
        profile.rendezvous = self.rendezvous.clone();
        let peer = Arc::new(
            Profile::parse(&raw_profile, own_keypair.public())
                .unwrap()
                .peers
                .into_iter()
                .next()
                .unwrap(),
        );
        self.admission.state.lock().unwrap().static_expose = peer.expose.clone().into();
        let shared = Arc::new(Shared {
            settings: self.settings.clone(),
            remote_pairing: Default::default(),
            secrets: Default::default(),
            local_pairing: Default::default(),
            catalog,
            dispatch: Arc::clone(&dispatch),
            health: Arc::clone(&self.health),
            catalog_credit_pool: self.catalog_credit_pool.clone(),
            ..Shared::for_test(own_keypair, profile, Arc::clone(&self.store), &self.root)
        });
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let runtime = PeerRuntime {
            shared,
            peer,
            origin: PeerOrigin::StaticProfile,
            admission: Arc::clone(&self.admission),
            mutating_lane: Arc::clone(&self.lane),
            accepted_rx,
            control_rx,
        };
        let link = PeerLink::new(&runtime);
        let (generation, fence) = {
            let state = self
                .admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            let session = state.session.as_ref().expect("test session is bound");
            (session.generation, session.fence.clone())
        };
        link.session.install(self.handle.clone());
        let release_build = Arc::new(ReleaseProof::new(false));
        let session = PeerSession {
            remote_pairing: None,
            pairing_ended: None,
            pairing_counter: None,
            shared: Arc::clone(&runtime.shared),
            peer: Arc::clone(&runtime.peer),
            negotiated: self.negotiated.clone(),
            handle: self.handle.clone(),
            link,
            startup_barrier,
            admission_generation: generation,
            authority_generation: self.admission.authority_snapshot().authority_generation,
            local_membership_generation: self
                .admission
                .authority_snapshot()
                .local_membership_generation,
            session_fence: fence,
            tombstone_token: self.admission.tombstone_token(),
            membership_token: self.admission.membership_token(),
            effect_status_limiter: Arc::new(Mutex::new(EffectStatusLimiter::new())),
            pending_list_ids: Arc::new(Mutex::new(HashSet::new())),
            status_holds: Default::default(),
            startup_buffer_policy: StartupBufferPolicy::default(),
            subscriptions: session_subscription_relay(
                &runtime.shared,
                &runtime.peer,
                &self.negotiated,
                &self.handle,
                &self.admission,
                generation,
                &release_build,
                None,
                &[],
            ),
            handshake_hash: [0; 32],
            release_build,
            session_assertion_handled: AtomicBool::new(false),
            status_reconcile_logged: AtomicBool::new(false),
            before_attest_counter_cas: StdMutex::new(None),
            test_effect_status_lookup_panics: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            before_confirmation_store: StdMutex::new(None),
            vault_hold: StdMutex::default(),
            #[cfg(test)]
            before_snapshot_mint: Arc::new(StdMutex::new(None)),
            startup_buffered,
            snapshot_send_failures: Arc::new(AtomicU64::new(0)),
            snapshot_send_attempts: Arc::new(AtomicU64::new(0)),
            snapshot_build_attempts: Arc::new(AtomicU64::new(0)),
            snapshot_passes_completed: Arc::new(watch::channel(0).0),
            session_loop_task_id: Arc::new(StdMutex::new(None)),
            forwarder_output_wait: Arc::new(StdMutex::new(None)),
            inline_forwarder_output_wait: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            rotation_refusal_wait: Arc::new(StdMutex::new(None)),
            inline_forwarder_output_prefill: Arc::new(StdMutex::new(Vec::new())),
            forwarder_output_attempt_order: Arc::new(StdMutex::new(Vec::new())),
            terminal_delivery_task_id: Arc::new(StdMutex::new(None)),
            session_close_task_id: Arc::new(StdMutex::new(None)),
        };
        let events = self
            .events
            .take()
            .expect("peer session events already taken");
        let retained_link = Arc::clone(&session.link);
        (session, events, dispatch, retained_link)
    }

    fn handler(&self, _peer_effects_v1: bool, deadline_ms: u64) -> Arc<ReexportHandler> {
        let tool_modes = HashMap::from([
            ("pure".to_string(), WireExecutionMode::Pure),
            ("mutate".to_string(), WireExecutionMode::Mutating),
            ("unfenceable".to_string(), WireExecutionMode::Unfenceable),
        ]);
        Arc::new(ReexportHandler {
            session: self.link_handle.clone(),
            admission: Arc::clone(&self.admission),
            settings: self.settings.clone(),
            health: Arc::clone(&self.health),
            peer_name: "peer".to_string(),
            outbound: Arc::clone(&self.outbound),
            store: Arc::clone(&self.store),
            this_computer: fed_core::causes::target(&"5".repeat(32), Some("Studio")),
            peer_fp: self.peer_fp.clone(),
            remote_module: "remote".to_string(),
            route_surfaces: Arc::new(StdMutex::new(HashMap::new())),
            route_claims: StdMutex::default(),
            claim_names: None,
            vault_callers: StdMutex::new(HashSet::new()),
            offer: CurrentOffer::new(ModuleOffer {
                tool_modes,
                ..Default::default()
            }),
            mutating_lane: Arc::clone(&self.lane),
            live_recovery: self.live_recovery.clone(),
            deadline_ms,
            provider_generation: 0,
            metadata_parse_count: AtomicU64::new(0),
        })
    }

    fn provider_handler(&self, deadline_ms: u64) -> Arc<ReexportHandler> {
        let generation = self.admission.register_provider();
        assert!(self.admission.activate_provider(generation));
        let mut handler = self.handler(true, deadline_ms);
        Arc::get_mut(&mut handler)
            .expect("new handler has one owner")
            .provider_generation = generation;
        handler
    }

    fn management_handler(&self, _peer_effects_v1: bool, deadline_ms: u64) -> Arc<ReexportHandler> {
        Arc::new(ReexportHandler {
            session: self.link_handle.clone(),
            admission: Arc::clone(&self.admission),
            settings: self.settings.clone(),
            health: Arc::clone(&self.health),
            peer_name: "peer".to_string(),
            outbound: Arc::clone(&self.outbound),
            store: Arc::clone(&self.store),
            this_computer: fed_core::causes::target(&"5".repeat(32), Some("Studio")),
            peer_fp: self.peer_fp.clone(),
            remote_module: "remote".to_string(),
            route_surfaces: Arc::new(StdMutex::new(HashMap::new())),
            route_claims: StdMutex::default(),
            claim_names: None,
            vault_callers: StdMutex::new(HashSet::new()),
            offer: CurrentOffer::new(ModuleOffer {
                ops_modes: HashMap::from([
                    ("usage.get".to_string(), WireOpKind::Query),
                    ("usage.reset".to_string(), WireOpKind::Mutate),
                ]),
                ..Default::default()
            }),
            mutating_lane: Arc::clone(&self.lane),
            live_recovery: self.live_recovery.clone(),
            deadline_ms,
            provider_generation: 0,
            metadata_parse_count: AtomicU64::new(0),
        })
    }

    fn spawn_origin_pump(&mut self) -> tokio::task::JoinHandle<()> {
        let mut events = self.events.take().expect("origin pump already spawned");
        let outbound = Arc::clone(&self.outbound);
        let generation = self.admission.pure_facts().unwrap().session_generation;
        let registration = peer_session::WatchRegistration::new(
            &self.link_handle,
            generation,
            self.handle.clone(),
            &self.negotiated,
        );
        let origin = self.link_handle.origin_session(generation).unwrap();
        let pending_status = Arc::clone(&self.live_recovery.pending_status);
        let negotiated = self.negotiated.clone();
        tokio::spawn(async move {
            let _registration = registration;
            while let Some(event) = events.recv().await {
                match event {
                    SessionEvent::Frame(frame)
                        if matches!(frame.header, FedHeader::EffectStatusResult { .. }) =>
                    {
                        // As the session's frame handler does: status results
                        // go to whichever query is waiting for that effect.
                        let _ = cortexkit_fed_client::route_status_reply(
                            frame,
                            &negotiated,
                            &pending_status,
                        )
                        .await;
                    }
                    SessionEvent::Frame(frame) => {
                        if matches!(
                            frame.header,
                            FedHeader::Open { .. }
                                | FedHeader::Notice { .. }
                                | FedHeader::End { .. }
                                | FedHeader::SubscriptionRefused { .. }
                        ) {
                            assert!(origin.deliver(frame));
                            continue;
                        }
                        if let FedHeader::CallFrame {
                            effect,
                            kind,
                            body_omitted,
                            binary,
                            ..
                        } = frame.header
                        {
                            if !kind.is_terminal() {
                                continue;
                            }
                            let entry = outbound.lock().await.remove(&effect);
                            if let Some(entry) = entry {
                                let _ =
                                    entry.reply.send(OutboundReply::Terminal(OutboundTerminal {
                                        binary,
                                        kind,
                                        body: frame.body,
                                        body_omitted,
                                    }));
                            }
                        }
                    }
                    SessionEvent::CatalogFrame { .. }
                    | SessionEvent::ShareFrame { .. }
                    | SessionEvent::Keepalive { .. }
                    | SessionEvent::RekeyDue { .. }
                    | SessionEvent::SessionAssertion { .. }
                    | SessionEvent::AndroidSessionSignature { .. } => {}
                    SessionEvent::Closed(_) => {
                        let mut pending = outbound.lock().await;
                        let effects = std::mem::take(&mut *pending);
                        for (effect_ref, effect) in effects {
                            if effect.mutating {
                                pending.insert(effect_ref, effect);
                            } else {
                                let _ = effect.reply.send(OutboundReply::LocalError(
                                    subc_protocol::ErrorBody::new(
                                        "fed_partition".to_string(),
                                        "session to origin peer lost before terminal".to_string(),
                                    ),
                                ));
                            }
                        }
                        break;
                    }
                }
            }
        })
    }

    /// Open a second session to the same peer over a fresh transport, as a
    /// reconnect does, and point this harness's peer side at it. Status
    /// results on the new session go to the returned map. The new session is
    /// not bound to the peer admission: a test runs reconnect recovery on it
    /// directly.
    async fn reopen_session(&mut self) -> (SessionHandle, PendingStatusQueries) {
        let (mut origin_stream, mut peer_stream) = tokio::io::duplex(1 << 20);
        let pinned = [self.origin_keypair.public()];
        let (origin_noise, peer_noise) = tokio::join!(
            initiate(
                &mut origin_stream,
                std::sync::Arc::new(self.origin_keypair.clone()),
                self.peer_public
            ),
            respond(
                &mut peer_stream,
                std::sync::Arc::new(self.phone_keypair.clone()),
                &pinned
            ),
        );
        let (mut origin_noise, mut peer_noise) = (origin_noise.unwrap(), peer_noise.unwrap());
        let origin_params = params(
            "origin",
            self.store.incarnation(),
            &[FEATURE_EFFECTS_V1, fed_core::session::FEATURE_EFFECTS_V2],
            1000,
        );
        let peer_params = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 60_000);
        let (origin_negotiated, peer_negotiated) = tokio::join!(
            exchange_hello(&mut origin_stream, &mut origin_noise, &origin_params),
            exchange_hello(&mut peer_stream, &mut peer_noise, &peer_params),
        );
        let peer_negotiated = peer_negotiated.unwrap();
        let (driver, handle, events) = SessionDriver::new_with_catalog_credit_pool(
            origin_stream,
            origin_noise,
            origin_negotiated.unwrap(),
            origin_params,
            self.catalog_credit_pool.clone(),
        );
        tokio::spawn(driver.run());
        let pending = pending_status_queries();
        spawn_status_result_pump(events, Arc::clone(&pending));
        self.peer_stream = peer_stream;
        self.peer_noise = peer_noise;
        self.peer_records = RecordReader::new();
        self.peer_assembler = FrameAssembler::new(peer_negotiated.peer_max_body_bytes as usize);
        self.peer_pending.clear();
        (handle, pending)
    }

    async fn next_peer_frame(&mut self, within: Duration) -> FedFrame {
        if let Some(frame) = self.peer_pending.pop_front() {
            return frame;
        }
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let mut plaintext = Vec::new();
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            timeout(
                remaining,
                self.peer_records.recv_chunk(
                    &mut self.peer_noise,
                    &mut self.peer_stream,
                    &mut plaintext,
                ),
            )
            .await
            .expect("peer frame timed out")
            .unwrap();
            let frames = self.peer_assembler.feed(&plaintext).unwrap();
            self.peer_pending.extend(frames);
            if let Some(frame) = self.peer_pending.pop_front() {
                return frame;
            }
        }
    }

    async fn next_peer_catalog_frame(&mut self) -> FedFrame {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let frame = self
                .next_peer_frame(deadline.saturating_duration_since(tokio::time::Instant::now()))
                .await;
            if !matches!(frame.header, FedHeader::Keepalive { .. }) {
                return frame;
            }
        }
    }

    /// The next frame that is not a keepalive, for tests waiting on an
    /// origin `call`. The session sends routine keepalives on its own
    /// timer, and on a loaded machine one can reach the peer before the
    /// call does. Any other frame type is returned as-is, so the caller's
    /// `take_call` still fails loudly when the wrong frame arrives. The
    /// whole wait, keepalives included, is bounded by `within`.
    async fn next_peer_call_frame(&mut self, within: Duration) -> FedFrame {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let frame = self
                .next_peer_frame(deadline.saturating_duration_since(tokio::time::Instant::now()))
                .await;
            if !matches!(frame.header, FedHeader::Keepalive { .. }) {
                return frame;
            }
        }
    }

    async fn next_peer_non_keepalive(&mut self) -> FedFrame {
        // Keepalives run on the session's own timer. Under a paused clock the
        // runtime jumps time forward whenever it waits on blocking store work,
        // so a slow machine can see many keepalives before the data frame.
        // Bound the wait in real time, not by a keepalive count.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let frame = self.next_peer_frame(Duration::from_secs(30)).await;
            if !matches!(frame.header, FedHeader::Keepalive { .. }) {
                return frame;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "peer sent only keepalives for 30 s while a data frame was expected"
            );
        }
    }

    /// Wait for the keepalive that publishes one specific settled watermark.
    ///
    /// A bodyless keepalive may already be buffered from before the terminal
    /// was durably settled. It cannot carry the new watermark, so consume it
    /// and wait for the following publication instead of depending on task
    /// scheduling to make the first queued keepalive the right one.
    async fn wait_for_peer_watermark(&mut self, expected: &EffectRef, within: Duration) {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = self.next_peer_frame(remaining).await;
            match frame.header {
                FedHeader::Keepalive {
                    confirmed_watermark: Some(watermark),
                    ..
                } if watermark == *expected => return,
                FedHeader::Keepalive {
                    confirmed_watermark: None,
                    ..
                } => continue,
                other => panic!(
                    "expected keepalive publishing {}:{}, got {other:?}",
                    expected.incarnation, expected.seq
                ),
            }
        }
    }

    /// True when no CALL-CARRYING frame arrives within `duration`.
    ///
    /// Keepalives are excluded deliberately. The origin harness negotiates a
    /// 1s keepalive interval, so a session that stays open long enough emits
    /// one on schedule, and callers asserting "nothing was transmitted" mean
    /// no effect crossed the wire -- not that the transport went silent. An
    /// earlier version compared raw frames and failed intermittently for
    /// exactly that reason: a routine keepalive landing inside the assertion
    /// window, after a slow preamble pushed the window past the interval.
    /// Diagnosed by prediction -- a 1ms interval fails every run, 60s fails
    /// none -- rather than by assuming scheduler starvation.
    async fn no_peer_frame_for(&mut self, duration: Duration) -> bool {
        if self
            .peer_pending
            .iter()
            .any(|frame| !matches!(frame.header, FedHeader::Keepalive { .. }))
        {
            return false;
        }
        let deadline = tokio::time::Instant::now() + duration;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return true;
            }
            let mut plaintext = Vec::new();
            match timeout(
                remaining,
                self.peer_records.recv_chunk(
                    &mut self.peer_noise,
                    &mut self.peer_stream,
                    &mut plaintext,
                ),
            )
            .await
            {
                Err(_) => return true,
                Ok(Ok(_)) => {
                    let frames = self.peer_assembler.feed(&plaintext).unwrap();
                    let substantive = frames
                        .iter()
                        .any(|frame| !matches!(frame.header, FedHeader::Keepalive { .. }));
                    self.peer_pending.extend(frames);
                    if substantive {
                        return false;
                    }
                    // A keepalive is not traffic for this assertion's purpose;
                    // keep waiting out the remaining window.
                }
                Ok(Err(_)) => return true,
            }
        }
    }

    async fn no_call_for(&mut self, duration: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + duration;
        loop {
            while let Some(frame) = self.peer_pending.pop_front() {
                if matches!(frame.header, FedHeader::Call { .. }) {
                    return false;
                }
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return true;
            }

            let mut plaintext = Vec::new();
            match timeout(
                remaining,
                self.peer_records.recv_chunk(
                    &mut self.peer_noise,
                    &mut self.peer_stream,
                    &mut plaintext,
                ),
            )
            .await
            {
                Err(_) => return true,
                Ok(Ok(_)) => {
                    let frames = self.peer_assembler.feed(&plaintext).unwrap();
                    self.peer_pending.extend(frames);
                }
                Ok(Err(_)) => return true,
            }
        }
    }

    async fn send_peer_bye(&mut self, code: &str) {
        let header = serde_json::to_vec(&serde_json::json!({
            "type": "bye",
            "code": code,
        }))
        .unwrap();
        let frame = encode_frame(&header, &[]).unwrap();
        self.peer_noise
            .send_all(&mut self.peer_stream, &frame)
            .await
            .unwrap();
    }

    async fn wait_for_peer_bye(&mut self, expected: &str, within: Duration) {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = self.next_peer_frame(remaining).await;
            match frame.header {
                FedHeader::Bye { code, .. } if code == expected => return,
                FedHeader::Keepalive { .. } => continue,
                other => panic!("expected bye {expected}, got {other:?}"),
            }
        }
    }

    async fn send_call_body(&mut self, seq: u64, body: Vec<u8>) {
        self.send_call_to_module(seq, "remote", body).await;
    }

    async fn send_call_to_module(&mut self, seq: u64, module: &str, body: Vec<u8>) {
        let header = call_header(
            INC_B,
            seq,
            module,
            Some(&CallSurface::Tool),
            Some(false),
            None,
            30_000,
        );
        let frame = encode_frame(&header, &body).unwrap();
        self.peer_noise
            .send_all(&mut self.peer_stream, &frame)
            .await
            .unwrap();
    }

    async fn send_mutating_call(&mut self, effect: &EffectRef) {
        self.send_mutating_call_with_deadline(effect, 30_000).await;
    }

    async fn send_mutating_call_with_deadline(&mut self, effect: &EffectRef, deadline_ms: u64) {
        let header = call_header(
            &effect.incarnation,
            effect.seq,
            "remote",
            Some(&CallSurface::Tool),
            Some(true),
            None,
            deadline_ms,
        );
        let frame = encode_frame(&header, &call_body("mutate")).unwrap();
        self.peer_noise
            .send_all(&mut self.peer_stream, &frame)
            .await
            .unwrap();
    }

    async fn send_catalog(&mut self, generation: u64, body: Vec<u8>) {
        let frame = encode_frame(&catalog_header(generation), &body).unwrap();
        self.peer_noise
            .send_all(&mut self.peer_stream, &frame)
            .await
            .unwrap();
    }

    async fn send_confirmed_watermark(&mut self, watermark: &EffectRef) {
        let header = fed_core::session::keepalive_header(Some(watermark));
        self.peer_noise
            .send_all(&mut self.peer_stream, &encode_frame(&header, &[]).unwrap())
            .await
            .unwrap();
    }

    async fn send_terminal(&mut self, effect: &EffectRef, kind: &str, body: Vec<u8>) {
        let header = call_frame_header(&effect.incarnation, effect.seq, kind, false, true, false);
        let frame = encode_frame(&header, &body).unwrap();
        self.peer_noise
            .send_all(&mut self.peer_stream, &frame)
            .await
            .unwrap();
    }

    fn spawn_production_session(
        &self,
        session: PeerSession,
        events: mpsc::Receiver<SessionEvent>,
    ) -> tokio::task::JoinHandle<CloseReason> {
        let driver_abort = self.driver_task.abort_handle();
        tokio::spawn(async move {
            let reason = session.run(events).await;
            driver_abort.abort();
            reason
        })
    }

    /// End the harness explicitly. Dropping it does the same; this name
    /// only marks the end of a test's use of the harness.
    fn cleanup(self) {
        drop(self);
    }
}
