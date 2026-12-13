
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn roster_retry_recovers_when_predecessor_is_unchanged() {
        let (root, shared) = catalog_test_shared("roster-retry-liveness", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router.clone());
        let peer = DeviceKeypair::generate().unwrap().public();
        seed_org_member(&shared, peer, 1);

        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );
        advance_one_roster_retry(&runtime.router).await;

        let recovered = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(recovered.membership_epoch, Some(2));
        assert!(matches!(
            recovered.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        ));
        assert_eq!(shared.roster.entry(peer), Some(recovered));
        assert!(router.inner.roster_retries.lock().unwrap().is_empty());
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn newer_failed_roster_transition_runs_after_active_retry() {
        let (root, shared) = catalog_test_shared("roster-retry-follow-up", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router.clone());
        let peer = DeviceKeypair::generate().unwrap().public();
        seed_org_member(&shared, peer, 1);

        let store_for_hook = Arc::clone(&shared.store);
        shared
            .store
            .fault_hooks()
            .arm_callback(FaultPoint::RosterCommit, move || {
                store_for_hook.fault_hooks().arm(FaultPoint::RosterCommit)
            });
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 3,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );

        advance_one_roster_retry(&runtime.router).await;
        advance_one_roster_retry(&runtime.router).await;

        let recovered = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(recovered.membership_epoch, Some(3));
        assert!(matches!(
            recovered.provenance,
            Provenance::OrgGrant(OrgMembership::Dissolved)
        ));
        assert_eq!(shared.roster.entry(peer), Some(recovered));
        assert!(router.inner.roster_retries.lock().unwrap().is_empty());
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn roster_retry_coalesces_the_transitions_of_one_write_outage() {
        let (root, shared) = catalog_test_shared("roster-retry-three-transition-chain", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router.clone());
        let peer = DeviceKeypair::generate().unwrap().public();
        let initial = seed_org_member(&shared, peer, 1);

        let store_for_second = Arc::clone(&shared.store);
        let store_for_third = Arc::clone(&shared.store);
        shared
            .store
            .fault_hooks()
            .arm_callback(FaultPoint::RosterCommit, move || {
                store_for_second
                    .fault_hooks()
                    .arm_callback(FaultPoint::RosterCommit, move || {
                        store_for_third.fault_hooks().arm(FaultPoint::RosterCommit)
                    });
            });
        for (new_epoch, reason) in [
            (2, EpochPushReason::Revoked),
            (3, EpochPushReason::Revoked),
            (4, EpochPushReason::OrgDissolved),
        ] {
            assert_eq!(
                runtime
                    .apply_epoch_push(
                        peer,
                        EpochPushClaims {
                            org: "org".into(),
                            account: "account".into(),
                            new_epoch,
                            reason,
                        },
                    )
                    .await,
                EpochPushDisposition::Refused
            );
        }

        {
            // The active retry owns epoch 2. Epochs 3 and 4 observed the same
            // durable row, so epoch 4 replaces epoch 3 in the queue.
            let retries = router.inner.roster_retries.lock().unwrap();
            let queued = retries.get(&peer).expect("active retry queue");
            assert_eq!(queued.len(), 1);
            let only = queued.front().unwrap();
            assert_eq!(only.expected_predecessor.as_ref(), Some(&initial));
            assert_eq!(only.desired.membership_epoch, Some(4));
        }

        advance_one_roster_retry(&runtime.router).await;
        advance_one_roster_retry(&runtime.router).await;

        let recovered = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(recovered.membership_epoch, Some(4));
        // Epoch 2 was applied on the initial row, then epoch 4 chained onto it;
        // the coalesced epoch 3 never became a durable row.
        assert_eq!(recovered.roster_version, initial.roster_version + 2);
        assert!(matches!(
            recovered.provenance,
            Provenance::OrgGrant(OrgMembership::Dissolved)
        ));
        assert_eq!(shared.roster.entry(peer), Some(recovered));
        assert!(router.inner.roster_retries.lock().unwrap().is_empty());
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn roster_retry_does_not_chain_a_different_durable_predecessor() {
        let (root, shared) = catalog_test_shared("roster-retry-unrelated-predecessor", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router.clone());
        let peer = DeviceKeypair::generate().unwrap().public();
        let initial = seed_org_member(&shared, peer, 1);

        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 3,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        let unrelated_predecessor = shared.store.roster_entry(peer).unwrap().unwrap();
        assert_ne!(unrelated_predecessor, initial);

        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 4,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );
        {
            let retries = router.inner.roster_retries.lock().unwrap();
            let queued = retries.get(&peer).expect("active retry queue");
            assert_eq!(queued.len(), 1);
            assert_eq!(
                queued.front().unwrap().expected_predecessor.as_ref(),
                Some(&unrelated_predecessor)
            );
        }
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 5,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        let unrelated_winner = shared.store.roster_entry(peer).unwrap().unwrap();

        advance_one_roster_retry(&runtime.router).await;
        advance_one_roster_retry(&runtime.router).await;

        assert_eq!(
            shared.store.roster_entry(peer).unwrap(),
            Some(unrelated_winner.clone())
        );
        assert_eq!(shared.roster.entry(peer), Some(unrelated_winner));
        assert!(router.inner.roster_retries.lock().unwrap().is_empty());
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn epoch_push_reason_mapping_and_epoch_fence_are_exhaustive() {
        let (root, shared) = catalog_test_shared("epoch-push-reasons", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let revoked_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            runtime
                .apply_epoch_push(
                    revoked_peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "acct".into(),
                        new_epoch: 4,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert!(matches!(
            shared
                .store
                .roster_entry(revoked_peer)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        ));
        assert_eq!(
            runtime
                .apply_epoch_push(
                    revoked_peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "acct".into(),
                        new_epoch: 4,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Idempotent
        );
        assert_eq!(
            runtime
                .apply_epoch_push(
                    revoked_peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "acct".into(),
                        new_epoch: 3,
                        reason: EpochPushReason::Compromised,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );

        let compromised_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            runtime
                .apply_epoch_push(
                    compromised_peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "acct-compromised".into(),
                        new_epoch: 5,
                        reason: EpochPushReason::Compromised,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        // Org-scoped: the membership is fenced at Tombstoned severity, and NO
        // device-global tombstone is minted. See
        // `no_epoch_push_reason_mints_a_device_global_tombstone` for why the
        // device half moved to the owning account's lifecycle authority.
        assert!(!shared.store.rdv_is_tombstoned(compromised_peer).unwrap());
        assert!(matches!(
            shared
                .store
                .roster_entry(compromised_peer)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Tombstoned)
        ));

        let dissolved_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            runtime
                .apply_epoch_push(
                    dissolved_peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "acct-2".into(),
                        new_epoch: 8,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            runtime
                .ingest_org_grant(
                    dissolved_peer,
                    "org".into(),
                    "acct-2".into(),
                    8,
                    "grant-8".into(),
                    100,
                )
                .await,
            EpochPushDisposition::Refused
        );
        assert_eq!(
            runtime
                .ingest_org_grant(
                    dissolved_peer,
                    "org".into(),
                    "acct-2".into(),
                    9,
                    "grant-9".into(),
                    100,
                )
                .await,
            EpochPushDisposition::Applied
        );
        assert!(matches!(
            shared
                .store
                .roster_entry(dissolved_peer)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        ));
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }
    #[cfg(test)]
    async fn apply_epoch_push_for(
        runtime: &RendezvousRuntime,
        peer: PublicKey,
        account: &str,
        new_epoch: u64,
        reason: EpochPushReason,
    ) -> EpochPushDisposition {
        runtime
            .apply_epoch_push(
                peer,
                EpochPushClaims {
                    org: "org".into(),
                    account: account.into(),
                    new_epoch,
                    reason,
                },
            )
            .await
    }
    #[cfg(test)]
    fn stored_membership(shared: &Arc<Shared>, peer: PublicKey) -> (Option<u64>, Provenance) {
        let entry = shared.store.roster_entry(peer).unwrap().unwrap();
        (entry.membership_epoch, entry.provenance)
    }
    #[cfg(test)]
    #[tokio::test]
    async fn epoch_push_severity_is_a_monotone_high_water_mark() {
        let (root, shared) = catalog_test_shared("epoch-push-severity", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);

        // REQUIRED NEGATIVE: compromised@7 then revoked@8. The weaker later push
        // legitimately advances the epoch (a re-invite inserted a fresh grant row
        // that was then kicked), but it must NOT downgrade the remediation from
        // Tombstoned to Suspended. MUTATION CHECK: replacing the severity maximum
        // in apply_epoch_push with a direct assignment from claims.reason makes
        // this assertion red (membership becomes Suspended).
        let downgraded_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                downgraded_peer,
                "acct",
                7,
                EpochPushReason::Compromised
            )
            .await,
            EpochPushDisposition::Applied
        );
        // Org-scoped, so no device tombstone. The severity high-water mark below
        // is what this test is about, and it lives entirely in the roster.
        assert!(!shared.store.rdv_is_tombstoned(downgraded_peer).unwrap());
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                downgraded_peer,
                "acct",
                8,
                EpochPushReason::Revoked
            )
            .await,
            EpochPushDisposition::Applied
        );
        let (epoch, provenance) = stored_membership(&shared, downgraded_peer);
        assert_eq!(epoch, Some(8), "epoch freshness must still advance");
        assert!(
            matches!(provenance, Provenance::OrgGrant(OrgMembership::Tombstoned)),
            "a weaker later push must not undo the stronger compromise remediation: {provenance:?}"
        );
        assert!(
            !shared.store.rdv_is_tombstoned(downgraded_peer).unwrap(),
            "remediation lands on the membership throughout: the severity ratchet \
             lives in the roster, and no epoch push reaches the device key"
        );

        // Upgrade path: revoked@4 then compromised@5 ratchets up to Tombstoned.
        let upgraded_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                upgraded_peer,
                "acct-up",
                4,
                EpochPushReason::Revoked
            )
            .await,
            EpochPushDisposition::Applied
        );
        assert!(matches!(
            stored_membership(&shared, upgraded_peer).1,
            Provenance::OrgGrant(OrgMembership::Suspended)
        ));
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                upgraded_peer,
                "acct-up",
                5,
                EpochPushReason::Compromised
            )
            .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            stored_membership(&shared, upgraded_peer),
            (Some(5), Provenance::OrgGrant(OrgMembership::Tombstoned))
        );

        // Terminal: dissolved@6 stays Dissolved against a later compromised@7 and
        // revoked@8; nothing downgrades a dissolution.
        let dissolved_peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                dissolved_peer,
                "acct-dis",
                6,
                EpochPushReason::OrgDissolved
            )
            .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                dissolved_peer,
                "acct-dis",
                7,
                EpochPushReason::Compromised
            )
            .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            apply_epoch_push_for(
                &runtime,
                dissolved_peer,
                "acct-dis",
                8,
                EpochPushReason::Revoked
            )
            .await,
            EpochPushDisposition::Applied
        );
        assert_eq!(
            stored_membership(&shared, dissolved_peer),
            (Some(8), Provenance::OrgGrant(OrgMembership::Dissolved))
        );

        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }
    /// An org grant may only act WITHIN its own recorded authority domain.
    ///
    /// Fences the authority-domain guard, hardened while no inbound message can
    /// promote a peer to `Member`, so that adding such a message cannot create a
    /// cross-org clear window. The first refusal below is the defect that
    /// prompted the guard: without it, a strictly-newer grant from ANY org
    /// promoted the peer to `Member`, so one org could clear another org's
    /// fence.
    ///
    /// The positive control is not optional. Every refusal here is satisfied by
    /// an implementation that refuses every grant -- which is a total inability
    /// to admit org membership, i.e. an outage wearing the shape of a correct
    /// fence.
    #[cfg(test)]
    #[tokio::test]
    async fn an_org_grant_acts_only_within_its_recorded_authority_domain() {
        let (root, shared) = catalog_test_shared("org-grant-authority-domain", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);

        let grant = |peer, org: &str, account: &str, epoch, grant_ref: &str| {
            let runtime = &runtime;
            let (org, account, grant_ref) =
                (org.to_string(), account.to_string(), grant_ref.to_string());
            async move {
                runtime
                    .ingest_org_grant(peer, org, account, epoch, grant_ref, 200)
                    .await
            }
        };

        // No recorded entry: the first signed org grant may be admitted.
        let fresh = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            grant(fresh, "org-a", "acct-a", 5, "grant-5").await,
            EpochPushDisposition::Applied,
            "a peer with no recorded entry may accept its first org grant"
        );

        // THE DEFECT: a strictly-newer grant from a DIFFERENT org must not clear
        // the authority recorded by org A. This returned Applied before the guard.
        assert_eq!(
            grant(fresh, "org-b", "acct-a", 6, "grant-6").await,
            EpochPushDisposition::Refused,
            "a foreign org must not supersede, at a higher epoch or any epoch"
        );

        // Same org, different account: also outside the recorded domain.
        assert_eq!(
            grant(fresh, "org-a", "acct-other", 6, "grant-6").await,
            EpochPushDisposition::Refused,
            "a foreign account must not supersede even within the same org"
        );

        // POSITIVE CONTROL: the recorded domain, strictly newer, still promotes.
        // Without this the three refusals above are satisfied by a build that
        // admits no org grant at all.
        assert_eq!(
            grant(fresh, "org-a", "acct-a", 6, "grant-6").await,
            EpochPushDisposition::Applied,
            "a strictly newer grant within the recorded org/account must promote"
        );
        assert!(matches!(
            shared
                .store
                .roster_entry(fresh)
                .unwrap()
                .unwrap()
                .provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        ));

        // A LOCAL entry is a different authority, not a weaker one. It carries no
        // membership epoch, so before the guard it skipped every epoch branch and
        // fell into the unconditional Member mint -- an org grant silently
        // overwriting locally-paired trust.
        let local = DeviceKeypair::generate().unwrap().public();
        shared
            .store
            .roster_commit(local, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        assert_eq!(
            grant(local, "org-a", "acct-a", 9, "grant-9").await,
            EpochPushDisposition::Refused,
            "an org grant must never overwrite local trust, at any epoch"
        );
        assert!(
            matches!(
                shared
                    .store
                    .roster_entry(local)
                    .unwrap()
                    .unwrap()
                    .provenance,
                Provenance::Local(LocalTrust::Verified)
            ),
            "the local entry must be untouched by the refused grant"
        );

        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    /// NO epoch push reason mints a device-global tombstone -- `compromised`
    /// lands on the org membership, and its whole effect is that hard fence.
    ///
    /// SCOPE CAVEAT: "lands on the membership" is not yet "org-scoped". The
    /// fence it latches is the process-global `hard_fenced` flag published to
    /// every peer, and it is monotone with no clear path, so it is not
    /// recoverable today. Per-org fencing and recovery are still to come; this
    /// test pins only that the DEVICE key is out of reach.
    ///
    /// This test previously asserted the OPPOSITE (a permanent, unsupersedable
    /// device tombstone) and was correct about T1 mechanics while wrong about
    /// authority. The account service's compromise endpoint authorizes only the
    /// caller as an admin of the org named in the path, so any active admin of
    /// an org can mint `compromised` naming an arbitrary member account, with no
    /// target-side authority. Mapping that to a device tombstone
    /// made an org role sufficient to permanently brick a member's daemon --
    /// including for every other org and for its own owning account.
    ///
    /// The invariant that a genuinely compromised transport key must stay fenced
    /// is unchanged; what changed is WHO may assert it. That authority is the
    /// owning account's device lifecycle (`/v1/device/revoke` -> worker-signed
    /// tombstone -> the `rdv_control.rs` mint site), which this test deliberately
    /// does not touch.
    #[cfg(test)]
    #[tokio::test]
    async fn no_epoch_push_reason_mints_a_device_global_tombstone() {
        let (root, shared) = catalog_test_shared("epoch-push-no-device-tombstone", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);
        let peer = DeviceKeypair::generate().unwrap().public();

        assert_eq!(
            apply_epoch_push_for(&runtime, peer, "acct", 4, EpochPushReason::Revoked).await,
            EpochPushDisposition::Applied
        );
        assert!(
            !shared.store.rdv_is_tombstoned(peer).unwrap(),
            "a revoked push lands on the membership and mints no device tombstone"
        );

        // The correction: `compromised` lands on the membership too. An org admin can mint
        // this for an arbitrary member account with no target-side authority, so
        // a device-global effect here would let an org role brick a member's
        // daemon for every other org and for its own owning account.
        assert_eq!(
            apply_epoch_push_for(&runtime, peer, "acct", 5, EpochPushReason::Compromised).await,
            EpochPushDisposition::Applied
        );
        assert!(
            !shared.store.rdv_is_tombstoned(peer).unwrap(),
            "a compromised push must NOT mint a device-global tombstone -- device \
             revocation is the owning account's lifecycle authority, not an org's"
        );

        // POSITIVE CONTROL, and the half that must not regress: the owning
        // account's device-lifecycle path still tombstones. Without this the
        // assertions above are satisfied by a build that cannot tombstone at all,
        // which would be a silently disabled revocation fence rather than a
        // correctly scoped one.
        runtime
            .apply_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: peer.to_hex(),
                enrollment_id: "enrollment-lifecycle".to_string(),
                generation: DecimalString::from(7u64),
                supersession_generation: Some(DecimalString::from(7u64)),
                issued_at_ms: DecimalString::from(1u64),
            })
            .await;
        assert!(
            shared.store.rdv_is_tombstoned(peer).unwrap(),
            "the worker-signed device lifecycle tombstone must still fence the peer"
        );

        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn epoch_push_equal_epoch_conflict_keeps_the_stronger_remediation() {
        let (root, shared) = catalog_test_shared("epoch-push-equal-epoch", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);

        // revoked@9 applied, then compromised@9: a differing reason at the same
        // epoch is producer/conflict evidence. The stronger severity wins, the
        // disposition is non-error (so the control session cannot poison-loop),
        // and the epoch is unchanged.
        let peer = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            apply_epoch_push_for(&runtime, peer, "acct", 9, EpochPushReason::Revoked).await,
            EpochPushDisposition::Applied
        );
        let upgrade =
            apply_epoch_push_for(&runtime, peer, "acct", 9, EpochPushReason::Compromised).await;
        assert_ne!(
            upgrade,
            EpochPushDisposition::Refused,
            "an equal-epoch stronger reason must not be refused"
        );
        assert_eq!(
            stored_membership(&shared, peer),
            (Some(9), Provenance::OrgGrant(OrgMembership::Tombstoned))
        );

        // A weaker reason at the same epoch is an acknowledged no-op that keeps the
        // stronger remediation: still non-error, still Tombstoned, still epoch 9.
        let keep = apply_epoch_push_for(&runtime, peer, "acct", 9, EpochPushReason::Revoked).await;
        assert_ne!(
            keep,
            EpochPushDisposition::Refused,
            "an equal-epoch weaker reason must not be refused"
        );
        assert_eq!(
            stored_membership(&shared, peer),
            (Some(9), Provenance::OrgGrant(OrgMembership::Tombstoned))
        );

        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn epoch_push_does_not_touch_a_local_trust_entry() {
        let (root, shared) = catalog_test_shared("epoch-push-local-trust", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router);

        // A locally-verified peer does not belong to the org an epoch push revokes,
        // so the push (and the severity maximum) must leave local trust untouched
        // rather than leaking into an org downgrade.
        let local_peer = DeviceKeypair::generate().unwrap().public();
        let committed = shared
            .store
            .roster_commit_with_exposure(local_peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap()
            .0;
        shared.roster.publish(local_peer, committed);

        let disposition = apply_epoch_push_for(
            &runtime,
            local_peer,
            "acct",
            5,
            EpochPushReason::Compromised,
        )
        .await;
        assert_ne!(
            disposition,
            EpochPushDisposition::Refused,
            "a misdirected epoch push is acknowledged, not refused"
        );
        assert!(
            matches!(
                stored_membership(&shared, local_peer).1,
                Provenance::Local(LocalTrust::Verified)
            ),
            "local trust must be unaffected by an org epoch push"
        );

        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn roster_invalidation_withdraws_cached_providers() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        link.reconcile_providers(1, vec![provider_reconcile_test_module()])
            .await;
        assert_eq!(harness.admission.provider_count(), 1);

        let revoked = RosterEntry::local(LocalTrust::Revoked, 2);
        harness.admission.publish_roster_downgrade(revoked.clone());
        link.invalidate_roster(revoked).await;
        tokio::time::timeout(Duration::from_secs(30), async {
            while harness.admission.provider_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("roster invalidation left a provider generation draining");
        link.with_provider_set(|providers| {
            assert!(!providers.roster.1);
            assert_eq!(providers.roster.0, 2);
            assert!(providers.providers.is_empty());
        });
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn class_a_rejects_the_whole_catalog_before_provider_mutation() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let incumbent = provider_catalog_body(vec![provider_catalog_module(
            "incumbent".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        link.process_catalog(
            link.admission
                .session_generation()
                .expect("test catalog processing requires a live session"),
            1,
            &incumbent,
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        assert_eq!(link.provider_registration_attempts(), 1);

        let oversized = provider_catalog_body(
            (0..=crate::reexport::CLASS_A_MODULES_PER_PEER)
                .map(|index| {
                    provider_catalog_module(
                        format!("candidate-{index}"),
                        serde_json::json!({"type": "object"}),
                    )
                })
                .collect(),
        );
        let error = link
            .process_catalog(
                link.admission
                    .session_generation()
                    .expect("test catalog processing requires a live session"),
                1,
                &oversized,
            )
            .await
            .unwrap_err();
        assert!(error.contains("modules_per_peer"));
        link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(1));
            assert!(providers.providers.contains_key("incumbent"));
            assert_eq!(providers.providers.len(), 1);
        });
        assert_eq!(
            link.provider_registration_attempts(),
            1,
            "a Class A violation must not apply a truncated candidate"
        );
        link.teardown_providers().await;
        harness.cleanup();
    }
    #[cfg(test)]
    async fn assert_terminal_fence_reaches_wire_and_refuses_queued_call(
        command: PeerControl,
        expected_bye: &'static str,
        effect_seq: u64,
    ) {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, driver_events, dispatch, _link) = harness.peer_session(None, None);
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let (session_events, queued, release, bridge) = hold_first_call_event(driver_events);
        let session_task = harness.spawn_production_session(session, session_events);
        let (control_tx, control_rx) = mpsc::channel(1);
        let control = PeerControlHandle { tx: control_tx };
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (manager, active) = snapshot_manager_for_test(
            PeerRuntime {
                shared,
                peer,
                origin: PeerOrigin::StaticProfile,
                admission: Arc::clone(&harness.admission),
                mutating_lane: Arc::clone(&harness.lane),
                accepted_rx,
                control_rx,
            },
            harness.handle.clone(),
            harness.negotiated.clone(),
            session_task,
        );
        let manager_task = tokio::spawn(apply_one_snapshot_control(manager, active));
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: effect_seq,
        };

        harness.send_mutating_call(&effect).await;
        timeout(Duration::from_secs(30), queued)
            .await
            .expect("the driver did not decode the queued mutation")
            .unwrap();
        control.send(command).await;
        harness
            .wait_for_peer_bye(expected_bye, Duration::from_secs(30))
            .await;
        release.send(()).unwrap();

        assert!(timeout(Duration::from_secs(30), manager_task)
            .await
            .expect("terminal fence did not close the session")
            .unwrap());
        bridge.await.unwrap();
        assert_eq!(
            harness
                .store
                .ledger_lookup(&harness.peer_fp, &effect)
                .unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true,
            },
            "a call queued behind terminal admission closure must never execute"
        );
        assert_eq!(dispatch.dispatched_calls(), 0);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn remote_tombstone_bye_reaches_wire_before_fence_and_refuses_queued_call() {
        assert_terminal_fence_reaches_wire_and_refuses_queued_call(
            PeerControl::Tombstone,
            RECIPIENT_TOMBSTONED_BYE,
            43,
        )
        .await;
    }
    #[cfg(test)]
    #[tokio::test]
    async fn local_membership_fence_bye_reaches_wire_and_refuses_queued_call() {
        assert_terminal_fence_reaches_wire_and_refuses_queued_call(
            PeerControl::LocalMembershipChanged { hard_fence: true },
            SENDER_MEMBERSHIP_FENCED_BYE,
            44,
        )
        .await;
    }
    #[cfg(test)]
    fn hold_test_inbound_dispatch(admission: &Arc<PeerAdmission>) -> InboundDispatchGuard {
        let (generation, authority_generation) = {
            let state = admission
                .state
                .lock()
                .expect("peer admission lock poisoned");
            (state.session_generation, state.authority_generation)
        };
        admission
            .inbound_permit(generation, authority_generation)
            .expect("active test session must issue an inbound permit")
            .admit_dispatch()
            .expect("active test session must admit a dispatch")
    }
    #[cfg(test)]
    fn latch_test_local_membership(harness: &Harness, hard_fence: bool) {
        let trust = if hard_fence {
            LocalTrust::Revoked
        } else {
            LocalTrust::Pending
        };
        let entry = RosterEntry::local(trust, 2);
        assert!(harness
            .admission
            .local_membership
            .latch_downgrade(entry, hard_fence)
            .is_some());
        harness
            .admission
            .publish_local_membership_downgrade(hard_fence);
        assert_eq!(
            harness.admission.soft_membership_refused(),
            !hard_fence,
            "test downgrade severity must match the closure path"
        );
    }
    #[cfg(test)]
    fn install_inline_refusal_pressure(session: &PeerSession) {
        *session
            .inline_forwarder_output_prefill
            .lock()
            .expect("inline forwarder output prefill lock poisoned") = (0
            ..FORWARDER_OUTPUT_CHANNEL_CAPACITY)
            .map(|offset| OutboundCallFrame {
                binary: false,
                effect: EffectRef {
                    incarnation: INC_B.to_string(),
                    seq: 10_000 + offset as u64,
                },
                kind: "error",
                body: Vec::new(),
                body_omitted: false,
                wire_handoff: None,
                pending_audit: None,
            })
            .collect();
    }
    #[cfg(test)]
    fn install_mutating_test_catalog(session: &PeerSession) {
        let catalog = LocalCatalog {
            outbound_projection_revision: None,
            phone_declarations: Default::default(),
            operation_metadata: Default::default(),
            drain_offers: None,
            sharing: Default::default(),
            generation: 1,
            modules: vec![fed_core::catalog::LocalModule {
                module_id: "remote".to_string(),
                management_concurrency: fed_core::catalog::WireConcurrency::Serial,
                operation_payload: Default::default(),
                operation_delivery: Default::default(),
                module_version: "1".to_string(),
                concurrency: Some(fed_core::catalog::WireConcurrency::Serial),
                tools: vec![fed_core::catalog::LocalTool {
                    name: "mutate".to_string(),
                    description: None,
                    execution_mode: WireExecutionMode::Mutating,
                    schema: serde_json::json!({"type": "object"}),
                }],
                management: None,
            }],
        };
        session
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(catalog.with_test_registrations()))));
    }
    #[cfg(test)]
    async fn observed_soft_membership_terminal_and_bye() -> (FedFrame, FedFrame) {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, dispatch, _link) = harness.peer_session(None, None);
        let response_body = br#"{"completed":true}"#.to_vec();
        dispatch.set_scripted_outcome(DispatchOutcome::Response {
            body: response_body.clone(),
            binary: false,
        });

        let (handoff_entered_tx, handoff_entered_rx) = oneshot::channel();
        let (handoff_release_tx, handoff_release_rx) = oneshot::channel();
        *session
            .forwarder_output_wait
            .lock()
            .expect("forwarder output wait lock poisoned") = Some(TestStageWait {
            entered: handoff_entered_tx,
            release: handoff_release_rx,
        });
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let session_task = harness.spawn_production_session(session, events);
        let (control_tx, control_rx) = mpsc::channel(1);
        let control = PeerControlHandle { tx: control_tx };
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (manager, active) = snapshot_manager_for_test(
            PeerRuntime {
                shared,
                peer,
                origin: PeerOrigin::StaticProfile,
                admission: Arc::clone(&harness.admission),
                mutating_lane: Arc::clone(&harness.lane),
                accepted_rx,
                control_rx,
            },
            harness.handle.clone(),
            harness.negotiated.clone(),
            session_task,
        );
        let manager_task = tokio::spawn(apply_one_snapshot_control(manager, active));
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 46,
        };

        harness.send_mutating_call(&effect).await;
        // Anti-hang bound only: the call reaches the handoff after its ledger
        // commits, which take seconds on a loaded build server.
        timeout(Duration::from_secs(30), handoff_entered_rx)
            .await
            .expect("completed terminal never reached the session handoff")
            .unwrap();
        assert!(
            !harness.admission.drain_quiescent(),
            "membership drain must remain live while the terminal is short of SessionHandle"
        );

        latch_test_local_membership(&harness, false);
        control
            .send(PeerControl::LocalMembershipChanged { hard_fence: false })
            .await;
        handoff_release_tx.send(()).unwrap();

        // The session's own keepalive timer can put a keepalive on the wire
        // ahead of either frame on a loaded machine; skip only keepalives.
        let terminal = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        let bye = harness.next_peer_call_frame(Duration::from_secs(30)).await;
        assert!(timeout(Duration::from_secs(30), manager_task)
            .await
            .expect("soft membership close left the manager running")
            .unwrap());
        assert!(matches!(
            harness.store.ledger_lookup(&harness.peer_fp, &effect).unwrap(),
            LedgerAnswer::Recorded { ref body, .. } if body == &response_body
        ));
        harness.cleanup();
        (terminal, bye)
    }
    #[cfg(test)]
    #[tokio::test]
    async fn full_output_refusal_reaches_wire_before_soft_membership_bye() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, dispatch, _link) = harness.peer_session(None, None);
        dispatch.enable_scripted_target_pins();
        install_mutating_test_catalog(&session);
        install_inline_refusal_pressure(&session);
        let execution_budget = Arc::clone(&session.link.execution_budget);
        let available_execution_permits = execution_budget.available_permits();
        let (handoff_entered_tx, handoff_entered_rx) = oneshot::channel();
        let (handoff_release_tx, handoff_release_rx) = oneshot::channel();
        *session
            .forwarder_output_wait
            .lock()
            .expect("forwarder output wait lock poisoned") = Some(TestStageWait {
            entered: handoff_entered_tx,
            release: handoff_release_rx,
        });
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let session_task = harness.spawn_production_session(session, events);
        let (control_tx, control_rx) = mpsc::channel(1);
        let control = PeerControlHandle { tx: control_tx };
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (manager, active) = snapshot_manager_for_test(
            PeerRuntime {
                shared,
                peer,
                origin: PeerOrigin::StaticProfile,
                admission: Arc::clone(&harness.admission),
                mutating_lane: Arc::clone(&harness.lane),
                accepted_rx,
                control_rx,
            },
            harness.handle.clone(),
            harness.negotiated.clone(),
            session_task,
        );
        let manager_task = tokio::spawn(apply_one_snapshot_control(manager, active));
        let refusal_seq = 47;

        harness
            .send_call_body(refusal_seq, call_body("mutate"))
            .await;
        timeout(Duration::from_secs(30), handoff_entered_rx)
            .await
            .expect("refusal did not block behind the full terminal queue")
            .unwrap();
        assert_eq!(
            execution_budget.available_permits(),
            available_execution_permits,
            "a pre-dispatch refusal must not retain execution concurrency while enqueueing"
        );
        assert_eq!(
            harness.admission.inbound_dispatches(),
            1,
            "the blocked refusal must retain only its wire-handoff accounting"
        );

        latch_test_local_membership(&harness, false);
        control
            .send(PeerControl::LocalMembershipChanged { hard_fence: false })
            .await;
        timeout(
            Duration::from_secs(30),
            harness.admission.drain_wait_entered.notified(),
        )
        .await
        .expect("connection manager did not begin the membership drain");
        assert!(
            !manager_task.is_finished(),
            "the suspension close overtook the blocked refusal"
        );
        handoff_release_tx.send(()).unwrap();

        let mut refusal_seen = false;
        timeout(Duration::from_secs(30), async {
            loop {
                let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
                match frame.header {
                    FedHeader::CallFrame { effect, kind, .. } if effect.seq == refusal_seq => {
                        assert_eq!(kind, CallFrameKind::Error);
                        let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
                        assert_eq!(body["code"], "fed_mutability_stale");
                        refusal_seen = true;
                    }
                    FedHeader::Bye { code, .. } => {
                        assert!(
                            refusal_seen,
                            "fed_mutability_stale refusal was dropped before the suspension bye"
                        );
                        assert_eq!(code, FED_SUSPENDED_BYE);
                        break;
                    }
                    FedHeader::Catalog { .. }
                    | FedHeader::Keepalive { .. }
                    | FedHeader::CallFrame { .. } => {}
                    other => panic!("unexpected frame before suspension close: {other:?}"),
                }
            }
        })
        .await
        .expect("peer did not receive both the refusal and suspension bye");
        assert!(timeout(Duration::from_secs(30), manager_task)
            .await
            .expect("soft membership close left the manager running")
            .unwrap());
        assert_eq!(dispatch.dispatched_calls(), 0);
        assert_eq!(
            harness
                .store
                .ledger_lookup(
                    &harness.peer_fp,
                    &EffectRef {
                        incarnation: INC_B.to_string(),
                        seq: refusal_seq,
                    },
                )
                .unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true,
            },
            "the refused call must remain safe to retry because it never executed"
        );
        harness.cleanup();
    }
    /// Raw network writes: calls that put bytes on the wire with no deadline
    /// of their own. Each production call must sit in a function that bounds
    /// it. The same rule, with its own list, guards `fed_core::session`.
    #[cfg(test)]
    const RAW_WRITE_CALLS: &[&str] = &[
        "write_preframed_outer_record(",
        "send_plaintext(",
        ".send_all(",
    ];
    /// Byte ranges of the top-level items gated by `#[cfg(test)]` (a test
    /// module, a test-only helper or import). They never run in a production
    /// build. A top-level item ends at its first line ending in `;` or `}`
    /// when that is its own first line, else at the next line opening with
    /// `}` in column 0.
    #[cfg(test)]
    fn top_level_test_gated_ranges(source: &str) -> Vec<std::ops::Range<usize>> {
        let mut lines = source.split_inclusive('\n').scan(0usize, |offset, line| {
            let start = *offset;
            *offset += line.len();
            Some((start, line))
        });
        let mut ranges = Vec::new();
        while let Some((start, line)) = lines.next() {
            if line.trim_end() != "#[cfg(test)]" {
                continue;
            }
            let mut end = start + line.len();
            let mut item = None;
            for (line_start, line) in lines.by_ref() {
                end = line_start + line.len();
                let trimmed = line.trim();
                if !(trimmed.starts_with('#') || trimmed.starts_with("//")) {
                    item = Some(trimmed);
                    break;
                }
            }
            let Some(item) = item else {
                break;
            };
            if !(item.ends_with(';') || item.ends_with('}')) {
                for (line_start, line) in lines.by_ref() {
                    end = line_start + line.len();
                    if line.starts_with('}') {
                        break;
                    }
                }
            }
            ranges.push(start..end);
        }
        ranges
    }
    /// Every production call of a [`RAW_WRITE_CALLS`] entry in `source`, as
    /// `"function: call"`, sorted. Top-level test-gated items are skipped by
    /// extent, and a nested function by its own `#[cfg(test)]` attribute.
    #[cfg(test)]
    fn production_raw_write_sites(source: &str) -> Vec<String> {
        let gated = top_level_test_gated_ranges(source);
        let mut sites = Vec::new();
        for call in RAW_WRITE_CALLS {
            for (offset, _) in source.match_indices(call) {
                if gated.iter().any(|range| range.contains(&offset)) {
                    continue;
                }
                let fn_offset = source[..offset]
                    .rfind("fn ")
                    .expect("every raw write sits inside a named function");
                let name: String = source[fn_offset + 3..]
                    .chars()
                    .take_while(|character| character.is_alphanumeric() || *character == '_')
                    .collect();
                assert!(
                    !name.is_empty(),
                    "could not name the function containing a raw write"
                );
                let fn_line_start = source[..fn_offset].rfind('\n').map_or(0, |line| line + 1);
                let fn_gated = source[..fn_line_start]
                    .lines()
                    .rev()
                    .take_while(|line| {
                        let line = line.trim();
                        line.starts_with('#') || line.starts_with("//")
                    })
                    .any(|line| line.trim() == "#[cfg(test)]");
                if !fn_gated {
                    sites.push(format!("{name}: {call}"));
                }
            }
        }
        sites.sort();
        sites
    }
    #[cfg(test)]
    fn runtime_raw_write_sites(source: &str) -> Vec<String> {
        production_raw_write_sites(&crate::source_scan_context::production_text(source))
    }

    /// Read client production source, including files not yet wired into the crate root.
    fn fed_client_sources() -> Vec<(String, String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap();
        fed_client_sources_from(root)
    }

    fn fed_client_sources_from(root: &std::path::Path) -> Vec<(String, String)> {
        use std::path::{Path, PathBuf};

        fn walk(dir: &Path, test_dirs: &[PathBuf], files: &mut Vec<PathBuf>) {
            for entry in
                std::fs::read_dir(dir).unwrap_or_else(|err| panic!("read {}: {err}", dir.display()))
            {
                let entry = entry.unwrap();
                let kind = entry.file_type().unwrap();
                let path = entry.path();
                if kind.is_dir() {
                    if !test_dirs.contains(&path) {
                        walk(&path, test_dirs, files);
                    }
                } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
                    files.push(path);
                }
            }
        }

        let src = root.join("fed-client/src");
        let lib = std::fs::read_to_string(src.join("lib.rs")).expect("read fed-client crate root");
        let test_dirs = client_test_module_dirs(&lib)
            .into_iter()
            .map(|dir| src.join(dir))
            .collect::<Vec<_>>();
        let mut files = Vec::new();
        walk(&src, &test_dirs, &mut files);
        assert!(!files.is_empty(), "scan must read fed-client source");
        files.sort();
        files
            .into_iter()
            .map(|path| {
                let name = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let source = std::fs::read_to_string(&path)
                    .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
                (name, client_production_code(&source))
            })
            .collect()
    }

    fn client_test_module_dirs(lib: &str) -> Vec<String> {
        // Only skip a direct `*_tests/mod.rs` subtree explicitly declared as
        // a test-only module in the crate root. A directory name alone never
        // excludes production files from the scan.
        let source = crate::source_scan::without_comments(lib);
        let code = crate::source_scan::code(lib);
        top_level_test_gated_ranges(&source)
            .into_iter()
            .filter_map(|range| {
                if !code[range.clone()].starts_with("#[cfg(test)]") {
                    return None;
                }
                let item = &source[range];
                let declaration = item.lines().last()?.trim();
                if !declaration.starts_with("mod ") || !declaration.ends_with(';') {
                    return None;
                }
                let path = item.lines().find_map(|line| {
                    line.trim().strip_prefix("#[path = \"")?.strip_suffix("\"]")
                })?;
                let (dir, file) = path.split_once('/')?;
                (file == "mod.rs"
                    && dir.ends_with("_tests")
                    && dir.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
                    .then(|| dir.to_owned())
            })
            .collect()
    }

    fn client_production_code(source: &str) -> String {
        crate::source_scan::code(&crate::source_scan_context::production_text(source))
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    fn client_raw_write_sites(code: &str) -> Vec<&str> {
        let methods = ["write_all(", "write(", "write_vectored(", "flush("];
        let mut sites: Vec<&str> = RAW_WRITE_CALLS
            .iter()
            .copied()
            .filter(|call| code.contains(call))
            .collect();
        for method in methods {
            for prefix in [".", "AsyncWriteExt::"] {
                let call = format!("{prefix}{method}");
                if code.match_indices(&call).any(|(at, _)| {
                    // RwLock::write() takes no arguments and does not write to a stream.
                    (method != "write(" || !code[at + call.len()..].starts_with(')'))
                        && (method != "flush(" || !flush_is_timeout_future(code, at, &call))
                }) {
                    sites.push(method);
                }
            }
        }
        sites
    }

    // Check the immediate argument shape, not whether a timeout happens to
    // precede the write. A closure or helper can defer creating the future.
    fn flush_is_timeout_future(code: &str, at: usize, call: &str) -> bool {
        let receiver_start = if call.starts_with('.') {
            code[..at].trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_').len()
        } else {
            at
        };
        let Some(prefix) = code[..receiver_start].strip_suffix(',') else {
            return false;
        };
        let after_open = &code[at + call.len()..];
        let Some(args) = before_group_close(after_open, '(', ')') else {
            return false;
        };
        let after_flush = &after_open[args.len() + 1..];
        if !(after_flush.starts_with(')') || after_flush.starts_with(",)")) {
            return false;
        }
        let mut depth = 0;
        for (open, token) in prefix.char_indices().rev() {
            match token {
                ')' => depth += 1,
                '(' if depth == 0 => {
                    return ["timeout_at", "timeout"].into_iter().any(|name| {
                        prefix[..open].strip_suffix(name).is_some_and(|before| {
                            before.chars().next_back().is_none_or(|c| {
                                !(c.is_ascii_alphanumeric() || c == '_' || c == '.')
                            })
                        })
                    });
                }
                '(' => depth -= 1,
                _ => {}
            }
        }
        false
    }

    fn before_group_close(code: &str, open: char, close: char) -> Option<&str> {
        let mut depth = 0;
        for (at, c) in code.char_indices() {
            if c == open {
                depth += 1;
            } else if c == close {
                if depth == 0 {
                    return Some(&code[..at]);
                }
                depth -= 1;
            }
        }
        None
    }

    fn client_poison_recovery_sites(code: &str) -> Vec<&str> {
        let direct = "PoisonError::into_inner";
        let mut sites: Vec<&str> = code.match_indices(direct).map(|(_, site)| site).collect();
        for lock in [
            ".lock()",
            ".try_lock()",
            ".read()",
            ".try_read()",
            ".write()",
            ".try_write()",
        ] {
            for (at, _) in code.match_indices(lock) {
                let tail = &code[at + lock.len()..];
                for method in [".unwrap_or_else(", ".or_else(", ".map_or_else("] {
                    if let Some(body) = tail
                        .strip_prefix(method)
                        .and_then(|args| before_group_close(args, '(', ')'))
                    {
                        if body.contains(".into_inner()") {
                            sites.push(&code[at..at + lock.len() + method.len() + body.len() + 1]);
                        }
                    }
                }
                if let Some(arms) = tail
                    .strip_prefix('{')
                    .and_then(|body| before_group_close(body, '{', '}'))
                {
                    if arms.contains("Err(") && arms.contains(".into_inner()") {
                        sites.push(&code[at..at + lock.len() + arms.len() + 2]);
                    }
                }
            }
        }
        sites
    }

    #[test]
    fn fed_client_does_not_recover_poisoned_locks() {
        let fixture = "fn recover() {\n    lock.lock().unwrap_or_else(|e| { log(); e.into_inner() });\n\
            let _guard = match lock.read() { Ok(ok) => ok, Err(e) => e.into_inner() };\n\
            lock.write().unwrap_or_else(PoisonError::into_inner);\n}\n\
            #[cfg(test)]\nmod tests { fn ignored() { lock.lock().unwrap_or_else(|e| e.into_inner()); } }\n\
            fn refusal() { lock.write().ok(); reader.into_inner(); }";
        assert_eq!(
            client_poison_recovery_sites(&client_production_code(fixture)),
            [
                "PoisonError::into_inner",
                ".lock().unwrap_or_else(|e|{log();e.into_inner()})",
                ".read(){Ok(ok)=>ok,Err(e)=>e.into_inner()}",
            ]
        );

        // Name the file and recovery expression for each cache or bookkeeping
        // exception. Explain why a panic leaving that data half-updated cannot
        // let the client trust an unauthorized peer or replay an unsafe call.
        const ALLOW: &[(&str, &str)] = &[];
        let mut violations = Vec::new();
        for (path, code) in fed_client_sources() {
            for site in client_poison_recovery_sites(&code) {
                if !ALLOW.contains(&(path.as_str(), site)) {
                    violations.push(format!("{path}: {site}"));
                }
            }
        }
        assert!(
            violations.is_empty(),
            "fed-client must refuse poisoned safety locks: {violations:?}"
        );
    }

    /// The runtime writes to a peer only through bounded writers in
    /// `fed_core::session`: a driven session's outbound queue, the deadlined
    /// hello exchange, and `send_bye_bounded` for a closing bye. A raw write
    /// here lets a peer that stops reading hold its caller forever.
    #[cfg(test)]
    #[test]
    fn runtime_makes_no_raw_network_write() {
        // Planted control, checked before the real file. The expected set below
        // is empty, so a scanner that stopped matching would pass vacuously; it
        // must first find a raw write planted in a production function, and
        // skip the same write in a test-only helper and in a test module.
        let planted = "fn planted_unbounded_write(stream: &mut S) {\n    stream.send_all(&bytes);\n}\n\
                       #[cfg(test)]\nfn planted_test_helper(stream: &mut S) {\n    stream.send_all(&bytes);\n}\n\
                       #[cfg(test)]\nmod tests {\n    fn planted_test(stream: &mut S) {\n        send_plaintext(stream);\n    }\n}\n";
        assert_eq!(
            production_raw_write_sites(planted),
            vec!["planted_unbounded_write: .send_all(".to_string()],
            "the raw-write scanner must find a planted production write and skip test-only code"
        );

        let forbidden = "fn forbidden_production(stream: &mut S) { stream.send_all(&bytes); }";
        for (tests, production) in crate::source_scan_context::source_after_test_modules(forbidden)
        {
            assert!(
                runtime_raw_write_sites(&tests).is_empty(),
                "raw writes inside test modules must not be scanned"
            );
            assert_eq!(
                runtime_raw_write_sites(&production),
                vec!["forbidden_production: .send_all(".to_owned()],
                "production raw writes after test modules must remain visible"
            );
        }
        let sites = runtime_raw_write_sites(crate::runtime::SOURCE);
        let expected: Vec<String> = Vec::new();
        assert_eq!(
            sites, expected,
            "the runtime's raw network write set changed: found {sites:?}. Use a bounded \
             writer from `fed_core::session` instead (`send_bye_bounded` for a closing bye). \
             Extending this list only to make this test pass is the WRONG response by default. \
             If a write genuinely cannot be bounded, explain why at its call site and \
             deliberately extend this list."
        );

        let fixture = "fn raw() { stream.write_all(&buf); stream\n .write(&buf);\n\
            stream.write_vectored(&buf); AsyncWriteExt::flush(stream); lock.write(); }\n\
            #[cfg(test)]\nfn test_only() { stream.send_all(&buf); }";
        assert_eq!(
            client_raw_write_sites(&client_production_code(fixture)),
            ["write_all(", "write(", "write_vectored(", "flush("]
        );
        for (source, expected) in [
            ("tokio::time::timeout_at(deadline(), ws.flush()).await", &[][..]),
            ("timeout(budget, AsyncWriteExt::flush(ws),).await", &[][..]),
            ("timeout_at(deadline, async { ws.flush().await }).await", &["flush("][..]),
            ("timeout_at(deadline, relay(ws.flush())).await", &["flush("][..]),
            ("timeout_at(deadline, make_write()).await; ws.flush().await", &["flush("][..]),
        ] {
            assert_eq!(client_raw_write_sites(&client_production_code(source)), expected, "{source}");
        }
        let mut violations = Vec::new();
        for (path, code) in fed_client_sources() {
            for site in client_raw_write_sites(&code) {
                violations.push(format!("{path}: {site}"));
            }
        }
        assert!(
            violations.is_empty(),
            "fed-client has raw network writes without a deadline helper: {violations:?}"
        );
    }

    #[test]
    fn client_raw_write_guard_follows_only_test_gated_module_paths() {
        let root = std::env::temp_dir().join(format!("client-source-guard-{}", uuid::Uuid::new_v4()));
        let src = root.join("fed-client/src");
        std::fs::create_dir_all(src.join("fixture_tests/nested")).unwrap();
        std::fs::create_dir_all(src.join("ungated_tests")).unwrap();
        std::fs::write(
            src.join("lib.rs"),
            concat!(
                "#[cfg(test)]\n#[path = \"fixture_tests/mod.rs\"]\nmod fixture;\n",
                "#[path = \"ungated_tests/mod.rs\"]\nmod ungated;\n",
            ),
        )
        .unwrap();
        let forbidden = "fn raw(stream: &mut S) { stream.send_all(&bytes); }";
        std::fs::write(src.join("fixture_tests/mod.rs"), "mod nested;").unwrap();
        std::fs::write(src.join("fixture_tests/nested/mod.rs"), forbidden).unwrap();
        std::fs::write(src.join("ungated_tests/mod.rs"), forbidden).unwrap();
        std::fs::write(src.join("not_yet_wired.rs"), forbidden).unwrap();

        let mut sites = Vec::new();
        for (path, code) in fed_client_sources_from(&root) {
            sites.extend(client_raw_write_sites(&code).iter().map(|site| format!("{path}: {site}")));
        }
        std::fs::remove_dir_all(root).unwrap();
        assert_eq!(
            sites,
            [
                "fed-client/src/not_yet_wired.rs: .send_all(",
                "fed-client/src/ungated_tests/mod.rs: .send_all(",
            ]
        );
    }
    /// Whether `on_frame_inner` in `source` releases the execution permit,
    /// then attaches the wire handoff, then enters the bounded enqueue.
    #[cfg(test)]
    fn refusal_permit_released_before_enqueue(source: &str) -> bool {
        let source = crate::source_scan::code(source);
        let (_, on_frame_and_after) = source
            .split_once("async fn on_frame_inner")
            .expect("on_frame_inner source");
        let (on_frame, _) = on_frame_and_after
            .split_once("async fn on_effect_status")
            .expect("on_frame_inner source boundary");
        let permit_drop = on_frame.find("drop(permit);").expect("permit release");
        let handoff = on_frame
            .find("output.with_wire_handoff(Some(dispatch_guard))")
            .expect("refusal wire handoff");
        let enqueue = on_frame
            .find("self.enqueue_inline_forwarder_output")
            .expect("bounded inline enqueue");
        permit_drop < handoff && handoff < enqueue
    }
    #[cfg(test)]
    #[test]
    fn refusal_structure_guard_does_not_accept_comment_only_drop() {
        for decoy in [
            "// drop(permit);",
            "/* outer /* nested */ drop(permit); */",
            "let decoy = r#\"drop(permit);\"#;",
        ] {
            let late = format!("async fn on_frame_inner() {{\n{decoy}\noutput.with_wire_handoff(Some(dispatch_guard));\nself.enqueue_inline_forwarder_output();\ndrop(permit);\n}}\nasync fn on_effect_status() {{}}");
            assert!(
                !refusal_permit_released_before_enqueue(&late),
                "comment or literal cannot stand in for a permit release"
            );
        }
        let correct = "async fn on_frame_inner() {\ndrop(permit);\noutput.with_wire_handoff(Some(dispatch_guard));\nself.enqueue_inline_forwarder_output();\n}\nasync fn on_effect_status() {}";
        assert!(refusal_permit_released_before_enqueue(correct));
    }
    #[cfg(test)]
    #[test]
    fn refusal_releases_permit_before_bounded_enqueue() {
        // Planted control, checked before the real file: the permit released
        // only after the enqueue must fail the ordering.
        let planted = [
            "async fn on_frame_inner() {",
            "output.with_wire_handoff(Some(dispatch_guard))",
            "self.enqueue_inline_forwarder_output",
            "drop(permit);",
            "}",
            "async fn on_effect_status() {}",
        ]
        .join("\n");
        assert!(!refusal_permit_released_before_enqueue(&planted));

        assert!(
            refusal_permit_released_before_enqueue(crate::runtime::SOURCE),
            "execution admission must be released before a refusal enters the bounded enqueue"
        );
    }
    #[cfg(test)]
    #[tokio::test]
    async fn refusal_handoff_dropped_before_wire_does_not_leak_drain() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        let dispatch_guard = hold_test_inbound_dispatch(&harness.admission);
        let refusal = OutboundCallFrame {
            binary: false,
            effect: EffectRef {
                incarnation: INC_B.to_string(),
                seq: 48,
            },
            kind: "error",
            body: serde_json::to_vec(&serde_json::json!({
                "code": "fed_mutability_stale",
                "message": "caller mutability declaration is stale",
            }))
            .unwrap(),
            body_omitted: false,
            wire_handoff: None,
            pending_audit: None,
        }
        .with_wire_handoff(Some(dispatch_guard));
        assert!(!harness.admission.drain_quiescent());

        harness.driver_task.abort();
        timeout(Duration::from_secs(30), async {
            while !harness.driver_task.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("session driver did not stop");
        session.send_forwarder_output(refusal).await;
        let drained = timeout(
            Duration::from_secs(30),
            harness
                .admission
                .wait_for_drain(tokio::time::Instant::now() + Duration::from_millis(500)),
        )
        .await
        .expect("dropped refusal left membership drain stuck");
        assert!(
            drained,
            "wire-handoff accounting leaked when the refusal could not be sent"
        );

        drop(events);
        drop(session);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn soft_membership_drain_hands_terminal_to_wire_before_bye() {
        let (terminal, bye) = observed_soft_membership_terminal_and_bye().await;
        assert!(
            matches!(
                terminal.header,
                FedHeader::CallFrame {
                    kind: CallFrameKind::Response,
                    ..
                }
            ),
            "expected the call's response first, got {:?}",
            terminal.header
        );
        assert!(
            matches!(
                bye.header,
                FedHeader::Bye { ref code, .. } if code == FED_SUSPENDED_BYE
            ),
            "expected the suspension bye second, got {:?}",
            bye.header
        );
    }
    #[cfg(test)]
    #[tokio::test]
    async fn soft_membership_drain_sends_bye_after_terminal() {
        let (terminal, bye) = observed_soft_membership_terminal_and_bye().await;
        assert!(matches!(terminal.header, FedHeader::CallFrame { .. }));
        assert!(matches!(
            bye.header,
            FedHeader::Bye { ref code, .. } if code == FED_SUSPENDED_BYE
        ));
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn soft_membership_drain_keeps_event_channel_flowing_until_terminal_and_bye() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, dispatch, _link) = harness.peer_session(None, None);
        let response_body = br#"{"completed":true}"#.to_vec();
        dispatch.set_scripted_outcome(DispatchOutcome::Response {
            body: response_body.clone(),
            binary: false,
        });
        let dispatch_gate = dispatch.gate_dispatches();
        let dispatch_deadline_ms = session.peer.ledger_dispatch_max_ms;
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let session_task = harness.spawn_production_session(session, events);
        let (control_tx, control_rx) = mpsc::channel(1);
        let control = PeerControlHandle { tx: control_tx };
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (manager, active) = snapshot_manager_for_test(
            PeerRuntime {
                shared,
                peer,
                origin: PeerOrigin::StaticProfile,
                admission: Arc::clone(&harness.admission),
                mutating_lane: Arc::clone(&harness.lane),
                accepted_rx,
                control_rx,
            },
            harness.handle.clone(),
            harness.negotiated.clone(),
            session_task,
        );
        let manager_task = tokio::spawn(apply_one_snapshot_control(manager, active));
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 49,
        };

        harness
            .send_mutating_call_with_deadline(&effect, dispatch_deadline_ms)
            .await;
        wait_for_dispatched_calls(
            &dispatch,
            1,
            "admitted call did not enter the gated dispatch",
        )
        .await;
        latch_test_local_membership(&harness, false);
        control
            .send(PeerControl::LocalMembershipChanged { hard_fence: false })
            .await;
        timeout(
            Duration::from_secs(30),
            harness.admission.drain_wait_entered.notified(),
        )
        .await
        .expect("connection manager did not begin the membership drain");
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        const EVENT_COUNT: u64 = 512;
        for seq in 1..=EVENT_COUNT {
            harness
                .send_confirmed_watermark(&EffectRef {
                    incarnation: INC_B.to_string(),
                    seq: 10_000 + seq,
                })
                .await;
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
        }
        assert!(
            !manager_task.is_finished(),
            "the membership drain ended before its admitted terminal was released"
        );

        dispatch_gate.add_permits(1);
        let mut terminal_seen = false;
        timeout(Duration::from_secs(30), async {
            loop {
                let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
                match frame.header {
                    FedHeader::CallFrame { effect: seen, kind, .. } if seen == effect => {
                        assert_eq!(kind, CallFrameKind::Response);
                        assert_eq!(frame.body, response_body);
                        terminal_seen = true;
                    }
                    FedHeader::Bye { code, .. } => {
                        assert!(
                            terminal_seen,
                            "the suspension bye overtook the admitted terminal"
                        );
                        assert_eq!(code, FED_SUSPENDED_BYE);
                        break;
                    }
                    FedHeader::Catalog { .. }
                    | FedHeader::Keepalive { .. }
                    | FedHeader::CallFrame { .. } => {}
                    other => panic!("unexpected frame during membership drain: {other:?}"),
                }
            }
        })
        .await
        .expect("event backpressure reaped the session before the terminal and suspension bye reached the wire");
        assert!(timeout(Duration::from_secs(30), manager_task)
            .await
            .expect("soft membership close left the manager running")
            .unwrap());
        harness.cleanup();
    }
    /// A confirming keepalive that the session reads after a soft membership
    /// refusal, but before the connection manager starts its drain, meets
    /// closed serving admission. It must not queue a bye of its own: the drain
    /// still writes the admitted dispatch's terminal first, then the
    /// suspension bye.
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn confirming_keepalive_before_a_soft_membership_drain_keeps_the_terminal_first() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, dispatch, _link) = harness.peer_session(None, None);
        let response_body = br#"{"completed":true}"#.to_vec();
        dispatch.set_scripted_outcome(DispatchOutcome::Response {
            body: response_body.clone(),
            binary: false,
        });
        let dispatch_gate = dispatch.gate_dispatches();
        let dispatch_deadline_ms = session.peer.ledger_dispatch_max_ms;
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let session_task = harness.spawn_production_session(session, events);
        let (control_tx, control_rx) = mpsc::channel(1);
        let control = PeerControlHandle { tx: control_tx };
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (manager, active) = snapshot_manager_for_test(
            PeerRuntime {
                shared,
                peer,
                origin: PeerOrigin::StaticProfile,
                admission: Arc::clone(&harness.admission),
                mutating_lane: Arc::clone(&harness.lane),
                accepted_rx,
                control_rx,
            },
            harness.handle.clone(),
            harness.negotiated.clone(),
            session_task,
        );
        let manager_task = tokio::spawn(apply_one_snapshot_control(manager, active));
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 50,
        };

        harness
            .send_mutating_call_with_deadline(&effect, dispatch_deadline_ms)
            .await;
        wait_for_dispatched_calls(
            &dispatch,
            1,
            "admitted call did not enter the gated dispatch",
        )
        .await;
        latch_test_local_membership(&harness, false);
        // The session handles this before the manager hears of the change.
        harness
            .send_confirmed_watermark(&EffectRef {
                incarnation: INC_B.to_string(),
                seq: 10_001,
            })
            .await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        control
            .send(PeerControl::LocalMembershipChanged { hard_fence: false })
            .await;
        dispatch_gate.add_permits(1);
        let mut terminal_seen = false;
        timeout(Duration::from_secs(30), async {
            loop {
                let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
                match frame.header {
                    FedHeader::CallFrame { effect: seen, kind, .. } if seen == effect => {
                        assert_eq!(kind, CallFrameKind::Response);
                        terminal_seen = true;
                    }
                    FedHeader::Bye { code, .. } => {
                        assert!(
                            terminal_seen,
                            "bye {code} overtook the admitted terminal"
                        );
                        assert_eq!(code, FED_SUSPENDED_BYE);
                        break;
                    }
                    FedHeader::Catalog { .. }
                    | FedHeader::Keepalive { .. }
                    | FedHeader::CallFrame { .. } => {}
                    other => panic!("unexpected frame during membership drain: {other:?}"),
                }
            }
        })
        .await
        .expect("the terminal and the suspension bye did not reach the wire");
        assert!(timeout(Duration::from_secs(30), manager_task)
            .await
            .expect("soft membership close left the manager running")
            .unwrap());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn forwarder_drain_deadline_survives_continuously_ready_events() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, forwarder, _retention, mut outputs) = serving_path(&mut harness);
        let session = Arc::new(session);
        let held_dispatch = hold_test_inbound_dispatch(&harness.admission);
        let (event_tx, mut events) = mpsc::channel(1);
        let sent = Arc::new(AtomicUsize::new(0));
        let producer_sent = Arc::clone(&sent);
        let producer = tokio::spawn(async move {
            let mut seq = 1_u64;
            loop {
                let event = SessionEvent::Keepalive {
                    confirmed_watermark: Some(EffectRef {
                        incarnation: INC_B.to_string(),
                        seq,
                    }),
                    confirmed_effects: None,
                };
                if event_tx.send(event).await.is_err() {
                    break;
                }
                producer_sent.fetch_add(1, AtomicOrdering::SeqCst);
                seq += 1;
            }
        });
        let drain_for = Duration::from_secs(1);
        // This test pauses tokio's clock, so `advance(drain_for)` moves the
        // deadline directly and the elapsed-time bound below is exact rather
        // than dependent on how loaded the machine is.
        let started = tokio::time::Instant::now();
        let drain_session = Arc::clone(&session);
        let drain_forwarder = Arc::clone(&forwarder);
        let drain_task = tokio::spawn(async move {
            drain_session
                .drain_forwarder_outputs_until(
                    &drain_forwarder,
                    &mut outputs,
                    &mut events,
                    started + drain_for,
                )
                .await
        });

        while sent.load(AtomicOrdering::SeqCst) < 512 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(drain_for).await;
        let close_reason = timeout(Duration::from_secs(30), drain_task)
            .await
            .expect("continuously ready events made the membership drain miss its deadline")
            .unwrap();
        assert!(close_reason.is_none());
        assert!(
            started.elapsed() >= drain_for
                && started.elapsed() <= drain_for + Duration::from_millis(100),
            "membership drain returned outside its deadline: {:?}",
            started.elapsed()
        );
        producer.await.unwrap();
        assert!(
            sent.load(AtomicOrdering::SeqCst) > 2,
            "the deadline test did not sustain event pressure"
        );

        drop(held_dispatch);
        drop(session);
        drop(forwarder);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn forwarder_drain_prioritizes_ready_terminals_over_events() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, forwarder, _retention, mut outputs) = serving_path(&mut harness);
        let session = Arc::new(session);
        let held_dispatch = hold_test_inbound_dispatch(&harness.admission);
        let output_tx = forwarder.output_sender();
        let (event_tx, mut events) = mpsc::channel(1);
        let drain_session = Arc::clone(&session);
        let drain_forwarder = Arc::clone(&forwarder);
        let drain_task = tokio::spawn(async move {
            drain_session
                .drain_forwarder_outputs_until(
                    &drain_forwarder,
                    &mut outputs,
                    &mut events,
                    tokio::time::Instant::now() + Duration::from_secs(60),
                )
                .await
        });
        tokio::task::yield_now().await;

        for round in 0..16_u64 {
            let (output_entered_tx, output_entered_rx) = oneshot::channel();
            let (output_release_tx, output_release_rx) = oneshot::channel();
            *session
                .forwarder_output_wait
                .lock()
                .expect("forwarder output wait lock poisoned") = Some(TestStageWait {
                entered: output_entered_tx,
                release: output_release_rx,
            });
            event_tx
                .try_send(SessionEvent::Keepalive {
                    confirmed_watermark: Some(EffectRef {
                        incarnation: INC_B.to_string(),
                        seq: round + 1,
                    }),
                    confirmed_effects: None,
                })
                .unwrap();
            output_tx
                .try_send(OutboundCallFrame {
                    binary: false,
                    effect: EffectRef {
                        incarnation: INC_B.to_string(),
                        seq: 20_000 + round,
                    },
                    kind: "response",
                    body: Vec::new(),
                    body_omitted: false,
                    wire_handoff: None,
                    pending_audit: None,
                })
                .unwrap();

            timeout(Duration::from_secs(30), output_entered_rx)
                .await
                .expect("ready terminal was not selected")
                .unwrap();
            assert_eq!(
                event_tx.capacity(),
                0,
                "membership drain discarded a ready event before selecting its ready terminal in round {round}"
            );
            output_release_tx.send(()).unwrap();
            let event_slot = timeout(Duration::from_secs(30), event_tx.reserve())
                .await
                .expect("membership drain did not resume event discarding after the terminal")
                .unwrap();
            drop(event_slot);
            tokio::task::yield_now().await;
        }

        drop(held_dispatch);
        assert!(timeout(Duration::from_secs(30), drain_task)
            .await
            .expect("membership drain did not become quiescent")
            .unwrap()
            .is_none());
        drop(session);
        drop(forwarder);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn forwarder_drain_surfaces_closed_reason_unchanged() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, forwarder, _retention, mut outputs) = serving_path(&mut harness);
        let held_dispatch = hold_test_inbound_dispatch(&harness.admission);
        let (event_tx, mut events) = mpsc::channel(1);
        let expected = CloseReason::PeerBye {
            code: "peer_finished".to_string(),
        };
        event_tx
            .send(SessionEvent::Closed(expected.clone()))
            .await
            .unwrap();

        let surfaced = session
            .drain_forwarder_outputs_until(
                &forwarder,
                &mut outputs,
                &mut events,
                tokio::time::Instant::now() + Duration::from_secs(60),
            )
            .await;
        assert_eq!(surfaced, Some(expected));

        drop(held_dispatch);
        drop(event_tx);
        drop(session);
        drop(forwarder);
        harness.cleanup();
    }
