

    #[cfg(test)]
    #[test]
    fn typed_refusal_rolls_back_orphan_drain_and_retains_queue() {
        let dir = temp_dir("typed-refusal-orphan-drain");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let orphan = EffectRef {
            incarnation: "cccccccc-cccc-4ccc-8ccc-cccccccccccc".to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                "peer-orphan-rollback",
                &orphan,
                7,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .abandon_admitted("peer-orphan-rollback", &orphan)
            .unwrap();
        let refused = EffectRef {
            incarnation: orphan.incarnation.clone(),
            seq: 2,
        };
        let result = store
            .ledger_admit_typed(
                "peer-orphan-rollback",
                &refused,
                1,
                0,
                0,
                0,
                None,
                &mut || panic!("quota refusal must not acquire"),
            )
            .unwrap();
        assert!(matches!(
            result.decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));
        assert_eq!(store.queued_orphan_releases("peer-orphan-rollback"), 1);
        assert_eq!(
            store
                .ledger_usage("peer-orphan-rollback")
                .unwrap()
                .reserved_bytes,
            7
        );
        store
            .ledger_note_confirmed_watermark("peer-orphan-rollback", &orphan)
            .unwrap();
        assert_eq!(store.queued_orphan_releases("peer-orphan-rollback"), 0);
        assert_eq!(
            store
                .ledger_usage("peer-orphan-rollback")
                .unwrap()
                .reserved_bytes,
            0
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn typed_admission_faults_rollback_row_counter_and_committed_bit() {
        let dir = temp_dir("typed-admission-faults");
        let effect = EffectRef {
            incarnation: "dddddddd-dddd-4ddd-8ddd-dddddddddddd".to_string(),
            seq: 1,
        };
        for fault in [
            FaultPoint::AfterLedgerAdmitRowBeforeCounter,
            FaultPoint::BeforeLedgerCommit,
        ] {
            let store = FedStore::open(&descriptor(&dir)).unwrap();
            store.fault_hooks().arm(fault);
            let result = store.ledger_admit_typed(
                "peer-typed-fault",
                &effect,
                8,
                10,
                10,
                0,
                None,
                &mut || true,
            );
            assert!(result.is_err());
            drop(store);
            let reopened = FedStore::open(&descriptor(&dir)).unwrap();
            assert_eq!(
                reopened.ledger_usage("peer-typed-fault").unwrap(),
                LedgerUsage::default()
            );
            assert_eq!(
                reopened.ledger_lookup("peer-typed-fault", &effect).unwrap(),
                LedgerAnswer::NotFound {
                    ledger_complete: true
                }
            );
            drop(reopened);
        }
        std::fs::remove_dir_all(&dir).ok();
    }
    /// Every production function in `production` that forces
    /// `Local(Verified)`, by name, sorted and de-duplicated. The schema's CHECK
    /// list, comments and functions gated by their own `#[cfg(test)]` are
    /// skipped.
    #[cfg(test)]
    fn verified_trust_mint_sites(production: &str) -> Vec<String> {
        let code = crate::source_scan::code(production);
        let uncommented = crate::source_scan::without_comments(production);
        let production = uncommented.as_str();
        // Both spellings of a forced mint: the SQL literal, and the typed
        // assignment that overwrites whatever the caller passed in.
        let typed_force = "provenance = Provenance::Local(LocalTrust::Verified)";
        let mut sites: Vec<String> = Vec::new();
        for (offset, _) in production
            .match_indices("'local_verified'")
            .chain(code.match_indices(typed_force))
        {
            let line_start = production[..offset].rfind('\n').map_or(0, |n| n + 1);
            let line = production[line_start..].lines().next().unwrap_or_default();
            // The schema's CHECK constraint lists every legal provenance value;
            // enumerating them grants nothing.
            if line.contains("'local_pending', 'local_verified'") {
                continue;
            }
            // `IN (` only compares, so SQL can't write with it. A plain `=` stays
            // a finding, because it reads the same in SET and in WHERE.
            if production[..offset].ends_with("provenance IN (") {
                continue;
            }
            let fn_offset = code[..offset]
                .rfind("fn ")
                .expect("every mint sits inside a named function");
            let name: String = code[fn_offset + 3..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            assert!(!name.is_empty(), "could not name the enclosing function");
            // Skip functions compiled out of production builds. This is not a
            // convenience: it means REMOVING a `#[cfg(test)]` from a weak mint
            // makes it appear here and turns this test red, which is the alarm
            // worth having.
            let fn_line_start = code[..fn_offset].rfind('\n').map_or(0, |n| n + 1);
            let test_gated = code[..fn_line_start]
                .lines()
                .rev()
                .take_while(|line| {
                    let line = line.trim();
                    line.starts_with('#') || line.is_empty()
                })
                .any(|line| line.trim() == "#[cfg(test)]");
            if test_gated {
                continue;
            }
            if !sites.contains(&name) {
                sites.push(name);
            }
        }
        sites.sort();
        sites
    }
    #[cfg(test)]
    fn store_trust_source(source: &str) -> String {
        crate::source_scan_context::production_text(source)
    }

    /// Enumerate every place that FORCES `Local(Verified)` -- writes it
    /// regardless of what the caller supplied -- and assert the set is closed.
    ///
    /// Verified is the highest privilege this store grants: it is what makes a
    /// peer admissible. General writers such as `roster_commit` are out of
    /// scope because they persist whatever provenance they are handed. The
    /// dangerous shape is a function that decides ON ITS OWN to write Verified,
    /// because then whatever gate protects that decision lives entirely inside
    /// that one function, and a caller cannot supply it.
    ///
    /// Each expected entry below states its gate. A NEW ENTRY IS NOT A FAILURE
    /// TO BE PAPERED OVER BY EXTENDING THE LIST: it means a new way to mint
    /// trust exists, and the question to answer before touching this test is
    /// what stops it from running without a live pairing window.
    #[cfg(test)]
    #[test]
    fn every_verified_trust_mint_is_enumerated() {
        // Planted control, checked before the real file: the scanner must find
        // both spellings of a forced mint planted in production functions, and
        // skip a test-gated mint, a comment and the schema's CHECK list.
        let planted = "fn planted_sql_mint(tx: &Tx) {\n    tx.execute(\"UPDATE roster SET provenance = 'local_verified'\");\n}\n\
                       fn planted_typed_mint(entry: &mut Entry) {\n    entry.provenance = Provenance::Local(LocalTrust::Verified);\n}\n\
                       #[cfg(test)]\nfn planted_test_mint(tx: &Tx) {\n    tx.execute(\"UPDATE roster SET provenance = 'local_verified'\");\n}\n\
                       fn planted_prose(tx: &Tx) {\n    // writing 'local_verified' here grants nothing\n    tx.execute(\"CHECK (provenance IN ('local_pending', 'local_verified'))\");\n}\n";
        assert_eq!(
            verified_trust_mint_sites(planted),
            vec![
                "planted_sql_mint".to_string(),
                "planted_typed_mint".to_string()
            ],
            "the mint scanner must find planted production mints and skip test code, comments \
             and the CHECK list"
        );
        let compared = "fn reads(tx: &Tx) {\n    tx.execute(\"DELETE FROM d WHERE provenance IN ('local_verified', 'org_member')\");\n}\n\
                        fn writes(tx: &Tx) {\n    tx.execute(\"UPDATE roster SET provenance = 'local_verified' WHERE provenance IN ('local_verified')\");\n}\n";
        assert_eq!(verified_trust_mint_sites(compared), vec!["writes"]);
        let deceptive = "fn real_mint(tx: &Tx) {\n/* fn decoy() {} */\n// #[cfg(test)]\ntx.execute(\"UPDATE roster SET provenance = 'local_verified'\");\n}";
        assert_eq!(verified_trust_mint_sites(deceptive), vec!["real_mint"]);

        let forbidden = "fn forbidden_production(tx: &Tx) { tx.execute(\"UPDATE roster SET provenance = 'local_verified'\"); }";
        for (tests, production) in crate::source_scan_context::source_after_test_modules(forbidden)
        {
            assert!(
                verified_trust_mint_sites(&store_trust_source(&tests)).is_empty(),
                "trust mints inside test modules must not be scanned"
            );
            assert_eq!(
                verified_trust_mint_sites(&store_trust_source(&production)),
                vec!["forbidden_production"],
                "production trust mints after test modules must remain visible"
            );
        }
        // A mint outside of the store would be one more way, so the rest of the
        // program is scanned as well.
        use crate::source_scan_context::{program_sources, Role};
        let program = program_sources();
        assert!(program.iter().any(|file| file.package == "fed-base"
            && file.path == std::path::Path::new("roster.rs")
            && file.role == Role::Production));
        for (path, role) in [
            ("store/computer_approvals.rs", Role::Production),
            ("store/computer_approvals_tests.rs", Role::TestOnly),
        ] {
            assert!(program.iter().any(|file| file.package == "fed-store"
                && file.path == std::path::Path::new(path)
                && file.role == role));
        }
        let mut source = String::new();
        for file in program.iter().filter(|file| file.role == Role::Production) {
            source.push('\n');
            source.push_str(&store_trust_source(&file.text));
        }
        let sites = verified_trust_mint_sites(&source);

        let mut expected = vec![
            // Pairing grants validate the live ceremony and consume it in the
            // same transaction as the roster change.
            "roster_cli_compare_and_grant_tx".to_string(),
            // Seeds verified devices for test rigs. Its cfg gate keeps it out
            // of every deployed build, so nothing can call it there.
            "migrate_profile_verified_conn".to_string(),
            // Writes the roster entry that a test names. The tests of the crates
            // above use it, so it has the same gate, which no release has.
            "roster_compare_and_grant".to_string(),
        ];
        expected.sort();

        assert_eq!(
            sites, expected,
            "the set of functions that force Local(Verified) changed; read this test's comment \
             before editing the expected list"
        );

        // Who may call the grant. Each caller holds its own gate in the same
        // transaction.
        let code = crate::source_scan::code(&source);
        let callers_of = |callee: &str| {
            let mut callers = BTreeSet::new();
            let pattern = format!("{callee}(");
            for (offset, _) in code.match_indices(pattern.as_str()) {
                let enclosing = code[..offset]
                    .rfind("fn ")
                    .expect("a call sits in a function");
                let name: String = code[enclosing + 3..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                let line = code[..enclosing].rfind('\n').map_or(0, |n| n + 1);
                let test_gated = code[..line]
                    .lines()
                    .rev()
                    .take_while(|line| line.trim().starts_with('#') || line.trim().is_empty())
                    .any(|line| line.trim() == "#[cfg(test)]");
                // The match in the definition itself isn't a call.
                if name != callee && !test_gated {
                    callers.insert(name);
                }
            }
            callers.into_iter().collect::<Vec<_>>()
        };
        assert_eq!(
            callers_of("roster_cli_compare_and_grant_tx"),
            [
                // A typed pairing. Only tests still use one, and only a build
                // with the test feature has it.
                "confirm_pairing",
                // A pairing by code: the window that this attempt owns, and
                // the yes of a person here. A yes that names the computer's old
                // pairing also ends that one, in the same transaction.
                "cpair_grant_replacing",
                // A pairing by QR code: a claimed window and the typed words.
                "grant_window",
                // Its test-only form without any window, with the same gate as
                // the typed pairing.
                "roster_cli_compare_and_grant",
                // An introduction (fed-wire 3.12): stored as accepted on the
                // word of an allowed computer or on the person's yes, and
                // rechecked in the same transaction before the grant.
                "write_approved_computer_tx",
                // A remote pairing window confirmed by an allowed computer, or
                // the phone that approved this computer's checked exchange.
                "write_approved_remote_device_tx",
            ],
            "a new way to mint trust; read this test's comment before editing the list"
        );
        assert_eq!(
            callers_of("write_approved_computer_tx"),
            ["introduction_commit", "write_grant_tx"]
        );
        assert_eq!(
            callers_of("write_approved_remote_device_tx"),
            ["remote_pair_grant", "write_grant_tx"]
        );
        // The evaluator writes only a live, accepted approval whose policy,
        // enrollment, pins and effective time it checked in the grant transaction.
        assert_eq!(callers_of("write_grant_tx"), ["evaluate_approval_row"]);
    }
    #[test]
    fn production_cli_cannot_write_trust_or_widen_access() {
        const DIRECT_WRITERS: &[&str] = &[
            "roster_commit",
            "roster_upsert",
            "roster_commit_with_exposure",
            "roster_commit_if_current_with_exposure",
            "roster_commit_retry_with_exposure",
            "roster_cli_compare_and_grant",
            "roster_cli_compare_and_grant_tx",
            "migrate_profile_verified",
            "roster_cli_set_class",
            "roster_set_attestation",
            "roster_set_attestation_conn",
            "rdv_cli_begin_pairing_ceremony",
            "rdv_cli_begin_pairing_ceremony_for_machine",
            "rdv_cli_confirm_pairing_ceremony",
            "rdv_cli_confirm_pairing_ceremony_for_machine",
            "rdv_cli_confirm_pairing_ceremony_for_device",
            "qr_cli_confirm",
            "qr_cli_confirm_attest",
            "qr_cli_confirm_managed",
            "confirm_managed",
            "device_configuration_cli_write",
            "edit_device_configuration",
            "commit_trust_edit",
            "device_configuration_cli_write_with_roster",
            "record_paired_device",
        ];
        fn violations(source: &str) -> Vec<&'static str> {
            let production = store_trust_source(source);
            let code = crate::source_scan::code(&production);
            let identifiers: std::collections::BTreeSet<_> = code
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .collect();
            let mut found: Vec<_> = DIRECT_WRITERS
                .iter()
                .copied()
                .filter(|writer| identifiers.contains(writer))
                .collect();
            // Catch a direct SQL writer as well as a call to a store helper.
            let sql: Vec<_> = production
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|word| !word.is_empty())
                .map(str::to_ascii_lowercase)
                .collect();
            if sql.windows(2).any(|words| {
                matches!(words[0].as_str(), "update" | "into")
                    && matches!(
                        words[1].as_str(),
                        "roster"
                            | "paired_devices"
                            | "permission_groups"
                            | "device_configuration_state"
                    )
            }) {
                found.push("direct trust SQL");
            }
            found
        }
        assert_eq!(
            violations("fn grant() { db.roster_commit(key, row); }"),
            ["roster_commit"]
        );
        assert_eq!(
            violations(
                "fn widen() { tx.execute(\"UPDATE permission_groups SET expose = ?1\", args); }"
            ),
            ["direct trust SQL"]
        );
        assert!(violations("#[cfg(test)]\nfn seed() { roster_cli_set_class(); }\nfn restore() { import_trust_document(); }").is_empty());

        // Scan children as well as the dispatcher so moving a write to a new
        // CLI module cannot bypass the check. Import is the only offline trust
        // writer; add-peer and the future remote-pair group command cannot add
        // access to an existing verified device.
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut paths = Vec::new();
        for sources in ["fed-module/src", "fed-runtime/src"] {
            paths.extend(["cli.rs", "cli"].map(|name| crates.join(sources).join(name)));
        }
        while let Some(path) = paths.pop() {
            if path.is_dir() {
                paths.extend(
                    std::fs::read_dir(path)
                        .unwrap()
                        .map(|dir| dir.unwrap().path()),
                );
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && !path
                    .file_stem()
                    .unwrap()
                    .to_string_lossy()
                    .ends_with("_tests")
            {
                let source = std::fs::read_to_string(&path).unwrap();
                assert!(
                    violations(&source).is_empty(),
                    "{} writes trust or access directly: {:?}",
                    path.display(),
                    violations(&source)
                );
            }
        }
    }
    #[cfg(test)]
    #[test]
    fn attested_lower_generation_releases_serving_quota() {
        let dir = temp_dir("t4-quota-release");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-t4-release";
        let abandoned = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        let current = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                peer,
                &abandoned,
                10,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record(peer, &abandoned, "response", b"old", false, 0)
            .unwrap();
        assert!(matches!(
            store
                .ledger_admit_typed(peer, &current, 10, 1, 10, 0, None, &mut || true)
                .unwrap()
                .decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));

        store
            .ledger_note_incarnation_generation(peer, &abandoned.incarnation, 4)
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, &current.incarnation, 5)
            .unwrap();
        assert_eq!(store.ledger_usage(peer).unwrap(), LedgerUsage::default());
        assert_eq!(
            store
                .ledger_admit_typed(peer, &current, 10, 1, 10, 0, None, &mut || true)
                .unwrap()
                .decision,
            LedgerAdmitDecision::Admit
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn equal_generation_keeps_serving_quota_charged() {
        let dir = temp_dir("t4-equal-generation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-t4-equal";
        let first = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        let reconnect = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                peer,
                &first,
                10,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, &first.incarnation, 4)
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, &reconnect.incarnation, 4)
            .unwrap();

        assert!(matches!(
            store
                .ledger_admit_typed(peer, &reconnect, 10, 1, 10, 0, None, &mut || true)
                .unwrap()
                .decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn unmapped_incarnation_keeps_serving_quota_charged() {
        let dir = temp_dir("t4-unmapped-incarnation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-t4-unmapped";
        let legacy = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        let current_incarnation = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let legacy_retry = EffectRef {
            incarnation: legacy.incarnation.clone(),
            seq: 2,
        };
        store
            .ledger_admit_typed(
                peer,
                &legacy,
                10,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, current_incarnation, 5)
            .unwrap();

        assert!(matches!(
            store
                .ledger_admit_typed(peer, &legacy_retry, 10, 1, 10, 0, None, &mut || true)
                .unwrap()
                .decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn exempted_incarnation_replays_recorded_outcome_byte_for_byte() {
        let dir = temp_dir("t4-exempted-dedup");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-t4-dedup";
        let abandoned = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 7,
        };
        let current_incarnation = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let body = vec![0, 1, 2, 0, 255, 17];
        store
            .ledger_admit_typed(
                peer,
                &abandoned,
                body.len() as u64,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record(peer, &abandoned, "response", &body, false, 0)
            .unwrap();
        let before = store.ledger_lookup(peer, &abandoned).unwrap();

        store
            .ledger_note_incarnation_generation(peer, &abandoned.incarnation, 4)
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, current_incarnation, 5)
            .unwrap();

        assert_eq!(store.ledger_lookup(peer, &abandoned).unwrap(), before);
        assert_eq!(
            before,
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body,
            }
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[test]
    fn new_calls_under_a_superseded_incarnation_count_against_both_limits() {
        let dir = temp_dir("ledger-superseded-new-calls");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-ledger-superseded-new-calls";
        let returning = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let unused = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let greeted = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
        let admit = |incarnation: &str, seq, rows, bytes| {
            store
                .ledger_admit_typed(
                    peer,
                    &EffectRef {
                        incarnation: incarnation.into(),
                        seq,
                    },
                    10,
                    rows,
                    bytes,
                    0,
                    None,
                    &mut || true,
                )
                .unwrap()
        };
        for incarnation in [returning, unused] {
            assert_eq!(
                admit(incarnation, 1, 2, 20).decision,
                LedgerAdmitDecision::Admit
            );
            store
                .ledger_note_incarnation_generation(peer, incarnation, 4)
                .unwrap();
        }
        store
            .ledger_note_incarnation_generation(peer, greeted, 5)
            .unwrap();
        assert_eq!(store.ledger_quota_usage(peer).unwrap(), (0, 0));

        // A live caller uses an old incarnation in a new call without greeting with it.
        let refused = admit(returning, 2, 1, 20);
        assert_eq!(
            refused.decision,
            LedgerAdmitDecision::LedgerFull {
                reservation_driven: false,
                lasting: true
            }
        );
        assert!(!refused.committed);
        assert_eq!(store.ledger_quota_usage(peer).unwrap(), (0, 0));

        assert_eq!(
            admit(returning, 2, 2, 20).decision,
            LedgerAdmitDecision::Admit
        );
        assert_eq!(
            store.ledger_quota_usage(peer).unwrap(),
            (2, 20),
            "the unused incarnation stays exempt"
        );
        assert_eq!(
            admit(returning, 3, 2, 30).decision,
            LedgerAdmitDecision::LedgerFull {
                reservation_driven: false,
                lasting: true
            }
        );
        assert_eq!(
            admit(returning, 3, 3, 20).decision,
            LedgerAdmitDecision::LedgerFull {
                reservation_driven: true,
                lasting: false
            }
        );
        assert_eq!(
            admit(returning, 3, 3, 30).decision,
            LedgerAdmitDecision::Admit
        );
        assert_eq!(store.ledger_quota_usage(peer).unwrap(), (3, 30));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(test)]
    #[test]
    fn incarnation_generation_mapping_follows_the_latest_use() {
        let dir = temp_dir("t4-latest-generation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-t4-first";
        let incarnation = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        store
            .ledger_note_incarnation_generation(peer, incarnation, 4)
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, incarnation, 9)
            .unwrap();
        // A lower one is an old account record, not a newer use.
        store
            .ledger_note_incarnation_generation(peer, incarnation, 8)
            .unwrap();

        let mappings = store
            .store
            .with_conn(|conn| ledger_incarnation_generations(conn, peer))
            .unwrap();
        assert_eq!(mappings, vec![(incarnation.to_string(), 9)]);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn supersession_read_error_keeps_serving_quota_charged() {
        let dir = temp_dir("t4-supersession-read-error");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-t4-read-error";
        let peer = legacy_test_peer();
        let abandoned = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        let current = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                peer_fp,
                &abandoned,
                10,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer_fp, &abandoned.incarnation, 4)
            .unwrap();
        store
            .rdv_record_supersession(peer, 5, "reenrollment", 1)
            .unwrap();
        store.fault_hooks().arm(FaultPoint::RdvSupersessionRead);

        assert!(store
            .ledger_note_attested_incarnation(peer_fp, peer, &current.incarnation)
            .is_err());
        assert_eq!(store.ledger_usage(peer_fp).unwrap().row_count, 1);
        assert!(matches!(
            store
                .ledger_admit_typed(peer_fp, &current, 10, 1, 10, 0, None, &mut || true)
                .unwrap()
                .decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    /// The aggregate SQL scans that appear in `ledger_admit_typed`'s source.
    #[cfg(test)]
    fn aggregate_scans_in_typed_admission(source: &str) -> Vec<&'static str> {
        let code = crate::source_scan::code(source);
        let source = crate::source_scan::without_comments(source);
        let start = code.find("pub fn ledger_admit_typed").unwrap();
        let end = code[start..]
            .find("pub fn ledger_record(")
            .map(|offset| start + offset)
            .unwrap();
        let admission_source = &source[start..end];
        ["SUM(", "COUNT("]
            .into_iter()
            .filter(|aggregate| admission_source.contains(aggregate))
            .collect()
    }
    #[cfg(test)]
    #[test]
    fn typed_admission_source_has_no_aggregate_scan() {
        // Planted control, checked before the real file: an empty result is
        // what this test asserts, so the matcher must first report an
        // aggregate planted inside the function it extracts.
        let planted = "pub fn ledger_admit_typed() {\n    \"SELECT COUNT(*) FROM dedup_ledger\";\n}\npub fn ledger_record(";
        assert_eq!(aggregate_scans_in_typed_admission(planted), vec!["COUNT("]);
        let deceptive = "/* pub fn ledger_admit_typed() {} pub fn ledger_record( */\npub fn ledger_admit_typed() {\n/* COUNT( */\n\"pub fn ledger_record(\";\n\"SELECT SUM(bytes) FROM dedup_ledger\";\n}\npub fn ledger_record(";
        assert_eq!(aggregate_scans_in_typed_admission(deceptive), vec!["SUM("]);

        assert_eq!(
            aggregate_scans_in_typed_admission(crate::source_scan_context::store_source()),
            Vec::<&str>::new()
        );
    }
    #[cfg(test)]
    #[test]
    fn second_live_writer_is_rejected_by_the_lease() {
        let dir = temp_dir("lease");
        let desc = descriptor(&dir);
        let _first = FedStore::open(&desc).unwrap();
        let second = FedStore::open(&desc);
        assert!(
            matches!(second, Err(StoreError::Lease(_))),
            "single-writer lease must reject a concurrent open"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn pairing_a_peer_that_holds_an_org_grant_clears_its_org_columns() {
        let dir = temp_dir("pairing-clears-org-columns");
        let path = dir.join("store.db");
        let peer = DeviceKeypair::generate().unwrap().public();

        // A peer holding a live org grant: the normal shape for an org member,
        // and the row an operator would pair over.
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .roster_commit(
                peer,
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Member),
                    roster_version: 4,
                    device_epoch: 7,
                    org: Some("org-alpha".into()),
                    account: Some("account-alpha".into()),
                    membership_epoch: Some(2),
                    grant_ref: Some("grant-alpha".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: None,
                    resync_required: false,
                    device_class: None,
                    gone_from_account: false,
                },
            )
            .unwrap();
        drop(store);

        rdv_cli_begin_pairing_ceremony(&path, peer, 1_000).unwrap();
        let ceremony = rdv_cli_pairing_ceremony(&path, peer).unwrap().unwrap();
        assert!(roster_cli_compare_and_grant(
            &path,
            &peer.to_hex(),
            ceremony.expected_enrollment_id.as_deref(),
            ceremony.expected_roster_version,
        )
        .unwrap());

        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let granted = store.roster_entry(peer).unwrap().unwrap();

        // The grant took effect: without this the assertions below pass against
        // a ceremony that refused and left an untouched org row.
        assert!(
            matches!(granted.provenance, Provenance::Local(LocalTrust::Verified)),
            "the ceremony must actually grant local trust"
        );
        assert_eq!(granted.roster_version, 5);

        // Local trust is account-indifferent: it is why a device that moves
        // between rendezvous accounts keeps its pairing. A local row carrying
        // the previous grant's account would break that silently, surfacing
        // later as an admission refusal with no visible cause.
        assert_eq!(granted.org, None, "pairing must not inherit the org");
        assert_eq!(
            granted.account, None,
            "pairing must not inherit the account"
        );
        assert_eq!(granted.membership_epoch, None);
        assert_eq!(granted.grant_ref, None);
    }
    #[cfg(test)]
    #[test]
    fn roster_retry_cas_requires_exact_predecessor_and_carries_exposure() {
        let dir = temp_dir("roster-retry-cas");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = store
            .roster_commit_with_exposure(
                peer,
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Member),
                    roster_version: 0,
                    device_epoch: 7,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(1),
                    grant_ref: Some("grant-1".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-1".into()),
                    resync_required: false,
                    device_class: None,
                    gone_from_account: false,
                },
            )
            .unwrap()
            .0;
        let exposure = DurableExposureRecord {
            org_grant_exposure: Some(Vec::new()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 4,
            authority_generation: 9,
        };
        store.exposure_record_set_for_test(peer, &exposure).unwrap();

        let mut suspended = predecessor.clone();
        suspended.provenance = Provenance::OrgGrant(OrgMembership::Suspended);
        suspended.membership_epoch = Some(2);
        suspended.grant_ref = Some("epoch-push:2".into());
        suspended.roster_version = 99;
        let committed = match store
            .roster_commit_retry_with_exposure(peer, suspended, Some(&predecessor))
            .unwrap()
        {
            RosterRetryCommit::Applied { entry, exposure } => {
                assert_eq!(exposure, store.exposure_record(peer).unwrap().unwrap());
                assert_eq!(exposure.exposure_generation, 4);
                entry
            }
            RosterRetryCommit::Superseded => panic!("matching predecessor must apply"),
        };
        assert_eq!(committed.roster_version, predecessor.roster_version + 1);
        assert_eq!(store.exposure_record(peer).unwrap(), Some(exposure));

        let mut stale = committed.clone();
        stale.provenance = Provenance::OrgGrant(OrgMembership::Dissolved);
        stale.membership_epoch = Some(3);
        assert_eq!(
            store
                .roster_commit_if_current_with_exposure(peer, stale.clone(), Some(&predecessor),)
                .unwrap(),
            RosterCasCommit::Superseded {
                current: Some(committed.clone())
            }
        );
        let mut wrong_identity = committed.clone();
        wrong_identity.grant_ref = Some("different-same-version-grant".into());
        assert_eq!(
            store
                .roster_commit_retry_with_exposure(peer, stale, Some(&wrong_identity))
                .unwrap(),
            RosterRetryCommit::Superseded
        );
        assert_eq!(store.roster_entry(peer).unwrap(), Some(committed));

        let absent_peer = DeviceKeypair::generate().unwrap().public();
        assert!(matches!(
            store
                .roster_commit_retry_with_exposure(
                    absent_peer,
                    RosterEntry::local(LocalTrust::Pending, 44),
                    None,
                )
                .unwrap(),
            RosterRetryCommit::Applied { entry, .. } if entry.roster_version == 1
        ));
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn roster_resync_bulk_transitions_are_atomic_single_commit_and_idempotent() {
        let dir = temp_dir("roster-resync-bulk");
        let descriptor = descriptor(&dir);
        let org_entry = |membership, version, resync_required| RosterEntry {
            provenance: Provenance::OrgGrant(membership),
            roster_version: version,
            device_epoch: 7,
            org: Some("org".into()),
            account: Some("account".into()),
            membership_epoch: Some(11),
            grant_ref: Some("grant".into()),
            session_assertion_anchor_ms: Some(100),
            reenrollment_enrollment_id: Some("enrollment".into()),
            resync_required,
            device_class: None,
            gone_from_account: false,
        };
        let member = DeviceKeypair::generate().unwrap().public();
        let suspended = DeviceKeypair::generate().unwrap().public();
        let already_marked = DeviceKeypair::generate().unwrap().public();
        let local = DeviceKeypair::generate().unwrap().public();

        let store = FedStore::open(&descriptor).unwrap();
        let member_before = store
            .roster_commit(member, org_entry(OrgMembership::Member, 4, false))
            .unwrap();
        let suspended_before = store
            .roster_commit(suspended, org_entry(OrgMembership::Suspended, 7, false))
            .unwrap();
        let marked_before = store
            .roster_commit(already_marked, org_entry(OrgMembership::Dissolved, 9, true))
            .unwrap();
        let local_before = store
            .roster_commit(local, RosterEntry::local(LocalTrust::Verified, 3))
            .unwrap();
        let exposure = DurableExposureRecord {
            org_grant_exposure: Some(Vec::new()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 2,
            authority_generation: 3,
        };
        store
            .exposure_record_set_for_test(member, &exposure)
            .unwrap();

        store
            .fault_hooks()
            .arm(FaultPoint::BeforeRosterResyncBulkCommit);
        assert!(store.roster_mark_resync_required().is_err());
        drop(store);

        // A failure after every row update but before commit leaves no partial marks.
        let store = FedStore::open(&descriptor).unwrap();
        assert_eq!(
            store.roster_entry(member).unwrap(),
            Some(member_before.clone())
        );
        assert_eq!(
            store.roster_entry(suspended).unwrap(),
            Some(suspended_before.clone())
        );
        assert_eq!(
            store.roster_entry(already_marked).unwrap(),
            Some(marked_before.clone())
        );
        assert_eq!(
            store.roster_entry(local).unwrap(),
            Some(local_before.clone())
        );

        let commits_before = store.durable_transaction_commit_count();
        let marked = store.roster_mark_resync_required().unwrap();
        assert_eq!(store.durable_transaction_commit_count(), commits_before + 1);
        assert_eq!(marked.len(), 2);
        for (peer, before) in [(member, &member_before), (suspended, &suspended_before)] {
            let returned = marked
                .iter()
                .find(|(candidate, _)| *candidate == peer)
                .map(|(_, entry)| entry)
                .expect("every qualifying org row must be returned");
            assert!(returned.resync_required);
            assert_eq!(returned.roster_version, before.roster_version + 1);
            assert_eq!(store.roster_entry(peer).unwrap().as_ref(), Some(returned));
        }
        assert_eq!(
            store.roster_entry(already_marked).unwrap(),
            Some(marked_before.clone())
        );
        assert_eq!(
            store.roster_entry(local).unwrap(),
            Some(local_before.clone())
        );
        assert_eq!(
            store.exposure_record(member).unwrap(),
            Some(exposure.clone())
        );

        let commits_after_mark = store.durable_transaction_commit_count();
        assert!(store.roster_mark_resync_required().unwrap().is_empty());
        assert_eq!(store.durable_transaction_commit_count(), commits_after_mark);
        drop(store);

        // A committed mark survives process loss for every changed peer.
        let store = FedStore::open(&descriptor).unwrap();
        let member_marked = store.roster_entry(member).unwrap().unwrap();
        let suspended_marked = store.roster_entry(suspended).unwrap().unwrap();
        assert!(member_marked.resync_required);
        assert!(suspended_marked.resync_required);
        assert!(
            store
                .roster_entry(already_marked)
                .unwrap()
                .unwrap()
                .resync_required
        );

        let commits_before_clear = store.durable_transaction_commit_count();
        let cleared = store.roster_confirm_bundle_freshness().unwrap();
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before_clear + 1
        );
        assert_eq!(cleared.len(), 3);
        for (peer, marked_version) in [
            (member, member_marked.roster_version),
            (suspended, suspended_marked.roster_version),
            (already_marked, marked_before.roster_version),
        ] {
            let returned = cleared
                .iter()
                .find(|(candidate, _)| *candidate == peer)
                .map(|(_, entry)| entry)
                .expect("every marked org row must be returned by the bulk clear");
            assert!(!returned.resync_required);
            assert_eq!(returned.roster_version, marked_version + 1);
            assert_eq!(store.roster_entry(peer).unwrap().as_ref(), Some(returned));
        }
        assert_eq!(store.roster_entry(local).unwrap(), Some(local_before));
        assert_eq!(store.exposure_record(member).unwrap(), Some(exposure));

        let commits_after_clear = store.durable_transaction_commit_count();
        let already_clear = store.roster_confirm_bundle_freshness().unwrap();
        assert_eq!(already_clear.len(), 3);
        assert!(already_clear
            .iter()
            .all(|(_, entry)| !entry.resync_required));
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_after_clear
        );
        drop(store);

        let store = FedStore::open(&descriptor).unwrap();
        assert!(!store.roster_entry(member).unwrap().unwrap().resync_required);
        assert!(
            !store
                .roster_entry(suspended)
                .unwrap()
                .unwrap()
                .resync_required
        );
        assert!(
            !store
                .roster_entry(already_marked)
                .unwrap()
                .unwrap()
                .resync_required
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn roster_entries_round_trip_and_versions_are_monotone() {
        let dir = temp_dir("roster-round-trip");
        let descriptor = descriptor(&dir);
        let store = FedStore::open(&descriptor).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let first = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        assert_eq!(first.roster_version, 1);
        assert!(first.effective_verified());
        let second = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Revoked, 0))
            .unwrap();
        assert_eq!(second.roster_version, 2);
        assert!(!second.effective_verified());
        assert_eq!(store.roster_entry(peer).unwrap(), Some(second.clone()));
        assert_eq!(store.roster_entries().unwrap(), vec![(peer, second)]);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn profile_verified_seed_applies_once_and_only_mints_true_rows() {
        let dir = temp_dir("roster-profile-migration");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let verified = DeviceKeypair::generate().unwrap().public();
        let pending = DeviceKeypair::generate().unwrap().public();
        assert!(store
            .migrate_profile_verified(&[(verified, true), (pending, false)])
            .unwrap());
        assert!(!store
            .migrate_profile_verified(&[(verified, true), (pending, true)])
            .unwrap());
        assert!(store
            .roster_entry(verified)
            .unwrap()
            .unwrap()
            .effective_verified());
        assert!(store.roster_entry(pending).unwrap().is_none());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    fn intent_effect(store: &FedStore, seq: u64) -> EffectRef {
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq,
        };
        store
            .send_log_intent(
                "peer-digest",
                "peer-incarnation",
                "peer-epoch",
                &effect,
                "mod",
                "op",
            )
            .unwrap();
        effect
    }
    #[cfg(test)]
    #[test]
    fn send_log_settle_records_blake3_digest_and_is_idempotent_on_same_body() {
        let dir = temp_dir("send-log-digest-idempotent");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        let body = br#"{"ok":true}"#;
        assert_eq!(
            store.send_log_settle(&effect, "response", body).unwrap(),
            SettlementTransition::Applied
        );
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert!(!row.body_compacted);
        assert_eq!(
            row.body_digest.as_deref(),
            Some(send_log_body_digest(body).as_slice())
        );
        // Same body → same digest → idempotent accept (not Conflict).
        assert!(matches!(
            store.send_log_settle(&effect, "response", body).unwrap(),
            SettlementTransition::AlreadyTerminal(_)
        ));
        // Same kind, different body → different digest → Conflict.
        assert_eq!(
            store
                .send_log_settle(&effect, "response", br#"{"ok":false}"#)
                .unwrap(),
            SettlementTransition::Conflict
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_settle_lazy_backfills_null_digest_and_persists() {
        let dir = temp_dir("send-log-digest-backfill");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        let body = b"legacy-body";
        store.send_log_settle(&effect, "response", body).unwrap();
        // Simulate a pre-digest migrated row: body present, digest NULL.
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log SET body_digest = NULL
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(store
            .send_log_get(&effect)
            .unwrap()
            .unwrap()
            .body_digest
            .is_none());

        assert!(matches!(
            store.send_log_settle(&effect, "response", body).unwrap(),
            SettlementTransition::AlreadyTerminal(_)
        ));
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(
            row.body_digest.as_deref(),
            Some(send_log_body_digest(body).as_slice()),
            "lazy backfill must persist the digest in the settle transaction"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_settle_refuses_compacted_row_with_bad_digest() {
        let dir = temp_dir("send-log-digest-fail-closed");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        let body = b"compacted-body";
        store.send_log_settle(&effect, "response", body).unwrap();

        // Compacted + NULL digest is corruption.
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log
                     SET body_compacted = 1, body_digest = NULL, outcome_body = NULL
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64],
                )?;
                Ok(())
            })
            .unwrap();
        let err = store
            .send_log_settle(&effect, "response", body)
            .expect_err("compacted NULL digest must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("body_compacted=1") && msg.contains("NULL body_digest"),
            "unexpected error: {msg}"
        );

        // Compacted + non-32-byte digest is also corruption.
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log
                     SET body_compacted = 1, body_digest = x'010203', outcome_body = NULL
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64],
                )?;
                Ok(())
            })
            .unwrap();
        let err = store
            .send_log_settle(&effect, "response", body)
            .expect_err("compacted short digest must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("body_compacted=1") && msg.contains("non-32-byte"),
            "unexpected error: {msg}"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_settle_accepts_compacted_row_with_matching_digest() {
        let dir = temp_dir("send-log-digest-compacted-ok");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        let body = b"will-compact";
        store.send_log_settle(&effect, "response", body).unwrap();
        let digest = send_log_body_digest(body);
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log
                     SET body_compacted = 1, outcome_body = NULL, body_digest = ?3
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64, digest.as_slice(),],
                )?;
                Ok(())
            })
            .unwrap();
        // Digest identity survives body NULL — full-body compare would false-conflict.
        assert!(matches!(
            store.send_log_settle(&effect, "response", body).unwrap(),
            SettlementTransition::AlreadyTerminal(_)
        ));
        assert_eq!(
            store
                .send_log_settle(&effect, "response", b"other")
                .unwrap(),
            SettlementTransition::Conflict
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn compaction_epoch_discovery_plan_is_an_explicit_indexed_skip_scan() {
        const OLD_DISTINCT_QUERY: &str = "SELECT DISTINCT peer_ledger_epoch FROM send_log
             WHERE peer_fp = ?1
               AND state = 'recorded'
               AND body_compacted = 0
               AND outcome_body IS NOT NULL
               AND peer_ledger_epoch IS NOT NULL
               AND settled_ms IS NOT NULL
               AND settled_ms <= ?2
             ORDER BY peer_ledger_epoch ASC";

        let dir = temp_dir("send-log-compaction-epoch-plan");
        let legacy_dir = temp_dir("send-log-compaction-epoch-plan-v45");
        let legacy = open_sqlite(&descriptor(&legacy_dir)).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..45]).unwrap();
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let explain = |conn: &rusqlite::Connection| {
            let query_plans = |query: &str| -> rusqlite::Result<Vec<String>> {
                let explain = format!("EXPLAIN QUERY PLAN {query}");
                let mut statement = conn.prepare(&explain)?;
                let rows = statement
                    .query_map(rusqlite::params!["peer-plan", 0_i64], |row| {
                        row.get::<_, String>(3)
                    })?
                    .collect();
                rows
            };
            let opcodes = |query: &str| -> rusqlite::Result<Vec<String>> {
                let explain = format!("EXPLAIN {query}");
                let mut statement = conn.prepare(&explain)?;
                let rows = statement
                    .query_map(rusqlite::params!["peer-plan", 0_i64], |row| {
                        row.get::<_, String>(1)
                    })?
                    .collect();
                rows
            };
            Ok((
                query_plans(OLD_DISTINCT_QUERY)?,
                query_plans(SEND_LOG_COMPACTION_EPOCHS_QUERY)?,
                opcodes(OLD_DISTINCT_QUERY)?,
                opcodes(SEND_LOG_COMPACTION_EPOCHS_QUERY)?,
            ))
        };
        let (old_plans, _, old_opcodes, _) = legacy.with_conn(explain).unwrap();
        let (_, new_plans, _, new_opcodes) = store.store.with_conn(explain).unwrap();

        assert!(
            old_plans
                .iter()
                .any(|plan| plan.contains("send_log_compaction_eligible_by_age")),
            "the retained age-leading index must still serve direct cutoff ranges: {old_plans:?}"
        );
        assert!(
            old_plans
                .iter()
                .any(|plan| plan.contains("USE TEMP B-TREE FOR DISTINCT")),
            "the previous query must demonstrate its body-proportional DISTINCT: {old_plans:?}"
        );
        assert!(
            new_plans
                .iter()
                .filter(|plan| plan.contains("send_log_compaction_eligible_by_epoch"))
                .count()
                >= 3,
            "the seed seek, recursive seek, and age probe must use the epoch-first index: {new_plans:?}"
        );
        assert!(
            new_plans.iter().any(|plan| {
                plan.contains("send_log_compaction_eligible_by_epoch")
                    && plan.contains("peer_ledger_epoch>?")
            }),
            "the recursive MIN must loose-seek past the prior epoch: {new_plans:?}"
        );
        assert!(
            new_plans.iter().any(|plan| {
                plan.contains("send_log_compaction_eligible_by_epoch")
                    && plan.contains("peer_ledger_epoch=?")
                    && plan.contains("settled_ms")
            }),
            "the per-epoch retention-floor probe must be an indexed range seek: {new_plans:?}"
        );
        assert!(
            new_plans.iter().all(|plan| !plan.contains("TEMP B-TREE")),
            "epoch enumeration must not construct a DISTINCT or ORDER BY B-tree: {new_plans:?}"
        );
        assert!(
            old_opcodes.iter().any(|opcode| opcode == "SorterOpen")
                && old_opcodes.iter().any(|opcode| opcode == "SorterInsert"),
            "full EXPLAIN must expose the old DISTINCT sorter: {old_opcodes:?}"
        );
        assert!(
            new_opcodes
                .iter()
                .all(|opcode| !opcode.starts_with("Sorter")),
            "full EXPLAIN must contain no sorter for recursive epoch enumeration: {new_opcodes:?}"
        );
        assert_eq!(
            new_opcodes
                .iter()
                .filter(|opcode| opcode.as_str() == "OpenEphemeral")
                .count(),
            1,
            "the sole ephemeral structure is the recursive one-row-per-epoch work queue"
        );
        eprintln!("old DISTINCT EXPLAIN QUERY PLAN: {old_plans:?}");
        eprintln!("recursive skip-scan EXPLAIN QUERY PLAN: {new_plans:?}");

        drop(store);
        drop(legacy);
        std::fs::remove_dir_all(dir).ok();
        std::fs::remove_dir_all(legacy_dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn compaction_epoch_discovery_vm_steps_scale_with_epochs_not_body_rows() {
        const OLD_DISTINCT_QUERY: &str = "SELECT DISTINCT peer_ledger_epoch FROM send_log
             WHERE peer_fp = ?1
               AND state = 'recorded'
               AND body_compacted = 0
               AND outcome_body IS NOT NULL
               AND peer_ledger_epoch IS NOT NULL
               AND settled_ms IS NOT NULL
               AND settled_ms <= ?2
             ORDER BY peer_ledger_epoch ASC";

        fn seed_rows(
            conn: &rusqlite::Connection,
            peer_fp: &str,
            epoch: &str,
            settled_ms: i64,
            rows: usize,
        ) -> rusqlite::Result<()> {
            let incarnation = format!("{peer_fp}-{epoch}");
            let mut insert = conn.prepare(
                "INSERT INTO send_log (
                     incarnation, seq, peer_fp, state, module, name, mutating,
                     outcome_kind, outcome_body, created_ms, settled_ms,
                     peer_incarnation, peer_ledger_epoch, body_compacted, body_digest
                 ) VALUES (?1, ?2, ?3, 'recorded', 'module', 'name', 1,
                           'response', x'01', 0, ?4, 'peer-incarnation', ?5, 0, zeroblob(32))",
            )?;
            for seq in 1..=rows {
                insert.execute(rusqlite::params![
                    incarnation,
                    seq as i64,
                    peer_fp,
                    settled_ms,
                    epoch,
                ])?;
            }
            Ok(())
        }

        fn query_with_steps(
            conn: &rusqlite::Connection,
            query: &str,
            peer_fp: &str,
            cutoff_ms: i64,
        ) -> rusqlite::Result<(Vec<String>, i32)> {
            let mut statement = conn.prepare(query)?;
            let epochs = statement
                .query_map(rusqlite::params![peer_fp, cutoff_ms], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let vm_steps = statement.get_status(rusqlite::StatementStatus::VmStep);
            Ok((epochs, vm_steps))
        }

        let dir = temp_dir("send-log-compaction-epoch-scaling");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let now_ms = now_unix_ms();
        let cutoff_ms = now_ms.saturating_sub(BODY_RETENTION_FLOOR_MS) as i64;
        let aged_ms = cutoff_ms.saturating_sub(1);
        let fresh_ms = now_ms as i64;
        let measurements = store
            .store
            .with_conn(|conn| {
                // Batch the seed so durable per-commit fsyncs do not dominate this query test.
                let tx = conn.unchecked_transaction()?;
                seed_rows(&tx, "peer-single-aged", "epoch-a", aged_ms, 10_000)?;
                seed_rows(&tx, "peer-fresh", "epoch-a", fresh_ms, 10_000)?;
                seed_rows(&tx, "peer-mixed", "epoch-a", aged_ms, 2_500)?;
                seed_rows(&tx, "peer-mixed", "epoch-b", fresh_ms, 2_500)?;
                seed_rows(&tx, "peer-mixed", "epoch-c", aged_ms, 2_500)?;
                seed_rows(&tx, "peer-mixed", "epoch-d", fresh_ms, 2_500)?;
                for epoch in 0..100 {
                    seed_rows(&tx, "peer-many", &format!("epoch-{epoch:03}"), aged_ms, 10)?;
                }
                tx.commit()?;

                Ok((
                    query_with_steps(
                        conn,
                        SEND_LOG_COMPACTION_EPOCHS_QUERY,
                        "peer-single-aged",
                        cutoff_ms,
                    )?,
                    query_with_steps(conn, OLD_DISTINCT_QUERY, "peer-single-aged", cutoff_ms)?,
                    query_with_steps(
                        conn,
                        SEND_LOG_COMPACTION_EPOCHS_QUERY,
                        "peer-fresh",
                        cutoff_ms,
                    )?,
                    query_with_steps(
                        conn,
                        SEND_LOG_COMPACTION_EPOCHS_QUERY,
                        "peer-mixed",
                        cutoff_ms,
                    )?,
                    query_with_steps(
                        conn,
                        SEND_LOG_COMPACTION_EPOCHS_QUERY,
                        "peer-many",
                        cutoff_ms,
                    )?,
                ))
            })
            .unwrap();
        let (single_aged, old_single_aged, fresh, mixed, many) = measurements;
        eprintln!(
            "compaction discovery VM steps: single-aged={} old-distinct={} fresh-only={} mixed={} many-epoch={}",
            single_aged.1, old_single_aged.1, fresh.1, mixed.1, many.1
        );

        assert_eq!(single_aged.0, vec!["epoch-a"]);
        assert!(
            single_aged.1 < 500,
            "one epoch with 10,000 aged bodies took {} VM steps",
            single_aged.1
        );
        assert!(
            old_single_aged.1 > 100_000,
            "the old DISTINCT contrast unexpectedly took only {} VM steps",
            old_single_aged.1
        );
        assert!(fresh.0.is_empty());
        assert!(
            fresh.1 < 500,
            "one epoch with 10,000 fresh bodies took {} VM steps",
            fresh.1
        );
        assert_eq!(mixed.0, vec!["epoch-a", "epoch-c"]);
        assert!(
            mixed.1 < 1_000,
            "four mixed epochs with 10,000 bodies took {} VM steps",
            mixed.1
        );
        assert_eq!(many.0.len(), 100);
        assert!(
            many.1 < 10_000,
            "100 eligible epochs took {} VM steps",
            many.1
        );

        assert_eq!(
            store
                .send_log_compaction_epochs("peer-single-aged")
                .unwrap(),
            vec!["epoch-a"]
        );
        assert!(store
            .send_log_compaction_epochs("peer-fresh")
            .unwrap()
            .is_empty());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn compaction_candidate_selection_uses_ordered_eligibility_index() {
        let dir = temp_dir("send-log-compaction-candidate-plan");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let plans = store
            .store
            .with_conn(|conn| {
                let explain = format!("EXPLAIN QUERY PLAN {SEND_LOG_COMPACTION_CANDIDATES_QUERY}");
                let mut statement = conn.prepare(&explain)?;
                let plans = statement
                    .query_map(
                        rusqlite::params!["peer-plan", "peer-epoch", 0_i64, 128_i64],
                        |row| row.get::<_, String>(3),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(plans)
            })
            .unwrap();
        assert!(
            plans
                .iter()
                .any(|plan| plan.contains("send_log_compaction_candidates")),
            "candidate selection must use the ordered partial index: {plans:?}"
        );
        assert!(
            plans.iter().all(|plan| !plan.contains("TEMP B-TREE")),
            "the candidate index must also provide sequence ordering: {plans:?}"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn finished_origin_incarnations_confirm_and_compact_without_crossing_an_unsettled_gap() {
        let dir = temp_dir("send-log-start-prefixes");
        let descriptor = descriptor(&dir);
        let make = |store: &FedStore, terminal| {
            let effect = EffectRef {
                incarnation: store.effect_incarnation().into(),
                seq: store.next_seq().unwrap(),
            };
            store.send_log_intent("peer", "remote", "epoch", &effect, "mod", "mutate").unwrap();
            if terminal {
                store.send_log_settle(&effect, "response", b"recorded").unwrap();
            }
            effect
        };
        let (gap, behind_gap) = {
            let store = FedStore::open_for_serving(&descriptor).unwrap();
            (make(&store, false), make(&store, true))
        };
        let finished = {
            let store = FedStore::open_for_serving(&descriptor).unwrap();
            make(&store, true)
        };
        let store = FedStore::open_for_serving(&descriptor).unwrap();
        let current = make(&store, true);
        assert_eq!(store.send_log_settled_watermark("peer").unwrap(), Some(current.clone()));
        assert_eq!(store.send_log_prior_watermarks("peer", "epoch").unwrap(), vec![finished.clone()]);

        store.store.with_conn(|conn| {
            conn.execute("UPDATE send_log SET settled_ms = 0 WHERE state = 'recorded'", [])?;
            Ok(())
        }).unwrap();
        assert_eq!(store.send_log_compact("peer", "epoch", 32).unwrap().rows, 2);
        for (effect, compacted) in [(&current, true), (&finished, true), (&behind_gap, false)] {
            assert_eq!(store.send_log_get(effect).unwrap().unwrap().body_compacted, compacted);
        }
        store.send_log_settle_state(&gap, "ambiguous").unwrap();
        let prior = store.send_log_prior_watermarks("peer", "epoch").unwrap();
        assert_eq!(prior.len(), 2);
        assert!(prior.contains(&behind_gap));
        assert!(prior.contains(&finished));
        store.poison_peer_epoch("peer", "epoch", "fixture regression").unwrap();
        assert!(store.send_log_prior_watermarks("peer", "epoch").unwrap().is_empty());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn compaction_candidate_steps_do_not_scale_with_compacted_history() {
        let dir = temp_dir("send-log-compaction-candidate-scaling");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let (eligible_rows, selected, vm_steps) = store
            .store
            .with_conn(|conn| {
                conn.execute_batch(
                    "WITH digits(d) AS (
                         VALUES (0), (1), (2), (3), (4), (5), (6), (7), (8), (9)
                     )
                     INSERT INTO send_log (
                         incarnation, seq, peer_fp, state, module, name, mutating,
                         outcome_kind, outcome_body, created_ms, settled_ms,
                         peer_incarnation, peer_ledger_epoch, body_compacted, body_digest
                     )
                     SELECT 'compacted-history',
                            ones.d + 10 * tens.d + 100 * hundreds.d + 1000 * thousands.d + 1,
                            'peer-plan', 'recorded', 'module', 'name', 1,
                            'response', NULL, 0, 0,
                            'peer-incarnation', 'peer-epoch', 1, zeroblob(32)
                       FROM digits AS ones
                       CROSS JOIN digits AS tens
                       CROSS JOIN digits AS hundreds
                       CROSS JOIN digits AS thousands;
                     INSERT INTO send_log (
                         incarnation, seq, peer_fp, state, module, name, mutating,
                         outcome_kind, outcome_body, created_ms, settled_ms,
                         peer_incarnation, peer_ledger_epoch, body_compacted, body_digest
                     ) VALUES (
                         'recent-candidate', 10001, 'peer-plan', 'recorded', 'module', 'name', 1,
                         'response', x'01', 0, 1,
                         'peer-incarnation', 'peer-epoch', 0, zeroblob(32)
                     );",
                )?;
                let eligible_rows = conn.query_row(
                    "SELECT COUNT(*) FROM send_log
                      WHERE peer_fp = 'peer-plan'
                        AND peer_ledger_epoch = 'peer-epoch'
                        AND mutating = 1
                        AND state = 'recorded'
                        AND body_compacted = 0
                        AND outcome_body IS NOT NULL
                        AND settled_ms IS NOT NULL",
                    [],
                    |row| row.get::<_, i64>(0),
                )?;
                let mut statement = conn.prepare(SEND_LOG_COMPACTION_CANDIDATES_QUERY)?;
                let selected = statement
                    .query_map(
                        rusqlite::params!["peer-plan", "peer-epoch", 0_i64, 128_i64],
                        |row| row.get::<_, i64>(1),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let vm_steps = statement.get_status(rusqlite::StatementStatus::VmStep);
                Ok((eligible_rows, selected, vm_steps))
            })
            .unwrap();
        assert_eq!(
            eligible_rows, 1,
            "only the recent body belongs to the partial index"
        );
        assert!(
            selected.is_empty(),
            "the recent body is below the retention floor"
        );
        assert!(
            vm_steps < 500,
            "candidate selection took {vm_steps} VM steps for one eligible row behind 10,000 compacted rows"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_compaction_nulls_bounded_old_bodies_and_preserves_row_identity() {
        let dir = temp_dir("send-log-compaction");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let old = [
            intent_effect(&store, 1),
            intent_effect(&store, 2),
            intent_effect(&store, 3),
        ];
        for (index, effect) in old.iter().enumerate() {
            let body = format!("old-body-{index}");
            store
                .send_log_settle(effect, "response", body.as_bytes())
                .unwrap();
            store
                .age_send_log_settlement_for_test(effect, BODY_RETENTION_FLOOR_MS + 1)
                .unwrap();
        }
        assert_eq!(
            store.send_log_compaction_epochs("peer-digest").unwrap(),
            vec!["peer-epoch".to_string()]
        );
        assert_eq!(
            store
                .send_log_compact("peer-digest", "peer-epoch", 2)
                .unwrap()
                .rows,
            2
        );
        for effect in &old[..2] {
            let row = store.send_log_get(effect).unwrap().unwrap();
            assert_eq!(row.state, "recorded");
            assert!(row.body_compacted);
            assert!(row.outcome_body.is_none());
            assert_eq!(row.body_digest.as_ref().map(Vec::len), Some(32));
        }
        assert!(store
            .send_log_get(&old[2])
            .unwrap()
            .unwrap()
            .outcome_body
            .is_some());

        assert_eq!(
            store
                .send_log_compact("peer-digest", "peer-epoch", 2)
                .unwrap()
                .rows,
            1
        );
        let sentinel = store
            .send_log_get(&old[2])
            .unwrap()
            .expect("compaction retains the sentinel row");
        assert_eq!(sentinel.seq, 3);
        assert!(sentinel.body_compacted);
        assert!(sentinel.outcome_body.is_none());
        assert_eq!(
            store
                .send_log_settled_watermark("peer-digest")
                .unwrap()
                .expect("watermark anchor remains after compaction"),
            old[2]
        );

        let recent = intent_effect(&store, 4);
        store
            .send_log_settle(&recent, "response", b"recent-body")
            .unwrap();
        assert_eq!(
            store
                .send_log_compact("peer-digest", "peer-epoch", 2)
                .unwrap()
                .rows,
            0
        );
        let recent_row = store.send_log_get(&recent).unwrap().unwrap();
        assert!(
            !recent_row.body_compacted,
            "the retention floor is enforced"
        );
        assert_eq!(
            recent_row.outcome_body.as_deref(),
            Some(&b"recent-body"[..])
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[cfg(test)]
    #[test]
    fn send_log_compaction_reads_only_legacy_bodies_and_accounts_metadata_lengths() {
        let dir = temp_dir("send-log-compaction-metadata-only");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effects = [1_u64, 2, 3].map(|seq| intent_effect(&store, seq));
        let bodies = [
            vec![0x11; 4 * 1024 * 1024],
            vec![0x22; 4 * 1024 * 1024],
            b"legacy-body".to_vec(),
        ];
        let expected_bytes = bodies.iter().map(Vec::len).sum::<usize>() as u64;
        let legacy_digest = send_log_body_digest(&bodies[2]);
        for (effect, body) in effects.iter().zip(&bodies) {
            store.send_log_settle(effect, "response", body).unwrap();
            store
                .age_send_log_settlement_for_test(effect, BODY_RETENTION_FLOOR_MS + 1)
                .unwrap();
        }
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log SET body_digest = NULL
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effects[2].incarnation, effects[2].seq as i64],
                )?;
                Ok(())
            })
            .unwrap();
        drop(bodies);

        let compacted = store
            .send_log_compact_with_byte_budget(
                "peer-digest",
                "peer-epoch",
                effects.len(),
                expected_bytes,
            )
            .unwrap();
        assert_eq!(compacted.rows, effects.len());
        assert_eq!(compacted.released_body_bytes, expected_bytes);
        assert_eq!(
            store.compaction_body_reads.load(Ordering::SeqCst),
            1,
            "valid stored digests must avoid BLOB reads; only the legacy NULL digest is fetched"
        );
        for effect in &effects {
            let row = store.send_log_get(effect).unwrap().unwrap();
            assert!(row.body_compacted);
            assert!(row.outcome_body.is_none());
            assert_eq!(row.body_digest.as_ref().map(Vec::len), Some(32));
        }
        assert_eq!(
            store
                .send_log_get(&effects[2])
                .unwrap()
                .unwrap()
                .body_digest,
            Some(legacy_digest.to_vec())
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
