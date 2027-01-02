use super::*;
use crate::{
    roster::{LocalTrust, RosterEntry},
    store::{
        AuditChainState, LedgerAdmitDecision, ShareAdmit, ShareReply, ShareRequest, TestDir,
        TombstoneAppend, STORE_SCHEMA_VERSION,
    },
};
use cortexkit_store::{
    open_sqlite,
    repair::{
        check_rules, check_rules_since,
        kit::{damage_wal, leave_wal, wal_entries, Contents, Damager, PageUse, Random},
    },
};
use fed_core::{
    frame::{ConfirmedRange, EffectRef},
    identity::{DeviceKeypair, PublicKey},
    rdv::LocalTombstoneRecord,
    share::ERR_SHARE_EXPIRED_ID,
};
use std::{
    fs,
    path::PathBuf,
    time::{Duration, Instant},
};

const NOW: u64 = 1_750_000_000_000;

fn database() -> (TestDir, PathBuf, FedStore) {
    let dir = TestDir::new("repair");
    let path = dir.join("store.db");
    let store = FedStore::open(&trust_store_descriptor(&path)).unwrap();
    (dir, path, store)
}

#[test]
fn repair_rules_cover_migrated_store() {
    let (_dir, _, store) = database();
    let gaps = store
        .store
        .with_conn(|conn| Ok(check_rules(conn, &Rules { now_ms: || NOW })))
        .unwrap()
        .unwrap();
    assert!(gaps.is_empty(), "{gaps:?}");
    eprintln!(
        "promise tables without a full index: {:?}",
        gaps.promises_without_full_index
    );
}

/// Damage is often found by an update. Every public version's database has to be repairable
/// before the steps of this version have run.
#[test]
fn repair_rules_cover_the_databases_of_all_public_versions() {
    const FIRST_PUBLIC: u32 = 114;
    let rules = Rules { now_ms: || NOW };
    for (version, gaps) in check_rules_since(&rules, "fed", FIRST_PUBLIC).unwrap() {
        assert!(gaps.is_empty() && !gaps.no_steps, "{version}: {gaps:?}");
    }

    for version in [FIRST_PUBLIC, STORE_SCHEMA_VERSION as u32 - 1] {
        let dir = TestDir::new("repair-older");
        let path = dir.join("store.db");
        let old = open_sqlite(&trust_store_descriptor(&path)).unwrap();
        old.migrate_marked("fed", super::super::migrations::chain_before(version + 1))
            .unwrap();
        old.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            append_audit_rows_tx(&tx, &(1..=192).map(event).collect::<Vec<_>>())?;
            tx.commit()
        })
        .unwrap();
        drop(old);
        // `settle` has to work with the tables of that time.
        for owner in ["fed_audit", "dedup_ledger", "share_calls", "send_log"] {
            noise(&path, owner, 0);
        }
        assert!(repaired(&path).audit_gap, "{version}");
        let store = FedStore::open(&trust_store_descriptor(&path)).unwrap();
        assert!(store.acknowledge_finished_repair().unwrap().is_some());
    }
}

#[test]
fn repair_lost_audit_inner_page_preserves_single_page_promises_without_indexes() {
    let (_dir, path, store) = database();
    let key = pair(&store);
    seed_promises(&store, key);
    seed_audit(&store);
    let gaps = store
        .store
        .with_conn(|conn| Ok(check_rules(conn, &Rules { now_ms: || NOW })))
        .unwrap()
        .unwrap();
    drop(store);

    let before = Contents::read(&path).unwrap();
    let mut damager = Damager::new(&path, 304).unwrap();
    assert!(gaps
        .promises_without_full_index
        .iter()
        .any(|name| before.rows(name).next().is_some()));
    for name in &gaps.promises_without_full_index {
        assert_eq!(damager.pages_of(name, PageUse::Leaf).len(), 1, "{name}");
        assert!(damager.pages_of(name, PageUse::Inner).is_empty(), "{name}");
    }
    let root = damager.any_page_of("fed_audit", PageUse::Inner).unwrap();
    damager.noise(root).unwrap();
    assert!(repaired(&path).audit_gap);
    let after = Contents::read(&path).unwrap();
    for rule in TABLES.iter().filter(|rule| rule.kind == TableKind::Promise) {
        assert!(
            before.rows(rule.name).eq(after.rows(rule.name)),
            "{}",
            rule.name
        );
    }
}

fn noise(path: &Path, owner: &str, leaf: usize) {
    let mut damager = Damager::new(path, 410).unwrap();
    let leaves = damager.pages_of(owner, PageUse::Leaf);
    assert!(!leaves.is_empty(), "{owner}");
    damager.noise(leaves[leaf.min(leaves.len() - 1)]).unwrap();
}

#[test]
fn repair_daily_check_skips_an_active_call_and_notices_damage_when_idle() {
    use crate::store::StoreCheck;

    let (_dir, path, store) = database();
    assert_eq!(store.quick_check_if_idle(), StoreCheck::Healthy);
    seed_audit(&store);
    drop(store);
    noise(&path, "fed_audit", 1);
    let store = FedStore::open(&trust_store_descriptor(&path)).unwrap();

    store
        .store
        .with_read(|_| {
            assert_eq!(store.quick_check_if_idle(), StoreCheck::Unavailable);
            assert!(!store.store_is_damaged());
            Ok(())
        })
        .unwrap();
    assert_eq!(store.quick_check_if_idle(), StoreCheck::Damaged);
    assert!(store.store_is_damaged());
    assert!(store.roster_entries().unwrap().is_empty());
}

fn repair_at(path: &Path, now_ms: u64) -> Result<StoreRepairOutcome, StoreError> {
    repair_with_clock(path, || now_ms, &mut |_| {})
}

fn repaired(path: &Path) -> StoreRepairSummary {
    match repair_at(path, NOW).unwrap() {
        StoreRepairOutcome::Repaired(summary) => summary,
        other => panic!("expected a repaired store: {other:?}"),
    }
}

fn refuse_without_writing(path: &Path, code: &str, table: Option<&str>) {
    let paths = [
        path.to_path_buf(),
        path.with_file_name("store.db-wal"),
        path.with_file_name("store.db-shm"),
    ];
    let before = paths.each_ref().map(|path| fs::read(path).ok());
    match repair_at(path, NOW).unwrap() {
        StoreRepairOutcome::NotRepairable(reason) => {
            assert_eq!(reason.code, code, "{reason:?}");
            assert_eq!(reason.table.as_deref(), table, "{reason:?}");
        }
        other => panic!("expected refusal: {other:?}"),
    }
    assert_eq!(paths.each_ref().map(|path| fs::read(path).ok()), before);
}

fn event(seq: u64) -> AuditEvent {
    AuditEvent {
        ts_unix_ms: NOW - 1_000 + seq,
        peer_fingerprint: "local".into(),
        incarnation: "an-audit-origin".into(),
        seq,
        module: "notes".into(),
        tool: "write".into(),
        decision: "allowed".into(),
        outcome: Some("recorded".into()),
        duration_ms: None,
        detail: None,
    }
}

fn seed_audit(store: &FedStore) {
    let events: Vec<_> = (1..=512).map(event).collect();
    store.append_audit_rows(&events).unwrap();
}

fn effect(seq: u64) -> EffectRef {
    EffectRef {
        incarnation: "96cd53c0-3971-49ad-81d0-ad26f16614a1".into(),
        seq,
    }
}

fn admit(
    store: &FedStore,
    key: PublicKey,
    seq: u64,
    acquire: &mut dyn FnMut() -> bool,
) -> LedgerAdmitDecision {
    store
        .ledger_admit_claim(
            key,
            &key.fingerprint(),
            &effect(seq),
            800,
            1_000,
            1_000_000,
            0,
            None,
            acquire,
            None,
        )
        .unwrap()
        .decision
}

fn pair(store: &FedStore) -> PublicKey {
    let key = DeviceKeypair::generate().unwrap().public();
    store
        .roster_commit(key, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    store.pair_device_for_test(key).unwrap();
    key
}

fn seed_promises(store: &FedStore, key: PublicKey) {
    for generation in 1_u64..=2 {
        let gone = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            store
                .rdv_append_tombstone_classified(&LocalTombstoneRecord {
                    x25519_pubkey_hex: gone.to_hex(),
                    enrollment_id: format!("removed-{generation}"),
                    generation: generation.into(),
                    supersession_generation: None,
                    issued_at_ms: NOW.into(),
                })
                .unwrap(),
            TombstoneAppend::Stored,
        );
        store
            .store
            .with_conn(|conn| {
                conn.execute(
            "INSERT INTO unpaired_devices (peer_pubkey_hex, unpaired_at_ms) VALUES (?1, ?2)",
            params![gone.to_hex(), NOW as i64],
        )
            })
            .unwrap();
    }
    with_write_transaction(store, |tx| {
        let peer = key.to_hex();
        tx.execute("INSERT INTO device_access_revisions VALUES (?1, 1)", [&peer])?;
        tx.execute(
            "INSERT INTO device_access_choices VALUES (?1, 'pairing', 1,
              '{\"change\":{\"module\":\"notes\",\"surface\":\"tool\",\"name\":\"write\",\"enabled\":false}}')",
            [&peer],
        )?;
        tx.execute("INSERT INTO peer_sharing
                      (peer_pubkey_hex, module, share, approved_operations, approved_digest)
                    VALUES (?1, 'notes', 'list', '[\"read\"]', 'digest')", [&peer])?;
        Ok(())
    }).unwrap();
}

fn seed_ledger_and_send_log(store: &FedStore, keys: [PublicKey; 3]) {
    let body = [b'x'; 700];
    for seq in 1..=48 {
        for key in keys {
            assert_eq!(
                admit(store, key, seq, &mut || true),
                LedgerAdmitDecision::Admit
            );
            if seq <= 46 {
                store
                    .ledger_record_audited(
                        key,
                        &key.fingerprint(),
                        &effect(seq),
                        "response",
                        &body,
                        false,
                        0,
                        &[],
                    )
                    .unwrap();
            } else if seq == 47 {
                store
                    .ledger_record_not_dispatched_audited(
                        key,
                        &key.fingerprint(),
                        &effect(seq),
                        0,
                        &[],
                    )
                    .unwrap();
            }
        }
        let outbound = EffectRef {
            incarnation: store.effect_incarnation().into(),
            seq: store.next_seq().unwrap(),
        };
        store
            .send_log_intent(
                &keys[0].fingerprint(),
                "peer",
                "epoch",
                &outbound,
                "notes",
                "write",
            )
            .unwrap();
        store
            .send_log_settle_with_binary(&outbound, "response", &body, true)
            .unwrap();
    }
    for key in keys {
        store
            .ledger_apply_confirmed_ranges(
                &key.fingerprint(),
                &[ConfirmedRange {
                    incarnation: effect(2).incarnation,
                    from: 2,
                    to: 5,
                }],
            )
            .unwrap();
    }
}

#[test]
fn repairs_log_pages_without_changing_promises_or_readmitting_calls() {
    let (dir, path, store) = database();
    let keys = [(); 3].map(|()| pair(&store));
    let retire = pair(&store);
    seed_promises(&store, keys[0]);
    seed_audit(&store);
    seed_ledger_and_send_log(&store, keys);
    let last_minted = store.next_seq().unwrap();
    drop(store);
    super::super::rdv_cli_unpair_device(&path, retire).unwrap();
    let before = Contents::read(&path).unwrap();
    for owner in [
        "fed_audit",
        "dedup_ledger",
        "dedup_ledger_peer_state_seq",
        "ledger_confirmed_ranges",
        "ledger_peer_usage",
        "send_log",
        "send_log_peer_seq",
    ] {
        // Every trial gets its own database and keeps its own repair report.
        let trial = TestDir::new("repair-log");
        let damaged = trial.join("store.db");
        fs::copy(&path, &damaged).unwrap();
        for file in ["roster-retirements.jsonl", "store-instance.json"] {
            if dir.join(file).exists() {
                fs::copy(dir.join(file), trial.join(file)).unwrap();
            }
        }
        noise(&damaged, owner, 1);
        let summary = repaired(&damaged);
        assert_eq!(summary.audit_gap, owner == "fed_audit", "{owner}");
        assert_eq!(
            summary.unknown_send_outcomes > 0,
            owner == "send_log",
            "{owner}"
        );
        let after = Contents::read(&damaged).unwrap();
        for rule in TABLES.iter().filter(|rule| rule.kind == TableKind::Promise) {
            assert!(
                before.rows(rule.name).eq(after.rows(rule.name)),
                "{owner}: {} changed",
                rule.name
            );
        }
        let store = FedStore::open(&trust_store_descriptor(&damaged)).unwrap();
        assert!(
            store.next_seq().unwrap() > last_minted,
            "{owner}: reused a send sequence"
        );
        let report = store.store.finished_repair().unwrap().unwrap();
        let lost = report
            .missing
            .iter()
            .find(|entry| entry.table == "dedup_ledger");
        for key in keys {
            let seq = if let Some(lost) = lost {
                lost.rows
                    .iter()
                    .find_map(|row| match (row.column("peer_fp"), row.column("seq")) {
                        (Some(Value::Text(peer)), Some(Value::Integer(seq)))
                            if *peer == key.fingerprint() =>
                        {
                            Some(*seq as u64)
                        }
                        _ => None,
                    })
                    .expect("damaged ledger page should contain a lost effect from every peer")
            } else {
                1
            };
            let old = admit(&store, key, seq, &mut || {
                panic!("readmitted an old call after damage to {owner}")
            });
            if matches!(
                owner,
                "dedup_ledger" | "ledger_confirmed_ranges" | "ledger_peer_usage"
            ) {
                assert_eq!(old, LedgerAdmitDecision::Expired);
                assert!(store
                    .ledger_orphans(&key.fingerprint(), &effect(48).incarnation)
                    .unwrap()
                    .contains(&48));
                let usage = store.store.with_conn(|conn| conn.query_row(
                    "SELECT row_count, reserved_bytes, settled_bytes FROM ledger_peer_usage WHERE peer_fp = ?1",
                    [key.fingerprint()], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)),
                )).unwrap();
                assert_eq!(usage, (1, 800, 0), "{owner}");
            } else {
                assert!(
                    matches!(old, LedgerAdmitDecision::ReplayRecorded { .. }),
                    "{owner}: {old:?}"
                );
            }
            assert_eq!(
                admit(&store, key, 49, &mut || true),
                LedgerAdmitDecision::Admit
            );
        }
        if owner == "fed_audit" {
            assert_audit_start(&store, summary);
        }
    }
}

fn assert_audit_start(store: &FedStore, summary: StoreRepairSummary) {
    let AuditChainState::BrokenAt { row_id } = store.verify_audit_chain().unwrap() else {
        panic!("repair should leave the detectable gap for audit break handling");
    };
    assert_eq!(store.acknowledge_finished_repair().unwrap(), Some(summary));
    assert_eq!(store.acknowledge_finished_repair().unwrap(), None);
    let after_start = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT count(*) FROM fed_audit WHERE decision = 'store_repaired'",
                [],
                |row| row.get::<_, i64>(0),
            )
        })
        .unwrap();
    assert_eq!(after_start, 1);
    let pruned = store
        .fed_audit_prune_batch(NOW as i64, 10_000, 0, 1_000, None)
        .unwrap();
    assert_eq!(pruned.chain_broken_at, Some(row_id));
    assert!(pruned.break_preserved);
    store.append_audit(&event(513)).unwrap();
    assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
}

#[test]
fn refuses_damaged_promises_and_ledger_meta_without_replacing_files() {
    for (table, code) in [
        ("roster", refusal::PROMISE_MISSING),
        ("rdv_tombstones", refusal::PROMISE_MISSING),
        ("ledger_meta", "ledger_meta_missing"),
    ] {
        let (_dir, path, store) = database();
        let key = pair(&store);
        seed_promises(&store, key);
        assert_eq!(
            admit(&store, key, 1, &mut || true),
            LedgerAdmitDecision::Admit
        );
        assert_eq!(repair_at(&path, NOW).unwrap(), StoreRepairOutcome::InUse);
        drop(store);
        assert_eq!(
            repair_at(&path, NOW).unwrap(),
            StoreRepairOutcome::NotDamaged
        );
        noise(&path, table, 0);
        refuse_without_writing(&path, code, Some(table));
    }
}

#[test]
fn repair_passes_through_the_library_refusal_for_lost_wal_commits() {
    let (_dir, path, store) = database();
    drop(store);
    leave_wal(&path, |conn| {
        conn.execute(
            "INSERT INTO fed_counters (name, reserved) VALUES ('seq', 1024)",
            [],
        )?;
        conn.execute(
            "UPDATE fed_counters SET reserved = reserved + 1 WHERE name = 'seq'",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let entries = wal_entries(&path).unwrap();
    assert!(entries.iter().filter(|entry| entry.commits).count() >= 2);
    let first = entries.iter().find(|entry| entry.commits).unwrap();
    damage_wal(&path, first.content.clone(), &mut Random::new(73)).unwrap();
    refuse_without_writing(&path, refusal::COMMITS_LOST, None);
}

#[test]
fn repair_leaves_migration_to_open_and_refuses_a_newer_schema() {
    let dir = TestDir::new("repair-migrations");
    let path = dir.join("store.db");
    let desc = trust_store_descriptor(&path);
    let old = open_sqlite(&desc).unwrap();
    let current = STORE_SCHEMA_VERSION as u32;
    let old_chain = super::super::migrations::chain_before(current);
    assert_eq!(
        old.migrate_marked("fed", old_chain)
            .unwrap()
            .migrated
            .recorded,
        current - 1
    );
    old.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        append_audit_rows_tx(&tx, &(1..=192).map(event).collect::<Vec<_>>())?;
        tx.commit()
    })
    .unwrap();
    drop(old);
    noise(&path, "fed_audit", 1);
    assert!(repaired(&path).audit_gap);
    let repaired_old = open_sqlite(&desc).unwrap();
    assert_eq!(
        repaired_old
            .with_conn(|conn| Ok(CHAIN.check(conn, "fed").unwrap().migrated.recorded))
            .unwrap(),
        current - 1
    );
    drop(repaired_old);
    let current_store = FedStore::open(&desc).unwrap();
    assert_eq!(
        current_store
            .store
            .with_conn(|conn| Ok(CHAIN.check(conn, "fed").unwrap().migrated.recorded))
            .unwrap(),
        current
    );
    current_store.acknowledge_finished_repair().unwrap();
    drop(current_store);

    let ahead = open_sqlite(&desc).unwrap();
    ahead
        .migrate(
            "fed",
            &[cortexkit_store::Migration {
                version: current + 1,
                statements: "SELECT 1;",
            }],
        )
        .unwrap();
    drop(ahead);
    noise(&path, "fed_audit", 0);
    refuse_without_writing(&path, "database_newer", None);
}

fn share_id(ms: u64, suffix: u64) -> String {
    format!(
        "{:08x}-{:04x}-7000-8000-{:012x}",
        ms >> 16,
        ms & 0xffff,
        suffix
    )
}

fn share_admit(
    store: &FedStore,
    peer: &str,
    id: &str,
    now_ms: u64,
    acquire: impl FnOnce() -> Result<(), &'static str>,
) -> ShareAdmit<()> {
    store
        .share_admit(
            ShareRequest {
                peer,
                id,
                digest: b"share",
                epoch: store.ledger_epoch(),
                now_ms,
                deadline: Instant::now() + Duration::from_secs(30),
                module: "notes",
                method: "write",
            },
            acquire,
        )
        .unwrap()
}

fn phone(store: &FedStore) -> String {
    let key = pair(store);
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE roster SET device_class = 'phone' WHERE peer_pubkey_hex = ?1",
                [key.to_hex()],
            )
        })
        .unwrap();
    key.fingerprint()
}

fn assert_share_expired(store: &FedStore, peer: &str, id: &str) {
    let ShareAdmit::Reply(reply) = share_admit(store, peer, id, NOW, || {
        panic!("the lost share {id} reached admission");
    }) else {
        panic!("lost share ran again");
    };
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()["code"],
        ERR_SHARE_EXPIRED_ID
    );
    assert!(!reply.never_ran);
}

#[test]
fn repair_expires_lost_shares_without_admitting_them_again() {
    let ten_minutes = 600_000;
    for table in ["share_calls", "share_prune_boundary"] {
        let (_dir, path, store) = database();
        let peer = phone(&store);
        let lost = share_id(NOW + 60_000, 1);
        if table == "share_calls" {
            assert!(matches!(
                share_admit(&store, &peer, &lost, NOW - 1_000, || Ok(())),
                ShareAdmit::Run { .. }
            ));
        } else {
            // The row for this ID was pruned; only the boundary remembers it.
            store
                .store
                .with_conn(|conn| {
                    conn.execute(
                        "INSERT INTO share_prune_boundary VALUES (?1, ?2)",
                        params![peer, (NOW + 60_000) as i64],
                    )
                })
                .unwrap();
        }
        let skewed = phone(&store);
        let survived = share_id(NOW - 1_000 + ten_minutes, 2);
        if table == "share_prune_boundary" {
            let ShareAdmit::Run { owner, .. } =
                share_admit(&store, &skewed, &survived, NOW - 1_000, || Ok(()))
            else {
                panic!("test share was not admitted");
            };
            store
                .share_finish(
                    &skewed,
                    &survived,
                    &owner.id,
                    store.ledger_epoch(),
                    "recorded",
                    Some(&ShareReply::error("test-answer", false)),
                    NOW,
                    Instant::now() + Duration::from_secs(30),
                    None,
                )
                .unwrap();
        }
        drop(store);
        noise(&path, table, 0);
        repaired(&path);
        let store = FedStore::open(&trust_store_descriptor(&path)).unwrap();
        assert_share_expired(&store, &peer, &lost);
        if table == "share_prune_boundary" {
            let almost_ten_minutes = share_id(NOW + ten_minutes - 1, 3);
            assert_share_expired(&store, &skewed, &almost_ten_minutes);
            let ShareAdmit::Reply(reply) = share_admit(&store, &skewed, &survived, NOW, || {
                panic!("recorded share ran again")
            }) else {
                panic!("surviving share lost its recorded answer");
            };
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()["code"],
                "test-answer"
            );
        }
        let fresh = share_id(NOW + ten_minutes, 4);
        assert!(matches!(
            share_admit(&store, &peer, &fresh, NOW + ten_minutes, || Ok(())),
            ShareAdmit::Run { .. }
        ));
    }
}
