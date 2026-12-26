use super::*;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use std::path::PathBuf;

const NOW: u64 = 1_750_000_000_000;

fn id(ms: u64, suffix: u64) -> String {
    format!(
        "{:08x}-{:04x}-7000-8000-{:012x}",
        ms >> 16,
        ms & 0xffff,
        suffix
    )
}

struct Fixture {
    store: FedStore,
    root: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("callosum-share-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = FedStore::open(&StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        Self { store, root }
    }
    fn admit(
        &self,
        id: &str,
        digest: &[u8],
        now: u64,
        refusal: Option<&'static str>,
    ) -> ShareAdmit<()> {
        self.store
            .share_admit(
                ShareRequest {
                    peer: "phone",
                    id,
                    digest,
                    epoch: self.store.ledger_epoch(),
                    now_ms: now,
                    deadline: Instant::now() + SHARE_STORE_BOUND,
                    module: "messages",
                    method: "messages.send",
                },
                || refusal.map_or(Ok(()), Err),
            )
            .unwrap()
    }
    fn finish(
        &self,
        id: &str,
        owner: &str,
        state: &str,
        body: Option<&ShareReply>,
    ) -> Result<(), StoreError> {
        self.store.share_finish(
            "phone",
            id,
            owner,
            self.store.ledger_epoch(),
            state,
            body,
            NOW,
            Instant::now() + SHARE_STORE_BOUND,
            None,
        )
    }
    fn state(&self, id: &str) -> Option<String> {
        self.store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT state FROM share_calls WHERE peer_fp='phone' AND share_id=?1",
                    [id],
                    |r| r.get(0),
                )
                .optional()
            })
            .unwrap()
    }
    fn sql(&self, sql: &str) {
        self.store
            .store
            .with_conn(|conn| conn.execute_batch(sql))
            .unwrap();
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn run(value: ShareAdmit<()>) -> (ShareOwner, u64) {
    match value {
        ShareAdmit::Run { owner, attempt, .. } => (owner, attempt),
        ShareAdmit::Reply(reply) => panic!("expected dispatch, got {reply:?}"),
    }
}
fn reply(value: ShareAdmit<()>) -> ShareReply {
    match value {
        ShareAdmit::Reply(reply) => reply,
        _ => panic!("expected reply without dispatch"),
    }
}
fn assert_code(reply: ShareReply, code: &str, never: bool) {
    assert_eq!(reply.kind, ShareResultKind::Error);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()["code"],
        code
    );
    assert_eq!(
        reply.never_ran, never,
        "never_ran must describe the whole id"
    );
}

#[test]
fn share_resends_replay_running_settled_and_conflict_in_every_state() {
    let f = Fixture::new();
    let id = id(NOW, 1);
    let (owner, attempt) = run(f.admit(&id, b"request", NOW, None));
    assert_eq!(attempt, 1);
    assert_eq!(
        reply(f.admit(&id, b"request", NOW, Some("fed_busy"))).kind,
        ShareResultKind::InProgress
    );
    for state in ["running", "recorded", "ambiguous", "not_run"] {
        f.sql(&format!("UPDATE share_calls SET state='{state}'"));
        assert_code(
            reply(f.admit(&id, b"changed", NOW, None)),
            ERR_SHARE_ID_CONFLICT,
            false,
        );
    }
    f.sql("UPDATE share_calls SET state='running'");
    let terminal = ShareReply {
        kind: ShareResultKind::Response,
        body: b"module answer".to_vec(),
        never_ran: false,
    };
    f.finish(&id, &owner.id, "recorded", Some(&terminal))
        .unwrap();
    assert_eq!(
        reply(f.admit(&id, b"request", 0, Some("fed_not_exposed"))),
        terminal,
        "replay precedes clock, exposure, and caps"
    );
}

#[test]
fn share_never_ran_refusals_are_proven_only_for_new_or_not_run_ids() {
    let f = Fixture::new();
    let id = id(NOW, 1);
    for code in ["fed_not_exposed", "fed_unknown_module", "fed_busy"] {
        assert_code(reply(f.admit(&id, b"r", NOW, Some(code))), code, true);
        assert!(f.state(&id).is_none(), "refusals must not consume rows");
    }
    let (owner, _) = run(f.admit(&id, b"r", NOW, None));
    f.finish(&id, &owner.id, "not_run", None).unwrap();
    assert_code(
        reply(f.admit(&id, b"r", NOW, Some("fed_busy"))),
        "fed_busy",
        true,
    );
    let (owner, _) = run(f.admit(&id, b"r", NOW, None));
    f.finish(&id, &owner.id, "ambiguous", None).unwrap();
    assert_code(
        reply(f.admit(&id, b"r", NOW, Some("fed_busy"))),
        ERR_DISPATCH_AMBIGUOUS,
        false,
    );
    for forbidden in [
        ERR_BAD_CALL,
        ERR_DISPATCH_AMBIGUOUS,
        ERR_SHARE_ID_CONFLICT,
        ERR_SHARE_EXPIRED_ID,
        ERR_SHARE_OUTCOME_WITHHELD,
        "module_error",
    ] {
        assert!(!ShareReply::error(forbidden, true).never_ran);
    }
}

#[test]
fn share_late_cleanup_cannot_overwrite_readmitted_owner() {
    let f = Fixture::new();
    let id = id(NOW, 1);
    let (first, _) = run(f.admit(&id, b"r", NOW, None));
    f.finish(&id, &first.id, "not_run", None).unwrap();
    let (second, attempt) = run(f.admit(&id, b"r", NOW, None));
    assert_eq!(attempt, 2);
    assert_ne!(first.id, second.id);
    assert!(
        f.finish(&id, &first.id, "ambiguous", None).is_err(),
        "zero matched rows must fail"
    );
    assert_eq!(f.state(&id).as_deref(), Some("running"));
    assert_eq!(
        reply(f.admit(&id, b"r", NOW, None)).kind,
        ShareResultKind::InProgress
    );
    f.finish(&id, &second.id, "not_run", None).unwrap();
    assert!(
        f.finish(
            &id,
            &second.id,
            "recorded",
            Some(&ShareReply::error("fed_busy", true))
        )
        .is_err(),
        "state must also fence late writes"
    );
}

#[test]
fn share_prune_boundary_survives_clock_rollback_and_future_ids_cannot_advance_it() {
    let f = Fixture::new();
    let original = id(NOW, 1);
    let future = id(NOW + SHARE_ID_WINDOW.as_millis() as u64 + 1, 1);
    assert_code(
        reply(f.admit(&future, b"r", NOW, None)),
        ERR_SHARE_CLOCK,
        true,
    );
    let (owner, _) = run(f.admit(&original, b"r", NOW, None));
    f.finish(&original, &owner.id, "ambiguous", None).unwrap();
    assert_eq!(
        f.store
            .share_prune(NOW + SHARE_ROW_RETENTION.as_millis() as u64)
            .unwrap(),
        0,
        "retain for at least fifty hours"
    );
    assert_eq!(
        f.store
            .share_prune(NOW + SHARE_ROW_RETENTION.as_millis() as u64 + 1)
            .unwrap(),
        1
    );
    assert_code(
        reply(f.admit(
            &original,
            b"r",
            NOW - 2 * SHARE_ID_WINDOW.as_millis() as u64,
            None,
        )),
        ERR_SHARE_EXPIRED_ID,
        false,
    );
    assert_code(
        reply(f.admit(&id(NOW, 2), b"r", NOW, None)),
        ERR_SHARE_EXPIRED_ID,
        false,
    );
    run(f.admit(&id(NOW + 1, 2), b"r", NOW, None));
    let floor = f
        .store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT through_uuid_ms FROM share_prune_boundary WHERE peer_fp='phone'",
                [],
                |r| r.get::<_, i64>(0),
            )
        })
        .unwrap();
    assert_eq!(
        floor,
        i64::try_from(NOW).unwrap(),
        "future-dated refusal must not move the boundary"
    );
}

#[test]
fn share_prune_is_atomic_and_running_rows_are_never_deleted() {
    let f = Fixture::new();
    let id = id(NOW, 1);
    let (owner, _) = run(f.admit(&id, b"r", NOW, None));
    assert_eq!(f.store.share_prune(NOW + 999_999_999).unwrap(), 0);
    f.finish(&id, &owner.id, "ambiguous", None).unwrap();
    f.sql("CREATE TRIGGER fail_prune BEFORE DELETE ON share_calls BEGIN SELECT RAISE(ABORT,'prune error'); END;");
    assert!(f.store.share_prune(NOW + 999_999_999).is_err());
    assert!(f.state(&id).is_some());
    let count: i64 = f
        .store
        .store
        .with_conn(|conn| {
            conn.query_row("SELECT count(*) FROM share_prune_boundary", [], |r| {
                r.get(0)
            })
        })
        .unwrap();
    assert_eq!(count, 0, "boundary and deletion must commit together");
}

#[test]
fn share_crash_windows_are_ambiguous_and_boot_sweep_is_fail_closed() {
    for window in ["before dispatch", "during dispatch", "before record"] {
        let f = Fixture::new();
        let id = id(NOW, 1);
        let (owner, _) = run(f.admit(&id, b"r", NOW, None));
        drop(owner);
        assert_code(
            reply(f.admit(&id, b"r", NOW, None)),
            ERR_DISPATCH_AMBIGUOUS,
            false,
        );
        assert_eq!(f.state(&id).as_deref(), Some("ambiguous"), "{window}");
    }
    let f = Fixture::new();
    let id = id(NOW, 1);
    let (_owner, _) = run(f.admit(&id, b"r", NOW, None));
    f.store.share.ready.store(false, Ordering::Release);
    f.sql("CREATE TRIGGER fail_sweep BEFORE UPDATE ON share_calls BEGIN SELECT RAISE(ABORT,'sweep error'); END;");
    assert!(f.store.share_boot_sweep().is_err());
    assert!(!f.store.share_ready());
    assert!(f
        .store
        .share_admit(
            ShareRequest {
                peer: "phone",
                id: &id,
                digest: b"r",
                epoch: f.store.ledger_epoch(),
                now_ms: NOW,
                deadline: Instant::now() + SHARE_STORE_BOUND,
                module: "messages",
                method: "messages.send"
            },
            || Ok(())
        )
        .is_err());
    f.sql("DROP TRIGGER fail_sweep");
    f.store.share_boot_sweep().unwrap();
    assert!(f.store.share_ready());
    assert_eq!(f.state(&id).as_deref(), Some("ambiguous"));
}

#[test]
fn share_admission_checks_epoch_and_store_bound_and_releases_failed_commit_owner() {
    let f = Fixture::new();
    let id = id(NOW, 1);
    for (epoch, deadline) in [
        ("wrong", Instant::now() + SHARE_STORE_BOUND),
        (
            f.store.ledger_epoch(),
            Instant::now() - Duration::from_secs(1),
        ),
    ] {
        assert!(f
            .store
            .share_admit(
                ShareRequest {
                    peer: "phone",
                    id: &id,
                    digest: b"r",
                    epoch,
                    now_ms: NOW,
                    deadline,
                    module: "messages",
                    method: "messages.send"
                },
                || -> Result<(), &'static str> {
                    panic!("failed admission must not reserve dispatch")
                }
            )
            .is_err());
        assert!(f.state(&id).is_none());
    }
    f.sql("PRAGMA foreign_keys=ON; CREATE TABLE share_commit_parent(id INTEGER PRIMARY KEY); CREATE TABLE share_commit_child(id INTEGER REFERENCES share_commit_parent(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER fail_share_commit AFTER INSERT ON share_calls BEGIN INSERT INTO share_commit_child VALUES (1); END;");
    assert!(
        f.store
            .share_admit(
                ShareRequest {
                    peer: "phone",
                    id: &id,
                    digest: b"r",
                    epoch: f.store.ledger_epoch(),
                    now_ms: NOW,
                    deadline: Instant::now() + SHARE_STORE_BOUND,
                    module: "messages",
                    method: "messages.send"
                },
                || Ok(())
            )
            .is_err(),
        "commit error must not return an owner"
    );
    assert!(f.state(&id).is_none());
    assert!(
        f.store.share.live.lock().unwrap().is_empty(),
        "failed commit must deregister liveness"
    );
}

#[test]
fn share_row_cap_refuses_without_eviction_and_replays_at_capacity() {
    let f = Fixture::new();
    let id = id(NOW, 1);
    let (owner, _) = run(f.admit(&id, b"r", NOW, None));
    f.finish(&id, &owner.id, "ambiguous", None).unwrap();
    f.sql(&format!("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<{}) INSERT INTO share_calls(peer_fp,share_id,uuid_ms,digest,epoch,state,attempt,owner,created_ms) SELECT 'phone','filler-'||x,0,x,'e','ambiguous',1,'dead',0 FROM n", SHARE_ROWS_MAX-1));
    assert_code(
        reply(f.admit(&super::tests::id(NOW, 2), b"r", NOW, None)),
        "fed_busy",
        true,
    );
    assert_code(
        reply(f.admit(&id, b"r", NOW, Some("fed_not_exposed"))),
        ERR_DISPATCH_AMBIGUOUS,
        false,
    );
    let count: i64 = f
        .store
        .store
        .with_conn(|conn| conn.query_row("SELECT count(*) FROM share_calls", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(
        count,
        i64::try_from(SHARE_ROWS_MAX).unwrap(),
        "no cap eviction"
    );
}

#[test]
fn share_cap_query_skips_readmission_and_stops_at_the_cap() {
    let f = Fixture::new();
    let share_id = id(NOW, 1);
    let (owner, _) = run(f.admit(&share_id, b"r", NOW, None));
    f.finish(&share_id, &owner.id, "not_run", None).unwrap();
    // Include a store already over capacity to distinguish a bounded query
    // from a full count that merely checks whether it is at least the cap.
    f.sql(&format!("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<{}) INSERT INTO share_calls(peer_fp,share_id,uuid_ms,digest,epoch,state,attempt,owner,created_ms) SELECT 'phone','extra-'||x,0,x,'e','ambiguous',1,'dead',0 FROM n", SHARE_ROWS_MAX));
    let observed = f
        .store
        .store
        .with_conn(|conn| f.store.count_share_rows_for_cap(conn, "phone"))
        .unwrap();
    let before = f.store.share.cap_count_queries.load(Ordering::Relaxed);
    let (_, attempt) = run(f.admit(&share_id, b"r", NOW, None));
    let after = f.store.share.cap_count_queries.load(Ordering::Relaxed);
    assert_eq!(attempt, 2);
    assert_eq!(
        (observed, after - before),
        (SHARE_ROWS_MAX, 0),
        "count at most the cap and don't count readmission"
    );
}

#[test]
fn share_body_retention_withholds_after_twenty_five_hours_without_deleting_barrier() {
    let f = Fixture::new();
    let id = id(NOW, 1);
    let (owner, _) = run(f.admit(&id, b"r", NOW, None));
    let terminal = ShareReply {
        kind: ShareResultKind::Response,
        body: b"answer".to_vec(),
        never_ran: false,
    };
    f.finish(&id, &owner.id, "recorded", Some(&terminal))
        .unwrap();
    f.store
        .share_prune(NOW + SHARE_BODY_RETENTION.as_millis() as u64)
        .unwrap();
    assert_eq!(reply(f.admit(&id, b"r", NOW, None)), terminal);
    f.store
        .share_prune(NOW + SHARE_BODY_RETENTION.as_millis() as u64 + 1)
        .unwrap();
    assert_code(
        reply(f.admit(&id, b"r", NOW, None)),
        ERR_SHARE_OUTCOME_WITHHELD,
        false,
    );
    assert_eq!(f.state(&id).as_deref(), Some("recorded"));
}

fn admission_vectors() -> serde_json::Value {
    let f = Fixture::new();
    let id = id(NOW, 1);
    let mut rows = Vec::new();
    let mut observe = |name: &str, id: &str, result: ShareAdmit<()>| {
        let value = match result {
            ShareAdmit::Run { owner, attempt, .. } => {
                let value = serde_json::json!({"case":name,"kind":"admitted","attempt":attempt,"state":f.state(id)});
                rows.push(value);
                return Some(owner);
            }
            ShareAdmit::Reply(reply) => {
                serde_json::json!({"case":name,"kind":reply.kind.as_str(),"never_ran":reply.never_ran,
                "body":String::from_utf8(reply.body).unwrap(),"state":f.state(id)})
            }
        };
        rows.push(value);
        None
    };
    let owner = observe("new_id", &id, f.admit(&id, b"r", NOW, None)).unwrap();
    observe("resend_running", &id, f.admit(&id, b"r", NOW, None));
    observe("conflict_running", &id, f.admit(&id, b"changed", NOW, None));
    f.finish(&id, &owner.id, "not_run", None).unwrap();
    observe("conflict_not_run", &id, f.admit(&id, b"changed", NOW, None));
    for code in ["fed_busy", "fed_not_exposed", "fed_unknown_module"] {
        observe(
            &format!("not_run_{code}"),
            &id,
            f.admit(&id, b"r", NOW, Some(code)),
        );
    }
    let second = observe("readmit_not_run", &id, f.admit(&id, b"r", NOW, None)).unwrap();
    let terminal = ShareReply {
        kind: ShareResultKind::Response,
        body: b"recorded answer".to_vec(),
        never_ran: false,
    };
    f.finish(&id, &second.id, "recorded", Some(&terminal))
        .unwrap();
    observe(
        "replay_recorded_despite_exposure_change",
        &id,
        f.admit(&id, b"r", 0, Some("fed_not_exposed")),
    );
    observe(
        "conflict_recorded",
        &id,
        f.admit(&id, b"changed", NOW, None),
    );
    f.store
        .share_prune(NOW + SHARE_BODY_RETENTION.as_millis() as u64 + 1)
        .unwrap();
    observe("recorded_body_withheld", &id, f.admit(&id, b"r", NOW, None));
    let orphan = super::tests::id(NOW, 2);
    drop(observe(
        "orphan_admitted",
        &orphan,
        f.admit(&orphan, b"r", NOW, None),
    ));
    observe(
        "orphan_resend_ambiguous",
        &orphan,
        f.admit(&orphan, b"r", NOW, None),
    );
    observe(
        "resend_ambiguous",
        &orphan,
        f.admit(&orphan, b"r", NOW, None),
    );
    observe(
        "conflict_ambiguous",
        &orphan,
        f.admit(&orphan, b"changed", NOW, None),
    );
    for (suffix, code) in [
        (3, "fed_busy"),
        (4, "fed_not_exposed"),
        (5, "fed_unknown_module"),
    ] {
        let fresh = super::tests::id(NOW, suffix);
        observe(
            &format!("new_{code}"),
            &fresh,
            f.admit(&fresh, b"r", NOW, Some(code)),
        );
    }
    for (name, ms) in [
        ("clock_past", NOW - SHARE_ID_WINDOW.as_millis() as u64 - 1),
        ("clock_future", NOW + SHARE_ID_WINDOW.as_millis() as u64 + 1),
    ] {
        let clock = super::tests::id(ms, 1);
        observe(name, &clock, f.admit(&clock, b"r", NOW, None));
    }
    f.store
        .share_prune(NOW + SHARE_ROW_RETENTION.as_millis() as u64 + 1)
        .unwrap();
    observe(
        "pruned_even_after_clock_rollback",
        &id,
        f.admit(&id, b"r", 0, None),
    );
    let boundary = super::tests::id(NOW, 9);
    observe(
        "boundary_inclusive_same_millisecond",
        &boundary,
        f.admit(&boundary, b"r", NOW, None),
    );
    let above = super::tests::id(NOW + 1, 9);
    observe(
        "one_millisecond_above_boundary",
        &above,
        f.admit(&above, b"r", NOW, None),
    );
    serde_json::json!({"version":"share-v1-vectors-v1.1","clock_ms":NOW,
        "description":"Production store admission transitions. Each scenario uses the same peer and digest unless its name says conflict. Refused new and not_run calls prove never_ran; replay precedes exposure and clock checks. Pruning advances the inclusive per-peer UUID time boundary in the deletion transaction.","cases":rows})
}

#[test]
fn share_admission_vectors_match_production_transitions() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/share-v1/admission.json");
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&admission_vectors()).unwrap()
    );
    assert_eq!(
        fs::read_to_string(path).unwrap(),
        generated,
        "regenerate admission.json from print_share_admission_vectors"
    );
}

#[test]
fn share_owner_is_live_before_commit_and_audit_ids_and_attempts_do_not_collide() {
    let f = Fixture::new();
    let first = id(NOW, 1);
    let second = id(NOW, 2);
    let live = Arc::clone(&f.store.share.live);
    *f.store.share.before_commit.lock().unwrap() = Some(Box::new(move || {
        assert_eq!(
            live.lock().unwrap().len(),
            1,
            "owner must be registered before commit"
        );
    }));
    let (owner, _) = run(f.admit(&first, b"r", NOW, None));
    f.finish(&first, &owner.id, "not_run", None).unwrap();
    let (_owner, attempt) = run(f.admit(&first, b"r", NOW, None));
    assert_eq!(attempt, 2);
    let (_second, _) = run(f.admit(&second, b"r", NOW, None));
    let rows = f
        .store
        .store
        .with_conn(|conn| {
            conn.prepare(
                "SELECT incarnation,seq FROM fed_audit WHERE decision='allowed' ORDER BY row_id",
            )?
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap();
    assert_eq!(
        rows,
        vec![(first.clone(), 1), (first, 2), (second, 1)],
        "full share ids and attempts must be distinct audit keys"
    );
}

#[test]
fn share_prune_floor_never_decreases_when_later_pruning_an_older_uuid() {
    let f = Fixture::new();
    let later = id(NOW + 1, 1);
    let older = id(NOW, 1);
    let (owner, _) = run(f.admit(&later, b"r", NOW, None));
    f.finish(&later, &owner.id, "ambiguous", None).unwrap();
    let (owner, _) = run(f.admit(&older, b"r", NOW + 2, None));
    f.finish(&older, &owner.id, "ambiguous", None).unwrap();
    let retention = SHARE_ROW_RETENTION.as_millis() as u64;
    assert_eq!(f.store.share_prune(NOW + retention + 1).unwrap(), 1);
    assert_eq!(f.store.share_prune(NOW + retention + 3).unwrap(), 1);
    let boundary = f
        .store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT through_uuid_ms FROM share_prune_boundary",
                [],
                |r| r.get::<_, i64>(0),
            )
        })
        .unwrap();
    assert_eq!(
        boundary,
        i64::try_from(NOW + 1).unwrap(),
        "prune floor must be monotone"
    );
}

#[test]
fn share_foreign_epoch_not_run_is_ambiguous_without_a_run_owner() {
    let f = Fixture::new();
    let id = id(NOW, 11);
    let (owner, _) = run(f.admit(&id, b"r", NOW, None));
    f.finish(&id, &owner.id, "not_run", None).unwrap();
    drop(owner);
    f.sql("UPDATE share_calls SET epoch='another-epoch'");
    for _ in 0..2 {
        assert_code(
            reply(f.admit(&id, b"r", NOW, None)),
            ERR_DISPATCH_AMBIGUOUS,
            false,
        );
        assert_eq!(f.state(&id).as_deref(), Some("not_run"));
        assert!(f.store.share.live.lock().unwrap().is_empty());
    }
}

#[test]
fn share_zero_row_readmission_never_returns_a_dispatch_owner() {
    let f = Fixture::new();
    let id = id(NOW, 12);
    let (owner, _) = run(f.admit(&id, b"r", NOW, None));
    f.finish(&id, &owner.id, "not_run", None).unwrap();
    drop(owner);
    f.sql("CREATE TRIGGER ignore_readmission BEFORE UPDATE ON share_calls WHEN OLD.state='not_run' AND NEW.state='running' BEGIN SELECT RAISE(IGNORE); END;");
    let result = f.store.share_admit(
        ShareRequest {
            peer: "phone",
            id: &id,
            digest: b"r",
            epoch: f.store.ledger_epoch(),
            now_ms: NOW,
            deadline: Instant::now() + SHARE_STORE_BOUND,
            module: "messages",
            method: "messages.send",
        },
        || Ok(()),
    );
    assert!(
        result.is_err(),
        "a zero-row re-admission must never return Run"
    );
    assert_eq!(f.state(&id).as_deref(), Some("not_run"));
    assert!(f.store.share.live.lock().unwrap().is_empty());
}

#[test]
fn share_settlement_is_conditional_on_the_admission_epoch() {
    let f = Fixture::new();
    let id = id(NOW, 13);
    let (owner, _) = run(f.admit(&id, b"r", NOW, None));
    let terminal = ShareReply {
        kind: ShareResultKind::Response,
        body: b"answer".to_vec(),
        never_ran: false,
    };
    let result = f.store.share_finish(
        "phone",
        &id,
        &owner.id,
        "another-epoch",
        "recorded",
        Some(&terminal),
        NOW,
        Instant::now() + SHARE_STORE_BOUND,
        None,
    );
    assert!(
        result.is_err(),
        "a foreign-epoch terminal must not settle this admission"
    );
    assert_eq!(f.state(&id).as_deref(), Some("running"));
    f.finish(&id, &owner.id, "recorded", Some(&terminal))
        .unwrap();
    assert_eq!(reply(f.admit(&id, b"r", NOW, None)), terminal);
}

#[test]
fn share_maintenance_skips_writer_until_work_is_due() {
    let f = Fixture::new();
    let writers = || f.store.share.maintenance_writers.load(Ordering::SeqCst);
    assert_eq!(f.store.share_prune(NOW).unwrap(), 0);
    assert_eq!(writers(), 0, "an empty sweep must not acquire the writer");

    let share_id = id(NOW, 13);
    let (owner, _) = run(f.admit(&share_id, b"r", NOW, None));
    let terminal = ShareReply {
        kind: ShareResultKind::Response,
        body: b"recorded".to_vec(),
        never_ran: false,
    };
    f.finish(&share_id, &owner.id, "recorded", Some(&terminal))
        .unwrap();
    assert_eq!(f.store.share_prune(NOW).unwrap(), 0);
    assert_eq!(writers(), 0, "young recorded rows are not work yet");
    assert_eq!(
        f.store
            .share_prune(NOW + SHARE_ROW_RETENTION.as_millis() as u64 + 1)
            .unwrap(),
        1
    );
    assert_eq!(writers(), 1, "due rows still take the writer");
}

#[test]
fn share_maintenance_marks_only_dead_owners_and_releases_their_retention_barriers() {
    let f = Fixture::new();
    let live_id = id(NOW, 14);
    let dead_id = id(NOW, 15);
    let (_live, _) = run(f.admit(&live_id, b"r", NOW, None));
    let (dead, _) = run(f.admit(&dead_id, b"r", NOW, None));
    let owner = dead.id.clone();
    drop(dead);
    assert_eq!(f.store.share_prune(NOW).unwrap(), 0);
    assert_eq!(f.state(&live_id).as_deref(), Some("running"));
    assert_eq!(f.state(&dead_id).as_deref(), Some("ambiguous"));
    assert!(
        f.finish(&dead_id, &owner, "not_run", None).is_err(),
        "late cleanup cannot undo the orphan sweep"
    );
    assert_eq!(
        f.store
            .share_prune(NOW + SHARE_ROW_RETENTION.as_millis() as u64 + 1)
            .unwrap(),
        1
    );
    assert!(f.state(&dead_id).is_none());
    assert_eq!(f.state(&live_id).as_deref(), Some("running"));
}

#[test]
fn share_maintenance_orphan_sweep_and_prune_share_one_bounded_transaction() {
    let f = Fixture::new();
    let id = id(NOW, 16);
    let (owner, _) = run(f.admit(&id, b"r", NOW, None));
    drop(owner);
    assert!(f
        .store
        .with_share_maintenance_transaction(
            Instant::now() - Duration::from_secs(1),
            |_| -> rusqlite::Result<()> {
                panic!("expired maintenance must not enter the transaction")
            }
        )
        .is_err());
    f.sql("CREATE TRIGGER fail_maintenance_delete BEFORE DELETE ON share_calls BEGIN SELECT RAISE(ABORT,'prune failed'); END;");
    assert!(f
        .store
        .share_prune(NOW + SHARE_ROW_RETENTION.as_millis() as u64 + 1)
        .is_err());
    assert_eq!(
        f.state(&id).as_deref(),
        Some("running"),
        "failed pruning rolls back the orphan transition too"
    );
    f.sql("DROP TRIGGER fail_maintenance_delete");
    assert_eq!(
        f.store
            .share_prune(NOW + SHARE_ROW_RETENTION.as_millis() as u64 + 1)
            .unwrap(),
        1
    );
    assert!(f.state(&id).is_none());
}

#[test]
fn share_maintenance_advances_past_live_owners_in_bounded_batches() {
    let f = Fixture::new();
    let mut owners = Vec::new();
    for n in 0..128 {
        let peer = format!("peer-{n}");
        let id = id(NOW, n);
        let admitted = f
            .store
            .share_admit(
                ShareRequest {
                    peer: &peer,
                    id: &id,
                    digest: b"r",
                    epoch: f.store.ledger_epoch(),
                    now_ms: NOW,
                    deadline: Instant::now() + SHARE_STORE_BOUND,
                    module: "messages",
                    method: "messages.send",
                },
                || Ok(()),
            )
            .unwrap();
        owners.push(run(admitted).0);
    }
    let orphan = id(NOW, 1000);
    drop(run(f.admit(&orphan, b"r", NOW, None)).0);
    assert_eq!(f.store.share_prune(NOW).unwrap(), 0);
    assert_eq!(
        f.state(&orphan).as_deref(),
        Some("running"),
        "the first batch visits only the 128 live owners"
    );
    assert_eq!(f.store.share_prune(NOW).unwrap(), 0);
    assert_eq!(
        f.state(&orphan).as_deref(),
        Some("ambiguous"),
        "live owners must not permanently hide later abandoned rows"
    );
    drop(owners);
}

#[test]
fn share_maintenance_finishes_a_pass_when_new_rows_keep_arriving() {
    let f = Fixture::new();
    let old = id(NOW, 2000);
    let (first, _) = run(f.admit(&old, b"r", NOW, None));
    let mut owners = vec![first];
    for n in 1..129 {
        let peer = format!("held-peer-{n}");
        let id = id(NOW, n);
        owners.push(
            run(f
                .store
                .share_admit(
                    ShareRequest {
                        peer: &peer,
                        id: &id,
                        digest: b"r",
                        epoch: f.store.ledger_epoch(),
                        now_ms: NOW,
                        deadline: Instant::now() + SHARE_STORE_BOUND,
                        module: "messages",
                        method: "messages.send",
                    },
                    || Ok(()),
                )
                .unwrap())
            .0,
        );
    }
    f.store.share_prune(NOW).unwrap();
    drop(owners.remove(0));
    for n in 0..128 {
        drop(run(f.admit(&id(NOW, 3000 + n), b"r", NOW, None)).0);
    }
    f.store.share_prune(NOW).unwrap();
    f.store.share_prune(NOW).unwrap();
    assert_eq!(
        f.state(&old).as_deref(),
        Some("ambiguous"),
        "newer rows must not indefinitely extend a scan pass past an abandoned earlier owner"
    );
    drop(owners);
}
