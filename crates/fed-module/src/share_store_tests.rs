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
                |r| r.get::<_, u64>(0),
            )
        })
        .unwrap();
    assert_eq!(
        floor, NOW,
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
    let count: u64 = f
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
    let count: usize = f
        .store
        .store
        .with_conn(|conn| conn.query_row("SELECT count(*) FROM share_calls", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(count, SHARE_ROWS_MAX, "no cap eviction");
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
