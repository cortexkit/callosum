// How a device keeps being able to change something here: what a full ledger
// deletes, what it keeps, and which rows count towards the limits.

use super::*;
use fed_core::{
    frame::ConfirmedRange,
    profile::{
        DEFAULT_LEDGER_RETENTION_GRACE_MS, DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
        DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
    },
};

const PHONE: &str = "phone";
const INC: &str = "e5243ff8-6d3d-4a9e-9d3a-2f6e9a1d4b42";
const OLDER: &str = "0f0a1c5e-4a3b-4f0e-9d1c-2b7a8c9d0e1f";
const BATCH: u64 = super::super::ledger::SERVING_LEDGER_MAKE_ROOM_ROWS;

fn change(incarnation: &str, seq: u64) -> EffectRef {
    EffectRef {
        incarnation: incarnation.into(),
        seq,
    }
}

struct Limits {
    rows: u64,
    bytes: u64,
    reservation: u64,
}

const ROWS: Limits = Limits {
    rows: 1_000,
    bytes: u64::MAX,
    reservation: 10,
};

fn admit(store: &FedStore, effect: &EffectRef, limits: &Limits) -> LedgerAdmitDecision {
    let result = store
        .ledger_admit_typed(
            PHONE,
            effect,
            limits.reservation,
            limits.rows,
            limits.bytes,
            0,
            None,
            &mut || true,
        )
        .unwrap();
    assert_eq!(
        result.committed,
        result.decision == LedgerAdmitDecision::Admit
    );
    result.decision
}

/// Add `seqs` as changes that have run, with an answer of `body_len` bytes,
/// without a transaction for each.
fn have_run(
    store: &FedStore,
    incarnation: &str,
    seqs: std::ops::RangeInclusive<u64>,
    body_len: u64,
) {
    store.ledger_test_peer_key(PHONE).unwrap();
    let (first, last) = (*seqs.start() as i64, *seqs.end() as i64);
    store
        .store
        .with_conn(|conn| {
            let transaction = conn.unchecked_transaction()?;
            transaction.execute(
                "WITH RECURSIVE seqs(seq) AS (
                     SELECT ?3 UNION ALL SELECT seq + 1 FROM seqs WHERE seq < ?4)
                 INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body, admitted_ms,
                      recorded_ms, admitted_reachable_ms, recorded_reachable_ms, reservation_bytes)
                 SELECT ?1, ?2, seq, 'recorded', 'response', zeroblob(?5), 1, 1, 0, 0, 0 FROM seqs",
                rusqlite::params![PHONE, incarnation, first, last, body_len as i64],
            )?;
            let rows = last - first + 1;
            transaction.execute(
                "INSERT INTO ledger_peer_usage
                     (peer_fp, row_count, reserved_bytes, settled_bytes)
                 VALUES (?1, ?2, 0, ?3)
                 ON CONFLICT(peer_fp) DO UPDATE SET row_count = row_count + ?2,
                     settled_bytes = settled_bytes + ?3",
                rusqlite::params![PHONE, rows, rows * body_len as i64],
            )?;
            transaction.execute(
                "INSERT INTO ledger_meta (peer_fp, incarnation, high_water_seq,
                     expired_floor_seq, confirmed_watermark_seq, reachable_time_ms)
                 VALUES (?1, ?2, ?3, -1, -1, 0)
                 ON CONFLICT(peer_fp, incarnation) DO UPDATE SET high_water_seq = ?3",
                rusqlite::params![PHONE, incarnation, last],
            )?;
            transaction.commit()
        })
        .unwrap();
}

fn confirm_up_to(store: &FedStore, incarnation: &str, seq: u64) {
    store
        .ledger_note_confirmed_watermark(PHONE, &change(incarnation, seq))
        .unwrap();
}

/// The numbers and states of the rows of one incarnation.
fn rows(store: &FedStore, incarnation: &str) -> Vec<(u64, String)> {
    store
        .store
        .with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT seq, state FROM dedup_ledger
                 WHERE peer_fp = ?1 AND incarnation = ?2 ORDER BY seq",
            )?;
            let rows = statement
                .query_map(rusqlite::params![PHONE, incarnation], |row| {
                    Ok((row.get::<_, i64>(0)? as u64, row.get(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>();
            rows
        })
        .unwrap()
}

/// The counters that admission checks say what the rows say.
fn assert_counters_match(store: &FedStore, incarnations: &[&str]) {
    let counted = store
        .store
        .with_conn(|conn| {
            let mut sum = LedgerUsage::default();
            for incarnation in incarnations {
                let usage =
                    super::super::ledger::ledger_usage_for_incarnation(conn, PHONE, incarnation)?;
                sum.row_count += usage.row_count as u64;
                sum.reserved_bytes += usage.reserved_bytes as u64;
                sum.settled_bytes += usage.settled_bytes as u64;
            }
            Ok(sum)
        })
        .unwrap();
    assert_eq!(store.ledger_usage(PHONE).unwrap(), counted);
}

struct Opened {
    opened: FedStore,
    dir: std::path::PathBuf,
}

impl Opened {
    fn new(name: &str) -> Self {
        let dir = temp_dir(name);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        Self { opened: store, dir }
    }
}

impl std::ops::Deref for Opened {
    type Target = FedStore;

    fn deref(&self) -> &FedStore {
        &self.opened
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

/// A phone sends photos in pieces, and each piece is a change. All of them have
/// run and are confirmed. The time that their rows stay counts only while the
/// phone is connected, so it can take weeks.
#[test]
fn confirmed_changes_leave_room_for_the_next_one() {
    let store = Opened::new("room-next");
    let limits = Limits {
        rows: DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
        bytes: DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
        reservation: 1024,
    };
    let pieces = limits.rows;
    have_run(&store, INC, 1..=pieces, 2);
    confirm_up_to(&store, INC, pieces);
    let hour = 3_600_000;
    store
        .ledger_prune_due(PHONE, 23 * hour, DEFAULT_LEDGER_RETENTION_GRACE_MS)
        .unwrap();
    assert_eq!(rows(&store, INC).len() as u64, pieces);

    let next = change(INC, pieces + 1);
    assert_eq!(admit(&store, &next, &limits), LedgerAdmitDecision::Admit);
    // One change deletes a bounded number of rows, the oldest ones.
    let left = rows(&store, INC);
    assert_eq!(left.len() as u64, pieces - BATCH + 1);
    assert_eq!(left[0].0, BATCH + 1);
    assert_counters_match(&store, &[INC]);
    // The next changes need none of this for a while.
    let another = change(INC, pieces + 2);
    assert_eq!(admit(&store, &another, &limits), LedgerAdmitDecision::Admit);
    assert_eq!(rows(&store, INC)[0].0, BATCH + 1);
}

#[test]
fn a_deleted_change_never_runs_again() {
    let store = Opened::new("room-replay");
    have_run(&store, INC, 1..=ROWS.rows, 0);
    confirm_up_to(&store, INC, ROWS.rows);
    let next = change(INC, ROWS.rows + 1);
    assert_eq!(admit(&store, &next, &ROWS), LedgerAdmitDecision::Admit);
    for seq in [1, BATCH] {
        let repeated = change(INC, seq);
        assert_eq!(
            admit(&store, &repeated, &ROWS),
            LedgerAdmitDecision::Expired
        );
        assert_eq!(
            store.ledger_lookup(PHONE, &repeated).unwrap(),
            LedgerAnswer::Expired
        );
    }
    let kept = change(INC, BATCH + 1);
    assert!(matches!(
        admit(&store, &kept, &ROWS),
        LedgerAdmitDecision::ReplayRecorded { .. }
    ));
}

#[test]
fn only_confirmed_changes_make_room() {
    let store = Opened::new("room-unconfirmed");
    let limits = Limits { rows: 6, ..ROWS };
    // 1 still runs. The device gave up on it, so its watermark is beyond it.
    let running = change(INC, 1);
    assert_eq!(admit(&store, &running, &limits), LedgerAdmitDecision::Admit);
    have_run(&store, INC, 2..=6, 5);
    confirm_up_to(&store, INC, 3);

    let next = change(INC, 7);
    assert_eq!(admit(&store, &next, &limits), LedgerAdmitDecision::Admit);
    let numbers = |store| {
        rows(store, INC)
            .into_iter()
            .map(|row| row.0)
            .collect::<Vec<_>>()
    };
    assert_eq!(numbers(&store), [1, 4, 5, 6, 7]);
    assert_eq!(
        admit(&store, &change(INC, 8), &limits),
        LedgerAdmitDecision::Admit
    );

    // Nothing confirmed is left. The refusal deletes and saves nothing.
    let before = rows(&store, INC);
    assert_eq!(
        admit(&store, &change(INC, 9), &limits),
        LedgerAdmitDecision::LedgerFull {
            reservation_driven: false,
            lasting: true,
        }
    );
    assert_eq!(rows(&store, INC), before);
    assert_counters_match(&store, &[INC]);

    // The change that was running ends as always.
    store
        .ledger_record(PHONE, &running, "response", b"late", false, 0)
        .unwrap();
    assert_counters_match(&store, &[INC]);
}

/// The call that needs the room also says that the earlier ones are settled.
#[test]
fn the_watermark_of_the_refused_change_itself_makes_room() {
    let store = Opened::new("room-own-watermark");
    have_run(&store, INC, 1..=3, 0);
    let result = store
        .ledger_admit_typed(
            PHONE,
            &change(INC, 4),
            10,
            3,
            u64::MAX,
            0,
            Some(&change(INC, 3)),
            &mut || true,
        )
        .unwrap();
    assert_eq!(result.decision, LedgerAdmitDecision::Admit);
    assert_eq!(rows(&store, INC), [(4, "admitted".to_string())]);
}

#[test]
fn answers_at_the_byte_limit_make_room_too() {
    let store = Opened::new("room-bytes");
    let limits = Limits {
        rows: 1_000,
        bytes: 1_000,
        reservation: 100,
    };
    have_run(&store, INC, 1..=10, 100);
    assert_eq!(
        admit(&store, &change(INC, 11), &limits),
        LedgerAdmitDecision::LedgerFull {
            reservation_driven: true,
            lasting: true,
        }
    );
    confirm_up_to(&store, INC, 4);
    assert_eq!(
        admit(&store, &change(INC, 11), &limits),
        LedgerAdmitDecision::Admit
    );
    assert_eq!(rows(&store, INC)[0].0, 5);
    assert_counters_match(&store, &[INC]);
}

/// Changes that finish out of order are confirmed as ranges behind a gap.
#[test]
fn a_change_confirmed_by_a_range_makes_room_and_stays_known() {
    let store = Opened::new("room-ranges");
    let limits = Limits { rows: 5, ..ROWS };
    have_run(&store, INC, 1..=5, 0);
    store
        .ledger_apply_confirmed_ranges(
            PHONE,
            &[ConfirmedRange {
                incarnation: INC.into(),
                from: 3,
                to: 4,
            }],
        )
        .unwrap();
    assert_eq!(
        admit(&store, &change(INC, 6), &limits),
        LedgerAdmitDecision::Admit
    );
    // The unconfirmed ones below the range are still there, with their outcome.
    let numbers: Vec<u64> = rows(&store, INC).into_iter().map(|row| row.0).collect();
    assert_eq!(numbers, [1, 2, 5, 6]);
    assert_eq!(
        store.ledger_lookup(PHONE, &change(INC, 3)).unwrap(),
        LedgerAnswer::Confirmed
    );
    assert_eq!(
        admit(&store, &change(INC, 3), &limits),
        LedgerAdmitDecision::Fenced
    );
}

#[test]
fn changes_of_an_earlier_start_of_the_app_go_first() {
    let store = Opened::new("room-older-start");
    let limits = Limits { rows: 600, ..ROWS };
    have_run(&store, OLDER, 1..=300, 0);
    have_run(&store, INC, 301..=600, 0);
    confirm_up_to(&store, OLDER, 300);
    confirm_up_to(&store, INC, 600);
    assert_eq!(
        admit(&store, &change(INC, 601), &limits),
        LedgerAdmitDecision::Admit
    );
    assert_eq!(rows(&store, OLDER).len() as u64, 300 - BATCH);
    assert_eq!(rows(&store, INC).len(), 301);
    assert_counters_match(&store, &[INC, OLDER]);
}

/// An app whose store can come back from a backup uses a new incarnation at every
/// start. What it leaves here must not grow with the starts, except for the one
/// entry that keeps an old change from running again.
#[test]
fn a_new_incarnation_at_every_start_leaves_only_its_expired_floor() {
    let store = Opened::new("room-many-starts");
    let start = |n: u64| format!("00000000-0000-4000-8000-{n:012x}");
    const STARTS: u64 = 40;
    let grace = 1_000;
    for n in 1..=STARTS {
        // The session notes the incarnation, and confirms what came before.
        store
            .ledger_note_incarnation_generation(PHONE, &start(n), 3)
            .unwrap();
        if n > 1 {
            confirm_up_to(&store, &start(n - 1), n - 1);
        }
        assert_eq!(
            admit(&store, &change(&start(n), n), &ROWS),
            LedgerAdmitDecision::Admit
        );
        store
            .ledger_record(PHONE, &change(&start(n), n), "response", b"{}", false, 0)
            .unwrap();
        store.ledger_prune_due(PHONE, grace, grace).unwrap();
    }
    let count = |table: &str| {
        store
            .store
            .with_conn(|conn| {
                conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get::<_, i64>(0)
                })
            })
            .unwrap()
    };
    assert!(count("dedup_ledger") <= 3, "{}", count("dedup_ledger"));
    assert!(count("ledger_incarnation_generation") <= 3);
    assert_eq!(count("ledger_meta"), STARTS as i64);
    // The next one goes when it is due, although only it still has a row.
    confirm_up_to(&store, &start(STARTS), STARTS);
    assert_eq!(
        store.ledger_retention_delay_ms(PHONE, 0, grace).unwrap(),
        Some(0)
    );
    // The first change can't run a second time.
    assert_eq!(
        admit(&store, &change(&start(1), 1), &ROWS),
        LedgerAdmitDecision::Expired
    );
}

fn phone_key(store: &FedStore) -> PublicKey {
    store.ledger_test_peer_key(PHONE).unwrap()
}

/// A person signs in again on a phone that stays installed. The phone keeps its
/// key, its store and its incarnation, and the account counts one more
/// enrollment. Stores written before this was noticed don't count the phone's
/// rows at all, so they can hold far more than the limit. The phone must be
/// able to change something from its first call on, and end up within the limit.
#[test]
fn a_phone_that_was_enrolled_again_keeps_working_when_its_rows_count_again() {
    let store = Opened::new("room-enrolled-again");
    let limits = Limits {
        rows: DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
        bytes: DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
        reservation: 16 * 1024 * 1024,
    };
    let held = 5_534;
    have_run(&store, INC, 1..=held, 200);
    confirm_up_to(&store, INC, held);
    store
        .store
        .with_conn(|conn| {
            conn.execute_batch(&format!(
                "UPDATE ledger_peer_usage SET row_count = 0, settled_bytes = 0,
                     superseded_through_generation = '8';
                 INSERT INTO ledger_incarnation_generation VALUES ('{PHONE}', '{INC}', '1');"
            ))
        })
        .unwrap();
    store
        .rdv_record_supersession(phone_key(&store), 8, "enrollment-8", 1)
        .unwrap();

    // Its next session starts.
    store
        .ledger_note_attested_incarnation(PHONE, phone_key(&store), INC)
        .unwrap();
    assert_eq!(store.ledger_usage(PHONE).unwrap().row_count, held);
    assert_counters_match(&store, &[INC]);

    for seq in held + 1..=held + 20 {
        assert_eq!(
            admit(&store, &change(INC, seq), &limits),
            LedgerAdmitDecision::Admit,
            "change {seq}"
        );
        store
            .ledger_record(PHONE, &change(INC, seq), "response", b"{}", false, 0)
            .unwrap();
    }
    assert!(store.ledger_usage(PHONE).unwrap().row_count <= limits.rows);
    assert_counters_match(&store, &[INC]);
    // A further session changes nothing.
    let usage = store.ledger_usage(PHONE).unwrap();
    store
        .ledger_note_attested_incarnation(PHONE, phone_key(&store), INC)
        .unwrap();
    assert_eq!(store.ledger_usage(PHONE).unwrap(), usage);
}

/// An app that was deleted and installed again has a new store. Nobody will
/// ever confirm the rows of the old one.
#[test]
fn rows_of_a_store_that_is_gone_stop_counting_while_those_in_use_go_on() {
    let store = Opened::new("room-gone");
    let limits = Limits { rows: 4, ..ROWS };
    have_run(&store, OLDER, 1..=4, 5);
    store
        .ledger_note_incarnation_generation(PHONE, OLDER, 3)
        .unwrap();
    assert!(matches!(
        admit(&store, &change(INC, 1), &limits),
        LedgerAdmitDecision::LedgerFull { .. }
    ));
    store
        .ledger_note_incarnation_generation(PHONE, INC, 4)
        .unwrap();
    assert_counters_match(&store, &[INC]);
    for seq in 1..=2 {
        assert_eq!(
            admit(&store, &change(INC, seq), &limits),
            LedgerAdmitDecision::Admit
        );
    }
    // The person signs in again without a new installation.
    for _ in 0..2 {
        store
            .ledger_note_incarnation_generation(PHONE, INC, 5)
            .unwrap();
        assert_eq!(store.ledger_usage(PHONE).unwrap().row_count, 2);
        assert_counters_match(&store, &[INC]);
    }
}
