// What becomes of the answers to our own calls when the computer that gave them
// is no longer paired: the rows stay, their bodies go.

use super::*;

const EPOCH: &str = "peer-epoch";
const INC: &str = "3c0f2a57-7c1e-4d0c-8f59-0f6a5a0b7d11";

fn call(seq: u64) -> EffectRef {
    EffectRef {
        incarnation: INC.into(),
        seq,
    }
}

fn send(store: &FedStore, peer: PublicKey, seq: u64) {
    store
        .send_log_intent(&peer.fingerprint(), "peer", EPOCH, &call(seq), "mod", "op")
        .unwrap();
}

fn answer(store: &FedStore, seq: u64, body: &[u8]) -> SettlementTransition {
    store
        .send_log_settle_with_binary(&call(seq), "response", body, true)
        .unwrap()
}

fn row(store: &FedStore, seq: u64) -> SendLogRow {
    store.send_log_get(&call(seq)).unwrap().unwrap()
}

fn write(store: &FedStore, sql: &str) {
    store.store.with_conn(|conn| conn.execute(sql, [])).unwrap();
}

/// Two paired computers. The first has answered calls 1, 3 and 4, and owes the
/// answer to 2; the other has answered call 5.
struct Rig {
    dir: std::path::PathBuf,
    store: FedStore,
    gone: PublicKey,
    kept: PublicKey,
    before: Vec<SendLogRow>,
}

impl Rig {
    fn new(tag: &str) -> Self {
        let dir = temp_dir(tag);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let [gone, kept] = [(); 2].map(|()| DeviceKeypair::generate().unwrap().public());
        for peer in [gone, kept] {
            store
                .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
                .unwrap();
        }
        for seq in 1..=4 {
            send(&store, gone, seq);
        }
        send(&store, kept, 5);
        for seq in [1, 3, 4, 5] {
            assert_eq!(
                answer(&store, seq, format!("answer {seq}").as_bytes()),
                SettlementTransition::Applied
            );
        }
        // Rows that were stored before there were epochs and digests.
        write(
            &store,
            "UPDATE send_log SET peer_ledger_epoch = NULL WHERE seq = 3",
        );
        write(
            &store,
            "UPDATE send_log SET body_digest = NULL WHERE seq = 3",
        );
        // A damaged digest must not stop the removal.
        write(
            &store,
            "UPDATE send_log SET body_digest = X'00' WHERE seq = 4",
        );
        let before = (1..=5).map(|seq| row(&store, seq)).collect();
        Self {
            dir,
            store,
            gone,
            kept,
            before,
        }
    }

    fn db(&self) -> std::path::PathBuf {
        self.dir.join("store.db")
    }

    fn tombstone(&self, supersession_generation: Option<u64>) {
        assert_eq!(
            self.store
                .rdv_append_tombstone_classified(&supersession_tombstone(
                    self.gone,
                    1,
                    supersession_generation,
                    "enrollment",
                ))
                .unwrap(),
            TombstoneAppend::Stored
        );
    }

    /// Every row is as it was, except that the answered ones of the removed
    /// computer have only the digest of their body.
    fn assert_forgotten(&self) {
        for seq in 1..=5 {
            let mut expected = self.before[seq as usize - 1].clone();
            if let Some(body) = expected
                .outcome_body
                .take_if(|_| expected.peer_fp == self.gone.fingerprint())
            {
                expected.body_compacted = true;
                expected.body_digest = Some(send_log_body_digest(&body).to_vec());
            }
            assert_eq!(row(&self.store, seq), expected, "call {seq}");
        }
        assert_eq!(row(&self.store, 2).state, "intent");
        assert_eq!(
            row(&self.store, 5).outcome_body.as_deref(),
            Some(&b"answer 5"[..])
        );
    }

    fn close(self) {
        drop(self.store);
        std::fs::remove_dir_all(self.dir).ok();
    }
}

#[test]
fn unpairing_a_computer_forgets_its_answers() {
    let rig = Rig::new("forget-unpair");
    assert_eq!(
        rdv_cli_unpair_device(&rig.db(), rig.gone).unwrap(),
        RosterRetirementOutcome::Retired
    );
    rig.assert_forgotten();
    rig.close();
}

#[test]
fn retiring_a_computer_forgets_its_answers() {
    let rig = Rig::new("forget-retire");
    let version = rig
        .store
        .roster_entry(rig.gone)
        .unwrap()
        .unwrap()
        .roster_version;
    assert_eq!(
        rdv_cli_retire_roster_entry(&rig.db(), &rig.gone.to_hex(), version, false).unwrap(),
        RosterRetirementOutcome::Retired
    );
    rig.assert_forgotten();
    rig.close();
}

#[test]
fn a_removal_by_the_account_forgets_the_computers_answers() {
    let rig = Rig::new("forget-tombstone");
    rig.tombstone(None);
    rig.assert_forgotten();
    rig.close();
}

/// An older removal that a new enrollment has replaced is only history.
#[test]
fn a_replaced_removal_keeps_the_answers() {
    let rig = Rig::new("forget-superseded");
    rig.store
        .rdv_apply_authoritative_registry_snapshot(
            &[(rig.gone, &[], Some(5), Some("enrollment-new"), false)],
            1,
        )
        .unwrap();
    rig.tombstone(Some(3));
    assert!(!rig.store.rdv_is_tombstoned(rig.gone).unwrap());
    for seq in 1..=5 {
        assert_eq!(row(&rig.store, seq), rig.before[seq as usize - 1]);
    }
    rig.close();
}

#[test]
fn an_answer_that_comes_after_the_removal_is_recorded_without_its_body() {
    for by_account in [false, true] {
        let rig = Rig::new("forget-late");
        if by_account {
            rig.tombstone(None);
        } else {
            rdv_cli_unpair_device(&rig.db(), rig.gone).unwrap();
        }
        // The removal can commit in another process, so a call can also start
        // before this one has noticed.
        send(&rig.store, rig.gone, 6);
        for seq in [2, 6] {
            let late = b"late answer";
            assert_eq!(
                answer(&rig.store, seq, late),
                SettlementTransition::AppliedWithoutBody
            );
            let settled = row(&rig.store, seq);
            assert_eq!(settled.state, "recorded");
            assert_eq!(settled.outcome_kind.as_deref(), Some("response"));
            assert!(settled.outcome_binary && settled.settled_ms.is_some());
            assert_eq!(settled.outcome_body, None);
            assert!(settled.body_compacted);
            // The digest still tells a repeated answer from a different one.
            assert!(matches!(
                answer(&rig.store, seq, late),
                SettlementTransition::AlreadyTerminal(_)
            ));
            assert_eq!(
                answer(&rig.store, seq, b"another answer"),
                SettlementTransition::Conflict
            );
        }
        send(&rig.store, rig.kept, 7);
        assert_eq!(
            answer(&rig.store, 7, b"kept"),
            SettlementTransition::Applied
        );
        assert_eq!(
            row(&rig.store, 7).outcome_body.as_deref(),
            Some(&b"kept"[..])
        );
        rig.close();
    }
}

/// A computer that is only in the device configuration is still paired.
#[test]
fn a_computer_without_a_roster_row_can_still_be_paired() {
    let rig = Rig::new("forget-configured");
    let configured = DeviceKeypair::generate().unwrap().public();
    rig.store.pair_device_for_test(configured).unwrap();
    send(&rig.store, configured, 6);
    assert_eq!(
        answer(&rig.store, 6, b"kept"),
        SettlementTransition::Applied
    );
    rig.store.forget_answers_of_removed_peers();
    assert_eq!(
        row(&rig.store, 6).outcome_body.as_deref(),
        Some(&b"kept"[..])
    );
    rig.close();
}

/// Computers that were removed when the removal still left their answers behind.
#[test]
fn a_start_forgets_the_answers_of_computers_removed_earlier() {
    for by_account in [false, true] {
        let mut rig = Rig::new("forget-start");
        // More than one batch, so that the pass has to go on after the first.
        for seq in 100..700 {
            send(&rig.store, rig.gone, seq);
            answer(&rig.store, seq, b"old answer");
        }
        if by_account {
            rig.tombstone(None);
            // Put the bodies back, as a removal by an older version left them.
            write(
                &rig.store,
                "UPDATE send_log SET outcome_body = CAST('answer ' || seq AS BLOB), body_compacted = 0
                  WHERE state = 'recorded'",
            );
        } else {
            rig.store.roster_delete(rig.gone).unwrap();
        }
        let bodies = |store: &FedStore, peer: PublicKey| {
            store
                .send_log_capacity_snapshot(&peer.fingerprint())
                .unwrap()
                .recorded_body_bytes
        };
        assert_ne!(bodies(&rig.store, rig.gone), 0);

        for _ in 0..2 {
            drop(rig.store);
            rig.store = FedStore::open_for_serving(&descriptor(&rig.dir)).unwrap();
            assert_eq!(bodies(&rig.store, rig.gone), 0);
            assert_eq!(bodies(&rig.store, rig.kept), "answer 5".len() as u64);
            rig.assert_forgotten();
        }
        let commits = rig.store.count_writer_commits();
        rig.store.forget_answers_of_removed_peers();
        assert_eq!(
            commits.load(Ordering::SeqCst),
            0,
            "a pass with nothing to drop writes nothing"
        );
        rig.close();
    }
}
