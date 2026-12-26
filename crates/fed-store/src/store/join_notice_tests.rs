// Join notices that this computer answers by itself, other than by pairing. Included next to the
// tests of devices that the account doesn't list any more, whose helpers it uses.

fn unanswered_joins(dir: &Path) -> Vec<String> {
    rdv_cli_unanswered_join_notices(&dir.join("store.db"))
        .unwrap()
        .into_iter()
        .map(|notice| notice.join_event_id)
        .collect()
}

#[test]
fn an_approval_at_this_computer_answers_only_that_join() {
    let dir = temp_dir("join-notice-approval");
    let [device, other] = devices();
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let arrives = |event: &str, device: PublicKey, enrollment: &str| {
        store
            .rdv_insert_join_notice(event, device, "Phone", "ios", event, enrollment)
            .unwrap();
    };
    // The service reports every approval to every device, whoever gave it.
    store
        .rdv_record_device_notice(
            "account",
            fed_core::rdv::NoticeContext {
                family: fed_core::rdv::NoticeFamily::Approval,
                notice_id: "notice",
                operation_id: "enrollment-1",
                state_version: "2",
                resolved: true,
            },
            now_unix_ms(),
        )
        .unwrap();
    arrives("1", device, "enrollment-1");
    assert_eq!(unanswered_joins(&dir), ["1"], "another device approved it");

    let mut outbox = store.management_signals.join_ack_outbox_changes();
    outbox.mark_unchanged();
    store
        .rdv_join_approved_here("account", device, "enrollment-2")
        .unwrap();
    assert!(unanswered_joins(&dir).is_empty());
    assert!(outbox.has_changed().unwrap(), "sent without waiting");
    outbox.mark_unchanged();
    arrives("2", device, "enrollment-2");
    assert!(unanswered_joins(&dir).is_empty(), "it arrives afterwards");
    assert!(outbox.has_changed().unwrap(), "sent without waiting");
    assert_eq!(store.rdv_ack_outbox().unwrap().len(), 2);

    arrives("3", device, "enrollment-3");
    arrives("4", other, "enrollment-2");
    arrives("5", other, "");
    assert_eq!(unanswered_joins(&dir), ["3", "4", "5"]);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_first_start_answers_once_for_the_devices_that_are_paired_already() {
    let dir = temp_dir("join-notice-first-start");
    let [paired, removed, stranger] = devices();
    let store = store_with(&dir, &[(paired, "phone"), (removed, "phone")]);
    store
        .rdv_append_tombstone(&supersession_tombstone(removed, 1, None, "old"))
        .unwrap();
    drop(store);
    let path = dir.join("store.db");
    // Written as the versions did that left the notice of a paired device alone.
    let leave = |event: &str, device: PublicKey| {
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO rdv_join_notices (join_event_id, device_pubkey, device_name, platform, issued_at_ms)
                 VALUES (?1, ?2, 'Phone', 'ios', ?1)",
                [event, &device.to_hex()],
            )
            .unwrap();
    };
    leave("1", paired);
    leave("2", paired);
    leave("3", removed);
    leave("4", stranger);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "DELETE FROM fed_migration_markers WHERE name = ?1",
            [PAIRED_JOINS_ACKNOWLEDGED_MARKER],
        )
        .unwrap();

    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(unanswered_joins(&dir), ["3", "4"]);
    assert_eq!(store.rdv_ack_outbox().unwrap().len(), 2);
    drop(store);

    leave("5", paired);
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    assert_eq!(
        unanswered_joins(&dir),
        ["3", "4", "5"],
        "only the first start"
    );
    std::fs::remove_dir_all(dir).unwrap();
}
