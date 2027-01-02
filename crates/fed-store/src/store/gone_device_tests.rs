// Devices that the account doesn't list any more, in the store: who is judged, what follows for
// the approval keys, and what a restore keeps. Included next to the approval key tests, whose
// helpers it uses.

const HOME: &str = "home";

/// Sign in and return the binding of the account's connection.
fn sign_in_to(store: &FedStore, account: &str) -> Option<String> {
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed(account, [7; 32]).pin();
    store
        .set_sign_in_fields(&[
            ("account_signing_key", serde_json::json!(pin)),
            ("account_id", serde_json::json!(account)),
        ])
        .unwrap();
    store
        .qr_select_vault_credential(true, now_unix_ms())
        .unwrap();
    store.qr_account_binding().unwrap()
}

/// Apply a list of these devices as the account's connection does. Returns whose trust changed.
fn list_devices(
    store: &FedStore,
    binding: &Option<String>,
    listed: &[PublicKey],
    unreadable: &[PublicKey],
) -> Vec<PublicKey> {
    let rows: Vec<RdvAuthoritativeRegistryRow<'_>> = listed
        .iter()
        .map(|peer| (*peer, &[][..], Some(1), Some("enrollment"), false))
        .collect();
    store
        .rdv_apply_authoritative_registry_snapshot_retaining(
            &rows,
            1,
            &[],
            &[],
            binding.as_deref(),
            &[],
            None,
            None,
            None,
            &unreadable.iter().copied().collect(),
        )
        .unwrap()
        .standing
        .into_iter()
        .map(|(peer, _)| peer)
        .collect()
}

fn is_trusted(store: &FedStore, peer: PublicKey) -> bool {
    store
        .roster_entry(peer)
        .unwrap()
        .is_some_and(|entry| entry.effective_verified())
}

fn devices<const N: usize>() -> [PublicKey; N] {
    std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public())
}

fn store_with(dir: &Path, peers: &[(PublicKey, &str)]) -> FedStore {
    drop(FedStore::open(&descriptor(dir)).unwrap());
    for (peer, class) in peers {
        pair_as(&dir.join("store.db"), *peer, class);
    }
    FedStore::open(&descriptor(dir)).unwrap()
}

#[test]
fn only_a_device_that_the_account_itself_named_last_is_judged_by_its_list() {
    let dir = temp_dir("gone-device-judged");
    let [gone, never_named, unreadable, elsewhere] = devices();
    let store = store_with(
        &dir,
        &[gone, never_named, unreadable, elsewhere].map(|peer| (peer, "computer")),
    );
    let all = [gone, never_named, unreadable, elsewhere];
    let trusted = |store: &FedStore| all.map(|peer| is_trusted(store, peer));

    let home = sign_in_to(&store, HOME);
    list_devices(&store, &home, &[gone, unreadable, elsewhere], &[]);
    let other = sign_in_to(&store, "other");
    assert!(list_devices(&store, &other, &[elsewhere], &[]).is_empty());
    assert_eq!(trusted(&store), [true; 4]);

    let home = sign_in_to(&store, HOME);
    // The list of an account that isn't selected, or that isn't verified for one, says nothing.
    for binding in [&other, &None] {
        let applied = store.rdv_apply_authoritative_registry_snapshot_bound(
            &[],
            1,
            &[],
            &[],
            binding.as_deref(),
            &[],
        );
        assert_eq!(applied.is_ok(), binding.is_none());
        assert_eq!(trusted(&store), [true; 4]);
    }
    let changed = list_devices(&store, &home, &[], &[unreadable]);
    assert_eq!(changed, [gone]);
    assert_eq!(trusted(&store), [false, true, true, true]);
    assert!(list_devices(&store, &home, &[], &[unreadable]).is_empty());
    let entry = store.roster_entry(gone).unwrap().unwrap();
    assert_eq!(entry.provenance, Provenance::Local(LocalTrust::Verified));
    assert_eq!(
        roster_cli_gone_devices(&dir.join("store.db")).unwrap(),
        [(gone, None)]
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_single_change_of_the_list_takes_and_gives_back_trust() {
    let dir = temp_dir("gone-device-change");
    let [peer, stranger] = devices();
    let store = store_with(&dir, &[(peer, "computer"), (stranger, "computer")]);
    let home = sign_in_to(&store, HOME);
    // No list of the account is stored yet, so the change is no answer to what the account has.
    assert!(store
        .rdv_withdraw_registry_peer_bound(peer, home.as_deref())
        .unwrap()
        .is_none());
    list_devices(&store, &home, &[peer], &[]);

    let taken = store.rdv_withdraw_registry_peer_bound(peer, home.as_deref());
    assert!(taken.unwrap().unwrap().gone_from_account);
    assert!(!is_trusted(&store, peer));
    let unnamed = store.rdv_withdraw_registry_peer_bound(stranger, home.as_deref());
    assert!(unnamed.unwrap().is_none());
    assert!(is_trusted(&store, stranger));

    let row = (peer, &[][..], Some(1), Some("enrollment"), false);
    let returned = store
        .rdv_apply_authoritative_registry_row_with_rename(
            row,
            2,
            None,
            None,
            home.as_deref(),
            None,
            None,
            false,
        )
        .unwrap();
    assert!(!returned.standing.unwrap().gone_from_account);
    assert!(is_trusted(&store, peer));
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// The list is deleted when this computer leaves the account, and a restart reads only the store.
#[test]
fn the_answer_holds_without_the_account_and_without_its_list() {
    let dir = temp_dir("gone-device-restart");
    let [peer] = devices();
    let store = store_with(&dir, &[(peer, "phone")]);
    let home = sign_in_to(&store, HOME);
    list_devices(&store, &home, &[peer], &[]);
    list_devices(&store, &home, &[], &[]);
    assert!(!is_trusted(&store, peer));
    drop(store);

    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(!is_trusted(&store, peer), "after a restart");
    store.record_removed_computer(HOME, now_unix_ms()).unwrap();
    let other = sign_in_to(&store, "other");
    list_devices(&store, &other, &[], &[]);
    assert!(!is_trusted(&store, peer), "in another account");
    // A trust change that knows nothing of the account must not give the trust back.
    let entry = RosterEntry::local(LocalTrust::Verified, 0);
    let committed = store.roster_commit_with_exposure(peer, entry).unwrap().0;
    assert!(!committed.effective_verified());
    assert!(!is_trusted(&store, peer));
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_restore_keeps_what_the_account_said_about_a_device() {
    let source = temp_dir("gone-device-export");
    let [gone, listed] = devices();
    let store = store_with(&source, &[(gone, "computer"), (listed, "computer")]);
    let home = sign_in_to(&store, HOME);
    list_devices(&store, &home, &[gone, listed], &[]);
    list_devices(&store, &home, &[listed], &[]);
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let mut older: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    older.schema_version = GONE_DEVICE_SCHEMA - 1;
    older.tables.remove("tap_key_removals");
    for row in older.tables.get_mut("roster").unwrap() {
        row.remove("gone_from_account");
    }
    older.tables.remove("introduction_marks");
    older.tables.remove("introduced_computers");
    older.digest = trust_digest(&older).unwrap();
    let older = serde_json::to_vec(&older).unwrap();
    // An older document can't say it. The first list after the restore does.
    for (document, trusted) in [(&artifact.bytes, false), (&older, true)] {
        let target = temp_dir("gone-device-import");
        import_trust_document(document, &target, None).unwrap();
        let restored = FedStore::open(&descriptor(&target)).unwrap();
        assert_eq!(is_trusted(&restored, gone), trusted);
        assert!(is_trusted(&restored, listed));
        restored
            .qr_select_vault_credential(true, now_unix_ms())
            .unwrap();
        list_devices(&restored, &home, &[listed], &[]);
        assert!(!is_trusted(&restored, gone));
        drop(restored);
        std::fs::remove_dir_all(target).ok();
    }
    std::fs::remove_dir_all(source).ok();
}

/// A key counts only while its device does. For an app, that is its own standing and that of the
/// computer that vouched for it.
#[test]
fn a_device_that_the_account_dropped_approves_nothing_until_it_is_back() {
    for (class, dropped) in [("phone", "device"), ("app", "device"), ("app", "voucher")] {
        let case = format!("{class}, the account dropped the {dropped}");
        let dir = temp_dir("gone-device-keys");
        let [device, voucher] = devices();
        let store = store_with(&dir, &[(device, class), (voucher, "computer")]);
        allow_vouching(&store, voucher);
        if class == "phone" {
            store
                .consent_key_register(
                    device,
                    current_counter(&store, device),
                    &key(1),
                    now_unix_ms,
                )
                .unwrap()
                .unwrap();
        } else {
            seed_key(
                &store,
                (device, &current_pairing(&store, device)),
                1,
                Some(voucher),
            );
        }
        let book = |store: &FedStore| {
            let key = store.fleet_device_keys().unwrap()[&key_fingerprint(1)].clone();
            (key.registered_at_ms, key.removed_after)
        };
        let home = sign_in_to(&store, HOME);
        list_devices(&store, &home, &[device, voucher], &[]);
        assert!(book(&store).0 > 0, "{case}");
        let kept = registrations(&store, device);
        let approvers = store.approver_snapshot().unwrap();
        assert_eq!(approvers.devices.len(), 1, "{case}");
        assert_eq!(approvers.devices[0].peer, device);
        assert_eq!(
            approvers.devices[0].key.as_ref().unwrap().as_bytes(),
            &key(1)
        );

        let left = if dropped == "device" { voucher } else { device };
        list_devices(&store, &home, &[left], &[]);
        let (counts_since, removed) = book(&store);
        assert_eq!(counts_since, 0, "{case}: the key still counts");
        // What it signed before has to verify, so that a permission can still be taken back.
        let removed = removed.unwrap_or_else(|| panic!("{case}: no end is recorded"));
        if dropped == "device" {
            assert!(
                store.approver_snapshot().unwrap().devices.is_empty(),
                "{case}"
            );
            assert!(store.presence_candidates(Some(device)).unwrap().is_empty());
            let refused =
                store.consent_key_register(device, current_counter(&store, device), &key(2), || 9);
            assert!(refused.unwrap().is_none(), "{case}: registered a new key");
        } else {
            assert_eq!(store.approver_snapshot().unwrap(), approvers, "{case}");
            let (generation, _) = store.remote_pair_permission(voucher).unwrap().unzip();
            assert_eq!(generation, None, "{case}: it may still confirm devices");
        }
        // A new start deletes the keys of pairings that have ended. This one hasn't.
        drop(store);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(registrations(&store, device), kept, "{case}");
        assert_eq!(book(&store).0, 0, "{case}: after a restart");

        list_devices(&store, &home, &[device, voucher], &[]);
        let (counts_since, _) = book(&store);
        assert!(counts_since > removed, "{case}: {counts_since} {removed}");
        assert_eq!(registrations(&store, device), kept, "{case}");
        assert_eq!(store.approver_snapshot().unwrap(), approvers, "{case}");
        assert!(store.remote_pair_permission(voucher).unwrap().is_some());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
}

/// The device joined anew, so its old pairing is over, and the key ends with it.
#[test]
fn a_new_enrollment_ends_the_key_of_a_device_that_was_gone() {
    let dir = temp_dir("gone-device-reenrolled");
    let [phone] = devices();
    let store = store_with(&dir, &[(phone, "phone")]);
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(1), now_unix_ms)
        .unwrap()
        .unwrap();
    let home = sign_in_to(&store, HOME);
    list_devices(&store, &home, &[phone], &[]);
    list_devices(&store, &home, &[], &[]);
    let mut pending = RosterEntry::local(LocalTrust::Pending, 0);
    pending.reenrollment_enrollment_id = Some("new".into());
    store.roster_commit_with_exposure(phone, pending).unwrap();
    assert!(store.consent_key_owners().unwrap().is_empty());
    assert!(removals(&store)[&key_fingerprint(1)].1);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_computer_that_vanished_from_the_list_is_told_to_the_modules_once_and_without_a_removal() {
    let dir = temp_dir("gone-device-event");
    let [computer, phone, removed] = devices();
    let store = store_with(
        &dir,
        &[
            (computer, "computer"),
            (phone, "phone"),
            (removed, "computer"),
        ],
    );
    let binding = sign_in_to(&store, HOME);
    list_devices(&store, &binding, &[computer, phone, removed], &[]);
    assert!(store.device_removed_outbox().unwrap().is_empty());

    store
        .rdv_append_tombstone_classified(&supersession_tombstone(removed, 1, Some(1), "enrollment"))
        .unwrap();
    let told = store.device_removed_outbox().unwrap();
    assert_eq!(told.len(), 1);
    store.device_removed_acked(&told[0]).unwrap();

    let gone = list_devices(&store, &binding, &[], &[]);
    assert!(gone.contains(&computer) && gone.contains(&phone));
    let told = store.device_removed_outbox().unwrap();
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].fingerprint, computer.fingerprint());
    assert_eq!(told[0].removal_id, "absent:enrollment");
    store.device_removed_acked(&told[0]).unwrap();

    list_devices(&store, &binding, &[], &[]);
    assert!(store.device_removed_outbox().unwrap().is_empty());
}

#[test]
fn both_account_move_paths_take_access_and_queue_the_computer_removal() {
    use super::shared_permissions::AccountMoveResult;

    for advance in [false, true] {
        let dir = temp_dir("gone-device-account-move");
        let [computer, phone, unnamed, stays] = devices();
        let store = store_with(
            &dir,
            &[
                (computer, "computer"),
                (phone, "phone"),
                (unnamed, "computer"),
                (stays, "computer"),
            ],
        );
        store.vault_answered_group(Some("fleet"), None).unwrap();
        let home = sign_in_to(&store, HOME);
        list_devices(&store, &home, &[computer, phone, stays], &[]);
        store.record_removed_computer(HOME, 1).unwrap();
        if advance {
            let asked = store.account_move(Some("other")).unwrap().unwrap();
            assert!(matches!(
                store.accept_account_move(&asked).unwrap(),
                AccountMoveResult::AllowedBeforeJoin
            ));
            assert!(store.device_removed_outbox().unwrap().is_empty());
        }
        let other = sign_in_to(&store, "other");
        if !advance {
            list_devices(&store, &other, &[stays], &[]);
            for peer in [computer, phone, unnamed, stays] {
                assert!(is_trusted(&store, peer));
            }
            let asked = store.account_move(None).unwrap().unwrap();
            let AccountMoveResult::Moved(former) = store.accept_account_move(&asked).unwrap()
            else {
                panic!("expected a move");
            };
            assert_eq!(former.names, ["Unnamed device", "Unnamed device"]);
            assert_eq!(former.standing.len(), 2);
            assert!(is_trusted(&store, stays), "the new account named it last");
        }
        assert!(!is_trusted(&store, computer));
        assert!(!is_trusted(&store, phone));
        assert!(is_trusted(&store, unnamed), "no account named it");
        let told = store.device_removed_outbox().unwrap();
        assert!(told
            .iter()
            .any(|entry| entry.fingerprint == computer.fingerprint()
                && entry.removal_id == "absent:enrollment"));
        assert!(!told
            .iter()
            .any(|entry| entry.fingerprint == phone.fingerprint()));
        assert_eq!(told.len(), if advance { 2 } else { 1 });
        drop(store);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(!is_trusted(&store, computer));
        assert_eq!(store.device_removed_outbox().unwrap().len(), told.len());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
}

/// A new computer with the name of a removed one is shown by that name on every computer, as in
/// the account. A computer that is still in the account keeps its name.
#[test]
fn a_removed_computer_gives_its_name_to_a_new_one() {
    let dir = temp_dir("gone-device-name");
    let [own, removed, other, new, late] = devices();
    let store = store_with(
        &dir,
        &[(removed, "computer"), (other, "computer"), (new, "computer"), (late, "computer")],
    );
    let home = sign_in_to(&store, HOME);
    let record = |peer: PublicKey, name: &str| {
        store
            .store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                super::paired_devices::record_paired_device(
                    &tx,
                    own,
                    PairedDevice {
                        public_key: peer,
                        name: name.to_owned(),
                        address: None,
                        bind_session: String::new(),
                        permission_group: None,
                    },
                )?;
                tx.commit()
            })
            .unwrap();
    };
    let name = |peer| store.paired_device_name(peer).unwrap().unwrap();
    let old_name = format!("ubuntu-26-04-{}", &removed.fingerprint()[..4]);

    record(removed, "ubuntu-26-04");
    record(other, "pine-laptop");
    list_devices(&store, &home, &[removed, other, new, late], &[]);
    record(late, "ubuntu-26-04");
    assert_eq!(name(late), "ubuntu-26-04-2", "both are in the account");

    list_devices(&store, &home, &[other, new, late], &[]);
    record(new, "ubuntu-26-04");
    assert_eq!(name(new), "ubuntu-26-04");
    assert_eq!(name(removed), old_name);
    assert_eq!(name(other), "pine-laptop");

    let devices = store.device_configuration().unwrap().devices;
    let sessions: std::collections::BTreeSet<_> =
        devices.iter().map(|device| &device.bind_session).collect();
    assert_eq!(sessions.len(), devices.len(), "each keeps a session of its own");

    // The list's name also wins when the numbered computer is renamed there later.
    list_devices(&store, &home, &[other, late], &[]);
    let renamed = store
        .store
        .with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let renamed = super::paired_devices::follow_computer_name(&tx, late, "ubuntu-26-04")?;
            tx.commit()?;
            Ok(renamed)
        })
        .unwrap();
    assert_eq!(renamed.as_deref(), Some("ubuntu-26-04"));
    assert_eq!(name(new), format!("ubuntu-26-04-{}", &new.fingerprint()[..4]));
    fs::remove_dir_all(dir).ok();
}
