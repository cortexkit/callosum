use super::*;

#[tokio::test]
async fn vault_default_pairing_refreshes_an_existing_peers_live_grants() {
    use crate::sharing::{
        tests::{declaration, entry},
        Declarations,
    };
    let (root, shared, registry) = test_registry("vault-default-live-pair");
    let (peer, runtime) = idle_peer(&registry);
    let op = "federation.remote_token";
    shared.sharing.catalog(
        &shared.store,
        &Declarations::from_catalog(&[entry("claustrum", &[op], Some(declaration(&[op])), true)]),
    );
    let path = shared.store.data_dir().join("store.db");
    let mid = subc_protocol::MachineId::from_bytes([0x81; 16]);
    let pair = || {
        crate::store::rdv_cli_begin_pairing_ceremony_for_machine(
            &path,
            peer,
            crate::qr_pairing::now_ms() + 30_000,
            Some(&mid),
        )
        .unwrap();
        assert_eq!(
            crate::store::rdv_cli_confirm_pairing_ceremony_for_device(
                &path,
                peer,
                Some(&mid),
                "computer"
            )
            .unwrap(),
            crate::store::RdvPairingConfirmationOutcome::Granted
        );
    };
    let exposed = || {
        runtime.admission.authority_snapshot().static_expose.iter().any(|exposure| matches!(exposure, ExposeEntry::Operation { module, operation } if module == "claustrum" && operation == op))
    };
    assert!(!exposed());
    pair();
    registry.refresh_roster_entry_from_store(peer).await;
    assert!(
        exposed(),
        "pairing must update an admission created before the grant"
    );
    let target = registry
        .sharing_target(&peer.fingerprint(), "claustrum", "vault", false)
        .unwrap();
    registry.sharing_commit(target, false).unwrap();
    assert!(!exposed());
    pair();
    registry.refresh_roster_from_store().await;
    assert!(
        exposed(),
        "re-pairing must replace cached off as well as the durable row"
    );
    drop((runtime, registry));
    finish(root, shared);
}

fn test_registry(label: &str) -> (PathBuf, Arc<Shared>, RendezvousRuntime) {
    let (root, shared) = catalog_test_shared(label, vec![]);
    let registry = RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    );
    (root, shared, registry)
}

fn finish(root: PathBuf, shared: Arc<Shared>) {
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

/// A peer entry with a control queue nothing drains, so a test decides when
/// controls are consumed.
fn idle_peer(registry: &RendezvousRuntime) -> (PublicKey, PeerRuntime) {
    let peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
    let key = peer.public_key;
    registry
        .shared
        .store
        .roster_commit(key, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    let mut runtime = registry.add_peer_runtime(peer, PeerOrigin::StaticProfile);
    while runtime.control_rx.try_recv().is_ok() {}
    (key, runtime)
}

fn reenrollment_passes() -> usize {
    RendezvousRuntime::reenrollment_preflight_passes(0)
}

fn roster_passes() -> usize {
    RendezvousRuntime::roster_refresh_passes(0)
}

/// A plain registry row that carries supersession data, so applying it needs
/// the stored tombstone history to decide whether trust must be reset.
fn row_with_generation(peer: PublicKey, generation: u64) -> RegistryRow {
    let mut row = snapshot_registry_row(peer);
    row.supersession_generation = Some(DecimalString::from(generation));
    row.enrollment_id = format!("enrollment-{generation}");
    row
}

const BATCH: usize = 6;

/// A row with supersession data needs a store read to decide whether its
/// trust must be reset. A snapshot evaluates all such rows together in one
/// blocking pass rather than one pass per row, because the rendezvous control handler applies the
/// snapshot inline while holding the peer-lifecycle lock.
#[tokio::test]
async fn snapshot_evaluates_every_reenrollment_requirement_in_one_blocking_pass() {
    let (root, shared, registry) = test_registry("batch-reenrollment-preflight");
    let mut rows = (0..BATCH as u64)
        .map(|generation| {
            row_with_generation(DeviceKeypair::generate().unwrap().public(), generation + 1)
        })
        .collect::<Vec<_>>();
    // A row without supersession data needs no store read at all.
    rows.push(snapshot_registry_row(
        DeviceKeypair::generate().unwrap().public(),
    ));

    let before = reenrollment_passes();
    assert!(registry.apply_registry_snapshot(&rows, 1).await);
    let passes = reenrollment_passes() - before;
    eprintln!("reenrollment preflight passes for {BATCH} rows with generations: {passes}");
    assert_eq!(
        passes, 1,
        "a snapshot must evaluate every re-enrollment requirement in one blocking pass"
    );
    for row in &rows[..BATCH] {
        let key = PublicKey::from_hex(&row.x25519_pubkey_hex).unwrap();
        assert!(
            shared.store.rdv_supersession_for(key).unwrap().is_some(),
            "every row's supersession watermark must still be stored"
        );
    }

    // A snapshot whose rows carry no supersession data takes no pass.
    let before = reenrollment_passes();
    assert!(
        registry
            .apply_registry_snapshot(
                &[snapshot_registry_row(
                    DeviceKeypair::generate().unwrap().public()
                )],
                2
            )
            .await
    );
    assert_eq!(reenrollment_passes() - before, 0);

    drop(registry);
    finish(root, shared);
}

/// Batching the requirement reads must not change what each row gets: two
/// re-enrolled devices in one snapshot are both reset to pending trust under
/// their new enrollment, and their tombstones stop applying, while a plain
/// row in the same snapshot is left alone.
#[tokio::test]
async fn batched_snapshot_still_resets_each_reenrolled_device() {
    let (root, shared, registry) = test_registry("batch-reenrollment-reset");
    let reenrolled = [
        DeviceKeypair::generate().unwrap().public(),
        DeviceKeypair::generate().unwrap().public(),
    ];
    for (index, peer) in reenrolled.iter().enumerate() {
        shared
            .store
            .roster_commit(*peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        assert!(
            registry
                .apply_tombstone(&LocalTombstoneRecord {
                    x25519_pubkey_hex: peer.to_hex(),
                    enrollment_id: format!("old-enrollment-{index}"),
                    generation: DecimalString::from(1),
                    supersession_generation: Some(DecimalString::from(3)),
                    issued_at_ms: DecimalString::from(1),
                })
                .await
        );
        assert!(shared.store.rdv_is_tombstoned(*peer).unwrap());
    }
    let plain = DeviceKeypair::generate().unwrap().public();
    shared
        .store
        .roster_commit(plain, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();

    let mut rows = reenrolled
        .iter()
        .enumerate()
        .map(|(index, peer)| {
            let mut row = snapshot_registry_row(*peer);
            row.enrollment_id = format!("new-enrollment-{index}");
            row.supersession_generation = Some(DecimalString::from(5));
            row.reenrolled_after_tombstone = true;
            row
        })
        .collect::<Vec<_>>();
    rows.push(row_with_generation(plain, 4));

    let before = reenrollment_passes();
    assert!(registry.apply_registry_snapshot(&rows, 10).await);
    assert_eq!(
        reenrollment_passes() - before,
        1,
        "a snapshot must evaluate every re-enrollment requirement in one blocking pass"
    );
    for (index, peer) in reenrolled.iter().enumerate() {
        let pending = shared.store.roster_entry(*peer).unwrap().unwrap();
        assert!(!pending.effective_verified());
        assert_eq!(
            pending.reenrollment_enrollment_id,
            Some(format!("new-enrollment-{index}")),
            "each re-enrolled device must be reset under its own new enrollment"
        );
        assert!(!shared.store.rdv_is_tombstoned(*peer).unwrap());
    }
    assert!(
        shared
            .store
            .roster_entry(plain)
            .unwrap()
            .unwrap()
            .effective_verified(),
        "a row that needs no reset must keep its trust"
    );

    drop(registry);
    finish(root, shared);
}

/// The periodic roster poll compares and publishes every durable row in the
/// same blocking pass that reads them, instead of one pass per row on every
/// tick. Every changed row is still published to its peer.
#[tokio::test]
async fn roster_poll_publishes_every_changed_row_in_one_blocking_pass() {
    let (root, shared, registry) = test_registry("batch-roster-poll");
    let peers = (0..BATCH).map(|_| idle_peer(&registry)).collect::<Vec<_>>();
    // Revoke every peer out of band, as the CLI does, so each row's
    // publication is visible as a downgrade of that peer's admission.
    for (key, _) in &peers {
        assert_eq!(registry.effective_verified(*key), Some(true));
        shared
            .store
            .roster_commit(*key, RosterEntry::local(LocalTrust::Revoked, 0))
            .unwrap();
    }

    let before = roster_passes();
    registry.refresh_roster_from_store().await;
    let passes = roster_passes() - before;
    eprintln!("roster refresh passes for {BATCH} changed rows: {passes}");
    assert_eq!(
        passes, 1,
        "a roster poll must read, compare and publish in one blocking pass"
    );
    let mut peers = peers;
    for (key, runtime) in &mut peers {
        assert_eq!(registry.effective_verified(*key), Some(false));
        assert!(matches!(
            runtime.control_rx.try_recv(),
            Ok(PeerControl::RosterChanged(entry)) if !entry.effective_verified()
        ));
    }

    // A poll that finds nothing new publishes nothing and still costs one pass.
    let before = roster_passes();
    registry.refresh_roster_from_store().await;
    assert_eq!(roster_passes() - before, 1);
    for (_, runtime) in &mut peers {
        assert!(runtime.control_rx.try_recv().is_err());
    }

    drop((peers, registry));
    finish(root, shared);
}

/// The single-row refresh, run before deciding a sender's connect offer,
/// reads and publishes its row in one blocking pass too.
#[tokio::test]
async fn roster_point_refresh_reads_and_publishes_in_one_blocking_pass() {
    let (root, shared, registry) = test_registry("batch-roster-point");
    let (key, mut runtime) = idle_peer(&registry);
    shared
        .store
        .roster_commit(key, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();

    let before = roster_passes();
    registry.refresh_roster_entry_from_store(key).await;
    let passes = roster_passes() - before;
    eprintln!("roster point refresh passes: {passes}");
    assert_eq!(passes, 1);
    assert_eq!(registry.effective_verified(key), Some(true));
    assert!(matches!(
        runtime.control_rx.try_recv(),
        Ok(PeerControl::RosterChanged(entry)) if entry.effective_verified()
    ));

    // A row removed from the store is withdrawn from the peer.
    shared.store.roster_delete(key).unwrap();
    let before = roster_passes();
    registry.refresh_roster_entry_from_store(key).await;
    assert_eq!(roster_passes() - before, 1);
    assert_eq!(registry.effective_verified(key), Some(false));
    assert!(matches!(
        runtime.control_rx.try_recv(),
        Ok(PeerControl::RosterChanged(entry)) if !entry.effective_verified()
    ));

    drop((runtime, registry));
    finish(root, shared);
}

/// A registry row as the account service sends it: its counters start at 1 in every account.
fn account_row(peer: PublicKey, enrollment: &str, generation: u64, addr: &str) -> RegistryRow {
    let mut row = snapshot_registry_row(peer);
    row.supersession_generation = Some(DecimalString::from(generation));
    row.enrollment_id = enrollment.into();
    let now_ms = unix_now_ms();
    row.candidates = vec![Candidate {
        kind: CandidateKind::Public,
        provenance: CandidateProvenance::SelfReported,
        addr: Some(addr.into()),
        generation: DecimalString::from(generation),
        observed_at_ms: DecimalString::from(now_ms),
        expires_at_ms: DecimalString::from(now_ms + 600_000),
    }];
    row
}

fn sign_in(shared: &Shared, account: &str, key_seed: u8) -> Option<String> {
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed(account, [key_seed; 32]).pin();
    shared
        .store
        .set_sign_in_fields(&[
            ("account_signing_key", serde_json::json!(pin)),
            ("account_id", serde_json::json!(account)),
        ])
        .unwrap();
    shared.store.qr_account_binding().unwrap()
}

/// Two devices leave one account and join another one. The other device's counters start again
/// there, so what this computer kept from the old account must not outrank them.
#[tokio::test]
async fn a_device_met_again_in_another_account_brings_its_new_addresses() {
    let (root, shared, registry) = test_registry("other-account-addresses");
    let peer = DeviceKeypair::generate().unwrap().public();
    let addresses = || {
        let rows = shared.store.rdv_candidates(peer).unwrap();
        rows.into_iter()
            .filter_map(|it| it.addr)
            .collect::<Vec<_>>()
    };
    let first = sign_in(&shared, "01K00000000000000000000F01", 1);
    let row = account_row(peer, "in-the-first", 40, "8.8.8.1:7841");
    assert!(
        registry
            .apply_registry_snapshot_bound(&[row], 1, first)
            .await
    );
    assert_eq!(addresses(), ["8.8.8.1:7841"]);

    let second = sign_in(&shared, "01K00000000000000000000F02", 2);
    let row = account_row(peer, "in-the-second", 2, "8.8.8.2:7841");
    assert!(
        registry
            .apply_registry_snapshot_bound(&[row], 1, second)
            .await
    );
    assert_eq!(addresses(), ["8.8.8.2:7841"]);
    drop(registry);
    finish(root, shared);
}

/// The counters can also meet: a phone's stays where joining put it.
#[tokio::test]
async fn equal_counters_in_two_accounts_do_not_keep_a_computer_off_the_second() {
    let (root, shared, registry) = test_registry("other-account-same-counter");
    let peer = DeviceKeypair::generate().unwrap().public();
    let first = sign_in(&shared, "01K00000000000000000000F01", 1);
    let row = account_row(peer, "in-the-first", 2, "8.8.8.1:7841");
    assert!(
        registry
            .apply_registry_snapshot_bound(&[row], 1, first)
            .await
    );

    let second = sign_in(&shared, "01K00000000000000000000F02", 2);
    let row = account_row(peer, "in-the-second", 2, "8.8.8.2:7841");
    for session in 1..=3 {
        assert!(
            registry
                .apply_registry_snapshot_bound(std::slice::from_ref(&row), 1, second.clone())
                .await,
            "session {session}: the device list of the new account was refused"
        );
    }
    drop(registry);
    finish(root, shared);
}

/// A device that was taken off the old account is a member of the new one.
#[tokio::test]
async fn a_removal_in_the_old_account_does_not_ban_a_member_of_the_new_one() {
    let (root, shared, registry) = test_registry("other-account-removal");
    let peer = DeviceKeypair::generate().unwrap().public();
    let first = sign_in(&shared, "01K00000000000000000000F01", 1);
    let row = account_row(peer, "in-the-first", 40, "8.8.8.1:7841");
    assert!(
        registry
            .apply_registry_snapshot_bound(&[row], 1, first)
            .await
    );
    assert!(
        registry
            .apply_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: peer.to_hex(),
                enrollment_id: "in-the-first".into(),
                generation: DecimalString::from(1),
                supersession_generation: Some(DecimalString::from(41)),
                issued_at_ms: DecimalString::from(1),
            })
            .await
    );

    let second = sign_in(&shared, "01K00000000000000000000F02", 2);
    let row = account_row(peer, "in-the-second", 2, "8.8.8.2:7841");
    assert!(
        registry
            .apply_registry_snapshot_bound(&[row], 1, second)
            .await
    );
    assert!(!shared.store.rdv_is_tombstoned(peer).unwrap());
    drop(registry);
    finish(root, shared);
}
