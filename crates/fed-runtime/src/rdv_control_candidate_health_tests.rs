use super::*;

struct CandidateRefreshFixture {
    root: PathBuf,
    shared: Arc<Shared>,
    keypair: DeviceKeypair,
    updates: watch::Sender<CandidateSet>,
    candidate_publication: CandidatePublicationState,
    mdns: RecordingMdnsPublisher,
    consecutive_failures: usize,
}

fn fixture(tag: &str) -> CandidateRefreshFixture {
    let (root, shared, _) = test_runtime(tag);
    let keypair = DeviceKeypair::generate().unwrap();
    let published = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.44"])]));
    let candidate_publication = CandidatePublicationState {
        mdns_installed: Some(MdnsAdvertisement::from_candidates(
            &published,
            keypair.public(),
        )),
        last_published: Some(published),
        pending: None,
        enumeration_failures: Default::default(),
        after_wake: false,
    };
    let (updates, _receiver) = watch::channel(CandidateSet::empty());

    CandidateRefreshFixture {
        root,
        shared,
        keypair,
        updates,
        candidate_publication,
        mdns: RecordingMdnsPublisher::default(),
        consecutive_failures: 0,
    }
}

fn configured_listener_without_candidates() -> CandidateSet {
    CandidateSet {
        listen_port: 7841,
        lan_candidates: Vec::new(),
        public_candidates: Vec::new(),
        inventory_lan_addrs: Vec::new(),
    }
}

fn refresh(fixture: &mut CandidateRefreshFixture, candidates: CandidateSet) {
    refresh_local_candidates_with(
        &fixture.shared,
        &mut fixture.candidate_publication,
        CandidatePublicationMode::Settle,
        true,
        fixture.keypair.public(),
        &mut fixture.mdns,
        &fixture.updates,
        &mut fixture.consecutive_failures,
        || Ok(candidates),
    );
}

fn cleanup(fixture: CandidateRefreshFixture) {
    fixture.shared.shutdown.cancel();
    let root = fixture.root.clone();
    drop(fixture);
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn configured_listener_without_candidates_sets_health_fault() {
    let mut fixture = fixture("candidate-health-no-addresses");
    let log_mark = install_test_logger();
    refresh(&mut fixture, configured_listener_without_candidates());

    let health = fixture.shared.health.snapshot();
    assert_eq!(
        health["candidate_publication"].as_str(),
        Some("no_candidates"),
        "zero usable candidates must surface as a distinct health fault"
    );
    assert!(test_log_since(log_mark)
        .iter()
        .any(|line| line.contains("configured listener has no usable candidates to advertise")));

    cleanup(fixture);
}

#[test]
fn candidate_publication_health_clears_when_candidates_return() {
    let mut fixture = fixture("candidate-health-addresses-return");
    refresh(&mut fixture, configured_listener_without_candidates());
    assert_eq!(
        fixture.shared.health.snapshot()["candidate_publication"].as_str(),
        Some("no_candidates")
    );

    let recovered = set_for_table(fake_interface_table("en0", &[("en0", &["192.168.1.45"])]));
    refresh(&mut fixture, recovered.clone());

    assert_eq!(
        fixture.shared.health.snapshot()["candidate_publication"].as_str(),
        Some("healthy"),
        "candidate publication health must clear when candidates return"
    );
    assert_eq!(fixture.candidate_publication.pending, Some(recovered));

    cleanup(fixture);
}
