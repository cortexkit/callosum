// Executable Room-2 exposure transition vectors.
//
// This module is included by `runtime::tests` so it can drive the real
// `PeerAdmission::reconcile_exposure` state machine and observe the two
// crash windows through the test-only store hooks. The fixture remains the
// source of truth for both state transitions and capability requests.

use super::*;
use crate::store::{DurableExposureRecord, ExposureProvenance, FaultPoint, FedStore};
use fed_core::profile::{
    effective_expose, parse_federation_exposure, ExposeEntry, MemberExposureClaims,
};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::{Arc, Mutex},
};

#[derive(Debug, Deserialize)]
struct Fixture {
    transition_vectors: Vec<TransitionVector>,
}

#[derive(Debug, Deserialize)]
struct TransitionVector {
    name: String,
    initial_org_grant: Option<Vec<Value>>,
    static_expose: Vec<Value>,
    event: String,
    arriving_org_grant: Option<Vec<Value>>,
    #[serde(rename = "D0")]
    d0: Vec<Value>,
    target: Vec<Value>,
    #[serde(rename = "latch_intersection_D0_cap_T")]
    latch_intersection: Vec<Value>,
    phases: Vec<PhaseVector>,
    fault_points: Vec<FaultPointVector>,
    requests: BTreeMap<String, Vec<RequestVector>>,
    assertions: AssertionsVector,
    crash_after_latch_before_commit: CrashVector,
    crash_after_commit_before_publish: CrashVector,
    indeterminate_absence: Option<AbsenceContrast>,
}

#[derive(Debug, Deserialize)]
struct PhaseVector {
    name: String,
    in_memory_effective: Vec<Value>,
    last_durable_effective: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct FaultPointVector {
    name: String,
    phase: u8,
    crash: String,
}

#[derive(Debug, Deserialize)]
struct RequestVector {
    capability: Value,
    expected: String,
}

#[derive(Debug, Deserialize)]
struct AssertionsVector {
    #[serde(rename = "D_minus_T_denied_from_latch")]
    d_minus_t: Vec<Value>,
    #[serde(rename = "T_minus_D_denied_until_publish")]
    t_minus_d: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct RestartVector {
    in_memory_effective: Vec<Value>,
    last_durable_effective: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct CrashVector {
    in_memory_effective: Vec<Value>,
    last_durable_effective: Vec<Value>,
    served_requests: Vec<Value>,
    invariant: String,
    restart_reconstruction: RestartVector,
}

#[derive(Debug, Deserialize)]
struct AbsenceContrast {
    event: String,
    arriving_org_grant: Option<Vec<Value>>,
    target: Vec<Value>,
    in_memory_effective: Vec<Value>,
    last_durable_effective: Vec<Value>,
    invariant: String,
}

#[derive(Debug, Clone)]
struct FaultObservation {
    in_memory_effective: Vec<ExposeEntry>,
    last_durable_effective: Vec<ExposeEntry>,
    restart_effective: Vec<ExposeEntry>,
}

fn fixture() -> Fixture {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/room2-fed-exposure-conformance.json");
    let bytes = std::fs::read(path).expect("Room-2 exposure fixture is readable");
    serde_json::from_slice(&bytes).expect("Room-2 exposure fixture is valid JSON")
}

fn entries(values: &[Value], context: &str) -> Vec<ExposeEntry> {
    let bytes = serde_json::to_vec(values).expect("vector capabilities serialize");
    parse_federation_exposure(&bytes)
        .unwrap_or_else(|error| panic!("{context} contains an invalid exposure entry: {error}"))
}

fn same_set(left: &[ExposeEntry], right: &[ExposeEntry]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .enumerate()
            .all(|(i, entry)| !left[..i].contains(entry))
        && right
            .iter()
            .enumerate()
            .all(|(i, entry)| !right[..i].contains(entry))
        && left.iter().all(|entry| right.contains(entry))
        && right.iter().all(|entry| left.contains(entry))
}

#[test]
fn same_set_rejects_duplicate_actual_with_missing_member() {
    let expected = entries(
        &[
            serde_json::json!({"module":"stub","tool":"read"}),
            serde_json::json!({"module":"stub","tool":"write"}),
        ],
        "set regression",
    );
    let duplicated = vec![expected[0].clone(), expected[0].clone()];
    assert!(
        !same_set(&duplicated, &expected),
        "duplicate actual hides missing member"
    );
    assert!(!same_set(&expected, &duplicated));
    assert!(same_set(
        &[expected[1].clone(), expected[0].clone()],
        &expected
    ));
}

fn subset(left: &[ExposeEntry], right: &[ExposeEntry]) -> bool {
    left.iter().all(|entry| right.contains(entry))
}

fn effective_from_snapshot(
    snapshot: &DispatchAuthoritySnapshot,
    static_expose: &[ExposeEntry],
) -> Vec<ExposeEntry> {
    effective_expose(snapshot.org_grant_exposure.as_deref(), static_expose).to_vec()
}

fn effective_from_record(
    record: Option<&DurableExposureRecord>,
    static_expose: &[ExposeEntry],
) -> Vec<ExposeEntry> {
    record
        .and_then(|record| record.org_grant_exposure.as_deref())
        .unwrap_or(static_expose)
        .to_vec()
}

fn assert_set(actual: &[ExposeEntry], expected: &[Value], context: &str) {
    let expected = entries(expected, context);
    assert!(
        same_set(actual, &expected),
        "{context}: expected {:?}, got {:?}",
        expected,
        actual
    );
}

fn request_allowed(
    snapshot: &DispatchAuthoritySnapshot,
    static_expose: &[ExposeEntry],
    value: &Value,
) -> bool {
    let capability = entries(std::slice::from_ref(value), "request capability");
    let effective = effective_from_snapshot(snapshot, static_expose);
    snapshot.effective_verified && capability.iter().all(|entry| effective.contains(entry))
}

fn expected_crash<'a>(vector: &'a TransitionVector, name: &str) -> &'a CrashVector {
    match name {
        "after_latch_before_commit" => &vector.crash_after_latch_before_commit,
        "after_commit_before_publish" => &vector.crash_after_commit_before_publish,
        other => panic!("{} has unknown fault point {other}", vector.name),
    }
}

fn request_map_for<'a>(vector: &'a TransitionVector, name: &str) -> &'a [RequestVector] {
    vector
        .requests
        .get(name)
        .map(Vec::as_slice)
        .unwrap_or_else(|| panic!("{} has no requests for {name}", vector.name))
}

fn assert_requests(
    vector: &TransitionVector,
    point: &str,
    snapshot: &DispatchAuthoritySnapshot,
    static_expose: &[ExposeEntry],
) {
    for request in request_map_for(vector, point) {
        let actual = request_allowed(snapshot, static_expose, &request.capability);
        let expected = match request.expected.as_str() {
            "allowed" => true,
            "denied" => false,
            other => panic!("{} has unknown request result {other}", vector.name),
        };
        assert_eq!(
            actual, expected,
            "{} request at {point}: capability {} expected {}, snapshot {:?}",
            vector.name, request.capability, request.expected, snapshot
        );
    }
}

fn served_requests(
    vector: &TransitionVector,
    point: &str,
    snapshot: &DispatchAuthoritySnapshot,
    static_expose: &[ExposeEntry],
) -> Vec<ExposeEntry> {
    request_map_for(vector, point)
        .iter()
        .filter(|request| request_allowed(snapshot, static_expose, &request.capability))
        .flat_map(|request| {
            entries(
                std::slice::from_ref(&request.capability),
                "request capability",
            )
        })
        .collect()
}

fn assert_crash(
    vector: &TransitionVector,
    point: &str,
    observation: &FaultObservation,
    crash: &CrashVector,
    static_expose: &[ExposeEntry],
) {
    assert_set(
        &observation.in_memory_effective,
        &crash.in_memory_effective,
        &format!("{} {point} in-memory state", vector.name),
    );
    assert_set(
        &observation.last_durable_effective,
        &crash.last_durable_effective,
        &format!("{} {point} durable state", vector.name),
    );
    assert!(
        subset(
            &observation.in_memory_effective,
            &observation.last_durable_effective
        ),
        "{} violates effective_in_memory subset_of last_durable_effective at {point}",
        vector.name
    );

    assert_set(
        &observation.restart_effective,
        &crash.restart_reconstruction.in_memory_effective,
        &format!("{} {point} restart in-memory state", vector.name),
    );
    assert_set(
        &observation.restart_effective,
        &crash.restart_reconstruction.last_durable_effective,
        &format!("{} {point} restart durable state", vector.name),
    );

    let expected_served = entries(&crash.served_requests, "served_requests");
    let observation_snapshot = DispatchAuthoritySnapshot {
        device_class: None,
        effective_verified: true,
        org_grant_exposure: Some(observation.in_memory_effective.clone().into()),
        static_expose: static_expose.to_vec().into(),
        exposure_indeterminate: false,
        session_generation: 0,
        authority_generation: 0,
        capability_generation: 0,
        local_membership_generation: 0,
        exposure_provenance: ExposureProvenance::OrgGrant,
        exposure_generation: 0,
        unavailable_modules: Default::default(),
        restart_offers: None,
        declared_grants: None,
        device_access_pending: false,
        device_enabled: None,
        grant_lease: None,
    };
    let actual_served = served_requests(vector, point, &observation_snapshot, static_expose);
    assert!(
        same_set(&actual_served, &expected_served),
        "{} served request evidence at {point}: expected {:?}, got {:?}",
        vector.name,
        expected_served,
        actual_served
    );
    assert!(
        crash.invariant.contains("subset_of"),
        "{} {point} must state the subset invariant",
        vector.name
    );
}

fn claims_for(vector: &TransitionVector) -> MemberExposureClaims {
    match vector.event.as_str() {
        "org_grant_arrives_complete" | "role_change" => MemberExposureClaims::from_claim(
            Some(entries(
                vector
                    .arriving_org_grant
                    .as_deref()
                    .expect("complete event must carry an arriving claim"),
                &format!("{} arriving_org_grant", vector.name),
            )),
            true,
        ),
        "withdrawal_empty" => MemberExposureClaims::from_claim(Some(Vec::new()), true),
        "authoritative_withdrawal" => MemberExposureClaims::from_claim(None, false),
        "interruption" | "reconcile_failed_or_partial_or_stale" => {
            MemberExposureClaims::from_claim(None, true)
        }
        other => panic!("{} has unsupported event {other}", vector.name),
    }
}

fn seed_authority(
    vector: &TransitionVector,
) -> (
    std::path::PathBuf,
    Arc<FedStore>,
    Arc<PeerAdmission>,
    fed_core::identity::PublicKey,
) {
    let root = super::temp_dir(&format!("exposure-vector-{}", vector.name));
    let store = Arc::new(FedStore::open(&super::descriptor(&root)).expect("open vector store"));
    let peer = DeviceKeypair::generate()
        .expect("generate vector peer")
        .public();
    if let Some(initial) = vector.initial_org_grant.as_ref() {
        let record = DurableExposureRecord {
            org_grant_exposure: Some(entries(initial, "initial_org_grant")),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 0,
            authority_generation: 0,
        };
        store
            .exposure_record_set_for_test(peer, &record)
            .expect("seed vector durable exposure");
    }
    let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
        Arc::clone(&store),
        peer,
        Arc::new(HealthState::default()),
        format!("vector-{}", vector.name),
        DEFAULT_MAX_BODY_BYTES,
    );
    (root, store, admission, peer)
}

fn assert_phase_shape(
    vector: &TransitionVector,
    d0: &[ExposeEntry],
    latch: &[ExposeEntry],
    target: &[ExposeEntry],
) {
    let expected = [
        ("compute", d0, d0),
        ("latch", latch, d0),
        ("durable_commit", latch, target),
        ("publish", target, target),
    ];
    assert_eq!(
        vector.phases.len(),
        expected.len(),
        "{} phase count",
        vector.name
    );
    for (phase, (name, memory, durable)) in vector.phases.iter().zip(expected) {
        assert_eq!(phase.name, name, "{} phase name", vector.name);
        assert_set(
            &entries(&phase.in_memory_effective, "phase memory"),
            &serde_json::to_value(memory)
                .unwrap_or(Value::Null)
                .as_array()
                .cloned()
                .unwrap_or_default(),
            &format!("{} {name} memory", vector.name),
        );
        assert_set(
            &entries(&phase.last_durable_effective, "phase durable"),
            &serde_json::to_value(durable)
                .unwrap_or(Value::Null)
                .as_array()
                .cloned()
                .unwrap_or_default(),
            &format!("{} {name} durable", vector.name),
        );
    }
}

fn assert_vector_sets(
    vector: &TransitionVector,
    d0: &[ExposeEntry],
    latch: &[ExposeEntry],
    target: &[ExposeEntry],
) {
    assert_set(d0, &vector.d0, &format!("{} D0", vector.name));
    assert_set(
        latch,
        &vector.latch_intersection,
        &format!("{} latch intersection", vector.name),
    );
    assert_set(target, &vector.target, &format!("{} target", vector.name));
    let d_minus_t: Vec<_> = d0
        .iter()
        .filter(|entry| !target.contains(entry))
        .cloned()
        .collect();
    let t_minus_d: Vec<_> = target
        .iter()
        .filter(|entry| !d0.contains(entry))
        .cloned()
        .collect();
    let expected_d_minus_t = entries(&vector.assertions.d_minus_t, "D_minus_T assertions");
    let expected_t_minus_d = entries(&vector.assertions.t_minus_d, "T_minus_D assertions");
    assert!(
        same_set(&d_minus_t, &expected_d_minus_t),
        "{} D∖T assertion drift",
        vector.name
    );
    assert!(
        same_set(&t_minus_d, &expected_t_minus_d),
        "{} T∖D assertion drift",
        vector.name
    );
    assert_phase_shape(vector, d0, latch, target);
}

async fn run_vector(vector: &TransitionVector) {
    let static_expose = entries(&vector.static_expose, "static_expose");
    let arriving = vector
        .arriving_org_grant
        .as_ref()
        .map(|values| entries(values, "arriving_org_grant"));
    let target = match vector.event.as_str() {
        "authoritative_withdrawal" | "interruption" | "reconcile_failed_or_partial_or_stale" => {
            if vector.event == "authoritative_withdrawal" {
                static_expose.clone()
            } else {
                entries(&vector.d0, "D0")
            }
        }
        "withdrawal_empty" => Vec::new(),
        "org_grant_arrives_complete" | "role_change" => {
            arriving.clone().expect("complete vector target")
        }
        other => panic!("{} unsupported event {other}", vector.name),
    };
    let (root, store, admission, peer) = seed_authority(vector);
    admission.state.lock().unwrap().static_expose = static_expose.clone().into();
    let before = admission.authority_snapshot();
    let d0 = effective_from_snapshot(&before, &static_expose);
    let latch: Vec<_> = d0
        .iter()
        .filter(|entry| target.contains(entry))
        .cloned()
        .collect();
    assert_vector_sets(vector, &d0, &latch, &target);

    let observations: Arc<Mutex<HashMap<String, FaultObservation>>> =
        Arc::new(Mutex::new(HashMap::new()));
    for point in &vector.fault_points {
        let observation_store = Arc::clone(&store);
        let observation_admission = Arc::clone(&admission);
        let observation_map = Arc::clone(&observations);
        let observation_static_expose = static_expose.clone();
        let point_name = point.name.clone();
        let fault = match point.name.as_str() {
            "after_latch_before_commit" => FaultPoint::ExposureAfterLatch,
            "after_commit_before_publish" => FaultPoint::ExposureAfterCommitBeforePublish,
            other => panic!("{} unknown fault point {other}", vector.name),
        };
        store.fault_hooks().arm_callback(fault, move || {
            let record = observation_store
                .exposure_record(peer)
                .expect("fault observation durable read")
                .map(|record| effective_from_record(Some(&record), &observation_static_expose));
            let snapshot = observation_admission.authority_snapshot();
            let restart = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
                Arc::clone(&observation_store),
                peer,
                Arc::new(HealthState::default()),
                format!("restart-{point_name}"),
                DEFAULT_MAX_BODY_BYTES,
            );
            observation_map.lock().expect("observation mutex").insert(
                point_name,
                FaultObservation {
                    in_memory_effective: effective_from_snapshot(
                        &snapshot,
                        &observation_static_expose,
                    ),
                    last_durable_effective: record
                        .unwrap_or_else(|| observation_static_expose.clone()),
                    restart_effective: effective_from_snapshot(
                        &restart.authority_snapshot(),
                        &observation_static_expose,
                    ),
                },
            );
        });
    }

    let result = admission.reconcile_exposure(claims_for(vector)).await;
    assert!(result, "{} reconcile failed", vector.name);
    let final_snapshot = admission.authority_snapshot();
    let final_record = store
        .exposure_record(peer)
        .expect("final durable exposure read");
    let final_effective = effective_from_snapshot(&final_snapshot, &static_expose);
    assert!(
        same_set(&final_effective, &target),
        "{} final target not published",
        vector.name
    );
    assert!(
        same_set(
            &effective_from_record(final_record.as_ref(), &static_expose),
            &target
        ),
        "{} final durable target drift",
        vector.name
    );

    if vector.fault_points.is_empty() {
        assert_requests(vector, "stable", &final_snapshot, &static_expose);
    } else {
        let captured = observations.lock().expect("observation mutex").clone();
        for point in &vector.fault_points {
            let observation = captured
                .get(&point.name)
                .unwrap_or_else(|| panic!("{} did not execute {}", vector.name, point.name));
            assert_eq!(
                point.phase,
                if point.name == "after_latch_before_commit" {
                    2
                } else {
                    3
                }
            );
            assert_eq!(point.crash, format!("crash_{}", point.name));
            assert_crash(
                vector,
                &point.name,
                observation,
                expected_crash(vector, &point.name),
                &static_expose,
            );
            let request_snapshot = DispatchAuthoritySnapshot {
                device_class: None,
                effective_verified: true,
                org_grant_exposure: Some(observation.in_memory_effective.clone().into()),
                static_expose: static_expose.to_vec().into(),
                exposure_indeterminate: false,
                session_generation: 0,
                authority_generation: 0,
                capability_generation: 0,
                local_membership_generation: 0,
                exposure_provenance: ExposureProvenance::OrgGrant,
                exposure_generation: 0,
                unavailable_modules: Default::default(),
                restart_offers: None,
                declared_grants: None,
                device_access_pending: false,
                device_enabled: None,
                grant_lease: None,
            };
            assert_requests(vector, &point.name, &request_snapshot, &static_expose);
        }
        assert_requests(
            vector,
            "after_commit_publish",
            &final_snapshot,
            &static_expose,
        );
    }

    if let Some(contrast) = &vector.indeterminate_absence {
        assert_eq!(
            contrast.event, "interruption",
            "{} absence contrast event",
            vector.name
        );
        assert!(
            contrast.arriving_org_grant.is_none(),
            "{} absence contrast must omit the claim",
            vector.name
        );
        let (contrast_root, contrast_store, contrast_admission, contrast_peer) =
            seed_authority(vector);
        let before_generation = contrast_admission.authority_snapshot().exposure_generation;
        assert!(
            contrast_admission
                .reconcile_exposure(MemberExposureClaims::from_claim(None, true))
                .await
        );
        let contrast_snapshot = contrast_admission.authority_snapshot();
        let contrast_effective = effective_from_snapshot(&contrast_snapshot, &static_expose);
        assert_set(
            &contrast_effective,
            &contrast.target,
            &format!("{} absence contrast memory", vector.name),
        );
        assert_set(
            &contrast_effective,
            &contrast.in_memory_effective,
            &format!("{} absence contrast in-memory evidence", vector.name),
        );
        assert_set(
            &effective_from_record(
                contrast_store
                    .exposure_record(contrast_peer)
                    .unwrap()
                    .as_ref(),
                &static_expose,
            ),
            &contrast.last_durable_effective,
            &format!("{} absence contrast durable", vector.name),
        );
        assert_eq!(
            contrast_snapshot.exposure_generation, before_generation,
            "{} absent-member claim must be no-change",
            vector.name
        );
        assert!(
            contrast.invariant.contains("no-change"),
            "{} absence contrast must document no-change",
            vector.name
        );
        std::fs::remove_dir_all(contrast_root).ok();
    }
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn executable_transition_vectors_drive_reconcile_and_crash_windows() {
    let fixture = fixture();
    assert_eq!(
        fixture.transition_vectors.len(),
        9,
        "the complete §6.8 vector set must be present"
    );
    for vector in &fixture.transition_vectors {
        run_vector(vector).await;
    }
}
