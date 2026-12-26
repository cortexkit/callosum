use std::path::Path;

use fed_core::profile::{
    parse_a2_member_exposure_claims, parse_federation_exposure, ExposeEntry, ExposureClaimPresence,
    FederationExposureError,
};
use serde_json::Value;

/// Scans every production `.rs` file under `path` for `role_acls`, skipping
/// `tests` directories, and returns how many files it read.
fn visit_production_sources(path: &Path, violations: &mut Vec<String>) -> usize {
    let metadata = std::fs::metadata(path).expect("production source metadata");
    if metadata.is_dir() {
        let mut scanned = 0;
        for child in std::fs::read_dir(path).expect("production source readable") {
            let child = child.expect("production source entry").path();
            if child.file_name().is_some_and(|name| name == "tests") {
                continue;
            }
            scanned += visit_production_sources(&child, violations);
        }
        return scanned;
    }

    if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
        return 0;
    }

    let source = std::fs::read_to_string(path).expect("production Rust source readable");
    for (line_number, line) in role_acl_lines(&source) {
        violations.push(format!(
            "{}:{}: {}",
            path.display(),
            line_number,
            line.trim()
        ));
    }
    1
}

/// Every line of `source` naming `role_acls`, as (1-based line number, line).
fn role_acl_lines(source: &str) -> Vec<(usize, &str)> {
    source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("role_acls"))
        .map(|(index, line)| (index + 1, line))
        .collect()
}

#[test]
fn source_tree_has_no_role_acls_in_authz() {
    // Planted control, checked before the real tree: an empty result is what
    // this test asserts, so the matcher must first report a planted reference.
    let planted = "fn exposure(claims: &Claims) {\n    let acls = &claims.role_acls;\n}\n";
    assert_eq!(
        role_acl_lines(planted),
        vec![(2, "    let acls = &claims.role_acls;")]
    );

    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = manifest
        .parent()
        .expect("fed-module has a workspace parent");
    let mut violations = Vec::new();
    let scanned = visit_production_sources(&workspace.join("fed-core/src"), &mut violations)
        + fed_base::source_scan_context::program_source_dirs()
            .iter()
            .map(|sources| visit_production_sources(sources, &mut violations))
            .sum::<usize>();
    // A moved source directory would leave nothing to scan and an empty
    // violation list; both crates hold far more files than this.
    assert!(scanned >= 10, "scanned only {scanned} production files");

    assert!(
        violations.is_empty(),
        "production code must not reference role_acls; exposure is consumed only via the precompiled federation_exposure claim — re-derivation is unrepresentable:\n{}",
        violations.join("\n")
    );
}

fn carriage_fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/room2-fed-exposure-carriage.json");
    let bytes = std::fs::read(&path).expect("vendored carriage fixture readable");
    serde_json::from_slice(&bytes).expect("vendored carriage fixture is valid JSON")
}

fn case<'a>(fixture: &'a Value, name: &str) -> &'a Value {
    fixture
        .get("cases")
        .and_then(Value::as_object)
        .and_then(|cases| cases.get(name))
        .unwrap_or_else(|| panic!("carriage fixture is missing case {name:?}"))
}

fn claim_bytes(case: &Value) -> Vec<u8> {
    let claim = case
        .get("federation_exposure")
        .unwrap_or_else(|| panic!("carriage case is missing federation_exposure"));
    serde_json::to_vec(claim).expect("federation_exposure case serializes")
}

#[test]
fn carriage_claim_names_match_ckcred_and_parse_as_federation_exposure() {
    let fixture = carriage_fixture();
    assert_eq!(fixture["source_family"], "a2_ceiling");

    let claim_names = fixture["claim_names"]
        .as_array()
        .expect("carriage fixture claim_names is an array");
    assert_eq!(claim_names.len(), 1);
    let claim_name = claim_names[0]
        .as_str()
        .expect("carriage fixture claim name is a string");
    let ckcred_claim_name = b"federation_exposure";
    assert_eq!(claim_name.as_bytes(), ckcred_claim_name);

    let claim_names_bytes = serde_json::to_vec(claim_names).expect("claim names serialize");
    assert_eq!(
        claim_names_bytes.as_slice(),
        br#"["federation_exposure"]"#,
        "claim names must remain byte-identical to the account service's claim name"
    );
    assert_eq!(
        blake3::hash(&claim_names_bytes),
        blake3::hash(br#"["federation_exposure"]"#),
        "claim-name compatibility hash drifted from the account service's fixture"
    );

    let original = case(&fixture, "present_non_empty");
    assert_eq!(
        original,
        &serde_json::json!({"federation_exposure": [
            {"module": "claustrum", "tool": "credential_get"},
            {"module": "insula", "operation": "usage.read"}
        ]})
    );
    assert!(
        matches!(
            parse_federation_exposure(&claim_bytes(original)),
            Err(FederationExposureError::ConsumedService { module }) if module == "claustrum"
        ),
        "a consumed-service grant must be refused as a whole"
    );
    assert!(parse_a2_member_exposure_claims(original, true).is_err());
    // Keep test-vectors/room2-fed-exposure-carriage.json unchanged: its claustrum
    // entry names a service callosum consumes and must never expose. Swap in an
    // allowed module only in the test-local copy so the remaining assertions still
    // check exposure decoding and distinguish populated, empty and absent org claims.
    let mut allowed = original.clone();
    allowed["federation_exposure"][0]["module"] = serde_json::json!("remote");
    let non_empty = parse_federation_exposure(&claim_bytes(&allowed))
        .expect("the allowed non-empty federation_exposure claim must parse");
    assert_eq!(
        non_empty,
        vec![
            ExposeEntry::Tool {
                module: "remote".into(),
                tool: "credential_get".into(),
            },
            ExposeEntry::Operation {
                module: "insula".into(),
                operation: "usage.read".into(),
            },
        ]
    );

    let withdrawal =
        parse_federation_exposure(&claim_bytes(case(&fixture, "present_empty_withdrawal")))
            .expect("an explicit empty federation_exposure claim must parse");
    assert!(withdrawal.is_empty(), "empty [] is the withdrawal case");

    let populated_claims = parse_a2_member_exposure_claims(&allowed, true)
        .expect("the populated A2 claim must preserve its presence discriminant");
    assert_eq!(
        populated_claims.presence,
        ExposureClaimPresence::PresentNonEmpty
    );
    assert_eq!(populated_claims.federation_exposure, Some(non_empty));

    let empty_claims =
        parse_a2_member_exposure_claims(case(&fixture, "present_empty_withdrawal"), true)
            .expect("the empty A2 claim must preserve its presence discriminant");
    assert_eq!(empty_claims.presence, ExposureClaimPresence::PresentEmpty);
    assert_eq!(empty_claims.federation_exposure, Some(Vec::new()));

    let absent = case(&fixture, "absent_for_non_member");
    assert!(absent.is_object(), "absent case must be an A2 object");
    assert!(
        !absent
            .as_object()
            .unwrap()
            .contains_key("federation_exposure"),
        "absent case must omit the federation_exposure claim rather than encode null"
    );
}
