//! The test root signs the key lists in the samples, and everybody can make its
//! private half. A program that knew it would believe anybody's key list. So no
//! shipped source may name it or read the samples; tests may.

use crate::launch_nonce_readers::production_sources;

const TEST_ROOT: [&str; 4] = [
    "fleet-test-root",
    "b75f0987501925fdea108243c41869549772979c69bc2a37daf310a7f95d1899",
    "test-vectors/account-key-v1",
    "test-vectors/fleet-keys-v1",
];

fn names_the_test_root(line: &str) -> bool {
    let line = line.to_ascii_lowercase();
    TEST_ROOT.iter().any(|name| line.contains(name))
}

#[test]
fn no_shipped_source_knows_the_test_root() {
    // The markers are the ones of the samples, so that a renamed test root
    // can't make this check pass for nothing.
    let samples = include_str!("../../../../test-vectors/account-key-v1/cases.json");
    assert!(TEST_ROOT[..2].iter().all(|name| samples.contains(name)));
    assert!(names_the_test_root(
        "const ROOT: Option<(&str, &str)> = Some((\"fleet-test-root-1\", \"\"));"
    ));

    let sources = production_sources();
    assert!(sources
        .iter()
        .any(|source| source.path.ends_with("fed-runtime/src/signing_keys.rs")));
    let found: Vec<_> = sources
        .iter()
        .flat_map(|source| {
            source
                .lines
                .iter()
                .filter(|(_, line)| names_the_test_root(line))
                .map(|(number, _)| format!("{}:{number}", source.path.display()))
        })
        .collect();
    assert!(
        found.is_empty(),
        "shipped source names the test root: {found:#?}"
    );
}
