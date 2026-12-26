use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use crate::source_scan_context::{runtime_sources, store_sources, Role};

#[test]
fn split_module_sources_list_every_file() {
    let module = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates = module.parent().unwrap();
    let runtime: Vec<_> = runtime_sources().collect();
    let store: Vec<_> = store_sources().collect();
    for (package, directory, listed) in [
        ("fed-runtime", "runtime", &runtime),
        ("fed-runtime", "fleet_carrier", &runtime),
        ("fed-store", "store", &store),
    ] {
        let src = crates.join(package).join("src");
        let mut pending = vec![src.join(directory)];
        let mut actual = BTreeSet::new();
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).expect("split source directory is readable") {
                let path = entry.expect("split source entry is readable").path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    actual.insert(
                        path.strip_prefix(&src)
                            .expect("split source is under src")
                            .to_owned(),
                    );
                }
            }
        }
        assert!(!actual.is_empty(), "{directory} has no Rust sources");
        let paths: BTreeSet<_> = listed
            .iter()
            .filter(|file| file.package == package && file.path.starts_with(directory))
            .map(|file| file.path.clone())
            .collect();
        assert_eq!(paths, actual, "{package}/src/{directory}");
        for file in listed.iter().filter(|file| paths.contains(&file.path)) {
            let text = std::fs::read_to_string(src.join(&file.path))
                .expect("listed split source is readable");
            assert_eq!(file.text, text, "{}", file.path.display());
        }
    }

    for (listed, expected) in [
        (
            &runtime,
            &[
                ("fed-runtime", "runtime.rs", Role::Production),
                ("fed-runtime", "fleet_carrier.rs", Role::Production),
                (
                    "fed-runtime",
                    "fleet_carrier/inventory.rs",
                    Role::Production,
                ),
                ("fed-runtime", "runtime/device_access.rs", Role::Production),
                (
                    "fed-runtime",
                    "runtime/device_access_tests.rs",
                    Role::TestOnly,
                ),
                (
                    "fed-runtime",
                    "runtime/serving_effects_v2_tests.rs",
                    Role::TestOnly,
                ),
                ("fed-base", "release_proof.rs", Role::Production),
                ("fed-base", "device_access.rs", Role::Production),
                ("fed-base", "device_access_tests.rs", Role::TestOnly),
            ][..],
        ),
        (
            &store,
            &[
                ("fed-store", "store.rs", Role::Production),
                ("fed-store", "store/device_access.rs", Role::Production),
                ("fed-runtime", "store_runtime_tests.rs", Role::TestOnly),
            ][..],
        ),
    ] {
        let actual: BTreeSet<_> = listed
            .iter()
            .map(|file| (file.package.as_str(), file.path.clone(), file.role))
            .collect();
        let expected: BTreeSet<_> = expected
            .iter()
            .map(|&(package, path, role)| (package, PathBuf::from(path), role))
            .collect();
        assert!(
            expected.is_subset(&actual),
            "missing paths or roles: {:?}",
            expected.difference(&actual).collect::<Vec<_>>()
        );
    }
}
