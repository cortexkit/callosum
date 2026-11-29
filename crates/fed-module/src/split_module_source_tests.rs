use std::{collections::BTreeSet, path::Path};

#[test]
fn split_module_sources_list_every_file() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for (directory, listed, source) in [
        (
            "runtime",
            crate::runtime::SOURCE_FILES,
            crate::runtime::SOURCE,
        ),
        ("store", crate::store::SOURCE_FILES, crate::store::SOURCE),
    ] {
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
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
            }
        }
        assert!(!actual.is_empty(), "{directory} has no Rust sources");
        for path in actual {
            assert!(
                listed.contains(&path.as_str()),
                "{directory}::SOURCE is missing {path}"
            );
            let text =
                std::fs::read_to_string(src.join(&path)).expect("listed split source is readable");
            assert!(
                source.contains(text.as_str()),
                "{directory}::SOURCE omits the contents of {path}"
            );
        }
    }
}

#[test]
fn only_the_test_hook_adapter_can_allow_unsafe_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut pending = vec![root.join("src"), root.join("tests"), root.join("build.rs")];
    let mut exceptions = Vec::new();
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            pending.extend(
                std::fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            let code = crate::source_scan::code(&text);
            let compact: String = code.split_whitespace().collect();
            let count = compact
                .match_indices("allow(")
                .filter(|(offset, name)| {
                    compact[offset + name.len()..]
                        .split_once(')')
                        .is_some_and(|(lints, _)| {
                            lints.split(',').any(|lint| lint == "unsafe_code")
                        })
                })
                .count();
            exceptions.extend(std::iter::repeat_n(path, count));
        }
    }
    assert_eq!(exceptions, [root.join("src/store/sqlite_test_hooks.rs")]);
}
