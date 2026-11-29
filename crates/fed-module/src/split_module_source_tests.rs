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
