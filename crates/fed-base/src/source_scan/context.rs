#[path = "test_items.rs"]
mod test_items;
pub use test_items::{production_text, without_test_modules};

/// Sources with ordinary indentation and with unindented included test items.
/// Each pair puts the forbidden item inside tests, then also after the module.
pub fn source_after_test_modules(forbidden_item: &str) -> [(String, String); 2] {
    std::array::from_fn(|index| {
        let indent = if index == 0 { "    " } else { "" };
        let item = forbidden_item
            .lines()
            .map(|line| format!("{indent}{line}"))
            .collect::<Vec<_>>()
            .join("\n");
        let tests = format!(
            "fn before_tests() {{}}\n#[cfg(test)]\nmod tests {{\n{indent}fn included_file_prefix() {{\n{indent}    let _ = 0;\n{indent}}}\n{item}\n}}\n"
        );
        let production = format!("{tests}\n{forbidden_item}\n");
        (tests, production)
    })
}

/// The crates that the program is made of. The published ones aren't among them.
const PROGRAM_CRATES: [&str; 4] = ["fed-base", "fed-store", "fed-runtime", "fed-module"];

/// The source folder of each crate that the program is made of. A guard that
/// must see all of the program's code walks every one of them.
pub fn program_source_dirs() -> Vec<std::path::PathBuf> {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("every crate sits inside crates/");
    PROGRAM_CRATES
        .iter()
        .map(|name| {
            let sources = crates.join(name).join("src");
            assert!(
                sources.join("lib.rs").is_file(),
                "{} has no sources to scan",
                sources.display()
            );
            sources
        })
        .collect()
}

/// Every source file of the program with its path below `crates/`, without the
/// test modules that have a file of their own. Those are left out by name; their
/// parents declare them under `cfg(test)`.
pub fn program_production_files() -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut pending = program_source_dirs();
    while let Some(path) = pending.pop() {
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        if stem == "tests" || stem.ends_with("_tests") {
            continue;
        }
        if path.is_dir() {
            pending.extend(
                std::fs::read_dir(&path)
                    .expect("source folder is readable")
                    .map(|entry| entry.expect("source entry is readable").path()),
            );
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let name = path.to_string_lossy().replace('\\', "/");
            let name = name[name.rfind("/crates/").unwrap() + "/crates/".len()..].to_owned();
            let text = std::fs::read_to_string(&path).expect("source file is readable");
            found.push((name, text));
        }
    }
    found.sort();
    found
}
