#[path = "test_items.rs"]
mod test_items;
pub use test_items::{production_text, without_test_modules};
#[path = "inventory.rs"]
mod inventory;
#[path = "test_includes.rs"]
pub mod test_includes;
pub use inventory::{
    program_sources, runtime_source, runtime_sources, store_source, store_sources, Role,
};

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
