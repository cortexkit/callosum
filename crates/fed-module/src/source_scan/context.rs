#[path = "test_items.rs"]
mod test_items;
pub(crate) use test_items::{production_text, without_test_modules};

/// Sources with ordinary indentation and with unindented included test items.
/// Each pair puts the forbidden item inside tests, then also after the module.
pub(crate) fn source_after_test_modules(forbidden_item: &str) -> [(String, String); 2] {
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
