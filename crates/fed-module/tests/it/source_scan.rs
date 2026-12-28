#[path = "../../../fed-base/src/source_scan/test_items.rs"]
mod test_items;
pub use test_items::{production_text, strip_comments, test_only_mask};

/// The source with comments blanked out, line breaks kept.
pub fn comment_free_text(source: &str) -> String {
    strip_comments(source).0.into_iter().collect()
}

/// The source with comments and the contents of string and char literals
/// blanked out, line breaks kept: what is left is the code's own layout.
pub fn literal_free_text(source: &str) -> String {
    let (chars, in_literal) = strip_comments(source);
    chars
        .iter()
        .zip(&in_literal)
        .map(|(&c, &literal)| if literal && c != '\n' { ' ' } else { c })
        .collect()
}

#[test]
fn restore_service_guards_keep_the_computer_report_separate_from_phone_calls() {
    use std::collections::BTreeSet;

    let allowed = ["status", "todo", "watch"];
    let mut reports = 0;
    let mut calls = BTreeSet::new();
    for source in crate::launch_nonce_readers::production_sources() {
        let text = source
            .lines
            .into_iter()
            .map(|(_, line)| line)
            .collect::<Vec<_>>()
            .join("\n");
        for (_, suffix) in text.match_indices("\"restore.").map(|(index, prefix)| {
            let rest = &text[index + prefix.len()..];
            (
                index,
                &rest[..rest
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(rest.len())],
            )
        }) {
            assert!(
                suffix.is_empty() || allowed.contains(&suffix),
                "unexpected restore operation restore.{suffix} in {}",
                source.path.display()
            );
        }
        // Check SDK calls as well as wire words: SDK methods do not spell the
        // control word as a string at the call site.
        for prefix in [".restore_", "::restore_"] {
            for (index, _) in text.match_indices(prefix) {
                let rest = &text[index + prefix.len()..];
                let end = rest
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(rest.len());
                if rest[end..].trim_start().starts_with('(') {
                    match &rest[..end] {
                        // Local store, roster and catalog helpers don't call the restore service.
                        "sign_out" | "away_catalog" | "away_catalog_body" | "unconfirmed" => {}
                        // Only the local account reporter supplies the list, never a phone.
                        "computers_seen" => {
                            assert!(source.path.ends_with("fed-module/src/local_service.rs"));
                            assert!(text[..index]
                                .rsplit_once("impl ")
                                .is_some_and(|(_, block)| block
                                    .starts_with("ComputersSeenService for LocalService")));
                            reports += 1;
                        }
                        name if allowed.contains(&name) => {
                            calls.insert(name.to_owned());
                        }
                        name => panic!(
                            "unexpected restore SDK call restore_{name} in {}",
                            source.path.display()
                        ),
                    }
                }
            }
        }
    }
    assert_eq!(calls, BTreeSet::from(allowed.map(str::to_owned)));
    assert_eq!(reports, 1);
}

#[test]
fn the_skipper_blanks_each_cfg_test_item_and_nothing_after_it() {
    let source = r#####"
fn before() { "P1"; }
#[cfg(test)]
mod early_tests {
    fn t() { "T1"; let s = "}"; }
}
fn after_mid_file_tests() { "P2"; }
impl S {
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn helper<A, B>(a: A, b: B) -> Result<(), E> where A: X { "T2"; }
    fn production() { "P3"; }
}
fn new() -> S {
    S {
        a: 1,
        #[cfg(test)]
        probe: AtomicUsize::new("T3".len()),
        #[cfg(test)]
        nested: Inner { x: "T4" },
        b: "P4",
        #[cfg(test)]
        last: "T5"
    }
}
fn data_dir() { "P5"; }
struct Fields {
    #[cfg(test)]
    counter: HashMap<u8, u8>,
    kept: u8,
}
#[cfg(test)]
use std::collections::{BTreeMap, BTreeSet};
fn after_use() { "P6"; }
#[cfg(test)]
mod declared;
fn after_declared() { "P7"; let x = foo(#[cfg(test)] "T6"); "P8"; }
fn arms(x: u8) { match x { #[cfg(test)] 0 => { "T7" } 1 => "P9", _ => "P10" } }
fn tail() { "P11"; }
#[cfg(test)]
mod tests {
    fn t() { "T8"; }
}
"#####;
    let production = production_text(source);
    for kept in [
        "\"P1\"", "\"P2\"", "\"P3\"", "\"P4\"", "\"P5\"", "\"P6\"", "\"P7\"", "\"P8\"", "\"P9\"",
        "\"P10\"", "\"P11\"", "kept: u8",
    ] {
        assert!(
            production.contains(kept),
            "production code {kept} was skipped:\n{production}"
        );
    }
    for skipped in [
        "T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "counter", "BTreeMap",
    ] {
        assert!(
            !production.contains(skipped),
            "test-only code {skipped} was scanned:\n{production}"
        );
    }
    assert_eq!(
        production.lines().count(),
        source.lines().count(),
        "line numbers must survive the blanking"
    );
}

#[test]
fn module_only_mask_keeps_standalone_test_helpers() {
    let source = r#"
impl Store {
    #[cfg(test)]
    fn aging_helper(&self) { "UPDATE standalone_helper"; }
    fn production(&self) { "KEPT_PRODUCTION"; }
}
#[cfg(test)]
mod tests {
fn included_test() { "HIDDEN_TEST_MODULE"; }
}
fn after_tests() { "KEPT_AFTER_MODULE"; }
"#;
    let inventory = test_items::without_test_modules(source);
    assert!(inventory.contains("UPDATE standalone_helper"));
    assert!(inventory.contains("KEPT_PRODUCTION"));
    assert!(inventory.contains("KEPT_AFTER_MODULE"));
    assert!(!inventory.contains("HIDDEN_TEST_MODULE"));
    assert!(
        !production_text(source).contains("UPDATE standalone_helper"),
        "the full production mask still removes standalone test items"
    );
}
