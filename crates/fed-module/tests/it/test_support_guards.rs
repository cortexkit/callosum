//! Production code may not reach a test seam.
//!
//! A seam that exists only so a test can observe or steer production code —
//! the scripted catalog and dispatch stand-ins, a scripted daemon, the
//! `CK_CALLOSUM_TEST_*` fault points — is compiled behind `#[cfg(test)]` (unit
//! tests see it, nothing else does) or the `fault-hooks` feature the
//! integration tests turn on through the dev-dependency self-reference (see
//! `Cargo.toml`). Either way a release build must not contain it.
//!
//! Two properties keep that true, and neither has any other observer:
//!
//! 1. No line compiled into production names a seam. Production here means:
//!    not under `#[cfg(test)]` in its own file, and not inside a file that a
//!    `#[cfg(test)]` module `include!`s — that gate lives in the including
//!    file, where a single-file scan cannot see it.
//! 2. Every item that declares a seam sits under a test gate in its own file,
//!    so no gate has to be known from another file to keep it out of
//!    production.
//!
//! `#[cfg(any(test, feature = "fault-hooks"))]` is refused for a declaring
//! item: a production build never turns the feature on, so shipping a
//! declaration under that gate would mean the unit-test build and the
//! integration build no longer compile the same items.

// The module tree nests test modules inside `#[cfg(test)] mod tests`, which
// clippy reads as a module named after its parent. That is the shipped layout.
#![allow(clippy::module_inception)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::source_scan::{strip_comments, test_only_mask};

/// Names that exist only for tests: a test seam, or an item marked
/// `#[allow(dead_code)]` so a production build stops warning about a test-only
/// use that it no longer compiles.
const SEAMS: &[&str] = &[
    "scripted_daemon",
    "ScriptedCatalogResult",
    "DispatchTestHooks",
    "CK_CALLOSUM_TEST_",
    "allow(dead_code)",
];


/// One shipped source file.
struct Source {
    /// The name the module tree refers to it by; an `include!` names its
    /// target this way.
    name: String,
    /// The path relative to the crate, for failure messages.
    path: String,
    text: String,
}

impl Source {
    fn new(path: &str, text: &str) -> Self {
        Self {
            name: file_name(path),
            path: path.to_owned(),
            text: text.to_owned(),
        }
    }
}

/// The file name a path ends in.
fn file_name(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_owned()
}

/// Every `.rs` file under the crate's `src/` and `tests/`.
fn load_sources() -> Vec<Source> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<Source>) {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
                let relative = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
                out.push(Source {
                    name: path.file_name().unwrap().to_string_lossy().into_owned(),
                    path: relative,
                    text: std::fs::read_to_string(&path).unwrap(),
                });
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();
    let mut sources = Vec::new();
    walk(&root, &root.join("src"), &mut sources);
    walk(&root, &root.join("tests"), &mut sources);
    assert!(
        sources.len() > 20,
        "the scan must read the crate's sources, found {}",
        sources.len()
    );
    sources
}

/// The seams named by lines of `text` that `cover` leaves in production, as
/// `line: text`. A line is production when any character of it outside its
/// line break is uncovered.
fn uncovered_names(text: &str, cover: &[bool]) -> Vec<(usize, String)> {
    let mut uncovered = Vec::new();
    let mut line_start = 0usize;
    for (index, line) in text.split('\n').enumerate() {
        let named = SEAMS.iter().any(|seam| line.contains(seam));
        let visible_until = (line_start + line.len()).min(cover.len());
        if named && (line_start..visible_until).any(|at| !cover[at]) {
            uncovered.push((index + 1, line.trim().to_owned()));
        }
        line_start += line.len() + 1;
    }
    uncovered
}

/// Every file that is test code from its first line: its own `#[cfg(test)]`
/// items, and every `include!` inside one of them.
///
/// An included file's own `include!` sits inside no gate of its own, but the
/// gate that covers the file covers those too, so each round rescans with the
/// files found so far. `forwarder.rs` includes its test files from a
/// `#[cfg(test)] mod tests`, and those files name the seams.
fn test_files(sources: &[Source]) -> BTreeSet<String> {
    let mut test_files = BTreeSet::new();
    loop {
        let mut discovered = test_files.clone();
        for source in sources {
            let (code, _) = strip_comments(&source.text);
            let cover = production_cover(source, &test_files);
            let text: String = code.iter().collect();
            for (offset, _) in text.match_indices("include!(") {
                // `cover` is true where the file is not production: its own
                // gates, or the whole file when an included one.
                let at = text[..offset].chars().count();
                if !cover.get(at).copied().unwrap_or(false) {
                    continue;
                }
                if let Some(target) = include_target(&text[at..]) {
                    discovered.insert(file_name(&target));
                }
            }
        }
        if discovered == test_files {
            return test_files;
        }
        test_files = discovered;
    }
}

/// The string an `include!("...")` names, from `text` starting at the macro.
fn include_target(text: &str) -> Option<String> {
    let rest = text.strip_prefix("include!(")?.trim_start().strip_prefix('"')?;
    Some(rest[..rest.find('"')?].to_owned())
}

/// The cover of `source` in the whole module tree: `true` where a production
/// build does not compile the file's text.
fn production_cover(source: &Source, test_files: &BTreeSet<String>) -> Vec<bool> {
    if test_files.contains(&source.name) {
        return vec![true; strip_comments(&source.text).0.len()];
    }
    let (code, in_literal) = strip_comments(&source.text);
    not_compiled_cover(&code, &in_literal)
}

/// `true` where the text is not compiled into a production build. Two
/// attributes do that: `#[cfg(test)]`, and any `#[cfg(... feature =
/// "fault-hooks" ...)]`. The feature is off in every production build, so this
/// guard reads the second as the first. `#[allow(dead_code)]` does not gate
/// compilation, so an item marked with it stays in the scan: the mark is
/// itself one of the names it looks for.
fn not_compiled_cover(code: &[char], in_literal: &[bool]) -> Vec<bool> {
    let mut cover = test_only_mask(code, in_literal);
    // The shared skipper above only looks for `#[cfg(test)]`, so each combined
    // attribute and the item it gates are covered here.
    for start in every_complete_config_any(code) {
        let item_start = after_attributes(code, start);
        cover[start..item_end(code, item_start)].fill(true);
    }
    cover
}

/// Where every `#[cfg(...)]` attribute naming the `fault-hooks` feature
/// starts.
fn every_complete_config_any(code: &[char]) -> Vec<usize> {
    let text: String = code.iter().collect();
    let mut starts = Vec::new();
    for (at, _) in text.match_indices("#[cfg") {
        let attribute: String = text[at..].chars().take_while(|c| *c != ']').collect();
        if attribute.contains("fault-hooks") {
            starts.push(text[..at].chars().count());
        }
    }
    starts
}

/// Where the item after a complete attribute chain begins: past every `#[...]`
/// and the whitespace between them.
fn after_attributes(code: &[char], mut at: usize) -> usize {
    loop {
        while code.get(at).is_some_and(|c| c.is_whitespace()) {
            at += 1;
        }
        if code.get(at) != Some(&'#') || code.get(at + 1) != Some(&'[') {
            return at;
        }
        at = closing_bracket(code, at + 1) + 1;
    }
}

/// The index of the `]` matching the `[` at `open`.
fn closing_bracket(code: &[char], open: usize) -> usize {
    let mut depth = 0usize;
    for (at, character) in code.iter().enumerate().skip(open) {
        if *character == '[' {
            depth += 1;
        } else if *character == ']' {
            depth -= 1;
            if depth == 0 {
                return at;
            }
        }
    }
    code.len() - 1
}

/// Where the item that starts at `at` ends: at the close of its first
/// top-level `{ ... }` body, or at the `;` that ends a bodyless one.
fn item_end(code: &[char], at: usize) -> usize {
    let mut depth = 0i64;
    for index in at..code.len() {
        match code[index] {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            '{' if depth == 0 => return group_end(code, index),
            '{' => depth += 1,
            '}' => depth -= 1,
            ';' if depth == 0 => return index + 1,
            _ => {}
        }
    }
    code.len()
}

/// The index just past the `}` matching the `{` at `open`.
fn group_end(code: &[char], open: usize) -> usize {
    let mut depth = 0usize;
    for (at, character) in code.iter().enumerate().skip(open) {
        if *character == '{' {
            depth += 1;
        } else if *character == '}' {
            depth -= 1;
            if depth == 0 {
                return at + 1;
            }
        }
    }
    code.len()
}

/// Whether `line` declares an item rather than using one.
fn declares_an_item(line: &str) -> bool {
    let trimmed = line.trim_start();
    let rest = trimmed
        .strip_prefix("pub(crate) ")
        .or_else(|| trimmed.strip_prefix("pub(super) "))
        .or_else(|| trimmed.strip_prefix("pub "))
        .unwrap_or(trimmed);
    let rest = rest.strip_prefix("async ").unwrap_or(rest);
    ["fn ", "struct ", "enum ", "static ", "const ", "mod ", "type "]
        .iter()
        .any(|keyword| rest.starts_with(keyword))
}

/// 1-based line numbers of seam declarations that a production build of their
/// own file compiles.
fn ungated_declarations(source: &str) -> Vec<usize> {
    let (code, in_literal) = strip_comments(source);
    let cover = not_compiled_cover(&code, &in_literal);
    let text: String = code.iter().collect();
    let mut lines = String::new();
    let mut ungated = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        let line_start = lines.len();
        let visible_until = (line_start + line.len()).min(cover.len());
        let compiled = (line_start..visible_until).any(|at| !cover[at]);
        if compiled && declares_an_item(line) && SEAMS.iter().any(|seam| line.contains(seam)) {
            ungated.push(index + 1);
        }
        lines.push_str(line);
        lines.push('\n');
    }
    ungated
}

#[test]
fn the_seam_gates_are_what_this_guard_checks() {
    let gated = "\
#[cfg(test)]
struct DispatchTestHooks;
#[cfg(feature = \"fault-hooks\")]
fn arm() {}
";
    assert!(
        ungated_declarations(gated).is_empty(),
        "test- and feature-gated declarations are allowed: {:?}",
        ungated_declarations(gated)
    );
    let ungated = "\
pub(crate) struct ScriptedCatalogResult {
    calls: usize,
}
";
    assert_eq!(
        ungated_declarations(ungated),
        vec![1],
        "a seam declared with no test gate must be reported"
    );
}

/// A line inside a `#[cfg(test)]` item is not production, and the line after
/// it is.
#[test]
fn only_uncovered_lines_are_scanned_for_seams() {
    let source = "\
fn shipped() {}
#[cfg(test)]
fn test_only() {
    let _ = std::env::var(\"CK_CALLOSUM_TEST_PAIR_BEFORE_LEASE\");
    crate::subc::scripted_daemon::start(\"x\");
}
fn shipped_after() {
    scripted_daemon::start(\"x\");
}
";
    let (code, in_literal) = strip_comments(source);
    let text: String = code.iter().collect();
    assert_eq!(
        uncovered_names(&text, &test_only_mask(&code, &in_literal)),
        vec![(8, "scripted_daemon::start(\"x\");".to_owned())],
        "the gate must end with the item it covers"
    );
}

/// A file a `#[cfg(test)]` module `include!`s is test code. The included file
/// carries no gate of its own, so read alone its seams look production.
#[test]
fn a_cfg_test_module_covers_the_files_it_includes() {
    let sources = vec![
        Source::new(
            "src/included_tests.rs",
            "pub async fn start() {\n    scripted_daemon::start(\"x\");\n}\n",
        ),
        Source::new(
            "src/including.rs",
            "\
fn shipped() {}
#[cfg(test)]
mod tests {
    mod included {
        include!(\"included_tests.rs\");
    }
}
",
        ),
    ];
    assert_eq!(
        test_files(&sources),
        BTreeSet::from(["included_tests.rs".to_owned()]),
        "the include under `#[cfg(test)]` must be found"
    );

    // The same shape with a shipped line after the test module: the gate ends
    // at the module's closing brace, so that line is production.
    let after_the_module = "\
#[cfg(test)]
mod tests {
    mod included {
        include!(\"included_tests.rs\");
    }
}
fn shipped_after() {
    scripted_daemon::start(\"y\");
}
";
    let (code, in_literal) = strip_comments(after_the_module);
    let text: String = code.iter().collect();
    assert_eq!(
        uncovered_names(&text, &test_only_mask(&code, &in_literal)).len(),
        1,
        "the gate must not cover the lines after the module"
    );
}

/// The real files: no production line names a seam, and no seam declaration
/// sits outside a test gate.
#[test]
fn no_test_seam_reaches_a_production_build() {
    let sources = load_sources();
    let test_files = test_files(&sources);
    let mut faults = Vec::new();
    for source in &sources {
        // Every file under `tests/` is a test target, which cargo compiles
        // only for tests. This guard's own file also has to spell the seams
        // out to look for them.
        if source.path.starts_with("tests/") {
            continue;
        }
        let code = strip_comments(&source.text).0;
        let text: String = code.iter().collect();
        for (line, named) in uncovered_names(&text, &production_cover(source, &test_files)) {
            faults.push(format!(
                "{}:{line}: {named} (a test seam in production code)",
                source.path
            ));
        }
        for line in ungated_declarations(&source.text) {
            faults.push(format!(
                "{}:{line} (a test seam declared without a gate)",
                source.path
            ));
        }
    }
    assert!(
        faults.is_empty(),
        "a production build must not compile test seams; put the declaration under \
         #[cfg(test)] or #[cfg(feature = \"fault-hooks\")] and call it only from test \
         code:\n{}",
        faults.join("\n")
    );
}
