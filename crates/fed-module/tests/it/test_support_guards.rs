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

use std::path::{Path, PathBuf};

use crate::source_scan::strip_comments;
use crate::test_includes::{not_compiled_cover, test_files};

/// Names that exist only for tests: a test seam, or an item marked
/// `#[allow(dead_code)]` so a production build stops warning about a test-only
/// use that it no longer compiles.
const SEAMS: &[&str] = &[
    "scripted_daemon",
    "ScriptedCatalogResult",
    "DispatchTestHooks",
    "CK_CALLOSUM_TEST_",
    "computer_approval_test_clock",
    "append_test_loopback_candidates",
    "CORTEXKIT_DOCTOR_CONFORMANCE",
    "CORTEXKIT_DOCTOR_TEST_PRESENCE",
    "test_preparation_count",
    "allow(dead_code)",
];

/// The one marker that exempts a declaration from the seam rules, and the only
/// reason a shipped item may carry it.
const OWNER_RULING_MARKER: &str = "boot read kept per owner ruling";

/// Items that stay in the shipped build although nothing production-side
/// constructs them yet, because the org plane is deliberately unwired and the
/// owner ruled that its boot read stays as it is. Every entry names the item
/// that carries the marker above; adding to this list is a deliberate act, not
/// a way to quiet the scan.
const ALLOWED_UNUSED: &[(&str, &str)] = &[
    ("fed-base/src/lock_poison.rs", "lock_or_refuse_write"),
    ("fed-runtime/src/runtime.rs", "AuthorityBootStatus"),
    ("fed-runtime/src/runtime.rs", "AuthorityAxisStatus"),
    ("fed-runtime/src/runtime/authority.rs", "booted"),
    ("fed-runtime/src/runtime/authority.rs", "status"),
    ("fed-runtime/src/runtime.rs", "org_floors"),
    ("fed-runtime/src/runtime.rs", "legacy_unattributed_fence"),
    ("fed-runtime/src/runtime/authority.rs", "reconstruct"),
    (
        "fed-runtime/src/runtime/authority.rs",
        "install_boot_snapshot",
    ),
    ("fed-runtime/src/runtime/authority.rs", "fail_boot"),
    ("fed-store/src/store.rs", "AuthorityBootAccount"),
    ("fed-store/src/store.rs", "AuthorityBootSnapshot"),
    (
        "fed-store/src/store/authority.rs",
        "authority_boot_snapshot",
    ),
    (
        "fed-store/src/store/authority.rs",
        "authority_boot_snapshot_conn",
    ),
    (
        "fed-store/src/store/authority.rs",
        "validate_authority_boot_key",
    ),
];

/// One shipped source file.
struct Source {
    /// The path relative to `crates/`, for failure messages.
    path: String,
    text: String,
}

impl Source {
    fn new(path: &str, text: &str) -> Self {
        Self {
            path: path.to_owned(),
            text: text.to_owned(),
        }
    }

    fn as_input(&self) -> (&Path, &str) {
        (Path::new(&self.path), &self.text)
    }
}

/// Every `.rs` file under the `src/` of the program's crates and under `tests/`.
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
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(Source {
                    path: relative,
                    text: std::fs::read_to_string(&path).unwrap(),
                });
            }
        }
    }
    let module = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = module.parent().unwrap();
    let mut sources = Vec::new();
    for crate_sources in fed_base::source_scan_context::program_source_dirs() {
        walk(root, &crate_sources, &mut sources);
    }
    walk(root, &module.join("tests"), &mut sources);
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

/// Whether the marker line at `index` is one of the named, reasoned exemptions
/// above: it must carry the marker, and the declaration it sits on must name an
/// exempt item.
///
/// The marker lives in a comment, which `strip_comments` blanks, so it is read
/// from the raw line. The item name is read from the code text, starting at the
/// marker line and running down through the attribute lines to the first line
/// that is not an attribute, so `#[derive(...)]` between the marker and the
/// type is fine while an exemption that never names its item is not.
fn is_allowed_unused(path: &str, raw_lines: &[&str], code_lines: &[&str], index: usize) -> bool {
    // The marker stands on its own line (rustfmt moves a trailing comment off
    // an attribute), directly above the attribute that carries the allowance.
    // Accept it at the marker's line or at the attribute's line.
    let mut at = if raw_lines
        .get(index)
        .is_some_and(|line| line.contains(OWNER_RULING_MARKER))
    {
        index + 1
    } else if index > 0
        && raw_lines
            .get(index - 1)
            .is_some_and(|line| line.contains(OWNER_RULING_MARKER))
    {
        index
    } else {
        return false;
    };
    // Walk down through the attribute lines to the declaration: the first line
    // that is not an attribute names the item.
    for line in code_lines.get(at..).unwrap_or(&[]) {
        if !line.trim_start().starts_with("#[") {
            break;
        }
        at += 1;
    }
    let declaration = code_lines.get(at).copied().unwrap_or("").to_owned();
    ALLOWED_UNUSED
        .iter()
        .any(|(file, item)| *file == path && declaration.contains(item))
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
    [
        "fn ", "struct ", "enum ", "static ", "const ", "mod ", "type ",
    ]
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
        uncovered_names(&text, &not_compiled_cover(&code, &in_literal)),
        vec![(8, "scripted_daemon::start(\"x\");".to_owned())],
        "the gate must end with the item it covers"
    );
}

/// A file a `#[cfg(test)]` module `include!`s is test code. The included file
/// carries no gate of its own, so read alone its seams look production.
#[test]
fn a_cfg_test_module_covers_the_files_it_includes() {
    let sources = [
        Source::new(
            "src/test_support/included_tests.rs",
            "include!(\"../nested/included_tests.rs\");\n",
        ),
        Source::new(
            "src/nested/included_tests.rs",
            "pub async fn start() {\n    scripted_daemon::start(\"x\");\n}\n",
        ),
        Source::new("src/included_tests.rs", "fn shipped() {}\n"),
        Source::new(
            "src/including.rs",
            "\
fn shipped() { let _ = \"Cancelling…\"; }
#[cfg(test)]
mod tests {
    mod included {
        include!(\"test_support/included_tests.rs\");
    }
}
",
        ),
    ];
    assert_eq!(
        test_files(sources.iter().map(Source::as_input), not_compiled_cover),
        [
            "src/test_support/included_tests.rs",
            "src/nested/included_tests.rs"
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect(),
        "the gated includes must be found transitively without hiding a matching basename"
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
        uncovered_names(&text, &not_compiled_cover(&code, &in_literal)).len(),
        1,
        "the gate must not cover the lines after the module"
    );
}

/// A test module in its own file is found through `#[path]`, also from another
/// such file. A shipped module and a `#[path]` folder are not.
#[test]
fn a_cfg_test_module_covers_the_files_it_names_by_path() {
    let sources = [
        Source::new(
            "src/feature.rs",
            "\
#[path = \"feature/shipped.rs\"]
mod shipped;
#[cfg(test)]
#[path = \"feature/tests.rs\"]
mod tests;
#[cfg(test)]
#[path = \"feature/folder.rs\"]
mod inline { fn local() {} }
",
        ),
        Source::new("src/feature/shipped.rs", "fn shipped() {}\n"),
        Source::new("src/feature/folder.rs", "fn not_a_module() {}\n"),
        Source::new(
            "src/feature/tests.rs",
            "#[path = \"more_tests.rs\"]\npub(crate) mod more_tests;\n",
        ),
        Source::new(
            "src/feature/more_tests.rs",
            "fn start() { scripted_daemon::start(\"x\"); }\n",
        ),
    ];
    assert_eq!(
        test_files(sources.iter().map(Source::as_input), not_compiled_cover),
        ["src/feature/more_tests.rs", "src/feature/tests.rs"]
            .into_iter()
            .map(PathBuf::from)
            .collect()
    );

    // Keep the filenames fixed, but swap which module has the test gate.
    // The test-looking name must be scanned if the module is compiled normally.
    for (root, test_path) in [
        (
            "#[cfg(test)]\nmod fixture;\nmod real_tests;",
            "src/fixture.rs",
        ),
        (
            "mod fixture;\n#[cfg(test)]\nmod real_tests;",
            "src/real_tests.rs",
        ),
    ] {
        let sources = [
            Source::new("src/lib.rs", root),
            Source::new("src/fixture.rs", "fn a() {}"),
            Source::new("src/real_tests.rs", "fn b() {}"),
        ];
        assert_eq!(
            test_files(sources.iter().map(Source::as_input), not_compiled_cover),
            [PathBuf::from(test_path)].into_iter().collect()
        );
    }

    let shared = [
        Source::new(
            "src/lib.rs",
            "mod shared;\n#[cfg(test)]\n#[path = \"shared.rs\"]\nmod fixture;",
        ),
        Source::new("src/shared.rs", "mod helper;"),
        Source::new("src/shared/helper.rs", "fn shipped() {}"),
    ];
    assert!(test_files(shared.iter().map(Source::as_input), not_compiled_cover).is_empty());
}

/// The owner-ruling exemption accepts only the exact reasoned marker on a
/// named item: an unmarked allowance, a marked allowance on an unnamed item,
/// or the marker in a file that does not carry the item are all still faults.
#[test]
fn the_owner_ruling_exemption_is_narrow() {
    let marked = format!("#[allow(dead_code)] // {OWNER_RULING_MARKER}");
    let direct = [
        marked.as_str(),
        "pub fn reconstruct(store: &FedStore) -> Arc<Self> {",
    ];
    assert!(
        is_allowed_unused("fed-runtime/src/runtime/authority.rs", &direct, &direct, 0),
        "a named item with the reasoned marker is exempt"
    );
    let derived = [
        marked.as_str(),
        "#[derive(Debug)]",
        "pub(crate) enum AuthorityBootStatus {",
    ];
    assert!(
        is_allowed_unused("fed-runtime/src/runtime.rs", &derived, &derived, 0),
        "a derive between the marker and the type keeps the exemption"
    );
    let unmarked = [
        "#[allow(dead_code)]",
        "pub fn reconstruct(store: &FedStore) -> Arc<Self> {",
    ];
    assert!(
        !is_allowed_unused(
            "fed-runtime/src/runtime/authority.rs",
            &unmarked,
            &unmarked,
            0
        ),
        "an allowance without the reasoned marker is not exempt"
    );
    let unnamed = [marked.as_str(), "pub fn something_else() {"];
    assert!(
        !is_allowed_unused("fed-runtime/src/runtime.rs", &unnamed, &unnamed, 0),
        "a marker that names no exempt item is not exempt"
    );
    assert!(
        !is_allowed_unused("fed-runtime/src/subc.rs", &direct, &direct, 0),
        "an exempt item named in another file is not exempt"
    );
}

/// The real files: no production line names a seam, and no seam declaration
/// sits outside a test gate. The one exception is the named set of items the
/// owner ruled stay in the shipped build while the org plane is unwired.
#[test]
fn no_test_seam_reaches_a_production_build() {
    let sources = load_sources();
    let test_files = test_files(sources.iter().map(Source::as_input), not_compiled_cover);
    let mut faults = Vec::new();
    for source in &sources {
        // Every file under `tests/` is a test target, which cargo compiles
        // only for tests. This guard's own file also has to spell the seams
        // out to look for them.
        if source.path.starts_with("fed-module/tests/") {
            continue;
        }
        // Only tests compile these files either, so nothing in them can ship.
        if test_files.contains(Path::new(&source.path)) {
            continue;
        }
        let (code, in_literal) = strip_comments(&source.text);
        let text: String = code.iter().collect();
        let raw_lines: Vec<&str> = source.text.split('\n').collect();
        let code_lines: Vec<&str> = text.split('\n').collect();
        let cover = not_compiled_cover(&code, &in_literal);
        for (line, named) in uncovered_names(&text, &cover) {
            if is_allowed_unused(&source.path, &raw_lines, &code_lines, line - 1) {
                continue;
            }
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
