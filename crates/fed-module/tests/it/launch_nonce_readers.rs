//! Callosum reads the supervisor's launch nonce in exactly one place.
//!
//! The daemon passes the nonce on a pipe (descriptor 3) and, for now, also in
//! `SUBC_LAUNCH_NONCE`. The environment copy is being withdrawn. Any code that
//! reads the variable directly keeps working until that happens, then fails
//! with no warning, so a read has to be found before the switch, not after.
//! Callosum's one read is `subc_client_rs::launch_nonce()` at the top of serve
//! mode; the SDK caches it and reuses it for HELLO and every route it opens.
//!
//! This scans the shipped source of every crate in the workspace. Comments and
//! `#[cfg(test)]` items and their included files are skipped, since tests may
//! name the variables to check the strip. A line that names either variable,
//! or the `subc_os` constants for them, is allowed only if it removes the
//! variable from a child's environment (`env_remove`).

use std::path::{Path, PathBuf};

use crate::source_scan::{comment_free_text, literal_free_text, production_text, test_only_mask};
use crate::test_includes::test_files;

const NONCE_NAMES: [&str; 4] = [
    "SUBC_LAUNCH_NONCE",
    "SUBC_LAUNCH_NONCE_FD",
    "LAUNCH_NONCE_ENV",
    "LAUNCH_NONCE_FD_ENV",
];

fn workspace_crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("fed-module sits inside crates/")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("readable source directory") {
        let path = entry.expect("readable directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// One shipped source file: its path, its production lines (comments and
/// `#[cfg(test)]` items blanked, original line numbers), and the raw text.
pub struct Source {
    pub path: PathBuf,
    pub lines: Vec<(usize, String)>,
    raw: String,
}

fn production_lines(raw: &str) -> Vec<(usize, String)> {
    production_text(raw)
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.to_string()))
        .collect()
}

/// Every shipped `.rs` file under a workspace crate's `src/`.
pub fn production_sources() -> Vec<Source> {
    let mut files = Vec::new();
    for crate_dir in std::fs::read_dir(workspace_crates_dir()).expect("readable crates/") {
        let src = crate_dir.expect("readable crate entry").path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    files.sort();
    let files: Vec<_> = files
        .into_iter()
        .map(|path| {
            let raw = std::fs::read_to_string(&path).expect("readable source file");
            (path, raw)
        })
        .collect();
    let test_files = test_files(
        files
            .iter()
            .map(|(path, raw)| (path.as_path(), raw.as_str())),
        test_only_mask,
    );
    files
        .into_iter()
        .filter(|(path, _)| !test_files.contains(path))
        .map(|(path, raw)| Source {
            lines: production_lines(&raw),
            path,
            raw,
        })
        .collect()
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Which lines belong to a `#[cfg(test)]` item, judged from rustfmt's layout
/// alone: the attribute on its own line, then the item's lines up to the first
/// line at the attribute's indentation that ends the item (`}`, `;` or `,`),
/// or up to a closing bracket further left (a last field with no trailing
/// comma). This deliberately shares only the comment and literal lexing with
/// the bracket-matching skipper, so it can check where that skipper stops.
/// Literal contents are blanked first, so a multi-line string whose text
/// starts at column zero does not read as the item's end.
fn layout_test_item_lines(raw: &str) -> Vec<bool> {
    let layout = literal_free_text(raw);
    let lines: Vec<&str> = layout.lines().collect();
    let mut inside = vec![false; lines.len()];
    for (index, attribute) in lines.iter().enumerate() {
        if attribute.trim() != "#[cfg(test)]" {
            continue;
        }
        let indent = indent_of(attribute);
        let mut end = index;
        let mut next = index + 1;
        // Further attributes belong to the same item.
        while lines
            .get(next)
            .is_some_and(|line| line.trim().starts_with("#["))
        {
            end = next;
            next += 1;
        }
        while let Some(line) = lines.get(next) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if indent_of(line) < indent && trimmed.starts_with(['}', ')', ']']) {
                    break;
                }
                end = next;
                if indent_of(line) == indent && trimmed.ends_with(['}', ';', ',']) {
                    break;
                }
            }
            next += 1;
        }
        inside[index..=end].fill(true);
    }
    inside
}

/// Code lines the scan skips that rustfmt's layout does not place inside a
/// `#[cfg(test)]` item, as `line: text`. A skipper that ran on past a test
/// item into the production code after it shows up here.
fn unexplained_skips(raw: &str, lines: &[(usize, String)]) -> Vec<String> {
    let code = comment_free_text(raw);
    let test_items = layout_test_item_lines(raw);
    raw.lines()
        .zip(code.lines())
        .zip(lines)
        .zip(test_items)
        .filter(|(((_, code), (_, production)), in_test_item)| {
            !in_test_item && !code.trim().is_empty() && production.trim().is_empty()
        })
        .map(|(((raw_line, _), (number, _)), _)| format!("{number}: {}", raw_line.trim()))
        .collect()
}

fn is_comment(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("//")
}

fn names_the_nonce(line: &str) -> bool {
    NONCE_NAMES.iter().any(|name| line.contains(name))
}

/// How one production line is classified. The tree scan and the planted
/// controls both go through this, so a classifier that stops recognising a
/// read fails the controls rather than passing the scan for nothing.
#[derive(Debug, PartialEq)]
enum Line {
    Other,
    Strip,
    DirectRead,
}

fn classify(line: &str) -> Line {
    if is_comment(line) || !names_the_nonce(line) {
        Line::Other
    } else if line.contains("env_remove(") {
        Line::Strip
    } else {
        Line::DirectRead
    }
}

#[test]
fn the_classifier_catches_planted_direct_reads() {
    // Built at run time so this file holds no literal read of its own.
    let var = ["SUBC_LAUNCH", "_NONCE"].concat();
    let fd = ["SUBC_LAUNCH", "_NONCE_FD"].concat();
    for planted in [
        format!("let nonce = std::env::var(\"{var}\");"),
        format!("let fd = std::env::var_os(\"{fd}\");"),
        format!(
            "let nonce = env::var(subc_os::{});",
            ["LAUNCH", "_NONCE_ENV"].concat()
        ),
    ] {
        assert_eq!(classify(&planted), Line::DirectRead, "missed: {planted}");
    }
    assert_eq!(
        classify(&format!("cmd.env_remove(\"{var}\");")),
        Line::Strip
    );
    assert_eq!(classify(&format!("// mentions {var}")), Line::Other);
}

/// Planted controls for the scan window: a direct read after a mid-file test
/// module, or after a struct literal with test-only fields, is production code
/// and must be reported; the same read inside a test item must not be.
#[test]
fn the_scan_window_reaches_production_code_after_mid_file_test_items() {
    let var = ["SUBC_LAUNCH", "_NONCE"].concat();
    let source = format!(
        "fn early() {{}}\n\
         #[cfg(test)]\n\
         mod early_tests {{\n\
             fn t() {{ let _ = std::env::var(\"{var}\"); }}\n\
         }}\n\
         fn after_tests() {{ let _ = std::env::var(\"{var}\"); }}\n\
         fn new() -> S {{\n\
             S {{\n\
                 #[cfg(test)]\n\
                 probe: std::env::var(\"{var}\"),\n\
             }}\n\
         }}\n\
         fn after_literal() {{ let _ = std::env::var(\"{var}\"); }}\n\
         #[cfg(test)]\n\
         mod tests {{\n\
             fn t() {{ let _ = std::env::var(\"{var}\"); }}\n\
         }}\n"
    );
    let reads: Vec<usize> = production_lines(&source)
        .into_iter()
        .filter(|(_, line)| classify(line) == Line::DirectRead)
        .map(|(number, _)| number)
        .collect();
    assert_eq!(
        reads,
        vec![6, 13],
        "the scan must report exactly the two production reads"
    );
}

#[test]
fn no_shipped_source_reads_the_launch_nonce_directly() {
    let sources = production_sources();

    // The scan must cover the files it is about; an empty or misdirected
    // population would pass for nothing.
    // Display strings use native separators; normalize only those strings so
    // the population and source-location assertions describe the same paths.
    let names: Vec<String> = sources
        .iter()
        .map(|source| {
            source
                .path
                .display()
                .to_string()
                .replace(std::path::MAIN_SEPARATOR, "/")
        })
        .collect();
    for required in [
        "fed-module/src/main.rs",
        "fed-runtime/src/rdv_control.rs",
        "fed-core/src/",
    ] {
        assert!(
            names.iter().any(|name| name.contains(required)),
            "the scan did not reach {required}; population: {names:?}"
        );
    }

    // The scan must also read the code it is about. Every code line it skips
    // has to sit inside a `#[cfg(test)]` item by rustfmt's layout, so a
    // skipper that ran on past a test item into the production code after it
    // fails here instead of passing over unread code.
    let mut unexplained = Vec::new();
    for source in &sources {
        for skip in unexplained_skips(&source.raw, &source.lines) {
            unexplained.push(format!("{}:{skip}", source.path.display()));
        }
    }
    assert!(
        unexplained.is_empty(),
        "the scan skips {} code lines outside any #[cfg(test)] item:\n{}",
        unexplained.len(),
        unexplained
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );

    let mut direct_reads = Vec::new();
    let mut strips = 0;
    let mut accessor_calls = Vec::new();
    for Source { path, lines, .. } in &sources {
        for (number, line) in lines {
            if !is_comment(line) && line.contains("launch_nonce()") {
                accessor_calls.push(format!("{}:{number}", path.display()));
            }
            match classify(line) {
                Line::Other => {}
                Line::Strip => strips += 1,
                Line::DirectRead => {
                    direct_reads.push(format!("{}:{number}: {}", path.display(), line.trim()))
                }
            }
        }
    }

    assert!(
        direct_reads.is_empty(),
        "shipped source names the launch nonce outside an env_remove; read it through \
         subc_client_rs::launch_nonce() instead:\n{}",
        direct_reads.join("\n")
    );
    // Positive controls: the scan sees the two strips the spawn helper makes
    // (both variables) and exactly one accessor call, in serve mode's start.
    assert_eq!(
        strips, 2,
        "expected the spawn helper's two env_remove lines"
    );
    assert_eq!(
        accessor_calls.len(),
        1,
        "expected one launch_nonce() call; found {accessor_calls:?}"
    );
    assert!(
        accessor_calls[0]
            .replace(std::path::MAIN_SEPARATOR, "/")
            .contains("fed-module/src/main.rs"),
        "the one launch_nonce() call must be in main.rs; found {accessor_calls:?}"
    );
}
