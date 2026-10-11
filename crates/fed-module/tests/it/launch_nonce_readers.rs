//! Callosum reads the supervisor's launch nonce in exactly one place.
//!
//! The daemon passes the nonce on a pipe (descriptor 3) and, for now, also in
//! `SUBC_LAUNCH_NONCE`. The environment copy is being withdrawn. Any code that
//! reads the variable directly keeps working until that happens, then fails
//! with no warning, so a read has to be found before the switch, not after.
//! Callosum's one read is `subc_client_rs::launch_nonce()` at the top of serve
//! mode; the SDK caches it and reuses it for HELLO and every route it opens.
//!
//! This scans the shipped source of every crate in the workspace (the test
//! module at the end of each file is skipped, since tests may name the
//! variables to check the strip). A non-comment line that names either
//! variable, or the `subc_os` constants for them, is allowed only if it
//! removes the variable from a child's environment (`env_remove`).

use std::path::{Path, PathBuf};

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

/// Every shipped `src/` file in the workspace, as (path, production lines).
/// Production lines stop at the file's trailing test module: the first
/// `mod ... {` item directly under a `#[cfg(test)]` attribute.
fn production_sources() -> Vec<(PathBuf, Vec<(usize, String)>)> {
    let mut files = Vec::new();
    for crate_dir in std::fs::read_dir(workspace_crates_dir()).expect("readable crates/") {
        let src = crate_dir.expect("readable crate entry").path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("readable source file");
            let mut lines = Vec::new();
            let mut previous = "";
            for (index, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with("mod ") && previous == "#[cfg(test)]" {
                    break;
                }
                if !trimmed.is_empty() {
                    previous = trimmed;
                }
                lines.push((index + 1, line.to_string()));
            }
            (path, lines)
        })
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

#[test]
fn no_shipped_source_reads_the_launch_nonce_directly() {
    let sources = production_sources();

    // The scan must cover the files it is about; an empty or misdirected
    // population would pass for nothing.
    // Display strings use native separators; normalize only those strings so
    // the population and source-location assertions describe the same paths.
    let names: Vec<String> = sources
        .iter()
        .map(|(path, _)| {
            path.display()
                .to_string()
                .replace(std::path::MAIN_SEPARATOR, "/")
        })
        .collect();
    for required in [
        "fed-module/src/main.rs",
        "fed-module/src/rdv_control.rs",
        "fed-core/src/",
    ] {
        assert!(
            names.iter().any(|name| name.contains(required)),
            "the scan did not reach {required}; population: {names:?}"
        );
    }

    let mut direct_reads = Vec::new();
    let mut strips = 0;
    let mut accessor_calls = Vec::new();
    for (path, lines) in &sources {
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
