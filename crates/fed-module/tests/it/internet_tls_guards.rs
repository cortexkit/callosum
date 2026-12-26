//! Connections to the internet must accept the computer's own certificate list,
//! and only the module `internet` of `fed-client` sets that up. A client built
//! anywhere else would work on most computers and fail on those whose antivirus
//! program or company network inspects encrypted connections.

use super::source_scan::{literal_free_text, production_text};
use std::path::{Path, PathBuf};

const HOME: &str = "fed-client/src/internet.rs";

/// Prefixes, so that `connect_async` covers all its variants.
const BUILDERS: &[&str] = &[
    "Client::builder(",
    "Client::new(",
    "Client::default(",
    "ClientBuilder::new(",
    "reqwest::get(",
    "reqwest::blocking::get(",
    "connect_async",
    "client_async_tls",
    "ClientConfig::builder",
];

/// The names from `BUILDERS` that this source uses outside of tests, with the
/// line of each. A longer name such as `ControlClient::new(` doesn't count.
fn builders(source: &str) -> Vec<(usize, &'static str)> {
    let code = literal_free_text(&production_text(source));
    let mut found = Vec::new();
    for (index, line) in code.lines().enumerate() {
        for builder in BUILDERS {
            for (at, _) in line.match_indices(builder) {
                let before = line[..at].chars().next_back();
                if !before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    found.push((index + 1, *builder));
                }
            }
        }
    }
    found
}

/// Out-of-line test modules are left out by name; their parents declare them
/// under `cfg(test)`.
fn production_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap();
        if name == "tests" || name.ends_with("_tests") {
            continue;
        }
        if path.is_dir() {
            production_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

#[test]
fn only_one_module_builds_connections_to_the_internet() {
    let planted = r#"
use tokio_tungstenite::connect_async;
// reqwest::Client::builder()
fn control() -> ControlClient { ControlClient::new("Client::builder()") }
fn http() { reqwest::blocking::Client::builder(); }
fn socket() { connect_async_with_config(request, None, false); }
fn tls() { rustls::ClientConfig::builder_with_provider(provider); }
fn tunnel() { client_async_tls_with_config(request, stream, None, None); }
#[cfg(test)]
mod tests {
    fn http() { reqwest::Client::new(); }
}
"#;
    assert_eq!(
        builders(planted),
        [
            (2, "connect_async"),
            (5, "Client::builder("),
            (6, "connect_async"),
            (7, "ClientConfig::builder"),
            (8, "client_async_tls"),
        ]
    );

    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut violations = Vec::new();
    let mut at_home = Vec::new();
    for source in [
        "fed-client",
        "fed-module",
        "fed-base",
        "fed-store",
        "fed-runtime",
        "fed-core",
        "app-stdio",
        "winnet",
    ] {
        let mut files = Vec::new();
        production_files(&crates.join(source).join("src"), &mut files);
        assert!(!files.is_empty(), "no sources of {source}");
        for path in files {
            let found = builders(&std::fs::read_to_string(&path).unwrap());
            if path.ends_with(HOME) {
                at_home = found;
                continue;
            }
            for (line, builder) in found {
                violations.push(format!("{}:{line}: {builder}", path.display()));
            }
        }
    }

    // The real module shows that the scan sees what it looks for.
    for builder in ["Client::builder(", "client_async_tls"] {
        assert!(
            at_home.iter().any(|(_, found)| *found == builder),
            "{HOME} has no {builder}"
        );
    }
    assert!(
        violations.is_empty(),
        "connections to the internet are built only in {HOME}:\n{}",
        violations.join("\n")
    );
}
