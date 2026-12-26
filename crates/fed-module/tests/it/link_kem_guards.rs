//! The hello exchange and the second key exchange inside it (fed-wire §6,
//! §3.11) exist once, in fed-core's session code. A second copy could skip the
//! offer, keep the old key or use the wrong order, and the connection would
//! still work.

use super::source_scan::production_text;
use std::path::{Path, PathBuf};

/// What only the exchange itself needs, and the files that may name it.
const PARTS: &[(&str, &[&str])] = &[
    // Making and answering the offer, and changing the keys.
    ("ML_KEM_768", &["fed-core/src/session/link_kem.rs"]),
    ("rekey_manually(", &["fed-core/src/transport.rs"]),
    ("rekey_initiator_manually(", &[]),
    ("rekey_responder_manually(", &[]),
    (
        "use_link_keys(",
        &[
            "fed-core/src/transport.rs",
            "fed-core/src/session/hello_exchange.rs",
        ],
    ),
    // Building and reading a hello.
    ("encode_hello(", &["fed-core/src/session.rs"]),
    ("encode_share_hello(", &["fed-core/src/session.rs"]),
    ("encode_leaf_bridge_hello(", &["fed-core/src/session.rs"]),
    (
        "hello_only(",
        &[
            "fed-core/src/frame.rs",
            "fed-core/src/session/hello_exchange.rs",
        ],
    ),
    ("HelloHeader {", &["fed-core/src/frame.rs"]),
    // The rendezvous service has a hello of its own, outside any link.
    ("\"type\": \"hello\"", &["fed-core/src/session.rs"]),
];

/// Every part `source` names outside of tests, with its line.
fn parts(source: &str) -> Vec<(usize, &'static str)> {
    let code = production_text(source);
    let mut found = Vec::new();
    for (index, line) in code.lines().enumerate() {
        for (part, _) in PARTS {
            for (at, _) in line.match_indices(part) {
                let before = line[..at].chars().next_back();
                if !before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    found.push((index + 1, *part));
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

fn crates() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

#[test]
fn the_hello_exchange_exists_once() {
    let planted = r#"
fn second(noise: &mut NoiseSession) {
    let hello = serde_json::json!({"type": "hello"});
    let hello = encode_hello(&ours, &announce);
    let assembler = FrameAssembler::hello_only(false);
    // noise.use_link_keys(&keys)
}
#[cfg(test)]
mod tests {
    fn peer() { encode_hello(&ours, &announce); }
}
"#;
    assert_eq!(
        parts(planted),
        [
            (3, "\"type\": \"hello\""),
            (4, "encode_hello("),
            (5, "hello_only("),
        ]
    );

    let mut violations = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for name in [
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
        production_files(&crates().join(name).join("src"), &mut files);
        assert!(!files.is_empty(), "no sources of {name}");
        for path in files {
            for (line, part) in parts(&std::fs::read_to_string(&path).unwrap()) {
                let (_, homes) = PARTS.iter().find(|(name, _)| *name == part).unwrap();
                match homes.iter().find(|home| path.ends_with(home)) {
                    Some(home) => {
                        seen.insert((part, *home));
                    }
                    None => violations.push(format!("{}:{line}: {part}", path.display())),
                }
            }
        }
    }
    // Every home still names its part, so the scan sees what it looks for.
    let expected = PARTS
        .iter()
        .flat_map(|(part, homes)| homes.iter().map(move |home| (*part, *home)))
        .collect();
    assert_eq!(seen, expected);
    assert!(
        violations.is_empty(),
        "every way to connect uses the one hello exchange of fed-core:\n{}",
        violations.join("\n")
    );
}

/// The end of the accepting side's hello would wait for an acknowledgement if
/// its socket held small packets back, and the dialing side waits for exactly
/// that end. Dialed sockets are checked where they are opened; an accepted one
/// is boxed before a test can ask it.
#[test]
fn the_listener_sends_small_packets_at_once() {
    let listener = production_text(
        &std::fs::read_to_string(crates().join("fed-runtime/src/runtime/listener.rs")).unwrap(),
    );
    let accepted = listener
        .split("accept_with_backoff(|| listener.accept()")
        .nth(1)
        .and_then(|rest| rest.split("handshakes.spawn(").next())
        .expect("the accept loop admits a connection and then spawns its handshake");
    assert!(accepted.contains("stream.set_nodelay(true)"));
}
