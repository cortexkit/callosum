//! Every binary a test spawns, or names as a supervised module's `program`, must
//! run under a `ckdev-<name>` file name. A process named `ck-<name>` must be a
//! production binary from `~/.local/share/cortexkit/bin/` or `staging/`, and
//! macOS lists a process by its file name, so a rig daemon started straight
//! from `target/debug/ck-callosum` or the test binary cache (`ck-subc-<hash>`)
//! would show in Activity Monitor as the production one.
//!
//! `common::ckdev_binary` gives a binary that name. This test finds every place
//! in `crates/fed-module/tests` that obtains a built binary — `env!` of a
//! `CARGO_BIN_EXE_*` path, `build_subc_binary(..)` or `build_binary(..)` — and
//! fails unless that expression sits inside the arguments of a `ckdev_binary(..)`
//! call in the same statement. Nesting is read with a delimiter stack, not a
//! fixed look-back, so a wrapped expression does not excuse an unwrapped one
//! next to it or on the following line.
//!
//! Keep this scanner: the shared spawn guard does not check sibling builders or
//! supervised module `program` values, which also need development names here.
//!
//! Not scanned: `common/binary_cache.rs`, whose build adapter and wiring tests
//! deliberately inspect raw build paths before checking the execution copy.

use std::{fs, path::Path};

/// The helper every built binary must pass through.
const HELPER: &[u8] = b"ckdev_binary";

/// Functions whose result is a built binary's path.
const BUILDERS: &[&[u8]] = &[b"build_subc_binary", b"build_binary"];

/// One place a built binary's path is obtained, by 1-based line.
#[derive(Debug, PartialEq)]
struct BinarySource {
    line: usize,
    wrapped: bool,
}

fn is_ident(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The identifier ending just before `end`, skipping whitespace first.
fn ident_before(bytes: &[u8], end: usize) -> &[u8] {
    let mut stop = end;
    while stop > 0 && bytes[stop - 1].is_ascii_whitespace() {
        stop -= 1;
    }
    let mut start = stop;
    while start > 0 && is_ident(bytes[start - 1]) {
        start -= 1;
    }
    &bytes[start..stop]
}

fn skip_whitespace(bytes: &[u8], mut index: usize) -> usize {
    while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
        index += 1;
    }
    index
}

/// If a comment, string, byte string, raw string or char literal starts at
/// `index`, the index just past it. Lifetimes (`'a`) are not literals.
fn skip_literal_or_comment(bytes: &[u8], index: usize) -> Option<usize> {
    let rest = &bytes[index..];
    if rest.starts_with(b"//") {
        return Some(
            rest.iter()
                .position(|b| *b == b'\n')
                .map_or(bytes.len(), |offset| index + offset + 1),
        );
    }
    if rest.starts_with(b"/*") {
        let mut cursor = index + 2;
        let mut depth = 1;
        while cursor < bytes.len() && depth > 0 {
            if bytes[cursor..].starts_with(b"/*") {
                depth += 1;
                cursor += 2;
            } else if bytes[cursor..].starts_with(b"*/") {
                depth -= 1;
                cursor += 2;
            } else {
                cursor += 1;
            }
        }
        return Some(cursor);
    }
    let mut cursor = index;
    // A literal prefix (`b`, `r`, `br`) only counts at the start of a token.
    if matches!(bytes[index], b'b' | b'r') && index > 0 && is_ident(bytes[index - 1]) {
        return None;
    }
    if bytes.get(cursor) == Some(&b'b') {
        cursor += 1;
    }
    if bytes.get(cursor) == Some(&b'r') {
        let hashes = bytes[cursor + 1..]
            .iter()
            .take_while(|b| **b == b'#')
            .count();
        let open = cursor + 1 + hashes;
        if bytes.get(open) == Some(&b'"') {
            let mut closing = vec![b'"'];
            closing.extend(std::iter::repeat_n(b'#', hashes));
            return Some(
                bytes[open + 1..]
                    .windows(closing.len())
                    .position(|window| window == closing.as_slice())
                    .map_or(bytes.len(), |offset| open + 1 + offset + closing.len()),
            );
        }
        return None;
    }
    match bytes.get(cursor) {
        Some(b'"') => {
            let mut scan = cursor + 1;
            while scan < bytes.len() {
                match bytes[scan] {
                    b'\\' => scan += 2,
                    b'"' => return Some(scan + 1),
                    _ => scan += 1,
                }
            }
            Some(bytes.len())
        }
        Some(b'\'') => {
            // 'x' or an escape such as '\n' or '\''; anything else is a lifetime.
            if bytes.get(cursor + 1) == Some(&b'\\') {
                let close = bytes[cursor + 3..].iter().position(|b| *b == b'\'')?;
                Some(cursor + 3 + close + 1)
            } else if bytes.get(cursor + 2) == Some(&b'\'') {
                Some(cursor + 3)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Every built-binary expression in `source`, and whether a `ckdev_binary(..)`
/// call in the same statement encloses it.
fn binary_sources(source: &str) -> Vec<BinarySource> {
    let bytes = source.as_bytes();
    // Each open delimiter, and for `(` whether it opens a `ckdev_binary` call.
    let mut open: Vec<(u8, bool)> = Vec::new();
    let mut found = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if let Some(end) = skip_literal_or_comment(bytes, index) {
            index = end;
            continue;
        }
        let at_token = index == 0 || !is_ident(bytes[index - 1]);
        let is_source = at_token && {
            let rest = &bytes[index..];
            let env_binary = rest.starts_with(b"env!") && {
                let paren = skip_whitespace(bytes, index + 4);
                bytes.get(paren) == Some(&b'(')
                    && bytes[skip_whitespace(bytes, paren + 1)..].starts_with(b"\"CARGO_BIN_EXE_")
            };
            let builder_call = BUILDERS.iter().any(|name| {
                rest.starts_with(name)
                    && !rest.get(name.len()).copied().is_some_and(is_ident)
                    && bytes.get(skip_whitespace(bytes, index + name.len())) == Some(&b'(')
                    && ident_before(bytes, index) != b"fn"
            });
            env_binary || builder_call
        };
        if is_source {
            // Look outward through the open delimiters of this statement; a
            // brace ends it (a block, or a `json!` object member).
            let wrapped = open
                .iter()
                .rev()
                .take_while(|(delimiter, _)| *delimiter != b'{')
                .any(|(_, helper)| *helper);
            found.push(BinarySource {
                line: bytes[..index].iter().filter(|b| **b == b'\n').count() + 1,
                wrapped,
            });
        }
        match bytes[index] {
            b'(' => open.push((b'(', ident_before(bytes, index) == HELPER)),
            b'[' | b'{' => open.push((bytes[index], false)),
            b')' | b']' | b'}' => {
                open.pop();
            }
            _ => {}
        }
        index += 1;
    }
    found
}

fn unwrapped_lines(source: &str) -> Vec<usize> {
    binary_sources(source)
        .into_iter()
        .filter(|found| !found.wrapped)
        .map(|found| found.line)
        .collect()
}

/// Planted cases in both directions, so the scanner is shown to catch an
/// unwrapped binary and to pass a wrapped one before the real tree is trusted.
fn prove_scanner_examples() {
    // Wrapped: the daemon, a config program, a sibling-built fixture.
    let wrapped = r#"
        let subc = ckdev_binary(build_subc_binary("ck-subc"));
        let callosum = crate::common::ckdev_binary(
            Path::new(env!("CARGO_BIN_EXE_ck-callosum")),
        );
        let config = json!({"modules": {"stub": {
            "program": ckdev_binary(binary_cache::build_binary(&root, None, "aft"))
        }}});
        pub(crate) fn build_subc_binary(name: &str) -> PathBuf { todo!() }
        // Command::new(env!("CARGO_BIN_EXE_ck-callosum")) in a comment is not code.
        let text = "build_subc_binary(\"ck-subc\")";
        // A `)` char literal must not close the helper's parenthesis.
        let quoted = ckdev_binary(&[')'].map(|_| Path::new(env!("CARGO_BIN_EXE_ck-callosum")))[0]);
    "#;
    let found = binary_sources(wrapped);
    assert_eq!(found.len(), 4, "planted wrapped sources: {found:?}");
    assert!(found.iter().all(|f| f.wrapped), "{found:?}");

    // Unwrapped: a direct spawn, a config program, a builder whose result is
    // run later, and a lookalike helper name.
    let direct = r#"let child = Command::new(env!("CARGO_BIN_EXE_ck-callosum"));"#;
    assert_eq!(unwrapped_lines(direct), vec![1]);
    let config = r#"let c = json!({"modules": {"callosum": {"program": env!("CARGO_BIN_EXE_ck-callosum")}}});"#;
    assert_eq!(unwrapped_lines(config), vec![1]);
    let builder = r#"let subc = build_subc_binary("ck-subc");"#;
    assert_eq!(unwrapped_lines(builder), vec![1]);
    let lookalike = r#"let subc = not_ckdev_binary(build_subc_binary("ck-subc"));"#;
    assert_eq!(unwrapped_lines(lookalike), vec![1]);

    // A direct spawn on the line after a wrapped one is still caught.
    let next_line = "let wrapped = ckdev_binary(Path::new(env!(\"CARGO_BIN_EXE_ck-callosum\")));\n\
                     let child = Command::new(env!(\"CARGO_BIN_EXE_ck-callosum\"));";
    assert_eq!(unwrapped_lines(next_line), vec![2]);

    // One statement, one wrapped and one bare program: only the bare one.
    let same_statement = r#"let c = json!({
        "a": ckdev_binary(Path::new(env!("CARGO_BIN_EXE_ck-callosum"))),
        "b": env!("CARGO_BIN_EXE_ck-callosum"),
    });"#;
    assert_eq!(unwrapped_lines(same_statement), vec![3]);

    // A block inside the helper's arguments is its own statement.
    let block = r#"let p = ckdev_binary({ let x = build_subc_binary("ck-subc"); x });"#;
    assert_eq!(unwrapped_lines(block), vec![1]);
}

fn scan(directory: &Path, root: &Path, found: &mut usize, violations: &mut Vec<String>) {
    for entry in fs::read_dir(directory).expect("read tests directory") {
        let path = entry.expect("read tests directory entry").path();
        let relative = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
        if path.is_dir() {
            scan(&path, root, found, violations);
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && relative != Path::new("common/binary_cache.rs")
        {
            let source = fs::read_to_string(&path).expect("read Rust test source");
            for source in binary_sources(&source) {
                *found += 1;
                if !source.wrapped {
                    violations.push(format!("{}:{}", relative.display(), source.line));
                }
            }
        }
    }
}

#[test]
fn every_test_run_binary_goes_through_ckdev_binary() {
    prove_scanner_examples();

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut found = 0;
    let mut violations = Vec::new();
    scan(&root, &root, &mut found, &mut violations);

    // The tree obtains ck-callosum, ck-subc, the stub, aft and ck-quota; a
    // scan that finds fewer than these five has stopped seeing them.
    assert!(
        found >= 5,
        "the scan found only {found} built-binary expressions"
    );
    assert!(
        violations.is_empty(),
        "a built binary is spawned or named as a program without ckdev_binary \
         (it would run under a production ck- name): {}",
        violations.join(", ")
    );
}
