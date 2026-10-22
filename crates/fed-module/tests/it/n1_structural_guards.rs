//! A peer's machine id is a name, never an authority. Nothing may admit a
//! peer, grant trust or skip a check because of it, and a name learned from a
//! session must never be read back as a binding. This guard makes that
//! structural: the column `peer_machine_id` and the table `peer_facts` may be
//! named only inside a closed list of functions, and `RosterEntry` (which the
//! admission code reads) has no field for either.
//!
//! The scan covers every Rust source file in this crate. Comments and test
//! code (`#[cfg(test)]` items) are ignored; everything else, identifiers and
//! string literals alike, counts.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const GUARDED: &[&str] = &["peer_facts", "peer_machine_id"];

/// `(file name, enclosing item)` pairs allowed to name a guarded literal.
const ALLOWED: &[(&str, &str)] = &[
    // The durable read behind the one accessor every consumer reads a peer's
    // name and record through. The runtime's `serve_peer_keys` applies the
    // serving gate to what this returns, and itself names neither
    // `peer_facts` nor `peer_machine_id`.
    ("store.rs", "learned_facts_read"),
    // The session writer that records a peer's key record and name conflict.
    ("store.rs", "record_session_facts_with_barrier"),
    // Schema: the migration that creates the column and the table.
    ("store.rs", "MIGRATIONS"),
    // The pairing ceremony: its column probe for a store migrated before the
    // column existed, the clone check, and the grant that writes the binding
    // and clears the facts.
    ("store.rs", "refuse_pre_ceremony_schema"),
    // Operator backfill displays the binding and compares it at the write.
    ("store.rs", "roster_cli_class_binding"),
    ("store.rs", "roster_cli_set_class"),
    ("store.rs", "refuse_machine_id_clone_tx"),
    ("store.rs", "roster_cli_compare_and_grant_tx"),
    // Removal: both delete the row's facts with the row.
    ("store.rs", "rdv_cli_retire_roster_entry"),
    ("store.rs", "roster_delete"),
    // Trust export, import and validation: the column spec, exporting a
    // backup older than the column, and the per-document duplicate check.
    ("store.rs", "TRUST_TABLES"),
    ("store.rs", "export_table_rows"),
    ("store.rs", "validate_trust_document"),
    // A test that seeds a bound machine id with raw SQL. Its file is included
    // from a `#[cfg(test)]` module in runtime.rs, which this per-file scan
    // cannot see, so it is listed by name.
    (
        "health_keyed_tests.rs",
        "clean_applied_facts_clear_stale_alerts_but_live_conflicts_remain",
    ),
];

/// A named scope: the item a `{ ... }` block belongs to.
#[derive(Clone)]
struct Scope {
    name: Option<String>,
    test_only: bool,
}

struct Occurrence {
    line: usize,
    literal: &'static str,
    item: Option<String>,
}

struct ScannedFile {
    occurrences: Vec<Occurrence>,
    /// Every named item's body text, by name (a name may repeat).
    item_bodies: BTreeMap<String, Vec<String>>,
}

/// Blank out comments, keeping line breaks, and mark which characters sit
/// inside a string or char literal.
fn strip_comments(source: &str) -> (Vec<char>, Vec<bool>) {
    let chars: Vec<char> = source.chars().collect();
    let mut out = Vec::with_capacity(chars.len());
    let mut in_literal = Vec::with_capacity(chars.len());
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut i = 0;
    let push = |out: &mut Vec<char>, lit: &mut Vec<bool>, c: char, literal: bool| {
        out.push(c);
        lit.push(literal);
    };
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                push(&mut out, &mut in_literal, ' ', false);
                i += 1;
            }
            continue;
        }
        if c == '/' && next == Some('*') {
            let mut depth = 0;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    push(&mut out, &mut in_literal, ' ', false);
                    push(&mut out, &mut in_literal, ' ', false);
                    i += 2;
                    continue;
                }
                if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    push(&mut out, &mut in_literal, ' ', false);
                    push(&mut out, &mut in_literal, ' ', false);
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                    continue;
                }
                let blank = if chars[i] == '\n' { '\n' } else { ' ' };
                push(&mut out, &mut in_literal, blank, false);
                i += 1;
            }
            continue;
        }
        // Raw string: r"..." or r#"..."#, optionally b-prefixed.
        // `r` opens a raw string only as a token of its own, or after `b`.
        let byte_prefix = i > 0 && chars[i - 1] == 'b' && (i < 2 || !is_ident(chars[i - 2]));
        let starts_token = i == 0 || !is_ident(chars[i - 1]) || byte_prefix;
        if c == 'r' && starts_token {
            let mut j = i + 1;
            let mut hashes = 0;
            while chars.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if chars.get(j) == Some(&'"') {
                for &opener in &chars[i..=j] {
                    push(&mut out, &mut in_literal, opener, false);
                }
                i = j + 1;
                loop {
                    if i >= chars.len() {
                        break;
                    }
                    if chars[i] == '"' && (0..hashes).all(|h| chars.get(i + 1 + h) == Some(&'#')) {
                        for _ in 0..=hashes {
                            push(&mut out, &mut in_literal, chars[i], false);
                            i += 1;
                        }
                        break;
                    }
                    push(&mut out, &mut in_literal, chars[i], true);
                    i += 1;
                }
                continue;
            }
        }
        if c == '"' {
            push(&mut out, &mut in_literal, c, false);
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' {
                    push(&mut out, &mut in_literal, chars[i], true);
                    if let Some(escaped) = chars.get(i + 1) {
                        push(&mut out, &mut in_literal, *escaped, true);
                    }
                    i += 2;
                    continue;
                }
                if chars[i] == '"' {
                    push(&mut out, &mut in_literal, '"', false);
                    i += 1;
                    break;
                }
                push(&mut out, &mut in_literal, chars[i], true);
                i += 1;
            }
            continue;
        }
        if c == '\'' {
            // A char literal ('x' or an escape); anything else is a lifetime.
            let end = if next == Some('\\') {
                (i + 2..chars.len()).find(|&k| chars[k] == '\'')
            } else if chars.get(i + 2) == Some(&'\'') {
                Some(i + 2)
            } else {
                None
            };
            if let Some(end) = end {
                push(&mut out, &mut in_literal, '\'', false);
                for &content in &chars[i + 1..end] {
                    push(&mut out, &mut in_literal, content, true);
                }
                push(&mut out, &mut in_literal, '\'', false);
                i = end + 1;
                continue;
            }
        }
        push(&mut out, &mut in_literal, c, false);
        i += 1;
    }
    (out, in_literal)
}

fn scan(source: &str) -> ScannedFile {
    let (chars, in_literal) = strip_comments(source);
    let mut stack: Vec<(Scope, usize)> = Vec::new();
    let mut pending_name: Option<String> = None;
    let mut pending_test = false;
    let mut expect_name = false;
    // A `const` or `static` item runs to its `;`, not to a brace: its value
    // may hold many brace blocks (struct literals), all of them its own.
    // Held with the stack depth it was declared at.
    let mut expect_const_name = false;
    let mut current_const: Option<(String, usize)> = None;
    let mut occurrences = Vec::new();
    let mut item_bodies: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut line = 1;
    let mut i = 0;
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    let starts_with = |at: usize, needle: &str| {
        needle
            .chars()
            .enumerate()
            .all(|(k, c)| chars.get(at + k) == Some(&c))
    };
    let enclosing = |stack: &Vec<(Scope, usize)>, current_const: &Option<(String, usize)>| {
        let test_only = stack.iter().any(|(scope, _)| scope.test_only);
        let item = match current_const {
            // A named item nested inside the const's value would win; none
            // does in practice, so the const itself encloses its literals.
            Some((name, depth)) => stack[*depth..]
                .iter()
                .rev()
                .find_map(|(scope, _)| scope.name.clone())
                .or_else(|| Some(name.clone())),
            None => stack.iter().rev().find_map(|(scope, _)| scope.name.clone()),
        };
        (test_only, item)
    };
    while i < chars.len() {
        let c = chars[i];
        for literal in GUARDED {
            if starts_with(i, literal)
                && (i == 0 || !is_ident(chars[i - 1]) || in_literal[i])
                && !chars.get(i + literal.len()).copied().is_some_and(is_ident)
            {
                let (test_only, item) = enclosing(&stack, &current_const);
                if !test_only && !pending_test {
                    occurrences.push(Occurrence {
                        line,
                        literal,
                        item,
                    });
                }
            }
        }
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if in_literal[i] {
            i += 1;
            continue;
        }
        if starts_with(i, "#[cfg(test)]") {
            pending_test = true;
            i += "#[cfg(test)]".len();
            continue;
        }
        if is_ident(c) && (i == 0 || !is_ident(chars[i - 1])) {
            let start = i;
            while i < chars.len() && is_ident(chars[i]) {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            if expect_const_name && word == "fn" {
                // `const fn name`: a function, not a const item.
                expect_const_name = false;
                expect_name = true;
            } else if expect_const_name {
                if word != "mut" {
                    current_const = Some((word, stack.len()));
                    expect_const_name = false;
                }
            } else if expect_name {
                pending_name = Some(word);
                expect_name = false;
            } else {
                match word.as_str() {
                    "fn" | "mod" | "struct" | "enum" | "trait" => expect_name = true,
                    "const" | "static" => expect_const_name = true,
                    "impl" => pending_name = Some("impl".to_string()),
                    _ => {}
                }
            }
            continue;
        }
        match c {
            '{' => {
                let scope = Scope {
                    name: pending_name.take(),
                    test_only: std::mem::take(&mut pending_test),
                };
                stack.push((scope, i));
            }
            '}' => {
                if let Some((scope, start)) = stack.pop() {
                    if let Some(name) = scope.name {
                        item_bodies
                            .entry(name)
                            .or_default()
                            .push(chars[start..=i].iter().collect());
                    }
                }
            }
            ';' => {
                // An item without a body (`fn f();`, `mod m;`) ends here, and
                // so does a const at its own depth; an attribute on either
                // does not carry to the next item.
                if pending_name.take().is_some() {
                    pending_test = false;
                }
                if current_const
                    .as_ref()
                    .is_some_and(|(_, depth)| *depth == stack.len())
                {
                    current_const = None;
                    pending_test = false;
                }
                expect_name = false;
            }
            _ => {}
        }
        i += 1;
    }
    ScannedFile {
        occurrences,
        item_bodies,
    }
}

fn rust_sources(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("crate source directory is readable") {
        let path = entry.expect("crate source entry").path();
        if path.is_dir() {
            rust_sources(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

fn crate_sources() -> Vec<(String, ScannedFile)> {
    let mut files = Vec::new();
    rust_sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    files.sort();
    assert!(!files.is_empty());
    files
        .into_iter()
        .map(|path| {
            let source = std::fs::read_to_string(&path).expect("crate source is readable");
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, scan(&source))
        })
        .collect()
}

#[test]
fn t7_peer_facts_and_peer_machine_id_appear_only_in_allowed_functions() {
    let allowed: BTreeSet<(&str, &str)> = ALLOWED.iter().copied().collect();
    let mut violations = Vec::new();
    let mut used = BTreeSet::new();
    for (file, scanned) in crate_sources() {
        for occurrence in &scanned.occurrences {
            let item = occurrence.item.as_deref().unwrap_or("<module level>");
            if allowed.contains(&(file.as_str(), item)) {
                used.insert((file.clone(), item.to_string()));
            } else {
                violations.push(format!(
                    "{file}:{} names `{}` inside `{item}`",
                    occurrence.line, occurrence.literal
                ));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "a peer's machine id and learned facts are read and written only by the ceremony, \
         removal, trust export/import and the migration; add a new reader to the allowlist \
         only if it is the session writer or the single accessor:\n{}",
        violations.join("\n")
    );
    // A stale entry would silently widen the list for whatever later takes
    // its name, so every allowed item must actually be one that names them.
    let stale: Vec<_> = ALLOWED
        .iter()
        .filter(|(file, item)| !used.contains(&(file.to_string(), item.to_string())))
        .collect();
    assert!(
        stale.is_empty(),
        "allowlist entries that name nothing: {stale:?}"
    );
}

/// The forbidden fields named in a `RosterEntry` body.
fn roster_entry_forbidden_fields(body: &str) -> Vec<&'static str> {
    ["machine_id", "peer_facts", "key_record", "name_withheld"]
        .into_iter()
        .filter(|forbidden| body.contains(forbidden))
        .collect()
}

#[test]
fn t7_roster_entry_has_no_machine_id_or_facts_field() {
    // Planted control, checked before the real tree: a RosterEntry carrying a
    // machine id must be extracted by the scanner and refused.
    let planted =
        scan("pub struct RosterEntry {\n    pub provenance: P,\n    pub peer_machine_id: M,\n}\n");
    let planted_bodies = planted
        .item_bodies
        .get("RosterEntry")
        .expect("planted body");
    assert_eq!(
        roster_entry_forbidden_fields(&planted_bodies[0]),
        vec!["machine_id"]
    );

    let sources = crate_sources();
    let bodies: Vec<&String> = sources
        .iter()
        .filter(|(file, _)| file == "roster.rs")
        .flat_map(|(_, scanned)| scanned.item_bodies.get("RosterEntry").into_iter().flatten())
        .filter(|body| body.contains("provenance"))
        .collect();
    assert_eq!(
        bodies.len(),
        1,
        "exactly one RosterEntry definition in roster.rs"
    );
    let forbidden = roster_entry_forbidden_fields(bodies[0]);
    assert!(
        forbidden.is_empty(),
        "RosterEntry must not carry {forbidden:?}: admission reads RosterEntry, so a \
         machine id or learned fact on it could become an authority"
    );
}

/// The scanner itself: attribution to the enclosing item, test code skipped,
/// comments ignored, braces inside literals not counted.
#[test]
fn t7_scanner_attributes_occurrences_to_their_item() {
    let source = r##"
        const LIST: &[S] = &[S { a: "x" }, S { a: "peer_facts" }];
        const fn f() -> u8 { 1 }
        // peer_machine_id in a comment is ignored
        fn allowed() { let s = "{"; let t = r#"peer_machine_id"#; }
        fn other<'a>(x: &'a str) { let c = '{'; call(|y| { "peer_facts" }); }
        #[cfg(test)]
        mod tests { fn t() { "peer_facts"; } }
        struct After { peer_machine_id: u8 }
    "##;
    let scanned = scan(source);
    let found: Vec<(&str, Option<&str>)> = scanned
        .occurrences
        .iter()
        .map(|occurrence| (occurrence.literal, occurrence.item.as_deref()))
        .collect();
    assert_eq!(
        found,
        vec![
            ("peer_facts", Some("LIST")),
            ("peer_machine_id", Some("allowed")),
            ("peer_facts", Some("other")),
            ("peer_machine_id", Some("After")),
        ]
    );
}
