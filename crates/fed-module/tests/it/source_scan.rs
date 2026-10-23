//! Shared lexing for the guards that scan shipped source text.
//!
//! A guard that reads `src/` has to tell production code from code compiled
//! only for tests, because tests are free to name the things production may
//! not. Test code is not confined to a module at the end of a file: it sits in
//! mid-file `#[cfg(test)] mod` blocks, test-only methods inside `impl` blocks,
//! test-only struct fields and test-only fields of struct literals. A scanner
//! that treats everything after the first `#[cfg(test)]` item as test code, or
//! that lets the attribute leak onto the next production item, is blind to the
//! production code that follows. This module marks the item each
//! `#[cfg(test)]` attribute applies to, by matching brackets. Where the
//! lexical rules cannot tell where an item ends, they stop early, leaving a
//! little test code to be scanned, and never run on into the code after it.

/// Blank out comments, keeping line breaks, and mark which characters sit
/// inside a string or char literal.
pub fn strip_comments(source: &str) -> (Vec<char>, Vec<bool>) {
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

const CFG_TEST: &str = "#[cfg(test)]";

/// Keywords that open an item or a `let` statement. Such an item ends only at
/// a `;` or at the close of its first top-level `{ ... }` body, never at a
/// comma, because commas inside generics (`HashMap<K, V>`) sit at bracket
/// depth zero.
const ITEM_KEYWORDS: &[&str] = &[
    "async",
    "const",
    "enum",
    "extern",
    "fn",
    "impl",
    "let",
    "macro_rules",
    "mod",
    "static",
    "struct",
    "trait",
    "type",
    "union",
    "unsafe",
    "use",
];

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn starts_with_at(chars: &[char], at: usize, needle: &str) -> bool {
    needle
        .chars()
        .enumerate()
        .all(|(k, c)| chars.get(at + k) == Some(&c))
}

fn skip_whitespace(chars: &[char], mut at: usize) -> usize {
    while at < chars.len() && chars[at].is_whitespace() {
        at += 1;
    }
    at
}

/// Index just past the bracket group opening at `at`, counting only brackets
/// outside literals.
fn skip_group(chars: &[char], in_literal: &[bool], mut at: usize) -> usize {
    let mut depth = 0usize;
    while at < chars.len() {
        if !in_literal[at] {
            match chars[at] {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return at + 1;
                    }
                }
                _ => {}
            }
        }
        at += 1;
    }
    at
}

fn word_at(chars: &[char], at: usize) -> (String, usize) {
    let mut end = at;
    while end < chars.len() && is_ident(chars[end]) {
        end += 1;
    }
    (chars[at..end].iter().collect(), end)
}

/// Where the item that starts at `start` (just after its `#[cfg(test)]`)
/// ends, exclusive.
///
/// Any item ends at a `;` at bracket depth zero, at the close of its first
/// top-level `{ ... }` block, or where the block around it closes (a last
/// struct-literal field with no trailing comma). An item that does not open
/// with a keyword (a struct field, a struct-literal field, a match arm, an
/// expression) also ends at a comma at depth zero. An item may end a little
/// early (a field type with a generic comma, an `if`/`else` statement), which
/// only makes the guards scan more; it must never run on into the production
/// code after it.
fn cfg_test_item_end(chars: &[char], in_literal: &[bool], start: usize) -> usize {
    let mut at = skip_whitespace(chars, start);
    // Further outer attributes belong to the same item.
    while starts_with_at(chars, at, "#[") && !in_literal[at] {
        at = skip_whitespace(chars, skip_group(chars, in_literal, at + 1));
    }
    let (mut first, after) = word_at(chars, at);
    if first == "pub" {
        at = skip_whitespace(chars, after);
        if chars.get(at) == Some(&'(') {
            at = skip_whitespace(chars, skip_group(chars, in_literal, at));
        }
        first = word_at(chars, at).0;
    }
    let keyword_item = ITEM_KEYWORDS.contains(&first.as_str());
    let mut depth = 0i64;
    while at < chars.len() {
        if !in_literal[at] {
            match chars[at] {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' => {
                    depth -= 1;
                    if depth < 0 {
                        return at;
                    }
                }
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return at + 1;
                    }
                    if depth < 0 {
                        return at;
                    }
                }
                ';' if depth == 0 => return at + 1,
                ',' if depth == 0 && !keyword_item => return at + 1,
                _ => {}
            }
        }
        at += 1;
    }
    at
}

/// For each character of comment-stripped source, whether it belongs to an
/// item under a `#[cfg(test)]` attribute (the attribute included).
pub fn test_only_mask(chars: &[char], in_literal: &[bool]) -> Vec<bool> {
    let mut mask = vec![false; chars.len()];
    let mut at = 0;
    while at < chars.len() {
        if !in_literal[at] && starts_with_at(chars, at, CFG_TEST) {
            let end = cfg_test_item_end(chars, in_literal, at + CFG_TEST.len());
            mask[at..end].fill(true);
            at = end;
            continue;
        }
        at += 1;
    }
    mask
}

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

/// The source with comments and the `#[cfg(test)]` items found by
/// `test_only_mask` blanked out. Line
/// breaks are kept, so line numbers still match the file.
pub fn production_text(source: &str) -> String {
    let (chars, in_literal) = strip_comments(source);
    let mask = test_only_mask(&chars, &in_literal);
    chars
        .iter()
        .zip(&mask)
        .map(|(&c, &test_only)| if test_only && c != '\n' { ' ' } else { c })
        .collect()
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
