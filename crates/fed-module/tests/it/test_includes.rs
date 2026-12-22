//! Resolve the files that only tests compile, for tests that scan production
//! source: those a test-only item brings in with `include!` or `#[path] mod`.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use crate::source_scan::{strip_comments, test_only_mask};

/// Find files that test-only items bring in, including through other such files.
/// `item_cover` marks the source characters to treat as test-only in each file.
pub(super) fn test_files<'a>(
    sources: impl IntoIterator<Item = (&'a Path, &'a str)>,
    item_cover: fn(&[char], &[bool]) -> Vec<bool>,
) -> BTreeSet<PathBuf> {
    let sources: Vec<_> = sources.into_iter().collect();
    let mut test_files = BTreeSet::new();
    loop {
        let mut discovered = test_files.clone();
        for &(path, source) in &sources {
            let (code, in_literal) = strip_comments(source);
            let included = test_files.contains(path);
            let cover = (!included).then(|| item_cover(&code, &in_literal));
            let text: String = code.iter().collect();
            let targets = [
                ("include!(", include_target as fn(&str) -> Option<&str>),
                ("#[path", path_module_target),
            ];
            for (marker, target) in targets {
                for (offset, _) in text.match_indices(marker) {
                    let at = text[..offset].chars().count();
                    if in_literal[at] || cover.as_ref().is_some_and(|mask| !mask[at]) {
                        continue;
                    }
                    if let Some(target) = target(&text[offset..]) {
                        if let Some(path) = resolve_include(path, target) {
                            discovered.insert(path);
                        }
                    }
                }
            }
        }
        if discovered == test_files {
            return test_files;
        }
        test_files = discovered;
    }
}

/// The string an `include!("...")` names, starting at the macro.
fn include_target(text: &str) -> Option<&str> {
    let rest = text
        .strip_prefix("include!(")?
        .trim_start()
        .strip_prefix('"')?;
    Some(&rest[..rest.find('"')?])
}

/// The file a `#[path = "..."] mod name;` takes its body from, starting at the
/// attribute. For `mod name { ... }` the path names a folder, so there is none.
fn path_module_target(text: &str) -> Option<&str> {
    let rest = text
        .strip_prefix("#[path")?
        .trim_start()
        .strip_prefix('=')?
        .trim_start()
        .strip_prefix('"')?;
    let (target, rest) = rest.split_once('"')?;
    let item = rest.trim_start().strip_prefix(']')?;
    let head = &item[..item.find(['{', ';'])?];
    let bodyless = item[head.len()..].starts_with(';');
    (bodyless && head.split_whitespace().any(|word| word == "mod")).then_some(target)
}

/// Resolve relative to the including file, not by basename. Otherwise a
/// different production file with the same name would also be skipped.
fn resolve_include(source: &Path, target: &str) -> Option<PathBuf> {
    let joined = source.parent()?.join(target);
    let mut resolved = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !resolved.pop() {
                    return None;
                }
            }
            _ => resolved.push(component),
        }
    }
    Some(resolved)
}

/// Mark code gated by `#[cfg(test)]` or by the `fault-hooks` feature, which
/// is off in production builds. `#[allow(dead_code)]` is not a gate.
pub(super) fn not_compiled_cover(code: &[char], in_literal: &[bool]) -> Vec<bool> {
    let mut cover = test_only_mask(code, in_literal);
    for start in every_complete_config_any(code) {
        let item_start = after_attributes(code, start);
        cover[start..item_end(code, item_start)].fill(true);
    }
    cover
}

/// Where every `#[cfg(...)]` attribute naming the `fault-hooks` feature starts.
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
