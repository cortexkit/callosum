//! Resolve the files that only tests compile, for tests that scan production
//! source: those a test-only item brings in with `include!` or `mod`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use crate::source_scan::{strip_comments, test_only_mask};

/// Find the files reached only through test-only module and include edges.
/// Unclassified files remain visible to the production scanners.
pub fn test_files<'a>(
    sources: impl IntoIterator<Item = (&'a Path, &'a str)>,
    item_cover: fn(&[char], &[bool]) -> Vec<bool>,
) -> BTreeSet<PathBuf> {
    let sources: BTreeMap<_, _> = sources.into_iter().collect();
    let edges: BTreeMap<_, _> = sources
        .iter()
        .map(|(&path, source)| (path, includes(path, source, item_cover)))
        .collect();
    let mut tests = BTreeSet::new();
    let mut pending: Vec<_> = edges
        .values()
        .flatten()
        .filter(|edge| edge.test_only)
        .map(|edge| edge.target.as_path())
        .collect();
    while let Some(path) = pending.pop() {
        if sources.contains_key(path) && tests.insert(path) {
            pending.extend(edges[path].iter().map(|edge| edge.target.as_path()));
        }
    }

    // A file also included by production must not be hidden just because a
    // test includes it. Follow the production edges from all remaining files.
    pending.extend(sources.keys().copied().filter(|path| !tests.contains(path)));
    let mut production = BTreeSet::new();
    while let Some(path) = pending.pop() {
        if sources.contains_key(path) && production.insert(path) {
            pending.extend(
                edges[path]
                    .iter()
                    .filter(|edge| !edge.test_only)
                    .map(|edge| edge.target.as_path()),
            );
        }
    }
    tests
        .difference(&production)
        .map(|path| path.to_path_buf())
        .collect()
}

struct Edge {
    target: PathBuf,
    test_only: bool,
}

fn includes(path: &Path, source: &str, item_cover: fn(&[char], &[bool]) -> Vec<bool>) -> Vec<Edge> {
    let (code, in_literal) = strip_comments(source);
    let cover = item_cover(&code, &in_literal);
    let text: String = code.iter().collect();
    let mut edges = Vec::new();
    for marker in ["include!(", "#[path", "mod "] {
        for (offset, _) in text.match_indices(marker) {
            let at = text[..offset].chars().count();
            if in_literal[at] {
                continue;
            }
            let tail = &text[offset..];
            let mut add = |target| {
                edges.push(Edge {
                    target,
                    test_only: cover[at],
                })
            };
            if marker == "mod " {
                if let Some((name, dir)) =
                    ordinary_module_target(&text[..offset], tail).zip(module_directory(path))
                {
                    add(dir.join(format!("{name}.rs")));
                    add(dir.join(name).join("mod.rs"));
                }
            } else if let Some(target) = if marker == "include!(" {
                include_target(path, tail)
            } else {
                path_module_target(tail).and_then(|target| resolve_include(path, target))
            } {
                add(target);
            }
        }
    }
    edges
}

fn module_directory(path: &Path) -> Option<PathBuf> {
    match path.file_stem()?.to_str()? {
        "lib" | "main" | "mod" => Some(path.parent()?.to_path_buf()),
        _ => Some(path.with_extension("")),
    }
}

fn ordinary_module_target<'a>(prefix: &str, text: &'a str) -> Option<&'a str> {
    if prefix.ends_with(|c: char| c.is_alphanumeric() || c == '_')
        || prefix.rsplit([';', '{', '}']).next()?.contains("#[path")
    {
        return None;
    }
    let (head, _) = text.strip_prefix("mod ")?.split_once(';')?;
    let name = head.trim();
    (!name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
        .then_some(name)
}

/// The two include forms used by split tests: a relative path or a literal
/// appended to the package root by `concat!(env!("CARGO_MANIFEST_DIR"), ...)`.
fn include_target(path: &Path, text: &str) -> Option<PathBuf> {
    let rest = text.strip_prefix("include!(")?.trim_start();
    if let Some(literal) = rest.strip_prefix('"') {
        return resolve_include(path, literal.split_once('"')?.0);
    }
    let rest = rest
        .strip_prefix("concat!(")?
        .trim_start()
        .strip_prefix("env!(\"CARGO_MANIFEST_DIR\")")?
        .trim_start()
        .strip_prefix(',')?
        .trim_start()
        .strip_prefix('"')?;
    let relative = rest.split_once('"')?.0.strip_prefix('/')?;
    let src = path
        .ancestors()
        .find(|ancestor| ancestor.ends_with("src"))?;
    resolve_include(src, relative)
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
pub fn not_compiled_cover(code: &[char], in_literal: &[bool]) -> Vec<bool> {
    let mut cover = test_only_mask(code, in_literal);
    for start in every_complete_config_any(code) {
        if in_literal[start] {
            continue;
        }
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
