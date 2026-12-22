//! What the log says about each catalog frame a session sends.
//!
//! A device reports a missing operation long after its catalog was sent. One
//! line per frame says when the device got which catalog, and what changed in
//! it since the previous frame of the same session.

use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    hash::{DefaultHasher, Hash, Hasher},
};

/// More changed modules than this are only counted.
const NAMED_MODULES: usize = 5;

/// One module of a sent catalog, reduced to hashes: a session keeps this until
/// its next catalog, and the body can be a megabyte.
#[derive(Debug, PartialEq, Eq)]
struct SentModule {
    content: u64,
    operations: BTreeSet<u64>,
}

/// The offer in one sent catalog frame, small enough to keep for comparison.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct SentOffer(BTreeMap<String, SentModule>);

fn hash(parts: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    parts.hash(&mut hasher);
    hasher.finish()
}

impl SentOffer {
    pub(super) fn of(snapshot: &Value) -> Self {
        let modules = snapshot["modules"].as_array().into_iter().flatten();
        Self(
            modules
                .map(|module| {
                    let names = |surface: u8, list: &Value| -> Vec<u64> {
                        list.as_array()
                            .into_iter()
                            .flatten()
                            .map(|entry| hash((surface, entry["name"].as_str())))
                            .collect()
                    };
                    let mut operations: BTreeSet<_> =
                        names(0, &module["tools"]).into_iter().collect();
                    operations.extend(names(1, &module["management"]["operations"]));
                    (
                        module["module_id"].as_str().unwrap_or("?").to_owned(),
                        SentModule {
                            content: hash(module.to_string()),
                            operations,
                        },
                    )
                })
                .collect(),
        )
    }

    /// Tools and management operations of all modules together.
    fn operations(&self) -> usize {
        self.0.values().map(|module| module.operations.len()).sum()
    }

    /// What differs from the previous catalog of the same session.
    fn changes_since(&self, previous: &Self) -> String {
        let ids: BTreeSet<_> = self.0.keys().chain(previous.0.keys()).collect();
        let changes: Vec<_> = ids
            .into_iter()
            .filter_map(|id| match (previous.0.get(id), self.0.get(id)) {
                (None, Some(new)) => Some(format!("{id}(new, {})", new.operations.len())),
                (Some(_), None) => Some(format!("{id}(gone)")),
                (Some(old), Some(new)) if old != new => {
                    let added = new.operations.difference(&old.operations).count();
                    let removed = old.operations.difference(&new.operations).count();
                    Some(match (added, removed) {
                        (0, 0) => format!("{id}(same operations, new details)"),
                        (added, 0) => format!("{id}(+{added})"),
                        (0, removed) => format!("{id}(-{removed})"),
                        (added, removed) => format!("{id}(+{added} -{removed})"),
                    })
                }
                _ => None,
            })
            .collect();
        if changes.is_empty() {
            return "no module changed".into();
        }
        let named = changes.len().min(NAMED_MODULES);
        let mut text = format!("changed: {}", changes[..named].join(", "));
        if changes.len() > named {
            let _ = write!(text, " and {} more", changes.len() - named);
        }
        text
    }

    /// The part of the log line after the device's name.
    pub(super) fn describe(
        &self,
        generation: u64,
        empty_replacement: bool,
        previous: Option<&Self>,
    ) -> String {
        let mut text = format!(
            "generation {generation}, {} modules, {} operations",
            self.0.len(),
            self.operations()
        );
        if empty_replacement {
            text.push_str(", empty in place of one over a size limit");
        }
        text.push_str("; ");
        text.push_str(&previous.map_or_else(
            || "first of this session".into(),
            |previous| self.changes_since(previous),
        ));
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn module(id: &str, tools: &[&str], operations: &[&str]) -> Value {
        let named = |names: &[&str]| -> Vec<_> {
            names
                .iter()
                .map(|name| json!({"name": name, "kind": "query"}))
                .collect()
        };
        json!({"module_id": id, "module_version": "1", "tools": named(tools),
               "management": {"operations": named(operations)}})
    }

    fn offer(modules: Vec<Value>) -> SentOffer {
        SentOffer::of(&json!({ "modules": modules }))
    }

    #[test]
    fn line_counts_modules_and_operations_of_the_first_catalog() {
        assert_eq!(
            offer(vec![
                module("a", &["read"], &["read", "watch"]),
                module("b", &[], &["get"])
            ])
            .describe(7, false, None),
            "generation 7, 2 modules, 4 operations; first of this session"
        );
    }

    #[test]
    fn line_names_new_gone_and_changed_modules() {
        let before = offer(vec![
            module("changed", &[], &["one", "two"]),
            module("gone", &["read"], &[]),
            module("same", &["read"], &[]),
            module("shrunk", &[], &["one", "two"]),
        ]);
        let mut details = module("same", &["read"], &[]);
        details["module_version"] = json!("2");
        let after = offer(vec![
            module("changed", &[], &["one", "three", "four"]),
            details,
            module("shrunk", &[], &["two"]),
            module("new", &["read"], &["get"]),
        ]);
        assert_eq!(
            after.describe(8, false, Some(&before)),
            "generation 8, 4 modules, 7 operations; changed: changed(+2 -1), gone(gone), \
             new(new, 2), same(same operations, new details), shrunk(-1)"
        );
        assert_eq!(
            after.describe(9, false, Some(&after)),
            "generation 9, 4 modules, 7 operations; no module changed"
        );
    }

    #[test]
    fn line_names_at_most_five_modules_and_marks_the_empty_replacement() {
        let before = offer(
            (0..7)
                .map(|n| module(&format!("m{n}"), &["read"], &[]))
                .collect(),
        );
        assert_eq!(
            SentOffer::default().describe(3, true, Some(&before)),
            "generation 3, 0 modules, 0 operations, empty in place of one over a size limit; \
             changed: m0(gone), m1(gone), m2(gone), m3(gone), m4(gone) and 2 more"
        );
    }
}
