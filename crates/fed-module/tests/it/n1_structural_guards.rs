//! A peer's machine id is a name, never an authority. Nothing may admit a
//! peer, grant trust or skip a check because of it, and a name learned from a
//! session must never be read back as a binding. This guard makes that
//! structural: the column `peer_machine_id` and the table `peer_facts` may be
//! named only inside a closed list of functions, and `RosterEntry` (which the
//! admission code reads) has no field for either.
//!
//! The scan covers every Rust source file of the program's crates. Comments and test
//! code (`#[cfg(test)]` items) are ignored; everything else, identifiers and
//! string literals alike, counts.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::source_scan::{strip_comments, test_only_mask};

const GUARDED: &[&str] = &["peer_facts", "peer_machine_id"];

/// `(file name, enclosing item)` pairs allowed to name a guarded literal.
const ALLOWED: &[(&str, &str)] = &[
    // The durable read behind the one accessor every consumer reads a peer's
    // name and record through. The runtime's `serve_peer_keys` applies the
    // serving gate to what this returns, and itself names neither
    // `peer_facts` nor `peer_machine_id`.
    ("roster.rs", "learned_facts_conn"),
    // Federated scope stamps read the pairing-bound id, not a session announcement.
    ("roster.rs", "pairing_roster_identity"),
    // The remote-providers inventory reads the same pairing-bound id for every
    // verified computer in one transaction; it reads no learned facts.
    ("roster.rs", "remote_provider_computers"),
    // Backup and Restore's list of removed computers reads the bound id by the same rule.
    ("roster.rs", "removed_computers_conn"),
    // Its test asserts that this read never touches `peer_facts`. The file is
    // included from a `#[cfg(test)]` module this per-file scan cannot see.
    (
        "remote_providers_tests.rs",
        "remote_provider_poll_reads_only_inventory_facts_in_one_transaction",
    ),
    // The session writer that records a peer's key record and name conflict.
    ("roster.rs", "record_session_facts_with_barrier"),
    // Schema: the migration that creates the column and the table.
    ("migrations.rs", "MIGRATIONS"),
    // The repair inventory lists table names, not queries that read peer facts.
    ("repair.rs", "TABLES"),
    // Pairing checks for a clone, writes the binding and clears the facts.
    ("pairing_cli.rs", "machine_id_holder"),
    ("pairing_cli.rs", "roster_cli_compare_and_grant_tx"),
    // Helpers for tests in other crates, compiled only with the `fault-hooks`
    // feature, which this scan doesn't tell from shipped code.
    ("pairing_cli.rs", "refuse_pre_ceremony_schema"),
    ("pairing_cli.rs", "roster_cli_set_class"),
    // The computer pairing ceremony (fed-wire 3.8): the window row carries the
    // machine id from this session's transcript, and its grant writes the
    // binding. The scanner names the row struct, its column list and the
    // grant's signature by the tokens before their bodies (`str`, `impl`),
    // all inside the window store's own file.
    ("cpair.rs", "str"),
    ("cpair.rs", "impl"),
    ("cpair.rs", "cpair_row"),
    ("cpair.rs", "cpair_grant_with_device"),
    // A failed window names the paired device that has the same machine id, or says
    // that it's this computer's own.
    ("cpair.rs", "old_device"),
    ("cpair.rs", "is_with_a_copy"),
    // The ceremony tests read the roster row the grant wrote, with raw SQL.
    ("cpair_runtime_tests.rs", "roster"),
    // A test that seeds, with raw SQL, a paired device and a failed pairing
    // with the same machine id, to generate the samples in test-vectors/ of what
    // an app is told about that pairing. Its file is included from a
    // `#[cfg(test)]` module this per-file scan cannot see.
    ("computer_pairing_tests.rs", "machine_already_paired_cases"),
    // Test fixtures give two keys one machine ID to exercise the replacement ceremony.
    ("computer_pairing_tests.rs", "replacement_cases"),
    (
        "introduce_tests.rs",
        "cpair_replacement_rechecks_the_named_offline_pairing_and_audits_the_swap",
    ),
    (
        "hub_tests.rs",
        "hub_conflict_vectors_production_matches_published_samples",
    ),
    ("computer_pairing_tests.rs", "copy_of_this_computer_case"),
    // Removal: both delete the row's facts with the row.
    ("pairing_cli.rs", "delete_roster_row_tx"),
    // An introducer names the machine id bound at its own pairing.
    ("introduce.rs", "working_computer"),
    // The first hello of a computer that was introduced must carry the id
    // bound at its introduction. Otherwise its pairing ends. This only ever
    // takes trust away.
    ("introduce.rs", "introduced_machine_check"),
    ("roster.rs", "roster_delete"),
    // Account removal copies the removed computer's pairing-bound id into the
    // device-removed event's outbox row in the same transaction, so the event
    // still names it after the roster row is gone.
    ("rendezvous.rs", "insert_tombstone_tx"),
    // The same event for a computer whose removal never came: it names the
    // pairing-bound id that the removal would have named.
    ("gone_device.rs", "queue_removal_event_tx"),
    // Trust export, import and validation: the column spec, exporting a
    // backup older than the column, and the per-document duplicate check.
    ("store.rs", "TRUST_TABLES"),
    // Trust import clears the learned facts: they are re-learned when the peer
    // next connects. The paired machine id itself is on the roster and travels.
    ("store.rs", "EPHEMERAL_TABLES"),
    ("trust.rs", "export_table_rows"),
    ("trust.rs", "validate_trust_document"),
    // A test that seeds a bound machine id with raw SQL. Its file is included
    // from a `#[cfg(test)]` module in runtime.rs, which this per-file scan
    // cannot see, so it is listed by name.
    (
        "health_keyed_tests.rs",
        "clean_applied_facts_clear_stale_alerts_but_live_conflicts_remain",
    ),
    // A migration test that seeds a peer_facts row with raw SQL and checks it
    // survives the device-class column rebuild. Its file is included from a
    // `#[cfg(test)]` module in store.rs, which this per-file scan cannot see.
    (
        "store_device_class_tests.rs",
        "upgrade_rewrites_a_stored_mac_class_as_computer",
    ),
    // A migration test that seeds bound machine ids and learned keys with raw
    // SQL, in the same included file.
    (
        "store_device_class_tests.rs",
        "fleet_record_keys_seen_migration_copies_paired_computers_valid_keys",
    ),
    // Tests that seed a bound machine id with raw SQL to check that the
    // device-removed event and the remote-provider list carry it. Their files
    // are included from `#[cfg(test)]` modules this per-file scan cannot see.
    (
        "tests.rs",
        "device_removed_outbox_preserves_pairing_box_id_and_publishes_optional_member",
    ),
    ("tests.rs", "device_removed_event_vectors_match_production"),
    // Test fixtures seed the machine name that the computer pairing would
    // have bound, so the record-only key can name its supplying computer.
    (
        "config_consent_tests.rs",
        "own_app_key_cannot_sign_a_settings_card_or_a_verified_proof",
    ),
    ("own_app_key_tests.rs", "allow"),
    (
        "tests.rs",
        "own_app_key_paired_devices_and_inventory_match_production",
    ),
    (
        "presence_tests.rs",
        "own_app_key_cannot_answer_verify_its_you_or_reviews",
    ),
    ("own_app_key_tests.rs", "name_computer"),
    ("store_consent_key_tests.rs", "own_app_key_computer"),
    (
        "remote_providers_tests.rs",
        "remote_providers_runtime_filters_classes_trust_and_bound_id",
    ),
];

/// A named scope: the item a `{ ... }` block belongs to.
#[derive(Clone)]
struct Scope {
    name: Option<String>,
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

fn scan(source: &str) -> ScannedFile {
    let (chars, in_literal) = strip_comments(source);
    // Test code is marked item by item before the walk, so an occurrence's
    // test status never depends on what the walk has seen so far.
    let test_only = test_only_mask(&chars, &in_literal);
    let mut stack: Vec<(Scope, usize)> = Vec::new();
    let mut pending_name: Option<String> = None;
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
        match current_const {
            // A named item nested inside the const's value would win; none
            // does in practice, so the const itself encloses its literals.
            Some((name, depth)) => stack[*depth..]
                .iter()
                .rev()
                .find_map(|(scope, _)| scope.name.clone())
                .or_else(|| Some(name.clone())),
            None => stack.iter().rev().find_map(|(scope, _)| scope.name.clone()),
        }
    };
    while i < chars.len() {
        let c = chars[i];
        for literal in GUARDED {
            if starts_with(i, literal)
                && (i == 0 || !is_ident(chars[i - 1]) || in_literal[i])
                && !chars.get(i + literal.len()).copied().is_some_and(is_ident)
                && !test_only[i]
            {
                occurrences.push(Occurrence {
                    line,
                    literal,
                    item: enclosing(&stack, &current_const),
                });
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
                // so does a const at its own depth.
                pending_name = None;
                if current_const
                    .as_ref()
                    .is_some_and(|(_, depth)| *depth == stack.len())
                {
                    current_const = None;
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
    for sources in fed_base::source_scan_context::program_source_dirs() {
        rust_sources(&sources, &mut files);
    }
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
/// comments ignored, braces inside literals not counted. A test-only field of
/// a struct literal is skipped without hiding the item after it.
#[test]
fn t7_scanner_attributes_occurrences_to_their_item() {
    let source = r##"
        const LIST: &[S] = &[S { a: "x" }, S { a: "peer_facts" }];
        const fn f() -> u8 { 1 }
        // peer_machine_id in a comment is ignored
        fn allowed() { let s = "{"; let t = r#"peer_machine_id"#; }
        fn other<'a>(x: &'a str) { let c = '{'; call(|y| { "peer_facts" }); }
        fn new() -> S { S { a: 1, #[cfg(test)] peer_facts: 0 } }
        fn data_dir() { "peer_machine_id"; }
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
            ("peer_machine_id", Some("data_dir")),
            ("peer_machine_id", Some("After")),
        ]
    );
}
