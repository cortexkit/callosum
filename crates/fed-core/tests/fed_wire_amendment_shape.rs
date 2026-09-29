use std::{fs, path::PathBuf};

fn wire() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/fed-wire.md");
    fs::read_to_string(path).expect("fed-wire document")
}

fn anchored<'a>(section: &'a str, anchor: &str) -> &'a str {
    section
        .lines()
        .find(|line| line.starts_with(anchor))
        .unwrap_or_else(|| panic!("missing anchor: {anchor}"))
}

fn section<'a>(doc: &'a str, anchor: &str, next: &str) -> &'a str {
    doc.split_once(anchor)
        .unwrap_or_else(|| panic!("missing section: {anchor}"))
        .1
        .split_once(next)
        .unwrap_or_else(|| panic!("missing following section: {next}"))
        .0
}

fn contains_all(text: &str, fragments: &[&str]) {
    for fragment in fragments {
        assert!(text.contains(fragment), "missing {fragment:?} in {text}");
    }
}

#[test]
fn fed_wire_amendment_shape() {
    let doc = wire();
    let framing = section(&doc, "## 5. Inner framing:", "## 6. hello");
    let registry = section(framing, "### 5.1 Type registry", "Reserved type names");
    contains_all(
        anchored(framing, "- Body content depends on type:"),
        &[
            "`effect_status_list_result`",
            "empty otherwise",
            "`effect_status_list`",
        ],
    );
    contains_all(
        anchored(registry, "| `effect_status_list` |"),
        &["origin → serving", "| none |", "§8.8", "`effects-v2`"],
    );
    contains_all(
        anchored(registry, "| `effect_status_list_result` |"),
        &["serving → origin", "| opaque¹ |", "§8.8", "`effects-v2`"],
    );
    for row in ["| `keepalive` |", "| `call` |"] {
        contains_all(
            anchored(registry, row),
            &["`confirmed_watermark`", "`confirmed_effects`"],
        );
    }
    contains_all(
        anchored(registry, "¹ `effect_status_result`"),
        &[
            "`effect_status_list_result`",
            "concatenation",
            "item order",
            "`body_len` MUST equal Σ included item `body_len` EXACTLY",
            "0 when nothing is included",
            "§12",
        ],
    );

    let hello = section(&doc, "## 6. hello", "## 7. Catalog");
    contains_all(anchored(hello, "- **Features:**"), &["Three features"]);
    contains_all(
        anchored(hello, "  - **`effects-v2`**"),
        &[
            "BOTH hellos",
            "`effects-v1`",
            "`effects-v2`",
            "`effect_status_list`",
            "`effect_status_list_result`",
            "`confirmed_effects`",
            "`confirmed`",
            "`body_deferred`",
            "§12",
            "Readers ship first",
        ],
    );

    let ledger = section(&doc, "### 8.8 The effect ledger", "## 9. Keepalive");
    contains_all(
        anchored(ledger, "**Ledger scope.**"),
        &["watermark, confirmed range set, orphan set"],
    );
    contains_all(
        anchored(ledger, "**I3/I4 carve-out"),
        &["pruned by watermark or confirmation, plus grace"],
    );
    contains_all(
        anchored(ledger, "**Serving obligations"),
        &[
            "Durable per-(peer static pubkey, origin incarnation) metadata",
            "confirmed range set",
        ],
    );
    let retention = anchored(ledger, "7. **Retention:**");
    contains_all(
        retention,
        &[
            "ledger_retention_grace_ms",
            "default 24 h",
            "same 24 h reachable-time grace",
            "Watermark pruning advances the expired floor",
            "confirmation deletion removes only `recorded` rows",
            "does NOT advance the expired floor",
            "Orphan-set entries are pruned by the watermark rule only",
            "REFUSES such a configuration fail-loud at profile load/reload",
            "never removes a row that neither the watermark nor a confirmed range has passed",
        ],
    );
    let limits = anchored(ledger, "- **Limits:**");
    contains_all(
        limits,
        &[
            "share one per-peer",
            "16 concurrently outstanding",
            "N tokens",
            "charged per id",
            "exactly one outstanding slot",
            "no partial debit",
            "not coalesced",
            "two lookups and two frames",
            "at least one token is answered `busy` rather than silenced",
        ],
    );

    let status_comment = anchored(ledger, "  \"status\": \"recorded\",");
    assert!(status_comment.ends_with("// recorded | not_found | expired | confirmed | busy"));
    let empty_body = anchored(ledger, "- `status:\"recorded\"` →");
    assert!(empty_body.ends_with("`not_found`/`expired`/`confirmed` → empty body."));
    assert_eq!(
        anchored(ledger, "- `status` field values:"),
        "- `status` field values: `recorded | not_found | expired | confirmed | busy` (`confirmed` requires `effects-v2`)."
    );

    let confirmation = anchored(ledger, "**Confirmed effects (`effects-v2`).**");
    contains_all(
        confirmation,
        &[
            "`confirmed_effects: [{incarnation, from, to}, …]`",
            "THIS origin sent to YOU",
            "durable origin-side settlement",
            "vacuously confirmed",
            "1–64 entries",
            "0 ≤ from ≤ to < 2^53",
            "§12 protocol violation",
            "64 stored ranges per key",
            "silent ignore with no bye",
            "never executes",
            "exact recorded replay",
            "`fed_seq_fenced`",
            "`fed_outcome_expired`",
            "not a change to the confirmed watermark, high-water fence or expired floor",
        ],
    );
    let list = anchored(ledger, "**List status query (`effects-v2`).**");
    contains_all(
        list,
        &[
            "`effect_status_list`",
            "`effect_status_list_result`",
            "1–32 distinct ids",
            "query order",
            "`busy:true`",
            "empty `items`",
            "`ledger_epoch`",
            "`body_deferred:true`",
            "`body_omitted:true`",
            "remaining frame space",
            "negotiated frame cap",
            "one ledger epoch",
        ],
    );
    let answers = anchored(ledger, "**List correlation and answers.**");
    contains_all(
        answers,
        &[
            "both list types",
            "JSON unsigned integer in 0..2^53 − 1",
            "echoes",
            "SOLE request/reply correlation",
            "in flight",
            "§12 protocol violation",
            "reuse after the reply is sent is legal",
            "`recorded` row → `recorded` with its recorded kind and body under the negotiated cap",
            "`seq ≤ expired_floor_seq` → `expired`",
            "`admitted` row without an outcome → `not_found` + `ledger_complete:false`",
            "stored confirmed range → `confirmed`",
            "otherwise `not_found` + `ledger_complete:true`",
            "without negotiated `effects-v2`",
            "including one that never had a row",
            "never answers `not_found` + `ledger_complete:true`",
            "Every per-frame schema bound",
            "stored 64-range-per-key limit",
        ],
    );
}
