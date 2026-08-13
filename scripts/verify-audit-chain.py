#!/usr/bin/env python3
"""Independently verify the fed_audit hash chain in a live store.

WHY THIS EXISTS ALONGSIDE THE DAEMON'S OWN VERIFIER

`AuditChainState::verify_audit_chain` already checks this chain, and it is the
one that runs in production. This script is deliberately a SECOND, independent
implementation written from the schema rather than from that code: a verifier
that shares the writer's bug agrees with itself, and one implementation agreeing
with itself is not evidence. Two implementations agreeing is.

Use it before any event that changes what "verified" means over this table --
above all the FIRST retention prune, which seals a boundary hash and roots all
later verification there. A break below that boundary becomes permanently
invisible afterwards, so the window to detect one closes when the prune runs.

WHY THE SELF-TEST CANNOT BE SKIPPED

A checker reporting "0 breaks" is indistinguishable from a checker that cannot
detect breaks at all. That is not a hypothetical: a probe of mine once reported
a clean table of zeroes for every window because a guessed column name made
every query fail into an empty string.

So the positive control is not a step to remember, it is wired into the run: the
script corrupts a link in an in-memory copy of real rows, requires the walker to
report exactly that row, and REFUSES TO PRINT A VERDICT if it does not. The
control failing is a louder outcome than a broken chain, because it means no
statement about the chain can be made at all.

USAGE
    python3 scripts/verify-audit-chain.py [path-to-store.db]

Defaults to the deployed daemon's store. Opens strictly read-only: the URI
`mode=ro` fails loudly on an incomplete copy (missing -wal/-shm sidecars),
whereas a default open would silently create fresh sidecars and report a
truncated row count as though it were the whole table.
"""

from __future__ import annotations

import os
import sqlite3
import sys

DEFAULT_STORE = os.path.expanduser("~/.local/share/cortexkit/callosum/store.db")

# Every column, in schema order. Spelled out rather than SELECT * so that a
# schema change surfaces here as a loud mismatch instead of silently shifting
# what each positional field means.
COLUMNS = (
    "row_id, ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool, "
    "decision, outcome, duration_ms, prev_hash, row_hash, hash_version, detail"
)


def walk(rows) -> tuple[int, int | None, int | None, list[int]]:
    """Walk rows in row_id order; return (count, first, last, break_row_ids).

    A link holds when a row's prev_hash equals the previous row's row_hash. The
    hash PREIMAGE is deliberately not recomputed here: its encoding is versioned
    (hash_version 2 and 3 coexist in live data), and reimplementing it would
    couple this script to the very code it exists to check independently. Link
    continuity is the property the prune's seal depends on.
    """
    prev_hash = None
    count = 0
    first = None
    last = None
    breaks: list[int] = []
    for row in rows:
        row_id, prev_of_row, hash_of_row = row[0], row[10], row[11]
        if first is None:
            first = row_id
        last = row_id
        if prev_hash is not None and prev_of_row != prev_hash:
            breaks.append(row_id)
        prev_hash = hash_of_row
        count += 1
    return count, first, last, breaks


def read_rows(path: str) -> list[tuple]:
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return db.execute(f"SELECT {COLUMNS} FROM fed_audit ORDER BY row_id ASC").fetchall()
    finally:
        db.close()


def self_test(rows: list[tuple], baseline_breaks: list[int]) -> None:
    """Prove the walker can SEE a break, using real rows, before trusting a pass.

    Uses a copy of the actual data rather than synthetic rows: a control built
    from hand-made rows tests the control's own fixture, not the shape the
    walker will meet. Exits non-zero if the control fails, because a walker
    whose detection is unproven can make no statement about the chain.

    Compares against BASELINE breaks rather than demanding the injected one be
    the only one. An earlier version asserted the walker reported exactly
    `[injected]`, which inverted the tool on the single case it exists for: a
    store with a genuine break made the control see two, fail its equality
    check, and refuse -- turning a real finding into silence. Fail-closed is
    right for detection being UNPROVEN and wrong for the chain being BROKEN,
    and those had been collapsed into one branch. Found by mutation, not by
    reading.
    """
    if len(rows) < 3:
        print("SELF-TEST SKIPPED: fewer than 3 rows, nothing to corrupt", file=sys.stderr)
        print("REFUSING TO REPORT: detection unproven", file=sys.stderr)
        raise SystemExit(2)

    # Corrupt a row that is not already a known break, so the control measures
    # its own injection rather than rediscovering an existing one.
    baseline = set(baseline_breaks)
    target_index = next(
        (i for i in range(len(rows) // 2, len(rows)) if rows[i][0] not in baseline),
        None,
    )
    if target_index is None:
        print("SELF-TEST SKIPPED: no uncorrupted row available to inject into", file=sys.stderr)
        print("REFUSING TO REPORT: detection unproven", file=sys.stderr)
        raise SystemExit(2)

    mutated = list(rows)
    corrupted = list(mutated[target_index])
    corrupted[10] = "0" * 64  # prev_hash that cannot match its predecessor
    mutated[target_index] = tuple(corrupted)
    expected_row_id = rows[target_index][0]

    _, _, _, breaks = walk(mutated)
    newly_seen = set(breaks) - baseline
    if newly_seen != {expected_row_id}:
        print(
            f"SELF-TEST FAILED: injected a break at row_id {expected_row_id}; "
            f"walker newly reported {sorted(newly_seen)}",
            file=sys.stderr,
        )
        print("REFUSING TO REPORT: a clean result would be meaningless", file=sys.stderr)
        raise SystemExit(2)
    print(f"self-test    : OK (an injected break at row_id {expected_row_id} was detected)")


def main() -> None:
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_STORE
    if not os.path.exists(path):
        print(f"no store at {path}", file=sys.stderr)
        raise SystemExit(2)

    rows = read_rows(path)
    if not rows:
        print("fed_audit is empty; nothing to verify")
        return

    # Walk first to establish what is genuinely there, then prove detection
    # works by injecting a break the baseline does not already contain. The
    # verdict is still withheld until the control passes -- only the ORDER of
    # measurement changed, so that a real break cannot defeat its own detector.
    count, first, last, breaks = walk(rows)
    self_test(rows, breaks)

    print(f"rows walked  : {count} (row_id {first}..{last})")

    # A prune leaves min(row_id) above 1 and roots verification at the seal.
    # Reported rather than judged: after the first prune, first > 1 is CORRECT,
    # and a script that called it an error would cry wolf every run thereafter.
    if first is not None and first > 1:
        print(f"note         : chain starts at {first}, consistent with a completed prune")

    if breaks:
        print(f"LINK BREAKS  : {len(breaks)} -- first at {breaks[:5]}")
        raise SystemExit(1)
    print("link breaks  : 0")


if __name__ == "__main__":
    main()
