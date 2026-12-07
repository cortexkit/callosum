#!/usr/bin/env python3
"""Independently verify the fed_audit hash chain in a live store.

WHY THIS EXISTS ALONGSIDE THE DAEMON'S OWN VERIFIER

`FedStore::verify_audit_chain` provides a native full-chain check; production
retention verifies each bounded prefix before sealing it, not at startup.
This script is deliberately a SECOND, independent
implementation written from the schema rather than from that code: a verifier
that shares the writer's bug agrees with itself, and one implementation agreeing
with itself is not evidence. Two implementations agreeing is.

Use it before any event that changes what "verified" means over this table --
above all the FIRST retention prune, which seals a boundary hash and roots all
later verification there. A break below that boundary becomes permanently
invisible afterwards, so the window to detect one closes when the prune runs.

WHY THE SELF-TEST CANNOT BE SKIPPED

A checker reporting "0 breaks" is indistinguishable from a checker that cannot
detect breaks at all. A link-only control cannot prove payload verification: a
control that mutates `prev_hash` is shaped exactly like the link check and cannot
reveal that digest recomputation is missing. That structural blind spot is why
this script separately mutates v2 and v3 payloads, a legacy v2 detail, the final
stored digest, and a link in in-memory copies of real rows. A hash version with
no live row (current writers emit only v3) has its controls run on a fixed,
independently encoded vector instead, and the output says so. It refuses to
print a verdict unless each control produces the exact new finding expected
from that mutation.

USAGE
    python3 scripts/verify-audit-chain.py [path-to-store.db]

Defaults to the deployed daemon's store. Opens strictly read-only: the URI
`mode=ro` fails loudly on an incomplete copy (missing -wal/-shm sidecars),
whereas a default open would silently create fresh sidecars and report a
truncated row count as though it were the whole table.

An unpruned chain must start at row 1 with predecessor `fed-audit-genesis`.
A pruned chain needs a checkpoint strictly before its first retained row and
with the same predecessor hash. Row IDs must increase, but need not be consecutive.
All link and checkpoint hashes are compared by normalized content.

Decisions are opaque strings: read_summary rows use the same v3 encoding as
individual events. Their JSON detail (including counts and minute) is hashed
verbatim, not parsed or reserialized by this independent verifier.
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import sqlite3
import sys
from typing import Callable, Mapping, NamedTuple, TypeVar, Union


def resolve_data_home(env: Mapping[str, str], platform: str) -> str:
    """Mirror the daemon's data-home order without consulting ambient env in tests."""
    if env.get("XDG_DATA_HOME"):
        return env["XDG_DATA_HOME"]
    if platform == "win32":
        if env.get("LOCALAPPDATA"):
            return env["LOCALAPPDATA"]
        if env.get("USERPROFILE"):
            return os.path.join(env["USERPROFILE"], "AppData", "Local")
    if env.get("HOME"):
        return os.path.join(env["HOME"], ".local", "share")
    raise ValueError("no data home: set XDG_DATA_HOME or pass an explicit store path")


def default_store(env: Mapping[str, str], platform: str) -> str:
    return os.path.join(resolve_data_home(env, platform), "cortexkit", "callosum", "store.db")


def data_home_self_test() -> None:
    """Exercise competing and empty variables without changing the process env."""
    env = {
        "XDG_DATA_HOME": "xdg",
        "LOCALAPPDATA": "local",
        "APPDATA": "roaming",
        "USERPROFILE": "profile",
        "HOME": "home",
    }
    cases = [
        (env, "win32", "xdg"),
        ({**env, "XDG_DATA_HOME": ""}, "win32", "local"),
        ({**env, "XDG_DATA_HOME": "", "LOCALAPPDATA": ""}, "win32",
         os.path.join("profile", "AppData", "Local")),
        ({"APPDATA": "roaming", "USERPROFILE": "", "HOME": "home"}, "win32",
         os.path.join("home", ".local", "share")),
        ({**env, "XDG_DATA_HOME": ""}, "linux", os.path.join("home", ".local", "share")),
        (env, "darwin", "xdg"),
    ]
    for values, platform, expected in cases:
        actual = resolve_data_home(values, platform)
        if actual != expected:
            raise RuntimeError(f"data-home precedence self-test failed: {actual!r} != {expected!r}")
    try:
        resolve_data_home({"XDG_DATA_HOME": "", "HOME": ""}, "win32")
    except ValueError:
        pass
    else:
        raise RuntimeError("data-home self-test failed: missing variables must not guess a path")
GENESIS = "fed-audit-genesis"

# The original columns in hash order. The two later columns are projected
# separately, using their migration defaults when reading a legacy snapshot.
BASE_COLUMNS = (
    "row_id, ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool, "
    "decision, outcome, duration_ms, prev_hash, row_hash"
)

class PayloadMismatch(NamedTuple):
    row_id: int
    computed: str
    stored: str


class LegacyDetailCorruption(NamedTuple):
    row_id: int
    hash_version: int


PayloadFinding = Union[PayloadMismatch, LegacyDetailCorruption]
LinkBreak = tuple[int, str, str]
Finding = TypeVar("Finding", bound=tuple[object, ...])

REQUIRED_SELF_TESTS = frozenset(
    {
        "v2 payload",
        "v3 payload",
        "v2 legacy detail",
        "final row_hash",
        "prev_hash link",
    }
)


class UnsupportedHashVersion(ValueError):
    """A row uses an encoding this verifier cannot independently reproduce."""

    def __init__(self, row_id: int, version: object) -> None:
        self.row_id = row_id
        self.version = version
        super().__init__(
            f"row_id {row_id} uses unsupported hash_version {version!r}"
        )


def feed(digest: "hashlib._Hash", part: str) -> None:
    """Feed one UTF-8 string with its little-endian byte length prefix."""
    encoded = part.encode("utf-8")
    digest.update(len(encoded).to_bytes(8, "little"))
    digest.update(encoded)


def feed_option(digest: "hashlib._Hash", value: str | None) -> None:
    """Feed an optional string using the frozen presence-tagged encoding."""
    if value is None:
        feed(digest, "0")
    else:
        feed(digest, "1")
        feed(digest, value)


def compute_row_hash(row: tuple) -> str:
    """Independently recompute one fed_audit row's versioned digest."""
    row_id = row[0]
    version = row[12]
    if type(version) is not int or version not in (1, 2, 3):
        raise UnsupportedHashVersion(row_id, version)

    digest = hashlib.sha256()
    feed(digest, normalize_hash(row[10]))
    feed(digest, str(row[1]))
    feed(digest, row[2])
    feed(digest, row[3])
    feed(digest, str(row[4]))
    feed(digest, row[5])
    feed(digest, row[6])
    feed(digest, row[7])

    outcome = row[8]
    duration_ms = None if row[9] is None else str(row[9])
    if version == 1:
        feed(digest, outcome or "")
        feed(digest, duration_ms or "")
    else:
        feed(digest, str(version))
        feed_option(digest, outcome)
        feed_option(digest, duration_ms)
        if version == 3:
            feed_option(digest, row[13])

    return digest.hexdigest()


def walk(
    rows: list[tuple],
) -> tuple[
    int,
    int | None,
    int | None,
    list[LinkBreak],
    list[PayloadFinding],
]:
    """Recompute every digest and independently check every stored link.

    Returns the row count and span followed by distinct link-break and payload-
    mismatch findings. Link continuity still compares stored values; digest
    recomputation adds the content check without substituting for that check.
    """
    previous_row_hash = None
    count = 0
    first = None
    last = None
    link_breaks: list[LinkBreak] = []
    payload_mismatches: list[PayloadFinding] = []
    for row in rows:
        row_id, prev_of_row, stored_row_hash = row[0], row[10], row[11]
        if first is None:
            first = row_id
        if last is not None and row_id <= last:
            link_breaks.append((row_id, f"row_id > {last}", f"row_id {row_id}"))
        last = row_id
        if previous_row_hash is not None and normalize_hash(prev_of_row) != normalize_hash(previous_row_hash):
            link_breaks.append(
                (
                    row_id,
                    normalize_hash(previous_row_hash),
                    normalize_hash(prev_of_row),
                )
            )

        if row[12] in (1, 2) and row[13] is not None:
            payload_mismatches.append(LegacyDetailCorruption(row_id, row[12]))

        computed_row_hash = compute_row_hash(row)
        normalized_stored_hash = normalize_hash(stored_row_hash)
        if normalized_stored_hash != computed_row_hash:
            payload_mismatches.append(
                PayloadMismatch(row_id, computed_row_hash, normalized_stored_hash)
            )

        previous_row_hash = stored_row_hash
        count += 1
    return count, first, last, link_breaks, payload_mismatches


def normalize_hash(value: str | bytes) -> str:
    """Compare hash values by content, regardless of SQLite's storage class."""
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        # SQLite stores checkpoint seals as BLOBs but retained-row links as TEXT.
        # SQLite's `=` treats those classes as different even when their bytes match,
        # so decode the BLOB before comparing the two independently read values.
        return value.decode("utf-8", errors="replace")
    raise TypeError(f"unexpected hash storage type: {type(value).__name__}")


def read_only_uri(path: str) -> str:
    """Build a read-only SQLite URI that keeps every character of the path.

    Pasting the raw path into `file:...` lets a `?` or `#` in a directory name
    end the path early, and SQLite then opens (or creates) a different file.
    `as_uri()` percent-encodes those characters and yields `file:///C:/...` on
    Windows, which SQLite also accepts.
    """
    return pathlib.Path(path).resolve().as_uri() + "?mode=ro"


def read_store(path: str) -> tuple[list[tuple], tuple[int, str | bytes] | None]:
    db = sqlite3.connect(read_only_uri(path), uri=True)
    try:
        # Keep the checkpoint and row walk on one read snapshot while the daemon
        # may be appending or pruning in another connection.
        db.execute("BEGIN")
        try:
            checkpoint = db.execute(
                "SELECT sealed_row_id, sealed_row_hash "
                "FROM fed_audit_checkpoint WHERE id = 1"
            ).fetchone()
        except sqlite3.OperationalError as error:
            if "no such table: fed_audit_checkpoint" not in str(error):
                raise
            # Older stores may predate the checkpoint table; that is equivalent
            # to a store whose checkpoint row has never been created.
            checkpoint = None
        columns = {row[1] for row in db.execute("PRAGMA table_info(fed_audit)")}
        version = "hash_version" if "hash_version" in columns else "1 AS hash_version"
        detail = "detail" if "detail" in columns else "NULL AS detail"
        rows = db.execute(
            f"SELECT {BASE_COLUMNS}, {version}, {detail} FROM fed_audit ORDER BY row_id ASC"
        ).fetchall()
        return rows, checkpoint
    finally:
        db.close()


def read_rows(path: str) -> list[tuple]:
    rows, _ = read_store(path)
    return rows


def checkpoint_seam_ok(
    checkpoint: tuple[int, str | bytes] | None, rows: list[tuple]
) -> bool:
    """Return whether a checkpoint seal reaches the first retained row."""
    if not rows:
        return True
    if checkpoint is None:
        return rows[0][0] == 1 and normalize_hash(rows[0][10]) == GENESIS
    sealed_row_id, sealed_row_hash = checkpoint
    first_retained_prev_hash = rows[0][10]
    return (0 < sealed_row_id < rows[0][0]
            and normalize_hash(sealed_row_hash) == normalize_hash(first_retained_prev_hash))


def fixed_vectors() -> list[tuple]:
    """Return a two-row chain, one hash_version 2 row then one version 3 row.

    The digests were encoded independently of `compute_row_hash`, so these rows
    check the hasher instead of agreeing with it. The v2 row has NULL detail,
    as every genuine v2 row must.
    """
    a = (1, 1000, "fp", "inc", 1, "stub", "read", "allowed", "response", 42,
         GENESIS, "761e61277d663c90865a5252b4248e0b1e64c3cc5acb176dab3a9550df9c383b", 2, None)
    b = (2, 1000, "fp", "inc", 2, "stub", "read", "allowed", "response", 42,
         a[11], "6ef78b883629ecd4a97135144f6f6d88e726c15dc0ec424cc128f2896c76246f", 3, None)
    return [a, b]


def boundary_self_test() -> None:
    """Exercise starting boundaries with independently encoded fixed vectors."""
    a, b = fixed_vectors()
    bad_genesis = tuple(list(a[:10]) + ["not-genesis"] + list(a[11:]))
    blob_a = tuple(list(a[:11]) + [a[11].encode()] + list(a[12:]))
    controls = {
        "intact independent vector": walk([a, b])[3:] == ([], []),
        "genesis": checkpoint_seam_ok(None, [a]),
        "wrong genesis refused": not checkpoint_seam_ok(None, [bad_genesis]),
        "front truncation refused": not checkpoint_seam_ok(None, [b]),
        "matching checkpoint": checkpoint_seam_ok((1, a[11].encode()), [b]),
        "postdated checkpoint refused": not checkpoint_seam_ok((999, a[11]), [b]),
        "equivalent storage classes": walk([blob_a, b])[3:] == ([], []),
        "reversed ids refused": bool(walk([a, b, a])[3]),
    }
    failed = [name for name, passed in controls.items() if not passed]
    if failed:
        print(f"BOUNDARY SELF-TEST FAILED: {failed}; REFUSING TO REPORT", file=sys.stderr)
        raise SystemExit(2)
    print(f"boundary self-test: OK ({len(controls)} independent controls)")


def seam_self_test(
    checkpoint: tuple[int, str | bytes] | None, rows: list[tuple]
) -> None:
    """Prove the seam checker rejects a seal corrupted in an in-memory copy."""
    if checkpoint is None:
        print("seam self-test : SKIPPED (no checkpoint row to corrupt)")
        return
    if not rows:
        print("seam self-test : SKIPPED (no retained row to anchor the seam)")
        return

    first_retained_prev_hash = normalize_hash(rows[0][10])
    # Build the uncorrupted matching seal using the checkpoint's original storage
    # type, so the test covers BLOB-versus-TEXT normalization before corruption.
    if isinstance(checkpoint[1], bytes):
        matching_seal = first_retained_prev_hash.encode("utf-8")
        corrupted_seal = bytes(len(matching_seal))
        if corrupted_seal == matching_seal:
            corrupted_seal = bytes([255]) + matching_seal[1:]
    else:
        matching_seal = first_retained_prev_hash
        corrupted_seal = chr(0) * len(matching_seal)
        if corrupted_seal == matching_seal:
            corrupted_seal = chr(1) + matching_seal[1:]

    control = (rows[0][0] - 1, matching_seal)
    corrupted = (rows[0][0] - 1, corrupted_seal)
    if not checkpoint_seam_ok(control, rows) or checkpoint_seam_ok(corrupted, rows):
        print("SEAM SELF-TEST FAILED: corrupted seal was not rejected", file=sys.stderr)
        print("REFUSING TO REPORT: seam detection unproven", file=sys.stderr)
        raise SystemExit(2)
    print("seam self-test : OK (an injected seal mismatch was detected)")


def describe_payload_mismatch(finding: PayloadFinding) -> str:
    if isinstance(finding, LegacyDetailCorruption):
        return (
            f"LEGACY DETAIL CORRUPTION at row_id {finding.row_id}: "
            f"hash_version {finding.hash_version} cannot carry detail"
        )
    return (
        f"PAYLOAD MISMATCH at row_id {finding.row_id}: "
        f"stored row_hash {finding.stored} != computed {finding.computed}"
    )


def describe_link_break(finding: LinkBreak) -> str:
    row_id, expected, actual = finding
    return (
        f"LINK BREAK at row_id {row_id}: "
        f"prev_hash {actual} != previous row_hash {expected}"
    )


def corrupted_hash(value: str | bytes, *other_forbidden: str) -> str | bytes:
    """Return a different digest-shaped value while preserving storage class."""
    forbidden = {normalize_hash(value), *other_forbidden}
    replacement = next(
        candidate * 64
        for candidate in ("0", "f", "a")
        if candidate * 64 not in forbidden
    )
    if isinstance(value, bytes):
        return replacement.encode("utf-8")
    return replacement


def require_exact_new_finding(
    label: str,
    findings: list[Finding],
    baseline_findings: list[Finding],
    expected: Finding,
    describe: Callable[[Finding], str],
) -> None:
    """Require a control mutation to add exactly its expected assertion."""
    newly_seen = set(findings) - set(baseline_findings)
    if newly_seen != {expected}:
        print(
            f"SELF-TEST FAILED ({label}): expected exactly "
            f"{describe(expected)}; newly reported {sorted(newly_seen)!r}",
            file=sys.stderr,
        )
        print("REFUSING TO REPORT: detection unproven", file=sys.stderr)
        raise SystemExit(2)
    print(f"self-test {label}: OK ({describe(expected)})")


def require_all_self_tests(proven: set[str]) -> None:
    """Refuse a verdict unless every mandatory self-test ran successfully."""
    missing = REQUIRED_SELF_TESTS - proven
    if missing:
        print(
            f"SELF-TEST FAILED: required controls did not run: {sorted(missing)!r}",
            file=sys.stderr,
        )
        print("REFUSING TO REPORT: detection unproven", file=sys.stderr)
        raise SystemExit(2)


def self_test(
    rows: list[tuple],
    baseline_link_breaks: list[LinkBreak],
    baseline_payload_mismatches: list[PayloadFinding],
) -> None:
    """Prove every required finding path using in-memory copies of real rows.

    A hash version with no live row is proven on the fixed vectors instead.

    Findings are compared with the baseline by their full assertion, not merely
    row ID. A genuine pre-existing finding therefore remains reportable and
    cannot cause a control at the same row to suppress the final verdict.
    """
    if len(rows) < 3:
        print(
            "SELF-TEST SKIPPED: fewer than 3 rows, controls cannot be exercised",
            file=sys.stderr,
        )
        print("REFUSING TO REPORT: detection unproven", file=sys.stderr)
        raise SystemExit(2)

    # The writers emit only hash_version 3 now, so a fresh store, or one whose
    # older rows were pruned, has no v2 row to mutate. The v2 hashing path still
    # has to be proven, because a store copied from before that switch carries
    # v2 rows. When a version has no live row, its controls run on the fixed
    # vectors instead of refusing: refusing there made the verifier unusable on
    # every current store, and a version with no live rows has nothing to verify.
    vectors = fixed_vectors()
    _, _, _, vector_links, vector_payloads = walk(vectors)
    if vector_links or vector_payloads:
        print(
            "SELF-TEST FAILED: the fixed v2/v3 vectors no longer verify: "
            f"{vector_links + vector_payloads!r}",
            file=sys.stderr,
        )
        print("REFUSING TO REPORT: detection unproven", file=sys.stderr)
        raise SystemExit(2)

    def is_version_row(row: tuple, version: int) -> bool:
        # A v2 control needs NULL detail: mutating detail is the legacy control.
        return row[12] == version and (version != 2 or row[13] is None)

    # For each version: the rows to mutate, the index of the target row, the
    # findings those rows already produce, and where the rows came from.
    sources: dict[int, tuple[list[tuple], int, list[PayloadFinding], str]] = {}
    for version in (2, 3):
        live_index = next(
            (i for i, row in enumerate(rows) if is_version_row(row, version)), None
        )
        if live_index is not None:
            sources[version] = (rows, live_index, baseline_payload_mismatches, "live row")
            continue
        vector_index = next(
            i for i, row in enumerate(vectors) if is_version_row(row, version)
        )
        sources[version] = (vectors, vector_index, vector_payloads, "fixed vector")
        print(
            f"self-test v{version}: no hash_version {version} row in this store; "
            f"its controls run on a fixed vector"
        )

    proven: set[str] = set()
    for version in (2, 3):
        source_rows, target_index, baseline, origin = sources[version]
        mutated = list(source_rows)
        changed = list(mutated[target_index])
        changed[7] = f"{changed[7]}:SELF_TEST_MUTATION"
        changed_row = tuple(changed)
        mutated[target_index] = changed_row

        _, _, _, _, payload_mismatches = walk(mutated)
        expected = PayloadMismatch(
            changed[0],
            compute_row_hash(changed_row),
            normalize_hash(changed[11]),
        )
        require_exact_new_finding(
            f"v{version} payload, {origin}",
            payload_mismatches,
            baseline,
            expected,
            describe_payload_mismatch,
        )
        proven.add(f"v{version} payload")

    source_rows, v2_detail_index, baseline, origin = sources[2]
    mutated = list(source_rows)
    changed = list(mutated[v2_detail_index])
    changed[13] = "SELF_TEST_LEGACY_DETAIL"
    mutated[v2_detail_index] = tuple(changed)

    _, _, _, _, payload_mismatches = walk(mutated)
    expected_legacy_detail = LegacyDetailCorruption(changed[0], 2)
    require_exact_new_finding(
        f"v2 legacy detail, {origin}",
        payload_mismatches,
        baseline,
        expected_legacy_detail,
        describe_payload_mismatch,
    )
    proven.add("v2 legacy detail")

    final_index = len(rows) - 1
    mutated = list(rows)
    changed = list(mutated[final_index])
    computed_final_hash = compute_row_hash(tuple(changed))
    changed[11] = corrupted_hash(changed[11], computed_final_hash)
    changed_row = tuple(changed)
    mutated[final_index] = changed_row

    _, _, _, _, payload_mismatches = walk(mutated)
    expected_final = PayloadMismatch(
        changed[0],
        computed_final_hash,
        normalize_hash(changed[11]),
    )
    require_exact_new_finding(
        "final row_hash",
        payload_mismatches,
        baseline_payload_mismatches,
        expected_final,
        describe_payload_mismatch,
    )
    proven.add("final row_hash")

    target_index = len(rows) // 2
    mutated = list(rows)
    changed = list(mutated[target_index])
    expected_previous_hash = normalize_hash(rows[target_index - 1][11])
    changed[10] = corrupted_hash(changed[10], expected_previous_hash)
    mutated[target_index] = tuple(changed)

    _, _, _, link_breaks, _ = walk(mutated)
    expected_link: LinkBreak = (
        changed[0],
        expected_previous_hash,
        normalize_hash(changed[10]),
    )
    require_exact_new_finding(
        "prev_hash link",
        link_breaks,
        baseline_link_breaks,
        expected_link,
        describe_link_break,
    )
    proven.add("prev_hash link")
    require_all_self_tests(proven)


def main() -> None:
    data_home_self_test()
    if len(sys.argv) > 1 and sys.argv[1] == "--self-test-data-home":
        print("data-home self-test: 7 cases passed")
        return
    try:
        path = sys.argv[1] if len(sys.argv) > 1 else default_store(os.environ, sys.platform)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(2) from error
    print(f"store path   : {path}", flush=True)
    if not os.path.exists(path):
        print(f"no store at {path}", file=sys.stderr)
        raise SystemExit(2)

    rows, checkpoint = read_store(path)

    # Establish the real findings first. Each control then compares its result
    # only with this baseline, so an existing break cannot silence the verifier.
    try:
        count, first, last, link_breaks, payload_mismatches = walk(rows)
    except UnsupportedHashVersion as error:
        print(f"UNSUPPORTED HASH VERSION: {error}", file=sys.stderr)
        raise SystemExit(1) from error

    boundary_self_test()
    self_test(rows, link_breaks, payload_mismatches)
    seam_self_test(checkpoint, rows)

    print(f"rows walked  : {count} (row_id {first}..{last})")

    # A prune leaves min(row_id) above 1 and roots verification at the seal.
    # Reported rather than judged: after the first prune, first > 1 is correct.
    if checkpoint is not None and first is not None and first > checkpoint[0]:
        print(f"note         : chain starts at {first}, consistent with a completed prune")

    seam_break = not checkpoint_seam_ok(checkpoint, rows)
    if checkpoint is None:
        print("genesis boundary: " + ("BREAK (missing checkpoint or wrong genesis)" if seam_break else "OK"))
    elif seam_break:
        print(
            f"CHECKPOINT SEAM BREAK: seal row_id {checkpoint[0]} does not match "
            f"first retained row_id {first}"
        )
    else:
        print(
            f"checkpoint seam: OK (seal row_id {checkpoint[0]} -> "
            f"first retained row_id {first})"
        )

    if payload_mismatches:
        first_payload_rows = [finding[0] for finding in payload_mismatches[:5]]
        print(
            f"PAYLOAD MISMATCHES: {len(payload_mismatches)} -- "
            f"first at {first_payload_rows}"
        )
        legacy_detail_rows = [
            finding.row_id
            for finding in payload_mismatches
            if isinstance(finding, LegacyDetailCorruption)
        ]
        if legacy_detail_rows:
            print(
                f"LEGACY DETAIL CORRUPTION: {len(legacy_detail_rows)} -- "
                f"first at {legacy_detail_rows[:5]}"
            )
    else:
        print("payload mismatches: 0")

    if link_breaks:
        first_link_rows = [finding[0] for finding in link_breaks[:5]]
        print(
            f"LINK BREAKS  : {len(link_breaks)} -- first at {first_link_rows}"
        )
    else:
        print("link breaks  : 0")

    if payload_mismatches or link_breaks or seam_break:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
