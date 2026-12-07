#!/usr/bin/env python3
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import sqlite3
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "audit_verifier", Path(__file__).resolve().parents[1] / "verify-audit-chain.py"
)
assert SPEC is not None and SPEC.loader is not None
verifier = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verifier)
GENESIS = "fed-audit-genesis"


def encoded_row(row_id, previous, version=3):
    # Encode the frozen schema independently: never call the verifier's hasher.
    fields = [previous, "1000", "fp", "inc", str(row_id), "stub", "read", "allowed"]
    if version == 1:
        fields += ["response", "42"]
    else:
        fields += [str(version), "1", "response", "1", "42"]
    if version == 3:
        fields += ["0"]
    encoded = b"".join(len(part.encode()).to_bytes(8, "little") + part.encode()
                       for part in fields)
    digest = hashlib.sha256(encoded).hexdigest()
    return (row_id, 1000, "fp", "inc", row_id, "stub", "read", "allowed",
            "response", 42, previous, digest, version, None)


def chain():
    a = encoded_row(1, GENESIS, 2)
    b = encoded_row(2, a[11])
    return [a, b, encoded_row(3, b[11])]


class AuditBoundaries(unittest.TestCase):
    def test_summary_counts_are_verified_in_a_mixed_chain(self):
        first = encoded_row(1, GENESIS, 2)
        detail = '{"minute_start_unix_ms":60000,"call_count":4000,"error_count":0}'
        fields = [first[11], "60000", "phone", "", "0", "notes", "read",
                  "read_summary", "3", "1", "response", "0", "1", detail]
        encoded = b"".join(len(part.encode()).to_bytes(8, "little") + part.encode()
                           for part in fields)
        summary = (2, 60000, "phone", "", 0, "notes", "read", "read_summary",
                   "response", None, first[11], hashlib.sha256(encoded).hexdigest(), 3, detail)
        last = encoded_row(3, summary[11])
        self.assertEqual(verifier.walk([first, summary, last])[3:], ([], []))
        corrupted = list(summary)
        corrupted[13] = detail.replace("4000", "4001")
        self.assertEqual(len(verifier.walk([first, tuple(corrupted), last])[4]), 1)

    def test_front_truncation_requires_checkpoint(self):
        rows = chain()
        self.assertFalse(verifier.checkpoint_seam_ok(None, rows[1:]),
                         "front truncation requires a checkpoint")
        self.assertTrue(verifier.checkpoint_seam_ok((1, rows[0][11]), rows[1:]))
        self.assertFalse(verifier.checkpoint_seam_ok(None, [encoded_row(2, GENESIS)]),
                         "front truncation still needs a checkpoint after rehashing")

    def test_first_predecessor_must_be_genesis(self):
        rows = [encoded_row(1, "not-genesis")]
        self.assertFalse(verifier.checkpoint_seam_ok(None, rows),
                         "first predecessor must be genesis")
        self.assertTrue(verifier.checkpoint_seam_ok(None, chain()))

    def test_checkpoint_cannot_postdate_retained_row(self):
        rows = chain()[1:]
        self.assertFalse(verifier.checkpoint_seam_ok((999, rows[0][10]), rows),
                         "checkpoint must precede retained row")
        self.assertFalse(verifier.checkpoint_seam_ok((2, rows[0][10]), rows))
        self.assertTrue(verifier.checkpoint_seam_ok((1, rows[0][10].encode()), rows))

    def test_equivalent_blob_text_links_match(self):
        rows = chain()
        changed = list(rows[0])
        changed[11] = changed[11].encode()
        rows[0] = tuple(changed)
        result = verifier.walk(rows)
        self.assertEqual(result[3:], ([], []), "equivalent BLOB/TEXT links must match")

    def test_valid_gaps_but_not_reversed_ids(self):
        a = encoded_row(1, GENESIS, 2)
        b = encoded_row(4, a[11])
        self.assertEqual(verifier.walk([a, b])[3:], ([], []))
        reversed_id = encoded_row(1, b[11])
        self.assertTrue(verifier.walk([a, b, reversed_id])[3],
                        "row ids must increase strictly")

    def test_independent_payload_and_link_controls(self):
        rows = chain()
        self.assertEqual(verifier.walk(rows)[3:], ([], []))
        changed = list(rows[1])
        changed[7] = "corrupt"
        self.assertEqual(len(verifier.walk([rows[0], tuple(changed), rows[2]])[4]), 1)
        changed = list(rows[1])
        changed[10] = "corrupt"
        self.assertEqual(len(verifier.walk([rows[0], tuple(changed), rows[2]])[3]), 1)


def run_self_test(rows):
    """Run the mandatory controls on a clean chain; return (exit code, output)."""
    output = io.StringIO()
    findings = verifier.walk(rows)
    try:
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            verifier.self_test(rows, findings[3], findings[4])
    except SystemExit as error:
        return error.code, output.getvalue()
    return 0, output.getvalue()


def chain_of(versions):
    rows = []
    previous = GENESIS
    for row_id, version in enumerate(versions, start=1):
        rows.append(encoded_row(row_id, previous, version))
        previous = rows[-1][11]
    return rows


class SelfTestByVersion(unittest.TestCase):
    def test_v3_only_store_is_verified(self):
        # Current writers emit only hash_version 3, so this is every fresh store.
        code, output = run_self_test(chain_of([3, 3, 3]))
        self.assertEqual(code, 0, "self_test refused a v3-only store:\n" + output)
        self.assertIn("no hash_version 2 row in this store", output)
        self.assertIn("self-test v2 payload, fixed vector: OK", output)
        self.assertIn("self-test v2 legacy detail, fixed vector: OK", output)
        self.assertIn("self-test v3 payload, live row: OK", output)

    def test_v2_only_store_is_verified(self):
        code, output = run_self_test(chain_of([2, 2, 2]))
        self.assertEqual(code, 0, "self_test refused a v2-only store:\n" + output)
        self.assertIn("self-test v2 payload, live row: OK", output)
        self.assertIn("self-test v3 payload, fixed vector: OK", output)

    def test_mixed_store_uses_live_rows_for_every_version(self):
        code, output = run_self_test(chain_of([2, 3, 3]))
        self.assertEqual(code, 0, output)
        self.assertNotIn("fixed vector", output)

    def test_too_few_rows_still_refuses(self):
        code, _ = run_self_test(chain_of([3, 3]))
        self.assertEqual(code, 2)


class ReadOnlyOpen(unittest.TestCase):
    def test_missing_legacy_audit_columns_keep_original_hashes(self):
        for version in (1, 2):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "store.db"
                expected = encoded_row(1, GENESIS, version)
                columns = (
                    "row_id INTEGER PRIMARY KEY, ts_unix_ms, peer_fingerprint, "
                    "incarnation, seq, module, tool, decision, outcome, duration_ms, "
                    "prev_hash, row_hash"
                )
                if version == 2:
                    columns += ", hash_version INTEGER NOT NULL DEFAULT 1"
                stored = expected[:11 + version]
                with contextlib.closing(sqlite3.connect(path)) as connection:
                    connection.execute(f"CREATE TABLE fed_audit ({columns})")
                    connection.execute(
                        "INSERT INTO fed_audit VALUES (" + ",".join("?" * len(stored)) + ")",
                        stored,
                    )
                    connection.commit()
                read, checkpoint = verifier.read_store(str(path))
                self.assertEqual(read, [expected])
                self.assertIsNone(checkpoint)
                self.assertEqual(verifier.walk(read), (1, 1, 1, [], []))

    def test_store_path_with_uri_metacharacters_is_read(self):
        # A '#' or '%' in the path must not cut the URI short or decode into a
        # different name, which would open (or create) some other file. ('?' is
        # just as harmful but cannot appear in a Windows file name.)
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory) / "copy #1 %3F"
            folder.mkdir()
            path = folder / "store.db"
            rows = chain_of([3, 3, 3])
            with contextlib.closing(sqlite3.connect(path)) as db:
                db.execute(
                    "CREATE TABLE fed_audit (row_id INTEGER PRIMARY KEY, ts_unix_ms, "
                    "peer_fingerprint, incarnation, seq, module, tool, decision, outcome, "
                    "duration_ms, prev_hash, row_hash, hash_version, detail)"
                )
                db.executemany("INSERT INTO fed_audit VALUES (" + ",".join("?" * 14) + ")", rows)
                db.commit()
            try:
                read, checkpoint = verifier.read_store(str(path))
            except sqlite3.Error as error:
                self.fail(f"read-only open lost part of the path: {error}")
            self.assertEqual(read, rows, "read-only open lost part of the path")
            self.assertIsNone(checkpoint)
            self.assertEqual(sorted(p.name for p in folder.iterdir()), ["store.db"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
