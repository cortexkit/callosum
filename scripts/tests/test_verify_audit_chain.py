#!/usr/bin/env python3
import hashlib
import importlib.util
from pathlib import Path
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
    fields = [previous, "1000", "fp", "inc", str(row_id), "stub", "read", "allowed",
              str(version), "1", "response", "1", "42"]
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
