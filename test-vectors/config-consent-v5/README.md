# Config consent v5

These fixtures are generated from Callosum's production consent filing code.
Identities, plans and keys are invented; the signing key is public test material.
Published v4 files remain unchanged. The v4 filing cases are retained unchanged
in v5, and `statements.json` and `key-operations.json` are byte-identical to v4
(their internal versions remain those of the original publication). See the v4
README for the signed statement format, card sections and decline-only rules.

## Filing and display

`filings.json` contains each input `daemon_plan` and its production
`consent.request` parameters. The new cases cover a nested JSON object with an
array, a JSON boolean, a string-or-number setting changing to a fraction, and
number layouts. JSON-kind is a schema property; the daemon's recorded change
contains the value, not its schema annotation. In the number-layout case the
input literals include `1e3` and `1.10`; JSON serialization may use different
spellings for the same double. Each plan digest and card is generated from the
actual typed request. A separate test verifies that a 4097-byte JSON object is
refused with `approval_surface_unavailable`, without calling Cingulate.

`display.json` maps each case name to JSON pointers relative to that case in
`filings.json`, with the expected display string for every number inside an
`old` or `new` card value, including nested values. Empty objects mean there
are no such numbers. Pointers escape `~` and `/` per RFC 6901. Display numbers
using RFC 8785 (JCS), the ECMAScript `Number.prototype.toString` layout: for
example `1000`, `1.1`, `0.000001`, `1e-7` and `-0.5`. Formatting tests also
pin `1e+21`, the smallest positive double, and the largest finite double.
The daemon's digest rejects integer-valued doubles whose magnitude exceeds
9007199254740991, so `1e21` cannot reach a card; the number-layout case
includes the largest accepted positive integer instead.

## Regeneration

From the repository root, use a writable, untracked output directory:

```sh
UPDATE_CONFIG_CONSENT_VECTORS=1 CONFIG_CONSENT_VECTOR_OUTPUT_DIR="$PWD/vector-output" cargo test --locked -p fed-module --lib config_consent::tests::filing_vectors_match_production
```

Copy `filings.json` and `display.json` from that directory into this folder.
Copy `statements.json` and `key-operations.json` byte-for-byte from v4; do not
regenerate or renumber them. Refresh `SHA256SUMS` over the README and four JSON
files, then update this version's pins in `test-vectors/scan-vendored-ids.py`.
Without `UPDATE_CONFIG_CONSENT_VECTORS`, the test compares both generated files
with the published bytes. The checksum test also checks the frozen v4 corpus.
