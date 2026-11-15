# Config consent v4

These samples are generated from callosum's production consent mapping. All
identities, plans and keys are invented. The signing key is public test
material, never a real phone key. Published v2 and v3 bytes remain unchanged.

## Signed statements and key operations

`statements.json` and `key-operations.json` are byte-identical copies of v3,
including their vector version numbers. Only the filing mapping changes in
v4; neither the statement format nor the key operations change. The checksum
test asserts those exact bytes, not only equivalent JSON values.

Statements still use `ck-config-consent/v3`: RFC 8785 (JCS) canonical JSON,
signed as exact bytes with DER ECDSA P-256 (SHA-256 inside). The required
string members are `v`, `computer`, `device_fingerprint`, `pairing_id`,
`elicitation_id`, `round`, `plan_digest`, `base_revision`, `decision`, and
`issued_at_ms`. Rounds are zero-based; an absent card round means `"0"`.
The verifier checks `parse`, `computer`, `binding`, `round`, `device`, `key`,
`signature`, `time`, and `decision` in that order. See the unchanged v3
README for the complete statement and key-operation conventions.

## Phone filing examples

`filings.json` contains exact `consent.request` params from production
`filing_params`, alongside each input `daemon_plan`. Cases cover a plain
change, every typed section, program-only, layer-file-only, rollback,
unknown transition, each program-change flag independently, a flag-only
manifest without an origin, and `route_rebind`.

Inputs use recorded values, path-tagged policies, map-keyed program inputs,
and the daemon's map of module transitions. `previous`, `snapshot`, and
`reviewed_programs` bind the plan digest but never appear in the card.
Rollback program rows retain `module_id`, `input`, `approved_then`, and
`on_disk_now`; the daemon's explanatory `reason` is omitted. Both values
use the same recorded-value sanitiser and size bounds as change rows.
Nonempty rollback program detail on a change plan remains under
`other_sections.apply_plan.rollback_programs`, Decline-only.

The true-only flags `program_changed_since_target` and
`program_changed_since_active` are typed launch-manifest members. `origin`
is optional and `programs` may be empty, but every entry needs a program or
a true flag. An unrecognised member or a flag that is not exactly true
preserves the whole manifest under its original module key in
`other_sections.launch_manifests`. Development origins stay Decline-only.

An unknown transition is not sent in typed `apply.modules`: the complete
daemon module entry stays under
`other_sections.apply_plan.module_transitions.<module_id>`. Required typed
`apply` remains present. The phone must keep cards with any `other_sections`
Decline-only. Unknown policy rows remain an array under
`other_sections.policy_changes`. `next_supervision` still maps to
`next_start`; `route_rebind` is now a typed transition. Any exceeded card
bound prevents filing the entire plan; values and lists are never truncated.

Conformance tests use Cingulate tag `config-plan-vectors-v3`, commit
`2685ae5648023f520b577cee9136275a816e543d`, vendored byte-for-byte in
`config-plan-v3/`. Positive typed card bodies match after substituting only
the real request digest and revision. Callosum's `binding` separately carries
the correlation, plan digest, base revision, and daemon input vector used to
verify the answer. The v3 filing sample already uses an array for unknown policies,
so it needs no shape exception. The invalid typed unknown-transition sample
is tested through callosum's raw fallback instead. The layer-file test input
follows `config-plan-v3/layer-file-only.json`, which matches the row the daemon
emits from subc-daemon 0.47.2, and never carries file contents.
All v2 conformance cases remain covered,
including their existing raw-policy and unknown-transition exceptions.

## Regeneration

Run this from the repository root. `--locked` keeps Cargo from rewriting
`Cargo.lock`, and `CONFIG_CONSENT_VECTOR_OUTPUT_DIR` names a writable,
untracked directory to receive `filings.json`:

```sh
UPDATE_CONFIG_CONSENT_VECTORS=1 CONFIG_CONSENT_VECTOR_OUTPUT_DIR="$PWD/vector-output" cargo test --locked -p fed-module --lib config_consent::tests::filing_vectors_match_production
```

Copy `statements.json` and `key-operations.json` byte-for-byte from v3; do not
regenerate or renumber them. Refresh SHA256SUMS over `README.md`,
`filings.json`, `key-operations.json`, and `statements.json`, then update the
scanner's v4 pins. Without `UPDATE_CONFIG_CONSENT_VECTORS`, the production comparison
test checks the published filing bytes. The checksum test also verifies
the unchanged v2/v3 corpora and the vendored Cingulate v2/v3 samples.
