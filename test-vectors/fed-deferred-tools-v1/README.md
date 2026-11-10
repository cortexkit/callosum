# Deferred-call tool vectors v1

These local ToolProvider vectors complement the separate `fed-deferred-v1`
fed-wire set. `tools.jsonl` contains submit, status and cancel requests/replies,
unknown replies, every typed submit refusal, and the key-sorted SHA-256 receipt
digest. The fed-module test generates bodies with the production strict direct-
call canonicalizers and replies with the production tool reply builders.

Regenerate on Linux (return both generated paths to the checkout):

```sh
CALLOSUM_GENERATE_DEFERRED_TOOL_VECTORS=1 cargo test --locked -p fed-module --lib deferred_submit_tool_vectors_match_production_builders
```

Return paths: `test-vectors/fed-deferred-tools-v1/tools.jsonl` and
`test-vectors/fed-deferred-tools-v1/SHA256SUMS`. Then update the three file pins
in `test-vectors/scan-vendored-ids.py` and verify without the environment variable:

```sh
cargo test --locked -p fed-module --lib deferred_submit_tool_vectors_match_production_builders
python3 test-vectors/scan-vendored-ids.py
```

The fixed ids, module and operation names are synthetic fixtures, not live
identities. A published version is immutable; publish later changes as a new
version rather than rewriting a tagged set.
