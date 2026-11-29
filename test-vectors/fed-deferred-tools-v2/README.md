# Deferred-call tool vectors v2

Callosum retired waiting calls and these tools; the vectors and regeneration instructions below are historical.

These local ToolProvider vectors complement the separate `fed-deferred-v1`
fed-wire set. Version 2 uses the model-safe names `federation_call_when_online`,
`federation_call_status` and `federation_call_cancel`. The immutable v1 set is
retained by the `fed-deferred-tools-v1.0` tag, not in the current tree.

`tools.jsonl` contains submit, status and cancel requests/replies, unknown
replies, every typed submit refusal, the key-sorted SHA-256 receipt digest,
and the origin-local `fed_peer_away` deferrable-operation hint. The fed-module
test uses the production direct-call body builders, key-sorted receipt digest
builder, tool reply builders, and persisted-catalog translation and error-detail
decorator for the away hint.

Regenerate on Linux (return both generated paths to the checkout):

```sh
CALLOSUM_GENERATE_DEFERRED_TOOL_VECTORS=1 cargo test --locked -p fed-module --lib deferred_submit_tool_vectors_match_production_builders
```

Return paths: `test-vectors/fed-deferred-tools-v2/tools.jsonl` and
`test-vectors/fed-deferred-tools-v2/SHA256SUMS`. Then update the three file pins
in `test-vectors/scan-vendored-ids.py` and verify without the environment variable:

```sh
cargo test --locked -p fed-module --lib deferred_submit_tool_vectors_match_production_builders
python3 test-vectors/scan-vendored-ids.py
```

The fixed ids, module and operation names are synthetic fixtures, not live
identities. A published version is immutable; publish later changes as a new
version rather than rewriting a tagged set.
