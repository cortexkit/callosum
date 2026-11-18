# Call origin v1

`calls.jsonl` contains byte-exact call frames built by the production wire
encoder. Each row gives the negotiated feature state, decoded header and body,
encoded frame, and expected result of origin and claim validation. Cases cover
principal-only calls, portable project keys, run and flow claims with and
without the negotiated fields, and admission refusals. A refusal leaves the
session open. `SHA256SUMS` pins the generated JSONL file.

Verify with:

```sh
cargo test --locked -p fed-module --lib call_origin_vectors_match_production_builders
```

To generate an unpublished copy at the workspace root:

```sh
CALLOSUM_GENERATE_CALL_ORIGIN_VECTORS=../../call-origin-generated cargo test --locked -p fed-module --lib call_origin_vectors_match_production_builders
```

The output path is relative to the crate's test working directory. Once a
release tag pins these files, generate a new version rather than replacing them.
