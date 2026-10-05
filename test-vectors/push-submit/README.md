# Local push-submit vectors

`accepted.json` pairs, for each kind, the request a producer sends to the
local `callosum.push_submit` op (`op_request`: `method` plus six `params`,
the target named `target_x25519_pubkey_hex`, unknown params refused) with the
worker body the op builds from it (`worker_body`). Producers pin
`op_request`.
`requests.json` contains the production-built worker body for each kind.
`refusals.json` contains locally rejected params and their named-field error.
`responses.json` contains worker outcomes and local transport/HTTP outcomes.

These files are generated, not hand-authored. Regenerate with:

```sh
UPDATE_PUSH_SUBMIT_VECTORS=1 cargo test --locked -p fed-module --bin ck-callosum push_submit_generated_vectors_match
```

Without the environment variable, that test fails on any checked-in mismatch.
Tags: `push-submit-vectors-v1.0` (no `accepted.json`) and
`push-submit-vectors-v1.1` (adds it; other files unchanged). Tags are
immutable: a change to any file is a new tag.
