# Local push-submit vectors

`accepted.json` pairs, for each kind, the request a producer sends to the
local `callosum.push_submit` op (`op_request`: `method` plus six `params`,
the target named `target_x25519_pubkey_hex`, unknown params refused) with the
worker body the op builds from it (`worker_body`). Producers pin
`op_request`.
`requests.json` contains the production-built worker body for each kind.
`refusals.json` contains locally rejected params and their named-field error.
`worker-replies.json` contains the real `/v1/push/submit` route replies, produced
by the worker in **cortexkit-cloud** and landed here first for producer review.
Each entry records its name, HTTP status, and exact response bytes as a string;
the TypeScript-produced bytes are vendored unchanged, not regenerated here.
The file's SHA-256 is
`8370693b9520ff80cab48d2e469457f5bc352ac2eae414b9fb41ec497789a891`.
`responses.json` now contains only callosum-produced transport outcomes and
non-200 HTTP mappings, not synthetic worker outcomes.

The other JSON files are generated, not hand-authored. Regenerate with:

```sh
UPDATE_PUSH_SUBMIT_VECTORS=1 cargo test --locked -p fed-module --bin ck-callosum push_submit_generated_vectors_match
```

Without the environment variable, that test fails on any checked-in mismatch.
Tags: `push-submit-vectors-v1.0` (no `accepted.json`) and
`push-submit-vectors-v1.1` (adds it; other files unchanged), and
`push-submit-vectors-v2.0` (real worker replies, callosum-only responses, and
conservative non-200 classification with a 64 KiB HTTP 200 reply cap). Tags are
immutable: a change to any file is a new tag. The v2.0 tag is published after
review; generating vectors does not create a tag.
