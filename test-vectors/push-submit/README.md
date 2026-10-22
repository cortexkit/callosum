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
`sealed-versions.json` contains named sealed-payload frames at each version's
size boundaries: version 1 accepted at its 2097-byte cap and refused at 2098;
version 2 (version byte, 8-byte sender key id, then encapsulated key and
ciphertext) accepted at its 2105-byte cap and refused at 2106, accepted at its
10-byte minimum and refused at 9; and version 3 refused. Each entry records its
`name`, `decoded_len` and `op_request`, plus either the `worker_body` the op
forwards or the `refusal` it returns before any HTTP request.

The other JSON files are generated, not hand-authored. Regenerate with:

```sh
UPDATE_PUSH_SUBMIT_VECTORS=1 cargo test --locked -p fed-module --bin ck-callosum push_submit_generated_vectors_match
```

Without the environment variable, that test fails on any checked-in mismatch.
Tags: `push-submit-vectors-v1.0` (no `accepted.json`),
`push-submit-vectors-v1.1` (adds it; other files unchanged),
`push-submit-vectors-v2.0` (real worker replies, callosum-only responses, and
conservative non-200 classification with a 64 KiB HTTP 200 reply cap), and
`push-submit-vectors-v2.1` (adds `sealed-versions.json` for sealed-payload
version 2; in `refusals.json` the one-byte `Ag==` payload, a version 2 frame,
now reads `is too short for version 2` instead of `has unknown version`; other
files unchanged). Tags are immutable: a change to any file is a new tag. Tags
are published after review; generating vectors does not create a tag.

SHA-256 of each file at `push-submit-vectors-v2.1`:

| File | SHA-256 |
| --- | --- |
| `accepted.json` | `c0944887a1563351a503cf33bb56765e7597d512f46c736be83cf597a07f5658` |
| `refusals.json` | `c2b0b09a590a7547224caa14db7b0b745ef24f6462c7d49befe574e3d18a6b13` |
| `requests.json` | `19240911a6727b99c253e612aba24e516d035db161cc2b976ece1a8f8d61f9d9` |
| `responses.json` | `522535c4e16a80d6b332fc7ae851fea26b255c9ce918a3587e9121743266b759` |
| `sealed-versions.json` | `13fe0394a1ca2166785c8b884a0cb38de3a4bf2ae9a04e7c96de9dff3e25433d` |
| `worker-replies.json` | `8370693b9520ff80cab48d2e469457f5bc352ac2eae414b9fb41ec497789a891` |
