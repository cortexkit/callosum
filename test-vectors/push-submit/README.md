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
`dc930353cf2fac49747afb1947a3533e079af39eae0b20d2460d7576911cda73`.
`responses.json` now contains only callosum-produced transport outcomes and
non-200 HTTP mappings, not synthetic worker outcomes.
`sealed-versions.json` contains named sealed-payload frames at each version's
size boundaries: retired version 1 refused at 1, 2096, 2097 (its former cap),
and 2098 bytes, always with the unknown-version refusal;
version 2 (version byte, 8-byte sender key id, then encapsulated key and
ciphertext) accepted at its 2105-byte cap and refused at 2106, accepted at its
10-byte minimum and refused at 9; and version 3 refused. Each entry records its
`name`, `decoded_len` and `op_request`, plus either the `worker_body` the op
forwards or the `refusal` it returns before any HTTP request.
Accepted requests and non-version validation cases use v2 frames; malformed
base64 and v2 length-refusal cases deliberately violate their named constraints.
The worker-reply passthrough test sends v2 requests but is payload-independent:
it compares response status and bytes, not ciphertext. `worker-replies.json`
remains unchanged until the cortexkit-cloud maintainers regenerate it from the
live route.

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
files unchanged), and `push-submit-vectors-v3.0` (retires v1 with the same local
refusal as an unknown version and regenerates producer requests and validation
cases on v2; worker replies and transport responses unchanged), and
`push-submit-vectors-v3.1` (adds the `room_mention` alert kind to `requests.json`
and `accepted.json`; other files unchanged), and `push-submit-vectors-v3.2`
(appends the `notice` and `notice_summary` alert kinds to `requests.json` and
`accepted.json`; every earlier entry and the other files are unchanged), and
`push-submit-vectors-v3.4` (in `refusals.json` only: the local op now relays any
well-formed issuer name in `environment`, so the refused example is `Production`
instead of `other`, with its new message). `v3.3` is a separate folder.
Tags are immutable: a change to any file is a new tag. Tags
are published after review; generating vectors does not create a tag.

SHA-256 of each file for `push-submit-vectors-v3.4`:

| File | SHA-256 |
| --- | --- |
| `accepted.json` | `3732096c8a5d4924aa37bf50a04c88dca77eea31fd9df8fb42770dfababf5f74` |
| `refusals.json` | `50e9c60fd2c75299ded39935c65fe7a26e8d9ae7b26fa2fd6195da6e9439cea9` |
| `requests.json` | `b0e0e1ab6b4dcdb2c487c195625bc75d82e61f5b36fb4a888f0ca6e1f91be501` |
| `responses.json` | `522535c4e16a80d6b332fc7ae851fea26b255c9ce918a3587e9121743266b759` |
| `sealed-versions.json` | `18ce774c0fbfdb8b2da84893c5a238002ce79162868ae1ab28109455a88efd5b` |
| `worker-replies.json` | `dc930353cf2fac49747afb1947a3533e079af39eae0b20d2460d7576911cda73` |
