# Local push-target discovery vectors

`cases.json` is generated from callosum's production reply builder and refusal
paths. It covers a ready phone (one route and a synthetic sealing key), a
no-route phone, an isolated `fed_target_unavailable` error, an empty roster,
non-empty params and a non-prefrontal-core caller. Every key and peer name is
synthetic. Targets are sorted by the same public-key fingerprint helper used
for the `fed-phone:<fingerprint>` route harness.

Regenerate from the repository root:

```sh
UPDATE_PUSH_TARGETS_VECTORS=1 cargo test --locked -p fed-module --bin ck-callosum push_targets::tests::push_targets_generated_vectors_match -- --exact
```

The same test, without the environment variable, checks the committed file
byte-for-byte. These files are produced here, not vendored from another repo,
so they do not belong in `scan-vendored-ids.py`'s `VENDORED_FILES` digest table.

The request is `{"method":"callosum.push_targets_read","params":{}}`. Only
`reserved:prefrontal-core` may call this local-only query. The transport key
names the target; seal the payload to `push.push_seal_pubkey`, not the transport
key. See `docs/push-wire.md` for the contract. The landing owner tags the corpus
after review; the generator does not create a Git tag.
