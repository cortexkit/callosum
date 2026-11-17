# Local push-target discovery vectors

`cases.json` is generated from callosum's production reply builder and refusal
paths. It covers a ready phone (one route and a synthetic sealing key), a
no-route phone, an isolated `fed_target_unavailable` error, an empty roster,
non-empty params and a non-prefrontal caller. The accepted case combining ready,
no-route and unavailable phones is published for both module ids; the original
cases retain their bytes. Every key and peer name is synthetic. Targets are sorted
by the same public-key fingerprint helper used
for the `fed-phone:<fingerprint>` route harness.

Regenerate from the repository root:

```sh
UPDATE_PUSH_TARGETS_VECTORS=1 cargo test --locked -p fed-module --bin ck-callosum push_targets::tests::push_targets_generated_vectors_match -- --exact
```

The same test, without the environment variable, checks the committed file
byte-for-byte. These files are produced here, not vendored from another repo.
`SHA256SUMS` and `scan-vendored-ids.py` pin the published corpus for downstream
consumers; update both after regeneration.

The request is `{"method":"callosum.push_targets_read","params":{}}`. Only
`reserved:prefrontal` (formerly `reserved:prefrontal-core`; both accepted during
the rename) may call this local-only query. The transport key
names the target; seal the payload to `push.push_seal_pubkey`, not the transport
key. See `docs/push-wire.md` for the contract. The landing owner tags the corpus
after review; the generator does not create a Git tag.
