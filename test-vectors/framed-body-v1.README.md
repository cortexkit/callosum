# Framed body corpus provenance

`framed-body-v1/` is copied byte-for-byte from subconscious, commit
**`bcf6d22ca32d37c5859dca87ff3bfdb5f419239f`** (tag `subc-protocol-v0.32.12`),
path `vectors/framed-body-v1/`. Its original README and SHA256SUMS are
preserved; `shasum -a 256 -c SHA256SUMS` passes in the directory, and
SHA256SUMS itself hashes to
`25ee34f5bebaa9d52a954d287c079bc68130355a9f85f16e3ea9b6f7f3914d36`, the
digest SUBC published. `scan-vendored-ids.py` pins all 23 files.

The corpus defines the framed management call of docs/fed-wire.md r6.9
(§8.1, §8.3). Callosum's tests run its production paths against every case:

- `crates/fed-core/tests/it/framed_body_v1.rs`: `fed-call-header.json` parses
  as a framed management call, `fed-call.bin` assembles to that header and the
  `small.bin` body, and every file matches SHA256SUMS.
- `crates/fed-module/src/forwarder_framed_call_tests.rs`: `fed-call.bin` is
  admitted and forwarded byte-exact with the framed flag; each invalid body is
  refused `fed_bad_call` before admission, naming the codec error the corpus
  expects; each valid body decodes and its payload reaches the module
  unchanged.
- `crates/fed-module/src/subc.rs`
  (`catalog_entry_payload_declarations_follow_the_manifest_vectors`): each
  manifest case, projected as a `catalog.list` entry, gives the payload limit
  the corpus expects, or none for the invalid cases.

The corpus names its example module `upload`, a placeholder; the scan excuses
it only in the seven files that carry it.
