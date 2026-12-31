# Add a computer, version 1 (pre-tag)

These are synthetic, deterministically generated samples for the
[add-computer wire contract](../../docs/add-computer-wire.md). The code secrets,
CPace scalars and private signing keys are for these samples only. The build
proof examples demonstrate the wire forms, not valid platform attestations.

`exchanges` contains the exact UTF-8 bytes of each message and plaintext as JSON
strings. The DH scalars are in little-endian order. `*_hex` values are raw
bytes in lowercase hex; `ya`, `yb`, `ta`, and `tb` are unpadded base64url, as on
the wire. Each sealing row gives the key and hash of the preceding exact
messages. There is no `m4` for a decline. The typed and scanned positive cases
also give examples of both build proof forms and a pre-existing enrollment.

`code_cases` shows accepted and refused input. `message_refusals` identifies
which step stops: for example, a changed `m0` can be syntactically valid but
the resulting `m1` is refused by the new computer. `statements` includes exact
canonical statement text, deterministic low-S DER signatures, a mixed-key
array, and refusals. Only the exact inner statement bytes are signed.

To replay the samples on Linux:

```sh
cargo test --locked -p cortexkit-add-computer --features verify add_computer_vectors_production_matches_pretag_samples
```

To generate a new sample file, set `ADD_COMPUTER_VECTOR_OUTPUT` to an output
filename (relative paths are relative to the crate's directory during the
test). Recompute `SHA256SUMS` for the JSON and README and update the recorded
SHA-256 digests for all three files in `test-vectors/scan-vendored-ids.py`.
Publish changed samples under a new version instead of rewriting a published tag.
