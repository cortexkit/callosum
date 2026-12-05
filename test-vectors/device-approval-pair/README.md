# Device-approval computer-pair transcript vectors

Transcript vectors for adding a computer with one sign-in and one approval: one enrollment that
carries Connected Devices' X25519 and Ed25519 keys and the vault's machine key, approved under
one 12-digit code. These files are generated, never hand-edited, and this folder is not a
vendored copy.

| File | Family | What it pins |
|---|---|---|
| `pair-fingerprint.json` | F | The `pair` fingerprint line (machine key, then X25519, then Ed25519), its digest and code, and refused key sets |
| `pair-proofs.json` | Q | The three registration proofs over one body (`ck-pair-machine-v1`, `ck-pair-device-ed25519-v1`, `ck-pair-device-x25519-v1`), the metadata canonical JSON and hash, and refusals |
| `pair-actions.json` | A | Approve and cancel with `target_roster: pair` for a computer, a machine key and a phone (P-256) actor |
| `pair-possession.json` | P | Collect, refresh and withdraw for each half over the pair fingerprint, and a crossed-key refusal |

Every file publishes the private test keys it signs with, so a client can produce the same bytes.
The keys are fixed test material and protect nothing.

The generator is `packages/device-approval/test/pair-vectors.test.ts`. It fails unless every file
and `SHA256SUMS` match byte for byte; `UPDATE_PAIR_VECTORS=1` rewrites them instead. Review any
change before committing it. Replies recorded from the real account and rendezvous routes (views,
notices, the pair challenge and registration, the action challenge with its `machine` member) are
published separately once those routes are built.
