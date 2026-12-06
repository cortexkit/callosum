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
| `pair-flow.json` | routes | Every request and reply of a pair join, recorded from the real routes: the challenge and registration on rendezvous, an exact retry, each half's collect (Connected Devices on rendezvous, the vault on the account service), an approver's list, approval challenge and approve, and the refusals |

Every file publishes the private test keys it signs with, so a client can produce the same bytes.
The keys are fixed test material and protect nothing.

The transcript files come from `packages/device-approval/test/pair-vectors.test.ts`, and
`pair-flow.json` from `workers/rendezvous/test/pair-flow.integration.ts`, which runs the real
rendezvous routes against the real account service on a fixed clock and seeded randomness. Each
test fails unless its files and `SHA256SUMS` match byte for byte; `UPDATE_PAIR_VECTORS=1` and
`UPDATE_PAIR_FLOW_REPLIES=1` rewrite them instead. Review any change before committing it.
