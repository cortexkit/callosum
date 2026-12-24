# Fleet deny signing v1 producer samples

`cases.json` records the vault's replies when Connected Devices asks it to sign a
`fleet-deny/v1` record ("Don't allow") with this computer's record key. Each case holds the
request to `fleet.record_sign`, the reply and the reply's frame type, as the vault's route
dispatcher took and gave them. A vault that can do this lists the capability
`fleet-deny-sign/v1`.

The vault doesn't ask the person: a deny only takes away. `record_b64url` is the bare
canonical record. The payload stays with Connected Devices, because the record names it only
by its digest. All identities are synthetic, and the payload digest is the SHA-256 of
`{"forbids":"test-only"}`.

| Case | What it shows |
| --- | --- |
| `sign_deny_fleet` | A deny for the whole fleet is signed. The signature covers the library's `signing_input(record, signer)` with the returned signer. |
| `sign_deny_fleet_repeated` | The same request again, for example after a lost reply, gives the same reply. |
| `sign_deny_this_computer` | A deny for exactly this computer is signed. |
| `machine_id_unavailable` | The vault doesn't know this computer's id yet. The only refusal here that is worth another try. |
| `other_computer`, `this_and_another_computer` | `deny_not_addressed`: `computers` is neither `"fleet"` nor exactly this computer. |
| `no_current_fleet`, `fleet_mismatch` | The vault has no named current fleet, or the record names another one. |
| `issued_in_future` | The record is dated more than five minutes ahead of the vault's clock. |
| `issuer_claustrum` | `deny_not_requested`: the vault itself never denies anything, so nobody can have asked for this record. |
| `deny_with_an_end` | `record_invalid`: a deny has no member beyond its own, and no end. |
| `lift` | `record_kind_not_signable`: only one of the person's devices can lift a deny. |
| `other_caller` | Only Connected Devices may call. Everybody else gets `not_found`, whatever the parameters are. |

A record that fails several checks gets the first refusal in the order of the table under
"Fleet record signing" in the wire contract.

The signature bytes are pinned: the vault signs with a fixed test-only Ed25519 key, whose
seed is 32 bytes of `0x07`. Its public key as unpadded base64url is
`6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw`.

From the repository root, regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_FLEET_DENY_VECTORS=1 cargo test --locked -p credentials-module --bin ck-claustrum --features credentials-core/test-support fleet_deny_sign_producer_samples_are_pinned
```

Without the environment variable, the same test compares both files byte for byte.
