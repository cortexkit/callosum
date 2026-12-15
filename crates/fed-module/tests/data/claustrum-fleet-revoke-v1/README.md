# Fleet revoke v1 producer samples

`cases.json` records request and reply bodies from the vault route dispatcher,
including the reply frame type. The outbound case records the actual request
body sent to the Callosum management surface. All identities are synthetic.

| Case | What it shows |
| --- | --- |
| `list_applied` | One applied fleet-grant row, in the vault provider's `permissions.list` shape. |
| `list_replaced` | A replacement grant changes the primary grant, not the row `id`. |
| `list_paused` | Recovery pauses the fleet; the delivered row is still listed. |
| `revoke`, `revoke_repeated` | `permissions.revoke` with the listed `fleet:` ID returns `revoked`, then `not_found`. |
| `outbound_revoke_sign` | The vault's `callosum.fleet_revoke_sign` request for that intent, with the canonical record as an object. |
| `sign_revoke` | Callosum passes that same canonical record as unpadded base64url to `fleet.record_sign`; the vault returns its signer and detached signature. |
| `revoke_not_addressed`, `fleet_mismatch`, `issued_in_future`, `revoke_not_requested` | The signing route refuses one change at a time: computer, fleet, issue time or record ID. |
| `caught_up_other_fleet`, `caught_up_malformed`, `caught_up_current` | `fleet.records_caught_up` leaves the pause in place for another fleet, refuses a malformed ID, and clears the pause for the current fleet. |

The signature bytes are pinned: the vault signs with a fixed test-only
Ed25519 key. The test fixes grant delivery times and stabilizes the unbuilt
revoke intent's generated ID and issue time before the sender builds the record.
No recorded request or reply is rewritten for comparison.

From the repository root, regenerate `cases.json` and `SHA256SUMS` with:

```sh
CK_EMIT_FLEET_REVOKE_VECTORS=1 cargo test --locked -p credentials-module --bin ck-claustrum --features credentials-core/test-support fleet_revoke_producer_samples_are_pinned
```

Without the environment variable, the same test compares both files byte for byte.
