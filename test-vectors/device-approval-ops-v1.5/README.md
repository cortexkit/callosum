# Device approval operation vectors (v1.5)

These are production-generated examples of the local device approval operations
in [push-wire](../../docs/push-wire.md#local-device-approvals-callosumdevice_approvals_read-callosumdevice_approvals_watch-callosumdevice_approval_answer).
The immutable [previous samples](../device-approval-ops-v1/) describe the
fixture and evidence fields, and [v1.4](../device-approval-ops-v1.4/) added the
card `revision`.

New in v1.5: three refusals of an answer share the code `fed_bad_request` with
a malformed request, so each now carries `detail.reason`. Apps decide on it,
never on the message:

| `detail.reason` | Meaning | What the app does |
|---|---|---|
| `not_found` | The card is gone (answered elsewhere, expired or withdrawn). | Read the list again. |
| `card_changed` | The answer named a `revision` that is no longer the card's. | Read the card again and ask again. |
| `code_mismatch` | The typed code doesn't match the card. | Let the person type it again. |

A `fed_bad_request` without `detail.reason` is a malformed request. Nothing is
sent and no prompt is shown in any of these cases.

Generate on Linux from the repository root:

```sh
UPDATE_DEVICE_APPROVAL_VECTORS=1 cargo test --locked -p fed-module --lib device_approvals::tests::vectors_match_production -- --exact
```

The same test without the variable checks the response bytes.
`device_approvals::tests::vector_checksums` checks the inventory and the digests.
