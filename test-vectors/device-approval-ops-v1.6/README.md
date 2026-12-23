# Device approval operation vectors (v1.6)

These are production-generated examples of the local device approval operations
in [push-wire](../../docs/push-wire.md#local-device-approvals-callosumdevice_approvals_read-callosumdevice_approvals_watch-callosumdevice_approval_answer).
The immutable [previous samples](../device-approval-ops-v1/) describe the
fixture and evidence fields, and [v1.4](../device-approval-ops-v1.4/) added the
card `revision`.

New in v1.6: an answer refused because the person didn't confirm it says why in
`detail.reason`, and its message is a sentence for the person.

Apps go by `code` and `detail.reason`, never by `message`: the messages are
sentences for people and can change. Ignore members of `detail` that you don't
know.

The reasons of `fed_bad_request` are those of
[v1.5](../device-approval-ops-v1.5/README.md).

Generate on Linux from the repository root:

```sh
UPDATE_DEVICE_APPROVAL_VECTORS=1 cargo test --locked -p fed-module --lib device_approvals::tests::vectors_match_production -- --exact
```

The same test without the variable checks the response bytes.
`device_approvals::tests::vector_checksums` checks the inventory and the digests.
