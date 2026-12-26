# Device approval operation vectors (v1.7)

These are production-generated examples of the local device approval operations
in [push-wire](../../docs/push-wire.md#local-device-approvals-callosumdevice_approvals_read-callosumdevice_approvals_watch-callosumdevice_approval_answer).
The immutable [previous samples](../device-approval-ops-v1/) describe the
fixture and evidence fields, and [v1.4](../device-approval-ops-v1.4/) added the
card `revision`.

New in v1.7: a decision that went out without a confirmation from the service has
`detail.reason` `unconfirmed` (`removal_approve_unconfirmed`). It may have
counted, so an app reads the list again and never says that nothing happened.
`fed_target_unavailable` without a detail still means that no decision went out.
Every case of [v1.6](../device-approval-ops-v1.6/README.md) is unchanged.

Apps go by `code` and `detail.reason`, never by `message`: the messages are
sentences for people and can change. Ignore members of `detail` that you don't
know.

The reasons of `fed_bad_request` are those of
[v1.5](../device-approval-ops-v1.5/README.md).

Generate on Linux from the repository root:

```sh
UPDATE_DEVICE_APPROVAL_VECTORS=1 cargo test --locked -p fed-runtime --lib device_approvals::tests::vectors_match_production -- --exact
```

The same test without the variable checks the response bytes.
`device_approvals::tests::vector_checksums` checks the inventory and the digests.
