# Device approval operation vectors (v1.4)

These are production-generated examples of the local device approval operations
in [push-wire](../../docs/push-wire.md#local-device-approvals-callosumdevice_approvals_read-callosumdevice_approvals_watch-callosumdevice_approval_answer).
The immutable [previous samples](../device-approval-ops-v1/) describe the
fixture and evidence fields.

Cards now include a non-secret `revision`. A terminal or desktop client can
send that revision when answering. The new cases show successful pair approval
with the current revision and refusal of a stale revision without prompting or
sending any proof. The earlier cases continue to cover answers without a revision.

Generate on Linux from the repository root:

```sh
UPDATE_DEVICE_APPROVAL_VECTORS=1 cargo test --locked -p fed-module --lib device_approvals::tests::vectors_match_production -- --exact
```

The same test without the variable checks the response bytes.
`device_approvals::tests::vector_checksums` checks the inventory and the digests.
