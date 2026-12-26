# Device approval operation vectors (v1.8)

These are production-generated examples of the local device approval operations
in [push-wire](../../docs/push-wire.md#local-device-approvals-callosumdevice_approvals_read-callosumdevice_approvals_watch-callosumdevice_approval_answer).
The immutable [previous samples](../device-approval-ops-v1/) describe the
fixture and evidence fields, and [v1.4](../device-approval-ops-v1.4/) added the
card `revision`.

New in v1.8: a request that this version can't read doesn't hide the others.

- `read_counts_what_it_cannot_read`: the reply of `callosum.device_approvals_read` and
  each notice of `callosum.device_approvals_watch` have the member `unreadable`, the
  number of requests that wait as well. It is absent when it would be 0. Tell the
  person that this many more wait, and that a newer version of CortexKit or their
  phone can show them.
- `answer_to_an_unreadable_request`: an answer to such a request is `fed_bad_request`
  with `detail.reason` `unreadable`. Nothing was signed or sent.
- `answer_beside_an_unreadable_request`: the others can be answered as before.
- `pair_fingerprint_mismatch_is_only_counted` replaces
  `pair_fingerprint_mismatch_refuses_the_read`: a card whose code doesn't follow from
  its keys is counted as well. Before, the whole read failed. The card is still never
  shown and can't be answered.

Every other case of [v1.7](../device-approval-ops-v1.7/README.md) is unchanged.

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
