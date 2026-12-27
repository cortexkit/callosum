# Account devices samples, v1

`cases.json` shows the local `callosum.account_devices_read` query and its
replies and refusals. The samples are generated through Connected Devices'
management dispatch. All keys, machine ids, account ids, names and times are
invented. See [the wire contract](../../docs/push-wire.md#the-accounts-devices-callosumaccount_devices_read).

A cached list works without a live connection. The live example shows a computer
whose machine id was bound by pairing, this computer with its own machine id,
a phone, and a device whose name and platform aren't known. Cases also cover
an unavailable store, direct-caller and params checks, no sign-in, and no
verified list for the selected account.

To regenerate these samples from the repository root, on a build host:

```sh
ACCOUNT_DEVICES_V1_VECTOR_OUTPUT=test-vectors/account-devices-v1 \
  cargo test --locked -p fed-module --bin ck-callosum account_devices_vectors_match_production
```

Without `ACCOUNT_DEVICES_V1_VECTOR_OUTPUT`, the test compares the checked-in
samples and `SHA256SUMS` with the production output.
