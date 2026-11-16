# Device-removal event vectors, version 1

`cases.json` is generated from the production removal-identity constructor and
event encoder. It covers both permanent and supersession-generation removal
ids. Each event body has exactly `fingerprint` and `removal_id`; `msg_id` is the
`Nats-Msg-Id` header. The subject is
`ck.{acct}.event.callosum.device_removed.v1`, with the account obtained from
ck-bus credentials. Public test keys are not production identities.

The outbox commits with an account tombstone only for a computer already in
the local roster, regardless of trust. Only a change in the selected current
removal identity queues a fact. A bus outage retains the fact until JetStream
acknowledges it. Message ids remain stable across retries; readers must dedupe
them. Local unpairing does not produce an event.

Regenerate on Linux, using an untracked writable output folder:

```sh
DEVICE_REMOVED_VECTOR_OUTPUT_DIR=../../vector-output/device-removed cargo test --locked -p fed-module --lib paired_devices_read::tests::device_removed_event_vectors_match_production -- --exact
```

The output path is relative to `crates/fed-module`. Return `cases.json` and
`SHA256SUMS`, copy them here, and update the SHA-256 entries for this folder in
`test-vectors/scan-vendored-ids.py`. Without the output
variable the test checks published bytes and checksums. The caller-scoped
ck-bus inventory is published separately in `test-vectors/paired-devices-v3/`.
