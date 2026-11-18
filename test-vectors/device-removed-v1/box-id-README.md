# Device-removal events with a pairing-bound box id

`box-id-cases.json` extends the version 1 event samples without changing the
published `cases.json` or `README.md`. The production event encoder generates
both kinds of removal with an optional `box_id`: a permanent one, and one that a
newer enrollment of the same device may supersede. The id is copied from
`roster.peer_machine_id` in the tombstone transaction. It is the computer id
bound at pairing, not the fingerprint of the removed public key.

`body_utf8` preserves the canonical member order `fingerprint, removal_id,
box_id`; `body` is the parsed JSON. The `msg_id` values deliberately match the
corresponding cases without `box_id`: retries deduplicate with
`Nats-Msg-Id: <fingerprint>:<removal_id>`. Readers must accept both payload shapes.
Legacy pairings and outbox rows written before the box-id migration omit the
member rather than sending JSON null. Public test keys are not production
identities.

Regenerate on Linux into a writable output folder:

```sh
DEVICE_REMOVED_VECTOR_OUTPUT_DIR=../../vector-output/device-removed cargo test --locked -p fed-module --lib paired_devices_read::tests::device_removed_event_vectors_match_production -- --exact
```

The output path is relative to `crates/fed-module`. Return `box-id-cases.json`
and `SHA256SUMS`, copy them here, and update their pins in
`test-vectors/scan-vendored-ids.py`. Keep the existing `cases.json` and
`README.md` byte-identical. Without the output variable the test checks both
sample files against production output and verifies the checksums.
