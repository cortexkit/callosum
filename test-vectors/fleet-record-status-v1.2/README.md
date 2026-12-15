# Fleet record status vectors v1.2

This set retains the v1.1 cases and adds these local `fleet-setting/v1`
answers from the daemon guard `subc`: `applied`, `applied_overridden`,
`waiting` with `guard_unavailable`, `refused` with `value_invalid`, and
`superseded` both without a reason and with `generation_conflict`. The daemon
does not identify the replacement record, so neither superseded answer has
`superseded_by`.

The recorder checks signed publication through the carrier outbox before
reading status via `callosum.fleet_record_status`. Its daemon, signer and hub
are test doubles; the carrier, signatures, store and status handler are the
production paths. To generate a copy, set `FLEET_RECORD_STATUS_V1_2_VECTOR_OUTPUT`
to an output directory and run:

```sh
cargo test --locked -p fed-module --lib fleet_carrier_status_vectors_v1_2_match_production
```

Without the output variable the test compares against the published bytes.
