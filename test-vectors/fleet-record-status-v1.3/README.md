# Fleet record status vectors v1.3

This set retains the v1.2 cases and adds remote status when a computer has
or hasn't said which device signers it knows. It records an unknown signer
becoming known in a status watch, an overflow list, a malformed list, and a
verified remote result taking precedence over the list.

The carrier, store, signed records and management handler are the production
paths; the hub and daemon are test doubles. All ids are synthetic. To regenerate
the cases, set `FLEET_RECORD_STATUS_V1_3_VECTOR_OUTPUT` to an output directory
and run:

```sh
cargo test --locked -p fed-runtime --lib fleet_carrier_status_vectors_v1_3_match_production
```

Without the output variable the test compares against the published bytes.
