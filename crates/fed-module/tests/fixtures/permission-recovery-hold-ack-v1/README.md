# Permission recovery hold acknowledgment (v1)

Cases contain the local caller, `callosum.fleet_resync` request and bare response
or error produced by Connected Devices. The case name identifies the state of
the guard's authoritative book, route, hold token and fleet lease. The runtime
test asserts the actual transitions before replacing random hold tokens with
fixed examples. Both the watch and resync use their own daemon-attested local
route in successful cases. `SHA256SUMS` covers `cases.json`.

To generate under `crates/fed-runtime/hold-ack-generated`:

```sh
CK_CALLOSUM_WRITE_HOLD_ACK_VECTORS=hold-ack-generated \
CARGO_PROFILE_DEV_DEBUG=line-tables-only cargo test --locked -p fed-runtime --lib \
  recovery_ack_requires_the_attested_watch_and_current_registration
```

These are requests and expected replies for independent replay, not producer
recordings or evidence of interoperability.
