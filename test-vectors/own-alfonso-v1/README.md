# Each computer's own Alfonso

These are local management examples for a desktop app that comes with a computer
added by code. Batch and approval-key requests without `added` keep their
published forms. The device-list example includes the existing form without
`one_app` for comparison.

- `companion.json`: replies to `callosum.companion_authorize`. The sample
  authorization cannot be used to enroll a device.
- `pairing.json`: `added` requests and replies for a batch and an approval key.
  The test replaces the random batch ID, capability and fixture computer key
  with fixed sample values.
- `devices.json`: the `remote_pairing` object on the computer's row in
  `callosum.devices_read`, with ordinary app permission and with `one_app`.

The corresponding `fed-runtime` tests read these files in compare mode and
write new samples when `WRITE_OWN_ALFONSO_COMPANION_VECTORS`,
`WRITE_OWN_ALFONSO_PAIRING_VECTORS` and `WRITE_OWN_ALFONSO_DEVICES_VECTORS`
name output files. `SHA256SUMS` pins these files and this README.
