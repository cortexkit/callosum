# Device-access vectors v1.5

The only change from [v1.4](../device-access-v1.4/) is that the catalogs in
`session.json` now advertise `callosum.tap_key_register` and
`callosum.tap_key_status`, the operations of a device's second key. The access
samples are unchanged and remain in
[v1.3 `access.json`](../device-access-v1.3/access.json).

`session.json` captures the live session proof for the Prefrontal folders-only
read switch on a paired desktop app device, using synthetic deterministic
identities and a production peer session in `own_declared_operations_tests.rs`:

- the catalog this computer sends the desktop's session with
  `prefrontal/folder.browse` present (op on) and absent (op off);
- a `prefrontal/folder.browse` call from that desktop while off, refused with
  `fed_not_exposed`. The test profile also grants Prefrontal's `list` tool,
  which keeps the module exposed after the switch goes off so the call is
  refused as a switched-off operation rather than an unknown module.

The catalogs also include the approval-key and presence operations offered to
app-class sessions.

To regenerate `session.json` before publication, run from the checkout root:

```sh
WRITE_DEVICE_ACCESS_VECTORS=1 \
  cargo test --locked -p fed-module --lib device_access_folder_browse_session_vectors
```

Without the flag, the test compares the checked-in file byte for byte.
Run `sha256sum -c SHA256SUMS` from this directory to verify the sample.
