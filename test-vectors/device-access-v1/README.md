# Device-access vectors v1

The desktop operations are local and direct-caller only. The phone's own read
and watch have no fingerprint parameter and carry only `modules`.

- `operations.json` uses the real local handlers and the durable store: default
  access, module and group switches, view-only, all unavailable reasons,
  transitive disables and enables, refused changes, a new requirement that
  fails closed, compare-and-set conflict, replay, and reset.
- `watch.json` captures the initial full body and full notices after choices
  and catalog facts change.
- `own-*.json` use a phone-session fixture and the real federated read/watch
  path, including proven and unproven phones and caller refusals.

Turning view-only on disables the module's change operations. Turning it
off enables them with ordinary dependency expansion and refusals. The row's
`view_only` flag is true when at least one read is on and no change is on.

The live catalog adapter currently supplies no groups, titles or requirements.
The tests inject these facts at the adapter to exercise the daemon's dependency
handling and the rows it returns to clients.

To regenerate these files before publishing, run the two filtered tests with
`WRITE_DEVICE_ACCESS_VECTORS=1`. Without that flag each generator verifies the
checked-in bodies byte for byte.

```sh
cargo test --locked -p fed-module --lib device_access::tests::device_access_
cargo test --locked -p fed-module --lib own_declared_operations_tests::own_declared_operations_
```
