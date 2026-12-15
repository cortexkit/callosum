# Device-access vectors v1.3

This set replaces v1.2, which stays unchanged. The only difference is in
`session.json`: Connected Devices now advertises its own
`callosum.presence_answer` as a `query`, not a `mutate`, so a desktop's
presence answer never waits behind the change it completes.

`access.json` captures `callosum.device_access_read` and
`callosum.device_access_save` for a folders-only read switch that
prefrontal declares for desktop app devices: module `prefrontal`,
management operation `folder.browse` (`query`), operation title
"Browse folders", in operation group `folder_browse` titled
"Browse folders on this computer", declared for `audience: ["app"]`
only.

The fixture puts that declaration in the live catalog through the
scripted daemon catalog, with no production change. Cases, all with
synthetic deterministic identities:

- the Device Access read for a paired desktop app device with the
  `folder_browse` group and its op on (the default for a declared op);
- a save that turns the op off (request and reply envelope
  `{access, refused}`), and the read afterwards;
- one phone device's read, showing `folder.browse` is not offered to
  phones at all.

The fixture's default mobile profile also exposes a synthetic `remote`
module that has no running provider in these samples, so it appears in
`access.json` as `module_not_running`. It is unrelated to the switch.

`session.json` captures the live session proof for the same switch,
from a production peer session in `own_declared_operations_tests.rs`:

- the catalog this computer sends the desktop's session with
  `prefrontal/folder.browse` present (op on) and absent (op off);
- a `prefrontal/folder.browse` call from that desktop while off,
  refused exactly as production refuses a switched-off declared-only
  operation (`fed_not_exposed`). The test profile also grants
  prefrontal's `list` tool, which keeps the `prefrontal` module itself exposed after the switch goes off, so the
  call takes the not-exposed operation path instead of the unknown-module
  path. The catalogs also carry the consent-key and presence operations
  this computer offers every app-class session.

The original [v1 vectors](../device-access-v1/) and
[v1.1 vectors](../device-access-v1.1/) are unchanged. To regenerate
these files before publication, run the two filtered tests with
`WRITE_DEVICE_ACCESS_VECTORS=1`. Without the flag, each test compares
its checked-in file byte for byte.

```sh
cargo test --locked -p fed-module --lib device_access_folder_browse_vectors
cargo test --locked -p fed-module --lib device_access_folder_browse_session_vectors
```
