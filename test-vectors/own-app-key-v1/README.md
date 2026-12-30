# A computer's own Alfonso approval key, version 1

These are samples from the Connected Devices handlers. The identities, approval
keys, times and fleet are synthetic. Do not use any of the keys outside tests.

- `frames.json` shows whole-state updates and their results on an ordinary
  session between two computers. An absent key withdraws the previous one; an RSA
  key travels only when both sides support the RSA key form. Neither a computer
  without `own-app-key-v1` nor a phone gets these frames.
- `key-book.json` shows the same `fleet_keybook_read` to a guard and to Approvals
  with and without `own-app-keys/v1`. `box_id` on a device row marks a record-only
  signer and names the supplying computer. Do not use that row for an answer.
  The continuity cases show the old and new books after a device is removed at
  150 and after it is paired again at 300, while its computer's row is live from 120.
- `paired-devices.json` shows the vault's read and watch, and an older consumer's
  projection (`reserved:ckbus`), which has no `own_apps` member. The cases show
  the key counting alone, counting alongside the identical key of a paired app
  with either one starting first, the app being removed at 150 and pairing again
  at 300, and the computer withdrawing its key or losing permission. A surviving
  `own_apps` row keeps its start of 120 after the removal at 150. The key never appears on
  the `computer` row itself.
- `devices-read.json` shows the public inventory's `own_app` member.

To compare these samples to the handlers, run:

```sh
cargo test --locked -p fed-runtime --lib own_app_key
```

To generate samples in another directory, set `WRITE_OWN_APP_KEY_VECTORS` to the
absolute path of that directory before running the test. Publish a new version
instead of changing these files. `SHA256SUMS` covers the samples and this README.
