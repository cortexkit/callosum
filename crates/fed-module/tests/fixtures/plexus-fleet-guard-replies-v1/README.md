# Shared permissions between Connected Devices and Plexus

Recorded from Plexus's own handlers, for the readers in Connected Devices. Plexus is the guard
for records with the issuer `plexus`: a person's permissions that let a Fonso use a plugin, and
their removals.

Each file but the key book holds one exchange:

- `request`: the `{method, params}` that Connected Devices sends on its management route.
- `reply`: the whole body Plexus answers with. A success stands under `result`. A reply with
  `error` instead asks for the same call again later.
- `plexus_then_calls`: what Plexus calls afterwards, in this order, as `{method, params}` on
  Connected Devices' management route. Here Connected Devices took every call.

| File | What happens |
| --- | --- |
| `keybook.json` | The bare object that `callosum.fleet_keybook_watch` gave Plexus before |
| `records-held-empty.json` | Nothing was delivered yet |
| `record-deliver-grant.json` | A permission that counts here |
| `record-deliver-repeat.json` | The same bytes again: the same answer, with a higher `seq` |
| `record-deliver-revoke.json` | Its removal: an answer for the removal, and a new one for the permission |
| `record-deliver-unknown-signer.json` | A permission signed by a phone that the key book doesn't list |
| `records-held-one-page.json` | All three records, on one page |
| `records-held-page-1.json`, `records-held-page-2.json` | The same with two records on a page. In use, a page ends at 64 records or 512 KiB |
| `records-caught-up.json` | All records of the group were delivered |

The records are really signed, with keys made only for these samples: the phone's P-256 key is 32
bytes of `07`, the unknown phone's 32 bytes of `08`, and the computer's Ed25519 seed 32 bytes of
`09`. Every id, name and address is invented. The records are dated around `1800000000000`, and
Plexus's clock stood there.

`fleet_guard::tests::samples_for_connected_devices_match_the_handlers` compares all files byte for
byte and checks `SHA256SUMS`. To write them again on purpose:

```sh
PLEXUS_REGENERATE_FLEET_GUARD_REPLIES=1 cargo test --locked -p plexus-module --lib fleet_guard::tests::samples_for_connected_devices_match_the_handlers
```
