# Which computers can read a list of settings, version 1

`cases.json` has replies and refusals of `callosum.fleet_computers_read`, with which an app
learns whether every computer of the person can read several shared settings under one
signature. See
[Which computers can read a list of settings](../../docs/push-wire.md#which-computers-can-read-a-list-of-settings).

The app may sign one list only if `complete` is `true` and every row has
`fleet-setting-list/v1` in `reads`. Otherwise, and when the read fails, it signs one by one.

| Case | Meaning | One list? |
| --- | --- | --- |
| `only_computer` | The account has no other computer. | yes |
| `other_never_said` | The other computer has said nothing on this hub, so its row has no `reads`. | no |
| `other_reads_no_list` | The other computer's service named no form of shared settings: `[]`. | no |
| `both_read_lists` | Both services can read a list. | yes |
| `other_with_an_unknown_word` | The other computer's service named a form that nobody here knows. It is passed on, and changes nothing. | yes |
| `a_computer_not_paired_here` | The account has a third computer that isn't paired with this one. It has no row, and `complete` is `false`. | no |
| `signed_out` | This computer isn't signed in to an account. It lists only itself, and `complete` is `false`. | no |
| `params_not_empty` | `params` isn't `{}`. | no |
| `wrong_caller` | Approvals (`reserved:cingulate`) asks. Only the direct caller may. | no |

`line` is what this computer wrote about its own service to the hub's bucket, with the key and
the exact value
([the keys](../../docs/push-wire.md#what-a-computer-tells-the-others-about-its-service)).

The production management handler, store and upkeep of the bucket generate the samples. The hub
is a test double. Every id is synthetic.

## Verify or regenerate

```sh
cargo test --locked -p fed-module --lib fleet_computers_vectors_match_production
```

To generate a new copy outside this folder, set `WRITE_FLEET_COMPUTERS_VECTORS` to an absolute
file path. Published files never change; a change is a new version of this folder.
`SHA256SUMS` covers this README and `cases.json`, and `test-vectors/scan-vendored-ids.py` pins
all of them.
