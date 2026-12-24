# Fleet deny v1

`cases.json` records how Connected Devices carries a shared "Don't allow"
(`fleet-deny/v1`) and its lift (`fleet-deny-lift/v1`). See
[Fleet permission records: guard contract](../../docs/push-wire.md#fleet-permission-records-guard-contract).

The handler, SQLite store, signatures and carrier are the production ones. The
hub, the vault and the guard are test doubles. Keys, ids, names, times and the
payload (`{"fixture":true}`) are synthetic. A real payload has the schema of
the library that writes it, which Connected Devices doesn't read.

Each case has a `caller` label and a `request` body. The `reply` (or `error`)
is the bare JSON body of the corresponding SUBC frame. The labels `name`,
`caller` and `bucket_keys` are not on the wire. The guard is `plexus`. Machine
ids ending in `a` and `b` denote this computer and another one. Cases with the
caller `reserved:callosum` are calls that the guard receives.

## `sign`: `callosum.fleet_deny_sign`

| Case | Meaning |
| --- | --- |
| `fleet_accepted`, `self_accepted` | A deny for `"fleet"` and one for exactly this computer are queued. |
| `replay_same` | The first record again, with the same reply. It changes nothing. |
| `other_record_same_id` | Another record with an id that is taken. Use a new id. |
| `wrong_issuer`, `wrong_scope`, `future_time` | The issuer isn't the caller, `computers` names another computer, or the time is more than five minutes ahead. |
| `lift_refused` | A lift can't be signed by a computer. |
| `payload_other_digest`, `payload_not_canonical` | The payload doesn't fit the record's `payload_digest`, or isn't canonical JSON. |
| `unknown_caller` | The caller is not a guard. |
| `status_queued` | The first record is durable and not signed yet. |
| `status_never_signed` | The vault has refused the record for good, with the code in `reason`. No other computer gets it. |
| `replay_never_signed` | The same record again after that. The vault's code is in `detail.reason`. |

## `catch_up`: a guard that comes back

The hub holds a grant, a deny and the deny's lift. The calls are in the order in
which the guard gets them.

| Case | Meaning |
| --- | --- |
| `deliver_deny`, `deliver_lift`, `deliver_grant` | The deny and its lift come before the grant. |
| `report_deny_removed`, `report_lift_applied` | The guard's answers. |
| `caught_up` | Sent only after both answers. The grant needs none. |
| `status_deny_removed`, `status_lift_applied` | The status after the answers were published. |

## `lift_first`: a lift before its deny

| Case | Meaning |
| --- | --- |
| `deliver_lift_without_deny` | The lift is delivered though its deny isn't here. |
| `report_lift_waiting` | The guard answers `waiting` with `deny_unknown`. |
| `caught_up_without_deny` | That answer is enough for "caught up". |
| `status_lift_waiting` | The status still shows that the lift has no effect here. |
| `sign_deny` | The guard has its deny signed on this computer. |
| `deliver_own_deny`, `deliver_lift_after_deny` | The deny arrives with this computer's signature, and the lift again right after it. |

## `hub_without_data`

`records_held` is a guard's answer with a deny and a lift. `bucket_keys` are the
keys that an empty hub holds after Connected Devices has put both back.

## Verify or regenerate

Run the byte-compare test on the Linux build server:

```sh
cargo test --locked -p fed-module --lib fleet_deny_vectors_match_production
```

To regenerate a copy, set `FLEET_DENY_VECTOR_OUTPUT` to an output directory on
the build server and run the same test. Published vectors stay unchanged. A new
version needs a new directory, `SHA256SUMS`, and pins in
`test-vectors/scan-vendored-ids.py`.
