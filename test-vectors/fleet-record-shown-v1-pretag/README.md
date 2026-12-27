# Shown fleet records, version 1 pre-release samples

These samples follow one grant that this computer cannot check at first.
It names both this computer and another, paired computer. The other computer
has signed a result saying that it applied exactly this id and digest. See
[Records that this computer can't check](../../docs/push-wire.md#records-that-this-computer-cant-check).

| Case | What it shows |
| --- | --- |
| `shown_to_guard` | An opted-in guard receives `fleet.record_shown` with the original container and answers `{}`. Nothing counts on this computer. |
| `status_of_shown_grant` | The guard asks `callosum.fleet_record_status` for the same id and digest. The local row is waiting for the signer's key; the paired computer's signed result says `applied`. |
| `real_delivery_after_pairing` | After the signer's key becomes known, `fleet.record_deliver` brings the same bytes. The guard drops the shown copy and judges the real delivery from scratch. |
| `take_back_from_this_computer` | The guard queues a fleet-scope revoke by grant id. `published` is the record-bucket key and the signed container that Connected Devices writes. |

`name`, `caller` and `published` label the samples and are not part of the call
envelopes. All ids, keys and payloads are synthetic. The test records the carrier's
calls, invokes the production management handler for status and revoke, and reads
the signed revoke from a test hub; the receiving guard is a fixture that replies
with `{}`.

## Verify or regenerate

Run on the Linux build server:

```sh
CARGO_PROFILE_DEV_DEBUG=line-tables-only cargo test --locked -p fed-runtime --lib fleet_record_shown_vectors_match_production
```

Set `FLEET_RECORD_SHOWN_VECTOR_OUTPUT` to an output directory to write a new copy
of `cases.json` instead of comparing. `SHA256SUMS` records the SHA-256 digests of
the README and cases; `test-vectors/scan-vendored-ids.py` pins all three files.
Publish updates as a new vector version.
