# Whether a presence answer counted, v1

`cases.json` records the notice bodies of a `callosum.presence_watch` opened
with `"results": true`, as Connected Devices sends them. A computer supports the
member if its hello on the session lists `presence-result-v1` (`hello_feature`).
These examples are not complete federation frames. The devices, keys, request
IDs, reference key (`42` repeated 32 times) and timestamps are test values.

Each entry of `answers` is one request and its signed answer:

- `notices` are the three notices of the device that answered, in their order:
  the request, its ordinary end, and the result.
- `answer` is the call with the signed answer, and its reply. The reply has no
  fixed place in that order: it can come before, between or after the last two
  notices, or get lost.
- `answer_sha256` is the SHA-256 over the UTF-8 bytes of `statement`, one zero
  byte, and the bytes that `signature` encodes in base64.
- `service_push` is what the service sent to Connected Devices. The first five
  are the service's own samples with the fingerprint of the test device.
- `other_device_notice` is the only end that another device gets if it was asked
  too. It has the same watch, and gets no result.

| Case | What it shows |
| --- | --- |
| `counted_yes` | A yes counted. |
| `counted_no` | A signed no was taken. |
| `waiting_key_rsa` | A yes with an RSA-2048 key that waits for its permission did not count. |
| `invalid_proof_review` | A yes to a full review for any device did not count. |
| `answered_elsewhere_review` | A yes to a full review for this device came too late. |
| `unknown_cause` | The code is made up. An app that doesn't know a code shows a general sentence. |

- `reconnect` is a new watch of the phone with `marks` and `results`: the results
  of its answers come again, the oldest first, before `{"replayed":true}`. The
  app's result (`waiting_key_rsa`) is not among them.
- `reconnect_after_120_seconds` is the same more than 120 seconds after the last
  answer. No result comes, so the device doesn't know whether its answers
  counted.
- `public_keys` has the keys that verify the signatures.

Verify the production comparison with:

```sh
CARGO_PROFILE_DEV_DEBUG=line-tables-only cargo test --locked -p fed-runtime --lib presence_result_vectors_match_production
```

To regenerate into a scratch directory, set `PRESENCE_RESULT_VECTOR_OUTPUT` to
its absolute path when running the comparison. Publish changed examples as a
new version rather than changing released sample bytes.
