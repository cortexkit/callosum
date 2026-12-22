# Alerts on Android phones (push-fcm-v1)

Samples for `docs/push-wire.md` §3.1, §3.2, §4.1a and §4.3b: how the push service
handles a phone that gets its alerts through Google's Firebase Cloud Messaging.
All ids, keys and tokens are synthetic.

- **`routes.json`:** `register` has `POST /v1/push/route` requests with the HTTP
  status, the reply and the token that is stored. For a refusal, only the member
  `error` is compared. `delete` has `DELETE /v1/push/route` with the issuers that
  have a route before and after.
- **`messages.json`:** for each submit request the exact body that goes to Google.
  `now_ms` is the service's clock. The sealed blobs here are a version byte and
  zeros, not something a phone could open. `account_notice` is a notice of the service
  itself, so it has no submit request. JSON members may be in any order.
- **`answers.json`:** what Google answers, what the sender gets, and whether the
  route is `kept` or `deleted`. `unreachable` means that no connection came about,
  `timeout` that the answer didn't come in time.

- **`reader.json`:** for the app. Each case is a series of data messages with really
  sealed blobs. `result` is what the app does: `show_sealed`, `show_fixed`, `remove`
  or `nothing`; `on_screen` is what the person sees after it, by notification ID
  (`sealed` for the real text, otherwise the fixed one). `keys` has the published
  test keys of Prefrontal's `push-auth-v1`; one case uses another sender. The sealed
  texts have the form of Prefrontal's published samples. In broken blobs the last
  bit is flipped.

The first three files aren't recorded from the service. `generate.py` writes them
from the rules in the contract, and the service must reach the same results on its
own:

```sh
python3 test-vectors/push-fcm-v1/generate.py          # write
python3 test-vectors/push-fcm-v1/generate.py --check  # compare
```

A test in Callosum also passes each submit request through the production
`callosum.push_submit` and expects the same body, so a sender can use them, too.
`reader.json` was sealed once with `cortexkit-push-seal` 0.2.0. Sealing uses fresh
random keys, so it can't be written again with the same bytes; `generate.py` only
puts its checksum into `SHA256SUMS`.

Published files never change; a change is a new version of this folder.
