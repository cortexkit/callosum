# Alerts on Android phones (push-fcm-v1)

Samples for `docs/push-wire.md` §3.1, §3.2, §4.1a and §4.3b: how the push service
handles a phone that gets its alerts through Google's Firebase Cloud Messaging.
All ids, keys and tokens are synthetic. The sealed blobs are a version byte and
zeros, not something a phone could open.

- **`routes.json`:** `register` has `POST /v1/push/route` requests with the HTTP
  status, the reply and the token that is stored. For a refusal, only the member
  `error` is compared. `delete` has `DELETE /v1/push/route` with the issuers that
  have a route before and after.
- **`messages.json`:** for each submit request the exact body that goes to Google.
  `now_ms` is the service's clock. `account_notice` is a notice of the service
  itself, so it has no submit request. JSON members may be in any order.
- **`answers.json`:** what Google answers, what the sender gets, and whether the
  route is `kept` or `deleted`. `unreachable` means that no connection came about,
  `timeout` that the answer didn't come in time.

The samples aren't recorded from the service. `generate.py` writes them from the
rules in the contract, and the service must reach the same results on its own:

```sh
python3 test-vectors/push-fcm-v1/generate.py          # write
python3 test-vectors/push-fcm-v1/generate.py --check  # compare
```

A test in Callosum also passes each submit request through the production
`callosum.push_submit` and expects the same body, so a sender can use them, too.
Published files never change; a change is a new version of this folder.
