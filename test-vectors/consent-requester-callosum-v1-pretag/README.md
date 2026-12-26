# A question from Connected Devices (0.88.0)

A computer that was removed from the account and is back doesn't know what the person took
away on the others meanwhile. While none of them can be reached, Connected Devices asks
whether the permissions for all computers may count again. Approvals declares
`card-requester-callosum/v1` in `capabilities.provides`. The rules are in
[A question from Connected Devices](../../docs/contracts/consent-requester-v2.md#a-question-from-connected-devices-0880).

| File | What it shows |
|---|---|
| `filing.json` | The body of `consent.request`. It has no `expires_in_ms`, so the question waits until it's answered or withdrawn. |
| `yes.json` | The module files the card, and the same again after a restart: one card. A phone and the desktop app read it. Without "Verify it's you" the yes is refused; with it, the module finds the answer by its `dedup_key`. |
| `no.json` | The person waits for the other computers. That needs no check. |
| `withdrawn.json` | Another computer could be reached. The module finds its card by the key and takes it back. |
| `refused.json` | A filing whose yes wouldn't need the check, and one on a route that Connected Devices holds for a phone. |

The scenarios are `{"case": "...", "steps": [...]}`, and every step is one call through the
real handler: `route` (`module` is Connected Devices on its own route), `clockMs` (the
computer's clock at the call), `request` and `reply`. A reply is `{"result": ...}`, or
`{"code": ..., "message": ...}` for a refusal. All names and ids are invented.

To regenerate the files and `SHA256SUMS`, run:

```sh
cargo run -p cingulate-vectors --example generate_consent_requester_callosum_vectors --locked
```

Append `-- --check` to compare without writing.
