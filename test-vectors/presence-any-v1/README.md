# Any-device operator presence v1

`cases.json` records notice bodies and `callosum.presence_answer` exchanges
from Connected Devices. The computer, phone, desktop, module and approval
keys are synthetic. Request IDs and deadlines are fixed for reproducibility.
The examples are not complete federation frames.

| Case | What it shows |
| --- | --- |
| `opt_in_and_approve` | An opted-in phone and desktop see the same request ID, each bound to its own device fingerprint and pairing. A `{}` watch on the same phone sees nothing. The phone signs and gets `{}`; the phone sees `answered`, the desktop sees `withdrawn`, and the desktop's late signed answer is refused. |
| `decline` | The desktop sends an explicit unsigned decline and gets `{}`. Its notice ends as `answered`; the phone's ends as `withdrawn`. Closing the prompt is not a decline. |
| `bad_statement_then_decline` | The phone submits a statement signed with the wrong key. The server refuses that answer but leaves the group open. The same phone sends an unsigned decline and gets `{}`; its notice ends as `answered`, and the desktop's ends as `withdrawn`. |
| `cancel_and_reconnect` | Reopening an opted-in watch replays only the open group, not the earlier answered groups. A daemon CANCEL withdraws both devices' notices. |
| `expiry` | Both notices end as `expired`; an answer to the expired request is refused. |
| `purpose_mismatch` | A device-route request and unrelated group are both pending for the desktop. Each supplied signature is correct for its displayed binding except that it uses the other request type's purpose. Both are refused with `detail.reason: "value"`. |
| `rsa_approve` | The desktop approves with a paired RSA-2048 key; the phone's notice is withdrawn. |

For `any_device: true` notices sign the eight string members of the presence
statement using `v: "cortexkit-operator-presence-any-v1"`. The `computer_name`
is display-only. The `computer` key, not the name, binds the answer to the
computer. Ordinary device-route notices retain `cortexkit-operator-presence-v1`.

| Refusal or interruption | Prompt handling |
| --- | --- |
| `fed_presence_already_answered` | Final: close this prompt; never reopen it. |
| `fed_presence_expired` | Final: close this prompt; never reopen it. |
| `fed_presence_unknown` | Final: close this prompt; never reopen it. |
| `fed_presence_bad_statement` | The server rejects that one answer and keeps the request open. While it is still open, the device may decline or build and sign a fresh statement once. Do not resend the same bytes. |
| `fed_busy` | Retryable only while the request is still open on the watch. |
| `fed_not_ready` | Retryable only while the request is still open on the watch. |
| Dropped connection | Reopen the watch and rebuild the prompt list from its notices. Retry only if the request is still open on the new watch. |

The production comparison is `presence_any_vectors_match_production` in
`crates/fed-module/src/presence_tests.rs`:

```sh
cargo test --locked -p fed-module --lib presence_any_vectors_match_production
```

To regenerate into a scratch directory, set `PRESENCE_ANY_VECTOR_OUTPUT` to
that directory when running the comparison. Publish changed examples as a
new version rather than changing the released sample bytes.
