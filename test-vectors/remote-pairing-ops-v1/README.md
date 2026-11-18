# Remote pairing local operations, version 1.1

`ops.json` records local management requests and representative outcomes from
Callosum's production handlers, plus one refusal sent to a paired phone. It is
separate from the peer protocol vectors in `remote-pairing-v1`. See the local
remote pairing section in `docs/push-wire.md`.

## Cases

The first 17 cases are unchanged from `remote-pairing-ops-vectors-v1.0`:
unstamped caller refusals, open acknowledgement and request refusals, empty
candidates, and the idle watch notice.

| Case ID | Outcome |
| --- | --- |
| `candidates-phone-and-app` | Two selectable devices with name, platform, class and short fingerprint. |
| `watch-open` | An attempt has started. |
| `watch-connecting` | The target has opened a window. |
| `watch-code` | The comparison code and the confirmation deadline. |
| `confirm-ack` | The confirmer sent the operator's answer. |
| `watch-granted` | The target reported a grant. |
| `cancel-ack` | The confirmer accepted the cancellation request. |
| `watch-cancelling` | The target has not yet reported the result of cancellation. |
| `watch-expired` | The target reported an expired window. |
| `watch-declined` | The target reported a declined attempt. |
| `watch-failed` | The target refused to open a window, with a reason. |
| `watch-open-hourly-limit` | The target's hourly limit is reported as a failed watch notice with `retry_after_s`, not as an immediate open error. |
| `permission-set-ack` | The computer's confirmation classes were saved. |
| `devices-read-computer-and-held-phone` | The computer's confirmation classes and confirmed devices, plus a phone with a vault hold and release-build proof at pairing. |
| `vault-hold-clear-ack` | The operator cleared the phone's vault hold. |
| `vault-hold-dispatch-refused` | The held phone receives `fed_not_exposed` at the final dispatch check for a vault action. |

Each watch example captures the first notice for that state from the real
watch handler. The generator checks the real attempt IDs and clock-dependent
fields before substituting stable sample values.

Check the bytes with `cargo test --locked -p fed-module --lib remote_pairing_ops_vectors_are_built_by_the_handlers`.
To regenerate in a new output directory, set `REMOTE_PAIRING_OPS_VECTOR_OUTPUT` to
an absolute output file path before that command.
