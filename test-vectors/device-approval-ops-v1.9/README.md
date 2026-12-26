# Device approval operation vectors (v1.9)

These three cases extend the [previous examples](../device-approval-ops-v1.8/).
Cancelling a removal through `callosum.device_approval_answer` keeps the device
in the account, so the computer verifies who is asking after checking the
12-digit code. Without that confirmation it sends no decision.

- `removal_cancel_accepted`: the person verified it's them and the service
  accepted the cancellation.
- `removal_cancel_declined`: the person declined the question.
- `removal_cancel_no_prompt_surface`: the platform cannot ask. A typed code
  cannot replace the question for a removal cancellation.

`device_approvals::tests::removal_cancellation_confirmation_matches_current_vectors`
compares these cases against the local handler. The `summary` and `effects`
members record what the handler asked and did; they are not reply members.
