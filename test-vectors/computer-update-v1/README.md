# Starting an update on this computer from a paired device

Each case in `cases.json` shows a paired device's request, the request and
answer on the CortexKit service when there is one, and the reply or error
the device receives. The approval, service replies and service refusals
come from the service's `update-consent-v1/operations.json` samples. The
same accept and the same start can be asked again with a new call. Once the
plan has changed, both are refused with `plan_stale`.

A withdrawal answers `withdrawn: false` if there is no approval to take back.
Send `issued_at_ms`, the signed time of the approval: then an approval that
arrives after its withdrawal is refused (`accept_after_its_withdrawal`).

The paired device cannot supply `device` or `pairing_id`. Connected Devices
reads the pairing for the authenticated device at each call; the service's
withdrawal request does not need the pairing id.

`service_too_old` means that the service is older than CortexKit 0.25.82; `not_ready`
means the pairing or service is unavailable. The service's own refusals use
its codes, messages and optional details. When handling a refusal, match its
code rather than its message.

The test in `crates/fed-runtime/src/computer_update_tests.rs` compares these
samples with the handler's output. Set `WRITE_COMPUTER_UPDATE_VECTORS=1` to
write `cases.json`, or supply an output path instead of `1`. `SHA256SUMS`
pins both files.
