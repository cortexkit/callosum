# How a computer is doing, as an app on a phone or another computer reads it

`cases.json` has the replies of `callosum.computer_read` and `callosum.computer_notes`, the
notices of `callosum.computer_watch`, and their refusals (Connected Devices 0.1.22 and
later). Each case has a `request` and then `reply`, `notices` or `error`. What stands in
`computer` and `notes` comes from the CortexKit service's own samples (`computer-read-v1`,
CortexKit 0.25.82) and is passed on unchanged. Names and figures are invented.

- `service_too_old`: CortexKit there is older than 0.25.80.
- `two_approvals_before_start`: `update_from_here.approvals` has one row for each device whose
  approval of an update can still be used there. Look for your own `by`.
- `after_two_approvals_one_run_starts`: a run ends the approvals of all devices, so the member
  is missing. `remote_run_finished` and `remote_run_failed` are the same computer afterwards.
- `service_away`: the service there doesn't answer at the moment. Ask again.
- `notes_no_update`: a refusal of the service, passed on with its own code.
- `notes_of_another_part`: the part is released together with the one that `changelog_in`
  names, and its notes stand in that row. The service only names CortexKit itself there.
- `notes_cut`: older notes were left out because of the size (`earlier_missing`).

Go by the codes, not by the sentences. If an operation isn't in the computer's catalog, the
word `computer-read/v1` in `provides` of the entry `callosum` tells whether it was switched
off (word there) or Connected Devices is older than 0.1.22 (word missing).

The test in `crates/fed-runtime/src/computer_read_tests.rs` compares the file with what the
program says, and writes it if `WRITE_COMPUTER_READ_VECTORS` is set. `SHA256SUMS` pins both
files.
