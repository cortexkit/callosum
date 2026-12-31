# Approving a new computer from this one

`cases.json` shows the local operations, progress rows, and refusal envelopes
for adding a computer on another network. The connected-devices test drives
the real exchange against a made-up account service and produces the rows.
The examples use a fixed imaginary code and normalize the wall-clock times.
The refusal examples use the same response builders as the operation; they
do not include any codes received by the running service.

The one-shot commands take each operation's parameters as one JSON object
on standard input. The command examples record the exit status and the JSON
line on standard output. `watch` instead emits a series of rows on the local
management connection and has no one-shot command.

To regenerate this **pre-release** sample, set
`COMPUTER_ADD_VECTOR_OUTPUT` to a writable file and run the test
`retries_really_use_the_same_messages_and_restart_replays_the_same_signed_approval`
in the `fed-runtime` library. Once published, update the sample by publishing
a new version rather than changing the published bytes.
