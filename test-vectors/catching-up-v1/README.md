# A computer that is back in its account and waits for the others

`cases.json` has the optional `self.catching_up` of `callosum.devices_read` and
`callosum.devices_watch` (Connected Devices 0.1.22 and later). The rest of `self` is left
out. The member is missing whenever the computer doesn't wait; `not_waiting` shows that.

`began` is always `returned` so far. For another word, say only that this computer waits for the
others, not that it was away.

`waits_for` can have a computer without `name`, and it's empty until the account's list has
arrived. Treat a `because` that you don't know like `off`.

The test in `crates/fed-runtime/src/runtime/device_reads_tests.rs` compares the file with
what the program says, and writes it if `WRITE_CATCHING_UP_VECTORS` is set. `SHA256SUMS`
pins both files.
