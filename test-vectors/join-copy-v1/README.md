# Reading the device-copy header for a computer join

`cases.json` shows the process interface of `ck callosum join copy` (no
standard input): success with copy facts, success without them, and the usage
error from a version that does not know this step. `stdout` and `stderr`
include their trailing newlines when present. A reader recognizes the older
version by exit status 1, an empty `stdout` and the first line of `stderr`.

The named copy uses the test X25519 public key
`a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209`,
the system ID hash `a1` repeated 32 times, and answer time `1800000060000`.
Only the header text is returned, not the public key or system ID hash.
