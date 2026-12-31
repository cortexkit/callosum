# cortexkit-add-computer

The one-code exchange for adding a computer to a CortexKit account. It checks
that the two devices have the same typed or scanned code, authenticates the
computer information and the person's decision, and acknowledges that the
approval is durably waiting. It does not open connections or give any device
access by itself.

Start with `NewComputer::start` and `Approver::begin`. Both take the new
computer's request ULID. Each state takes one incoming message or makes one
decision and cannot be used again. The crate-level example shows all five
messages. The wire contract is `docs/add-computer-wire.md` in the repository.

The service only gets the finder and protocol messages. Never log the typed
or scanned secret or retain it after use. An external link must only open the
camera, not provide the QR fragment to `Entered::scanned`. The applications
enforce lifetimes, durable guess limits and persistence. Check local account
and pairing bindings before acting on an approval or statement.

A phone uses `Statement::new` after a positive receipt, signs `Statement::text`
with its hardware key, and uses `write_statements` to encode the signed
statements. Enable the `verify` feature on recipients to verify the exact text
with the registered P-256 key. First acceptance also needs a caller-supplied
time and the local binding checks.

License: MIT.
