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

A phone can use `Statement::new` after a positive receipt and sign
`Statement::text` with its hardware key. If the account and computers know the
same key, it can instead sign `combined_text` once, using the SHA-256 of the
account approval transcript. `AwaitPerson::prepare_statement` makes these
bytes available before `m3`, so the phone can sign at the person's check. Keep
the signature on the phone until a valid `m4` with `stored: true` for that same
approval; discard it if no matching positive receipt arrives.

After the receipt, turn a prepared statement into a `Statement` with
`PreparedStatement::into_statement`. Send `statement_sha256` with the combined
signature to the account service. Use `write_statements` to encode the signed
array, setting `StatementEntry::approval_sha256` only for a combined signature.
Enable the `verify` feature on recipients to check signatures with the
registered P-256 key. First acceptance also needs a caller-supplied time and
the local binding checks.

License: MIT.
