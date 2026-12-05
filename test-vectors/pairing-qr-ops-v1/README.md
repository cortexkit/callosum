# QR pairing operations v1

`ops.json` gives the local `callosum.pairing_qr_open` requests with no
permission group, with a named group, and with an unknown group. The samples
come from the production open handler. In successful responses the test
replaces the newly generated QR text, window id and expiry with display
placeholders after validating them. No live pairing secret is published.

To regenerate, run `pairing_qr_open_ops_vectors_match_handlers` from the
`fed-module` library tests with `WRITE_PAIRING_QR_OPS_VECTORS` set to the output
path. The QR watch bodies are unchanged; see
[`pairing-qr-watch`](../pairing-qr-watch).
