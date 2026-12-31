# Why no phone code could be made (pre-tag)

`cases.json` has every reason for which `callosum.pairing_qr_open` refuses a
correct request from this computer's own programs, with the exact error. The
production handler made the first four on a real store; `still-starting` is the
answer of the service before pairing is available.

- `detail.causes[0].code` names the reason. Three different ones share the
  error's code.
- No refusal leaves an open code behind, so asking again is always safe.
- The message of `any-other-failure` is technical and differs from case to case.
  A program shows a general sentence instead.
- If this computer has no account and no usable address either, the answer is
  `not-in-account`.

The test `pairing_qr_open_refusal_vectors_match_handlers` in the `fed-runtime`
library compares the file with what the handler answers. With
`WRITE_PAIRING_QR_OPEN_REFUSALS=<file>` it writes a new one.
